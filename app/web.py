import os
import io
import csv
import time
import random
import datetime
from typing import Optional
from fastapi import APIRouter, Request, Depends, Form, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from app.db import query, get, run_db, log_action, log_timeline, resolve_current_custodian, create_notification
from app.analytics import compute_forensic_analytics
import app.db as db_module
from app.auth import (
    COOKIE_NAME,
    SAFE_USER_COLS,
    create_access_token,
    get_optional_web_user,
    hash_password,
    verify_password,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
UPLOADS_DIR = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOADS_DIR, exist_ok=True)

templates = Jinja2Templates(directory=TEMPLATES_DIR)
router = APIRouter()


def _base_context(request: Request, user: dict, active_tab: str) -> dict:
    roles = query("SELECT * FROM roles ORDER BY role_id ASC")
    departments = query("SELECT * FROM departments ORDER BY department_id ASC")
    role_map = {r["role_id"]: r["role_name"] for r in roles}
    dept_map = {d["department_id"]: d["department_name"] for d in departments}
    unread_notifications = query(
        "SELECT * FROM notifications WHERE user_id = %s AND is_read = 0 ORDER BY notification_id DESC LIMIT 10",
        [user["user_id"]],
    )
    return {
        "request": request,
        "current_user": user,
        "active_tab": active_tab,
        "roles": roles,
        "departments": departments,
        "role_map": role_map,
        "dept_map": dept_map,
        "unread_notifications": unread_notifications,
        "db_standby": db_module.is_standby_mode,
    }


def _require_web_user(user: Optional[dict]) -> dict:
    if not user:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user


# --- ROOT & AUTH ROUTES ---

@router.get("/", response_class=HTMLResponse)
def root_redirect(user: Optional[dict] = Depends(get_optional_web_user)):
    return RedirectResponse(url="/dashboard" if user else "/login", status_code=302)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, user: Optional[dict] = Depends(get_optional_web_user)):
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse(request, "login.html", {"request": request, "error": None, "db_standby": db_module.is_standby_mode})


@router.post("/login", response_class=HTMLResponse)
def login_submit(request: Request, email: str = Form(...), password: str = Form(...)):
    user = get("SELECT * FROM users WHERE LOWER(email) = LOWER(%s)", [email.strip()])
    if not user or not verify_password(password, user["password_hash"]):
        return templates.TemplateResponse(request, "login.html",
            {"request": request, "error": "Invalid email or password.", "db_standby": db_module.is_standby_mode},
            status_code=401,
        )
    if user["status"] == "Inactive":
        return templates.TemplateResponse(request, "login.html",
            {"request": request, "error": "Account is deactivated.", "db_standby": db_module.is_standby_mode},
            status_code=403,
        )

    ip = request.client.host if request.client else "127.0.0.1"
    log_action(user["user_id"], "USER_LOGIN", "users", user["user_id"], ip)
    token = create_access_token(user)

    response = RedirectResponse(url="/dashboard", status_code=303)
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=86400,
    )
    return response


@router.post("/logout")
def logout_submit():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(COOKIE_NAME)
    return response


# --- DASHBOARD ---

@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, user: Optional[dict] = Depends(get_optional_web_user)):
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    ctx = _base_context(request, user, "dashboard")
    cases = query("SELECT * FROM v_case_summaries ORDER BY case_id DESC")
    evidence = query("SELECT * FROM evidence ORDER BY evidence_id DESC")
    audit_logs = query("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT 25")

    status_counts = {}
    for c in cases:
        s = c.get("status") or "Open"
        status_counts[s] = status_counts.get(s, 0) + 1

    ctx.update({
        "total_cases": len(cases),
        "active_cases": sum(1 for c in cases if c.get("status") in ("Open", "Under Investigation")),
        "total_evidence": len(evidence),
        "sealed_evidence": sum(1 for e in evidence if e.get("is_sealed")),
        "chart_labels": list(status_counts.keys()),
        "chart_values": list(status_counts.values()),
        "audit_logs": audit_logs,
        "cases": cases[:6],
    })
    return templates.TemplateResponse(request, "dashboard.html", ctx)


@router.get("/analytics", response_class=HTMLResponse)
def analytics_page(request: Request, user: Optional[dict] = Depends(get_optional_web_user)):
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    ctx = _base_context(request, user, "analytics")
    ctx.update(compute_forensic_analytics())
    return templates.TemplateResponse(request, "analytics.html", ctx)


@router.get("/search", response_class=HTMLResponse)
def universal_search(request: Request, q: str = "", user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    q_clean = q.strip()
    if len(q_clean) < 2:
        return HTMLResponse("")
    like = f"%{q_clean}%"
    matching_cases = query(
        """SELECT case_id, case_number, title, crime_type, status
           FROM cases
           WHERE case_number LIKE %s OR title LIKE %s OR description LIKE %s OR crime_type LIKE %s
           ORDER BY case_id DESC LIMIT 10""",
        [like, like, like, like],
    )
    matching_evidence = query(
        """SELECT evidence_id, case_id, barcode, description, storage_location
           FROM evidence
           WHERE barcode LIKE %s OR description LIKE %s OR storage_location LIKE %s
           ORDER BY evidence_id DESC LIMIT 10""",
        [like, like, like],
    )
    return templates.TemplateResponse(request, "partials/search_results.html",
        {
            "request": request,
            "query": q_clean,
            "matching_cases": matching_cases,
            "matching_evidence": matching_evidence,
        },
    )


# --- CASES ---

def _get_filtered_cases(q: str = "", status: str = "", priority: str = "") -> list:
    sql = "SELECT * FROM v_case_summaries WHERE 1=1"
    params = []
    if q.strip():
        like = f"%{q.strip()}%"
        sql += " AND (title LIKE %s OR case_number LIKE %s OR crime_type LIKE %s)"
        params.extend([like, like, like])
    if status.strip():
        sql += " AND status = %s"
        params.append(status.strip())
    if priority.strip():
        sql += " AND priority = %s"
        params.append(priority.strip())
    sql += " ORDER BY case_id DESC"
    return query(sql, params)


@router.get("/cases", response_class=HTMLResponse)
def cases_page(
    request: Request,
    q: str = "",
    status: str = "",
    priority: str = "",
    user: Optional[dict] = Depends(get_optional_web_user),
):
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    ctx = _base_context(request, user, "cases")
    users = query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY first_name ASC")
    ctx.update({
        "cases": _get_filtered_cases(q, status, priority),
        "users": users,
        "q": q,
        "status_filter": status,
        "priority_filter": priority,
    })
    return templates.TemplateResponse(request, "cases.html", ctx)


@router.get("/cases/list", response_class=HTMLResponse)
def cases_list_partial(
    request: Request,
    q: str = "",
    status: str = "",
    priority: str = "",
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    return templates.TemplateResponse(request, "partials/cases_grid.html",
        {"request": request, "cases": _get_filtered_cases(q, status, priority), "current_user": user},
    )


@router.post("/cases", response_class=HTMLResponse)
def create_case_web(
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    crime_type: str = Form("Homicide"),
    priority: str = Form("Medium"),
    lead_investigator: int = Form(1),
    scene_address: str = Form(...),
    scene_city: str = Form("Metro City"),
    scene_district: str = Form(""),
    scene_description: str = Form(""),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    lat = round(40.7 + random.random() * 0.1, 4)
    lng = round(-74.0 - random.random() * 0.1, 4)
    scene_res = run_db(
        """INSERT INTO crime_scenes (address, city, district, state, country, latitude, longitude, description)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
        [scene_address, scene_city, scene_district, "New State", "USA", lat, lng, scene_description or "Primary scene of interest."],
    )
    scene_id = scene_res["lastID"]
    log_action(user["user_id"], "CREATE_CRIME_SCENE", "crime_scenes", scene_id)

    year = datetime.datetime.now(datetime.timezone.utc).year
    count_row = get("SELECT COUNT(*) as cnt FROM cases")
    case_number = f"CASE-{year}-{str(count_row['cnt'] + 1).zfill(4)}"
    opened_date = datetime.datetime.now(datetime.timezone.utc).isoformat()
    case_res = run_db(
        """INSERT INTO cases (case_number, title, description, crime_type, priority, status, opened_date, lead_investigator, crime_scene_id)
           VALUES (%s, %s, %s, %s, %s, 'Open', %s, %s, %s)""",
        [case_number, title, description, crime_type, priority, opened_date, lead_investigator, scene_id],
    )
    log_action(user["user_id"], "CREATE_CASE", "cases", case_res["lastID"])
    log_timeline(case_res["lastID"], user["user_id"], "Case Created", f"Case {case_number} folder opened.")

    return RedirectResponse(url=f"/cases/{case_res['lastID']}", status_code=303)


@router.delete("/cases/{case_id}", response_class=HTMLResponse)
def delete_case_web(request: Request, case_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    if user.get("role_id") not in (1, 2):
        raise HTTPException(status_code=403, detail="Only Administrators or Investigators can delete cases.")
    if get("SELECT case_id FROM cases WHERE case_id = %s", [case_id]):
        run_db("DELETE FROM cases WHERE case_id = %s", [case_id])
        log_action(user["user_id"], "DELETE_CASE", "cases", case_id)
    return templates.TemplateResponse(request, "partials/cases_grid.html",
        {"request": request, "cases": _get_filtered_cases(), "current_user": user},
    )


# --- CASE DETAILS ---

def _case_detail_context(request: Request, case_id: int, user: dict, tab: str = "overview") -> dict:
    case = get("SELECT * FROM cases WHERE case_id = %s", [case_id])
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    ctx = _base_context(request, user, "cases")
    scene = get("SELECT * FROM crime_scenes WHERE scene_id = %s", [case["crime_scene_id"]]) if case.get("crime_scene_id") else None
    users = query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY first_name ASC")
    user_map = {u["user_id"]: u for u in users}
    assignments = query("SELECT * FROM case_assignments WHERE case_id = %s ORDER BY assignment_id DESC", [case_id])
    evidence = query("SELECT * FROM evidence WHERE case_id = %s ORDER BY evidence_id DESC", [case_id])
    evidence_types = query("SELECT * FROM evidence_types ORDER BY type_id ASC")
    type_map = {t["type_id"]: t["type_name"] for t in evidence_types}
    documents = query("SELECT * FROM documents WHERE case_id = %s ORDER BY document_id DESC", [case_id])
    timeline = query("SELECT * FROM case_timeline WHERE case_id = %s ORDER BY timeline_id DESC", [case_id])
    suspects = query(
        """SELECT s.*, p.first_name, p.last_name, p.phone, p.email, p.gender
           FROM suspects s JOIN persons p ON s.person_id = p.person_id
           WHERE s.case_id = %s ORDER BY s.suspect_id DESC""",
        [case_id],
    )
    victims = query(
        """SELECT v.*, p.first_name, p.last_name, p.phone, p.email, p.gender
           FROM victims v JOIN persons p ON v.person_id = p.person_id
           WHERE v.case_id = %s ORDER BY v.victim_id DESC""",
        [case_id],
    )
    witnesses = query(
        """SELECT w.*, p.first_name, p.last_name, p.phone, p.email, p.gender
           FROM witnesses w JOIN persons p ON w.person_id = p.person_id
           WHERE w.case_id = %s ORDER BY w.witness_id DESC""",
        [case_id],
    )
    lab_reports = query(
        """SELECT lr.*, e.barcode, CONCAT(u.first_name, ' ', u.last_name) AS examiner_name
           FROM lab_reports lr
           LEFT JOIN evidence e ON lr.evidence_id = e.evidence_id
           LEFT JOIN users u ON lr.examiner_id = u.user_id
           WHERE lr.case_id = %s ORDER BY lr.report_id DESC""",
        [case_id],
    )
    ctx.update({
        "case": case,
        "scene": scene,
        "users": users,
        "user_map": user_map,
        "assignments": assignments,
        "evidence": evidence,
        "evidence_types": evidence_types,
        "type_map": type_map,
        "documents": documents,
        "timeline": timeline,
        "suspects": suspects,
        "victims": victims,
        "witnesses": witnesses,
        "lab_reports": lab_reports,
        "detail_tab": tab,
    })
    return ctx


@router.get("/cases/{case_id}", response_class=HTMLResponse)
def case_details_page(
    request: Request,
    case_id: int,
    tab: str = "overview",
    user: Optional[dict] = Depends(get_optional_web_user),
):
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(request, "case_details.html", _case_detail_context(request, case_id, user, tab))


@router.post("/cases/{case_id}/update", response_class=HTMLResponse)
def update_case_web(
    request: Request,
    case_id: int,
    title: str = Form(...),
    description: str = Form(""),
    crime_type: str = Form("Other"),
    priority: str = Form("Medium"),
    status: str = Form("Open"),
    lead_investigator: int = Form(1),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    existing = get("SELECT * FROM cases WHERE case_id = %s", [case_id])
    if not existing:
        raise HTTPException(status_code=404, detail="Case not found")
    closed_date = existing["closed_date"]
    if status == "Closed" and existing["status"] != "Closed":
        unsealed = get("SELECT COUNT(*) AS cnt FROM evidence WHERE case_id = %s AND is_sealed = 0", [case_id])
        if unsealed and unsealed["cnt"] > 0:
            raise HTTPException(status_code=400, detail="Cannot close case while unsealed evidence items remain.")
        closed_date = datetime.datetime.now(datetime.timezone.utc).isoformat()
    elif status != "Closed":
        closed_date = None
    run_db(
        """UPDATE cases SET title=%s, description=%s, crime_type=%s, priority=%s, status=%s, lead_investigator=%s, closed_date=%s
           WHERE case_id=%s""",
        [title, description, crime_type, priority, status, lead_investigator, closed_date, case_id],
    )
    log_action(user["user_id"], "UPDATE_CASE", "cases", case_id)
    if status != existing["status"]:
        log_timeline(case_id, user["user_id"], "Status Changed", f"Status updated from {existing['status']} to {status}.")
    return RedirectResponse(url=f"/cases/{case_id}?tab=overview", status_code=303)


@router.post("/cases/{case_id}/assignments", response_class=HTMLResponse)
def add_assignment_web(
    request: Request,
    case_id: int,
    user_id: int = Form(...),
    role_in_case: str = Form("Investigator"),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    assigned_date = datetime.datetime.now(datetime.timezone.utc).isoformat()
    res = run_db(
        "INSERT INTO case_assignments (case_id, user_id, assigned_date, role_in_case) VALUES (%s, %s, %s, %s)",
        [case_id, user_id, assigned_date, role_in_case],
    )
    log_action(user["user_id"], "ASSIGN_USER_TO_CASE", "case_assignments", res["lastID"])
    log_timeline(case_id, user["user_id"], "Personnel Assigned", f"User ID {user_id} assigned to case as {role_in_case}.")
    return templates.TemplateResponse(request, "partials/case_overview.html", _case_detail_context(request, case_id, user, "overview"))


@router.delete("/assignments/{assignment_id}", response_class=HTMLResponse)
def delete_assignment_web(request: Request, assignment_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    existing = get("SELECT * FROM case_assignments WHERE assignment_id = %s", [assignment_id])
    if not existing:
        raise HTTPException(status_code=404, detail="Assignment not found")
    run_db("DELETE FROM case_assignments WHERE assignment_id = %s", [assignment_id])
    log_action(user["user_id"], "REMOVE_ASSIGNMENT", "case_assignments", assignment_id)
    log_timeline(existing["case_id"], user["user_id"], "Personnel Removed", f"User ID {existing['user_id']} unassigned from case.")
    return templates.TemplateResponse(request, "partials/case_overview.html", _case_detail_context(request, existing["case_id"], user, "overview"))


@router.post("/cases/{case_id}/participants", response_class=HTMLResponse)
def add_participant_web(
    request: Request,
    case_id: int,
    participant_role: str = Form(...),
    first_name: str = Form(...),
    last_name: str = Form(...),
    gender: str = Form(""),
    phone: str = Form(""),
    email: str = Form(""),
    risk_level: str = Form("Medium"),
    criminal_record: str = Form(""),
    injury_details: str = Form(""),
    statement: str = Form(""),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    p_res = run_db(
        "INSERT INTO persons (first_name, last_name, gender, dob, phone, email, address) VALUES (%s, %s, %s, '', %s, %s, '')",
        [first_name, last_name, gender, phone, email],
    )
    pid = p_res["lastID"]
    log_action(user["user_id"], "CREATE_PERSON_RECORD", "persons", pid)

    if participant_role == "suspect":
        s_res = run_db(
            "INSERT INTO suspects (person_id, case_id, risk_level, criminal_record, status) VALUES (%s, %s, %s, %s, 'Under Watch')",
            [pid, case_id, risk_level, criminal_record],
        )
        log_action(user["user_id"], "ADD_SUSPECT", "suspects", s_res["lastID"])
        log_timeline(case_id, user["user_id"], "Suspect Linked", f"Suspect {first_name} {last_name} linked to case.")
    elif participant_role == "victim":
        v_res = run_db(
            "INSERT INTO victims (person_id, case_id, injury_details) VALUES (%s, %s, %s)",
            [pid, case_id, injury_details],
        )
        log_action(user["user_id"], "ADD_VICTIM", "victims", v_res["lastID"])
        log_timeline(case_id, user["user_id"], "Victim Linked", f"Victim {first_name} {last_name} linked to case.")
    elif participant_role == "witness":
        w_res = run_db(
            "INSERT INTO witnesses (person_id, case_id, statement) VALUES (%s, %s, %s)",
            [pid, case_id, statement or "Statement pending."],
        )
        log_action(user["user_id"], "ADD_WITNESS", "witnesses", w_res["lastID"])
        log_timeline(case_id, user["user_id"], "Witness Registered", f"Witness {first_name} {last_name} statement recorded.")

    return templates.TemplateResponse(request, "partials/case_participants.html", _case_detail_context(request, case_id, user, "participants"))


@router.delete("/cases/{case_id}/suspects/{suspect_id}", response_class=HTMLResponse)
def remove_suspect_web(request: Request, case_id: int, suspect_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    run_db("DELETE FROM suspects WHERE suspect_id = %s", [suspect_id])
    log_action(user["user_id"], "REMOVE_SUSPECT", "suspects", suspect_id)
    return templates.TemplateResponse(request, "partials/case_participants.html", _case_detail_context(request, case_id, user, "participants"))


@router.delete("/cases/{case_id}/victims/{victim_id}", response_class=HTMLResponse)
def remove_victim_web(request: Request, case_id: int, victim_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    run_db("DELETE FROM victims WHERE victim_id = %s", [victim_id])
    log_action(user["user_id"], "REMOVE_VICTIM", "victims", victim_id)
    return templates.TemplateResponse(request, "partials/case_participants.html", _case_detail_context(request, case_id, user, "participants"))


@router.delete("/cases/{case_id}/witnesses/{witness_id}", response_class=HTMLResponse)
def remove_witness_web(request: Request, case_id: int, witness_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    run_db("DELETE FROM witnesses WHERE witness_id = %s", [witness_id])
    log_action(user["user_id"], "REMOVE_WITNESS", "witnesses", witness_id)
    return templates.TemplateResponse(request, "partials/case_participants.html", _case_detail_context(request, case_id, user, "participants"))


@router.post("/cases/{case_id}/documents", response_class=HTMLResponse)
async def upload_document_web(
    request: Request,
    case_id: int,
    file: UploadFile = File(...),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    content = await file.read()
    clean_name = "".join(c for c in (file.filename or "document.bin") if c.isalnum() or c in ".-_")
    safe_name = f"{int(time.time())}_{clean_name}"
    file_path = os.path.join(UPLOADS_DIR, safe_name)
    with open(file_path, "wb") as f:
        f.write(content)

    virtual_path = f"/static/uploads/{safe_name}"
    uploaded_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    res = run_db(
        """INSERT INTO documents (case_id, evidence_id, uploaded_by, file_name, file_path, file_type, uploaded_at)
           VALUES (%s, NULL, %s, %s, %s, %s, %s)""",
        [case_id, user["user_id"], file.filename or safe_name, virtual_path, file.content_type or "application/octet-stream", uploaded_at],
    )
    log_action(user["user_id"], "UPLOAD_DOCUMENT", "documents", res["lastID"])
    log_timeline(case_id, user["user_id"], "Document Uploaded", f"File {file.filename} successfully uploaded.")
    return templates.TemplateResponse(request, "partials/case_documents.html", _case_detail_context(request, case_id, user, "documents"))


@router.delete("/cases/{case_id}/documents/{document_id}", response_class=HTMLResponse)
def delete_document_web(request: Request, case_id: int, document_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    existing = get("SELECT * FROM documents WHERE document_id = %s", [document_id])
    if existing and existing.get("file_path"):
        physical_path = os.path.join(UPLOADS_DIR, os.path.basename(existing["file_path"]))
        if os.path.exists(physical_path):
            try:
                os.remove(physical_path)
            except Exception:
                pass
    run_db("DELETE FROM documents WHERE document_id = %s", [document_id])
    log_action(user["user_id"], "DELETE_DOCUMENT", "documents", document_id)
    return templates.TemplateResponse(request, "partials/case_documents.html", _case_detail_context(request, case_id, user, "documents"))


@router.post("/cases/{case_id}/lab-reports", response_class=HTMLResponse)
def create_lab_report_web(
    request: Request,
    case_id: int,
    evidence_id: int = Form(...),
    report_type: str = Form("DNA Analysis"),
    result: str = Form(...),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    res = run_db(
        """INSERT INTO lab_reports (case_id, evidence_id, examiner_id, report_type, result, created_at)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        [case_id, evidence_id, user["user_id"], report_type, result, created_at],
    )
    log_action(user["user_id"], "CREATE_LAB_REPORT", "lab_reports", res["lastID"])
    log_timeline(case_id, user["user_id"], "Lab Report Filed", f"{report_type} result recorded for Evidence #{evidence_id}.")
    return templates.TemplateResponse(request, "partials/case_lab_reports.html", _case_detail_context(request, case_id, user, "lab_reports"))


@router.delete("/cases/{case_id}/lab-reports/{report_id}", response_class=HTMLResponse)
def delete_lab_report_web(request: Request, case_id: int, report_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    run_db("DELETE FROM lab_reports WHERE report_id = %s", [report_id])
    log_action(user["user_id"], "DELETE_LAB_REPORT", "lab_reports", report_id)
    return templates.TemplateResponse(request, "partials/case_lab_reports.html", _case_detail_context(request, case_id, user, "lab_reports"))


# --- EVIDENCE LOCKER ---

def _get_filtered_evidence(q: str = "", type_id: str = "", case_id: str = "") -> list:
    sql = """SELECT e.*, c.case_number, c.title AS case_title, et.type_name
             FROM evidence e
             LEFT JOIN cases c ON e.case_id = c.case_id
             LEFT JOIN evidence_types et ON e.type_id = et.type_id
             WHERE 1=1"""
    params = []
    if q.strip():
        like = f"%{q.strip()}%"
        sql += " AND (e.barcode LIKE %s OR e.description LIKE %s OR e.storage_location LIKE %s)"
        params.extend([like, like, like])
    if type_id.strip():
        sql += " AND e.type_id = %s"
        params.append(int(type_id))
    if case_id.strip():
        sql += " AND e.case_id = %s"
        params.append(int(case_id))
    sql += " ORDER BY e.evidence_id DESC"
    return query(sql, params)


@router.get("/evidence", response_class=HTMLResponse)
def evidence_page(
    request: Request,
    q: str = "",
    type_id: str = "",
    case_id: str = "",
    user: Optional[dict] = Depends(get_optional_web_user),
):
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    ctx = _base_context(request, user, "evidence")
    ctx.update({
        "evidence_list": _get_filtered_evidence(q, type_id, case_id),
        "cases": query("SELECT case_id, case_number, title FROM cases ORDER BY case_id DESC"),
        "evidence_types": query("SELECT * FROM evidence_types ORDER BY type_id ASC"),
        "users": query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY first_name ASC"),
        "q": q,
        "type_filter": type_id,
        "case_filter": case_id,
    })
    return templates.TemplateResponse(request, "evidence.html", ctx)


@router.get("/evidence/list", response_class=HTMLResponse)
def evidence_list_partial(
    request: Request,
    q: str = "",
    type_id: str = "",
    case_id: str = "",
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    return templates.TemplateResponse(request, "partials/evidence_list.html",
        {"request": request, "evidence_list": _get_filtered_evidence(q, type_id, case_id)},
    )


@router.post("/evidence", response_class=HTMLResponse)
def add_evidence_web(
    request: Request,
    case_id: int = Form(...),
    type_id: int = Form(1),
    description: str = Form(...),
    storage_location: str = Form("Main Vault, Safe Locker 1"),
    is_sealed: Optional[str] = Form(None),
    from_case_detail: Optional[str] = Form(None),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    barcode = f"EVID-{random.randint(1000, 9999)}-{random.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ')}{random.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ')}"
    collected_date = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sealed_val = 1 if is_sealed else 0
    res = run_db(
        """INSERT INTO evidence (case_id, type_id, barcode, description, collected_by, collected_date, storage_location, current_status, is_sealed)
           VALUES (%s, %s, %s, %s, %s, %s, %s, 'Collected', %s)""",
        [case_id, type_id, barcode, description, user["user_id"], collected_date, storage_location, sealed_val],
    )
    log_action(user["user_id"], "LOG_EVIDENCE", "evidence", res["lastID"])
    log_timeline(case_id, user["user_id"], "Evidence Logged", f"Barcode {barcode} registered: {description}")
    if from_case_detail:
        return templates.TemplateResponse(request, "partials/case_evidence.html", _case_detail_context(request, case_id, user, "evidence"))
    return templates.TemplateResponse(request, "partials/evidence_list.html",
        {"request": request, "evidence_list": _get_filtered_evidence()},
    )


@router.get("/evidence/{evidence_id}/custody", response_class=HTMLResponse)
def custody_drawer_partial(request: Request, evidence_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    item = get(
        """SELECT e.*, c.case_number, c.title AS case_title, et.type_name
           FROM evidence e
           LEFT JOIN cases c ON e.case_id = c.case_id
           LEFT JOIN evidence_types et ON e.type_id = et.type_id
           WHERE e.evidence_id = %s""",
        [evidence_id],
    )
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found")
    custody = query(
        """SELECT ec.*,
                  CONCAT(uf.first_name, ' ', uf.last_name) AS from_name,
                  CONCAT(ut.first_name, ' ', ut.last_name) AS to_name
           FROM evidence_custody ec
           LEFT JOIN users uf ON ec.from_user = uf.user_id
           LEFT JOIN users ut ON ec.to_user = ut.user_id
           WHERE ec.evidence_id = %s ORDER BY ec.custody_id DESC""",
        [evidence_id],
    )
    users = query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY first_name ASC")
    return templates.TemplateResponse(request, "partials/custody_drawer.html",
        {"request": request, "item": item, "custody": custody, "users": users},
    )


@router.post("/evidence/{evidence_id}/transfer", response_class=HTMLResponse)
def transfer_custody_web(
    request: Request,
    evidence_id: int,
    to_user: int = Form(...),
    purpose: str = Form("Analysis"),
    location: str = Form(...),
    remarks: str = Form(""),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    item = get("SELECT * FROM evidence WHERE evidence_id = %s", [evidence_id])
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found")
    if not item.get("is_sealed"):
        raise HTTPException(status_code=400, detail="Evidence must be tamper-sealed before custody transfer.")
    op_id = user["user_id"]
    from_user_id = resolve_current_custodian(evidence_id, op_id)
    run_db(
        "CALL sp_transfer_custody(%s, %s, %s, %s, %s, %s, %s, @success)",
        [evidence_id, from_user_id, to_user, purpose, location, remarks, "Transferred"],
    )
    custody = get("SELECT * FROM evidence_custody WHERE evidence_id = %s ORDER BY custody_id DESC LIMIT 1", [evidence_id])
    if custody:
        log_action(op_id, "TRANSFER_EVIDENCE", "evidence_custody", custody["custody_id"])
    log_timeline(item["case_id"], op_id, "Custody Transferred", f"Evidence {item['barcode']} handed over to User ID {to_user}. Location: {location}")
    create_notification(to_user, "Custody Assigned", f"Evidence {item['barcode']} transferred to you ({location}).")
    resp = custody_drawer_partial(request, evidence_id, user)
    resp.headers["HX-Trigger"] = "evidenceUpdated"
    return resp


@router.post("/evidence/{evidence_id}/seal", response_class=HTMLResponse)
def toggle_seal_web(request: Request, evidence_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    item = get("SELECT * FROM evidence WHERE evidence_id = %s", [evidence_id])
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found")
    new_seal = 0 if item["is_sealed"] else 1
    run_db("UPDATE evidence SET is_sealed = %s WHERE evidence_id = %s", [new_seal, evidence_id])
    log_action(user["user_id"], "UPDATE_EVIDENCE", "evidence", evidence_id)
    resp = custody_drawer_partial(request, evidence_id, user)
    resp.headers["HX-Trigger"] = "evidenceUpdated"
    return resp


@router.post("/evidence/{evidence_id}/update", response_class=HTMLResponse)
def update_evidence_web(
    request: Request,
    evidence_id: int,
    description: str = Form(...),
    storage_location: str = Form(...),
    current_status: str = Form(...),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    item = get("SELECT * FROM evidence WHERE evidence_id = %s", [evidence_id])
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found")
    run_db(
        "UPDATE evidence SET description = %s, storage_location = %s, current_status = %s WHERE evidence_id = %s",
        [description, storage_location, current_status, evidence_id],
    )
    log_action(user["user_id"], "UPDATE_EVIDENCE", "evidence", evidence_id)
    if current_status != item["current_status"]:
        log_timeline(item["case_id"], user["user_id"], "Evidence Status Change", f"Evidence {item['barcode']} status updated to {current_status}")
    resp = custody_drawer_partial(request, evidence_id, user)
    resp.headers["HX-Trigger"] = "evidenceUpdated"
    return resp


@router.delete("/evidence/{evidence_id}", response_class=HTMLResponse)
def delete_evidence_web(request: Request, evidence_id: int, case_id: Optional[int] = None, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    if user.get("role_id") != 1:
        raise HTTPException(status_code=403, detail="Administrator privileges required to delete evidence records.")
    item = get("SELECT * FROM evidence WHERE evidence_id = %s", [evidence_id])
    if item:
        run_db("DELETE FROM evidence WHERE evidence_id = %s", [evidence_id])
        log_action(user["user_id"], "DELETE_EVIDENCE", "evidence", evidence_id)
    if case_id:
        return templates.TemplateResponse(request, "partials/case_evidence.html", _case_detail_context(request, case_id, user, "evidence"))
    return templates.TemplateResponse(request, "partials/evidence_list.html", {"request": request, "evidence_list": _get_filtered_evidence()})


def _csv_response(rows: list, filename: str) -> StreamingResponse:
    buf = io.StringIO()
    if rows:
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    else:
        buf.write("No records\n")
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/export/cases")
def export_cases_csv(user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    rows = query("SELECT * FROM v_case_summaries ORDER BY case_id DESC")
    log_action(user["user_id"], "EXPORT_CASES_CSV", "cases", 0)
    return _csv_response(rows, "forensic_cases.csv")


@router.get("/export/evidence")
def export_evidence_csv(user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    rows = _get_filtered_evidence()
    log_action(user["user_id"], "EXPORT_EVIDENCE_CSV", "evidence", 0)
    return _csv_response(rows, "forensic_evidence.csv")


@router.get("/export/audit")
def export_audit_csv(user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    rows = query("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT 500")
    return _csv_response(rows, "forensic_audit_logs.csv")


@router.post("/notifications/read", response_class=HTMLResponse)
def mark_notifications_read(user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    run_db("UPDATE notifications SET is_read = 1 WHERE user_id = %s AND is_read = 0", [user["user_id"]])
    return HTMLResponse('<span class="text-[10px] text-slate-500">All caught up</span>')


# --- USERS ---

@router.get("/users", response_class=HTMLResponse)
def users_page(request: Request, q: str = "", user: Optional[dict] = Depends(get_optional_web_user)):
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    ctx = _base_context(request, user, "users")
    users = query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY user_id DESC")
    ctx.update({"users": users, "q": q})
    return templates.TemplateResponse(request, "users.html", ctx)


@router.post("/users", response_class=HTMLResponse)
def create_user_web(
    request: Request,
    first_name: str = Form(...),
    last_name: str = Form(...),
    email: str = Form(...),
    phone: str = Form(""),
    password: str = Form("password123"),
    role_id: int = Form(2),
    department_id: int = Form(1),
    employee_id: str = Form(""),
    status: str = Form("Active"),
    user: Optional[dict] = Depends(get_optional_web_user),
):
    _require_web_user(user)
    if user.get("role_id") != 1:
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    count_row = get("SELECT COUNT(*) as cnt FROM users")
    emp_id = employee_id.strip() or f"EMP-{str(count_row['cnt'] + 1).zfill(3)}"
    pass_hash = hash_password(password)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    res = run_db(
        """INSERT INTO users (employee_id, first_name, last_name, email, phone, password_hash, role_id, department_id, status, created_at, updated_at)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        [emp_id, first_name, last_name, email, phone, pass_hash, role_id, department_id, status, now, now],
    )
    log_action(user["user_id"], "CREATE_USER_ACCOUNT", "users", res["lastID"])
    ctx = _base_context(request, user, "users")
    ctx["users"] = query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY user_id DESC")
    return templates.TemplateResponse(request, "partials/users_grid.html", ctx)


@router.delete("/users/{user_id}", response_class=HTMLResponse)
def delete_user_web(request: Request, user_id: int, user: Optional[dict] = Depends(get_optional_web_user)):
    _require_web_user(user)
    if user.get("role_id") != 1:
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    if user_id == user["user_id"]:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    run_db("DELETE FROM users WHERE user_id = %s", [user_id])
    log_action(user["user_id"], "DELETE_USER", "users", user_id)
    ctx = _base_context(request, user, "users")
    ctx["users"] = query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY user_id DESC")
    return templates.TemplateResponse(request, "partials/users_grid.html", ctx)
