import os
import base64
import datetime
import random
from typing import Optional
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from app.db import init_database, query, get, run_db, log_action, log_timeline, resolve_current_custodian, create_notification
import app.db as db_module
from app.auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    require_admin,
    SAFE_USER_COLS,
)
from app.web import router as web_router

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOADS_DIR = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOADS_DIR, exist_ok=True)

app = FastAPI(title="Federal Forensic Case Management Suite")
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
app.include_router(web_router)


@app.middleware("http")
async def csrf_origin_guard(request: Request, call_next):
    """Block cross-site state-changing requests authenticated via session cookie."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.cookies.get("fms_session"):
        if not request.headers.get("authorization", "").startswith("Bearer "):
            sec_fetch_site = request.headers.get("sec-fetch-site", "").lower()
            if sec_fetch_site == "cross-site":
                return JSONResponse({"detail": "Cross-site request blocked (CSRF protection)"}, status_code=403)

            origin = request.headers.get("origin") or request.headers.get("referer")
            if origin:
                req_host = request.headers.get("host", "")
                origin_host = urlparse(origin).netloc
                if origin_host and req_host and origin_host != req_host:
                    return JSONResponse({"detail": "Origin mismatch blocked (CSRF protection)"}, status_code=403)
    return await call_next(request)


@app.on_event("startup")
def startup_event():
    init_database()


# --- Pydantic schemas for JSON API payloads ---
class LoginRequest(BaseModel):
    email: str
    password: str


class UserCreate(BaseModel):
    first_name: str
    last_name: str
    email: str
    phone: Optional[str] = ""
    role_id: Optional[int] = 3
    department_id: Optional[int] = 1
    status: Optional[str] = "Active"
    password: Optional[str] = "password123"
    employee_id: Optional[str] = None


class UserUpdate(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    role_id: Optional[int] = None
    department_id: Optional[int] = None
    status: Optional[str] = None
    password: Optional[str] = None


class CaseCreate(BaseModel):
    title: str
    description: Optional[str] = ""
    crime_type: Optional[str] = "Other"
    priority: Optional[str] = "Medium"
    status: Optional[str] = "Open"
    lead_investigator: Optional[int] = 1
    crime_scene_id: Optional[int] = None
    case_number: Optional[str] = None


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    crime_type: Optional[str] = None
    priority: Optional[str] = None
    status: Optional[str] = None
    lead_investigator: Optional[int] = None
    crime_scene_id: Optional[int] = None


class CaseAssignmentCreate(BaseModel):
    user_id: int
    role_in_case: Optional[str] = "Investigator"


class CrimeSceneCreate(BaseModel):
    address: Optional[str] = ""
    city: Optional[str] = ""
    district: Optional[str] = ""
    state: Optional[str] = ""
    country: Optional[str] = ""
    latitude: Optional[float] = 0.0
    longitude: Optional[float] = 0.0
    description: Optional[str] = ""


class EvidenceCreate(BaseModel):
    case_id: int
    type_id: int
    description: Optional[str] = ""
    collected_by: Optional[int] = None
    collected_date: Optional[str] = None
    storage_location: Optional[str] = "General Storage Vault"
    current_status: Optional[str] = "Collected"
    is_sealed: Optional[bool] = True
    barcode: Optional[str] = None


class EvidenceUpdate(BaseModel):
    description: Optional[str] = None
    storage_location: Optional[str] = None
    current_status: Optional[str] = None
    is_sealed: Optional[bool] = None


class EvidenceCustodyCreate(BaseModel):
    evidence_id: int
    to_user: int
    purpose: Optional[str] = "Analysis"
    location: Optional[str] = "Main Laboratory"
    remarks: Optional[str] = ""


class PersonCreate(BaseModel):
    first_name: str
    last_name: str
    gender: Optional[str] = ""
    dob: Optional[str] = ""
    phone: Optional[str] = ""
    email: Optional[str] = ""
    address: Optional[str] = ""


class SuspectCreate(BaseModel):
    person_id: int
    case_id: int
    risk_level: Optional[str] = "Medium"
    criminal_record: Optional[str] = ""
    status: Optional[str] = "Under Watch"


class VictimCreate(BaseModel):
    person_id: int
    case_id: int
    injury_details: Optional[str] = ""


class WitnessCreate(BaseModel):
    person_id: int
    case_id: int
    statement: str


class PersonUpdate(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    gender: Optional[str] = None
    dob: Optional[str] = None
    phone: Optional[str] = None
    email: Optional[str] = None
    address: Optional[str] = None


class SuspectUpdate(BaseModel):
    risk_level: Optional[str] = None
    criminal_record: Optional[str] = None
    status: Optional[str] = None


class VictimUpdate(BaseModel):
    injury_details: Optional[str] = None


class WitnessUpdate(BaseModel):
    statement: Optional[str] = None


class DocumentUploadRequest(BaseModel):
    case_id: int
    file_name: str
    file_type: Optional[str] = "application/octet-stream"
    file_data: str
    evidence_id: Optional[int] = None


# --- JSON API ENDPOINTS ---

@app.get("/api/health")
def health_check():
    return {"status": "ok", "db_standby": db_module.is_standby_mode}


@app.post("/api/auth/login")
def auth_login(body: LoginRequest, request: Request):
    user = get("SELECT * FROM users WHERE LOWER(email) = LOWER(%s)", [body.email])
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if user["status"] == "Inactive":
        raise HTTPException(status_code=403, detail="Account is deactivated")

    ip = request.client.host if request.client else "127.0.0.1"
    log_action(user["user_id"], "USER_LOGIN", "users", user["user_id"], ip)

    return {
        "token": create_access_token(user),
        "user": {k: user[k] for k in [
            "user_id", "employee_id", "first_name", "last_name",
            "email", "phone", "role_id", "department_id", "status"
        ]},
    }


@app.get("/api/roles")
def get_roles(current_user: dict = Depends(get_current_user)):
    return query("SELECT * FROM roles ORDER BY role_id ASC")


@app.get("/api/departments")
def get_departments(current_user: dict = Depends(get_current_user)):
    return query("SELECT * FROM departments ORDER BY department_id ASC")


@app.get("/api/users")
def get_users(current_user: dict = Depends(get_current_user)):
    return query(f"SELECT {SAFE_USER_COLS} FROM users ORDER BY user_id DESC")


@app.post("/api/users", status_code=201)
def create_user(body: UserCreate, current_user: dict = Depends(require_admin)):
    count_row = get("SELECT COUNT(*) as cnt FROM users")
    employee_id = body.employee_id or f"EMP-{str(count_row['cnt'] + 1).zfill(3)}"
    pass_hash = hash_password(body.password or "password123")
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    result = run_db(
        """INSERT INTO users (employee_id, first_name, last_name, email, phone, password_hash, role_id, department_id, status, created_at, updated_at)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        [employee_id, body.first_name, body.last_name, body.email, body.phone, pass_hash, body.role_id, body.department_id, body.status, now, now],
    )
    new_user = get(f"SELECT {SAFE_USER_COLS} FROM users WHERE user_id = %s", [result["lastID"]])
    log_action(current_user["user_id"], "CREATE_USER_ACCOUNT", "users", result["lastID"])
    return new_user


@app.put("/api/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, current_user: dict = Depends(require_admin)):
    existing = get("SELECT * FROM users WHERE user_id = %s", [user_id])
    if not existing:
        raise HTTPException(status_code=404, detail="User account not found")
    password_hash = hash_password(body.password) if body.password else existing["password_hash"]
    updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    run_db(
        """UPDATE users
           SET first_name = %s, last_name = %s, email = %s, phone = %s, role_id = %s, department_id = %s, status = %s, password_hash = %s, updated_at = %s
           WHERE user_id = %s""",
        [
            body.first_name if body.first_name is not None else existing["first_name"],
            body.last_name if body.last_name is not None else existing["last_name"],
            body.email if body.email is not None else existing["email"],
            body.phone if body.phone is not None else existing["phone"],
            body.role_id if body.role_id is not None else existing["role_id"],
            body.department_id if body.department_id is not None else existing["department_id"],
            body.status if body.status is not None else existing["status"],
            password_hash,
            updated_at,
            user_id,
        ],
    )
    log_action(current_user["user_id"], "UPDATE_USER_ACCOUNT", "users", user_id)
    return get(f"SELECT {SAFE_USER_COLS} FROM users WHERE user_id = %s", [user_id])


@app.delete("/api/users/{user_id}")
def delete_user_endpoint(user_id: int, current_user: dict = Depends(require_admin)):
    if user_id == current_user["user_id"]:
        raise HTTPException(status_code=400, detail="Cannot delete your own active administrator account")
    existing = get("SELECT * FROM users WHERE user_id = %s", [user_id])
    if not existing:
        raise HTTPException(status_code=404, detail="User account not found")
    run_db("DELETE FROM users WHERE user_id = %s", [user_id])
    log_action(current_user["user_id"], "DELETE_USER", "users", user_id)
    return {"success": True}


@app.get("/api/cases")
def get_cases(current_user: dict = Depends(get_current_user)):
    return query("SELECT * FROM v_case_summaries ORDER BY case_id DESC")


@app.post("/api/cases", status_code=201)
def create_case(body: CaseCreate, current_user: dict = Depends(get_current_user)):
    year = datetime.datetime.now(datetime.timezone.utc).year
    count_row = get("SELECT COUNT(*) as cnt FROM cases")
    case_number = body.case_number or f"CASE-{year}-{str(count_row['cnt'] + 1).zfill(4)}"
    opened_date = datetime.datetime.now(datetime.timezone.utc).isoformat()
    result = run_db(
        """INSERT INTO cases (case_number, title, description, crime_type, priority, status, opened_date, lead_investigator, crime_scene_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        [case_number, body.title, body.description, body.crime_type, body.priority, body.status, opened_date, body.lead_investigator, body.crime_scene_id],
    )
    new_case = get("SELECT * FROM cases WHERE case_id = %s", [result["lastID"]])
    op_id = current_user["user_id"]
    log_action(op_id, "CREATE_CASE", "cases", result["lastID"])
    log_timeline(result["lastID"], op_id, "Case Created", f"Case {case_number} folder opened.")
    return new_case


@app.get("/api/cases/{case_id}")
def get_case(case_id: int, current_user: dict = Depends(get_current_user)):
    c = get("SELECT * FROM cases WHERE case_id = %s", [case_id])
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    return c


@app.put("/api/cases/{case_id}")
def update_case(case_id: int, body: CaseUpdate, current_user: dict = Depends(get_current_user)):
    existing = get("SELECT * FROM cases WHERE case_id = %s", [case_id])
    if not existing:
        raise HTTPException(status_code=404, detail="Case not found")
    status = body.status if body.status is not None else existing["status"]
    closed_date = existing["closed_date"]
    if status == "Closed" and existing["status"] != "Closed":
        unsealed = get("SELECT COUNT(*) AS cnt FROM evidence WHERE case_id = %s AND is_sealed = 0", [case_id])
        if unsealed and unsealed["cnt"] > 0:
            raise HTTPException(status_code=400, detail="Cannot close case while unsealed evidence items remain.")
        closed_date = datetime.datetime.now(datetime.timezone.utc).isoformat()
    elif status != "Closed":
        closed_date = None
    run_db(
        """UPDATE cases SET title = %s, description = %s, crime_type = %s, priority = %s, status = %s,
           lead_investigator = %s, crime_scene_id = %s, closed_date = %s WHERE case_id = %s""",
        [
            body.title if body.title is not None else existing["title"],
            body.description if body.description is not None else existing["description"],
            body.crime_type if body.crime_type is not None else existing["crime_type"],
            body.priority if body.priority is not None else existing["priority"],
            status,
            body.lead_investigator if body.lead_investigator is not None else existing["lead_investigator"],
            body.crime_scene_id if body.crime_scene_id is not None else existing["crime_scene_id"],
            closed_date,
            case_id,
        ],
    )
    op_id = current_user["user_id"]
    log_action(op_id, "UPDATE_CASE", "cases", case_id)
    if status != existing["status"]:
        log_timeline(case_id, op_id, "Status Changed", f"Status updated from {existing['status']} to {status}.")
    return get("SELECT * FROM cases WHERE case_id = %s", [case_id])


@app.delete("/api/cases/{case_id}")
def delete_case(case_id: int, current_user: dict = Depends(get_current_user)):
    if current_user.get("role_id") not in (1, 2):
        raise HTTPException(status_code=403, detail="Only Administrators or Investigators can delete cases.")
    if not get("SELECT * FROM cases WHERE case_id = %s", [case_id]):
        raise HTTPException(status_code=404, detail="Case not found")
    run_db("DELETE FROM cases WHERE case_id = %s", [case_id])
    log_action(current_user["user_id"], "DELETE_CASE", "cases", case_id)
    return {"success": True}


@app.get("/api/evidence")
def get_evidence_items(case_id: Optional[int] = None, current_user: dict = Depends(get_current_user)):
    if case_id is not None:
        return query("SELECT * FROM evidence WHERE case_id = %s ORDER BY evidence_id DESC", [case_id])
    return query("SELECT * FROM evidence ORDER BY evidence_id DESC")


@app.post("/api/evidence", status_code=201)
def create_evidence(body: EvidenceCreate, current_user: dict = Depends(get_current_user)):
    barcode = body.barcode or f"EVID-{random.randint(1000, 9999)}-{random.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ')}{random.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ')}"
    collected_date = body.collected_date or datetime.datetime.now(datetime.timezone.utc).isoformat()
    op_id = current_user["user_id"]
    result = run_db(
        """INSERT INTO evidence (case_id, type_id, barcode, description, collected_by, collected_date, storage_location, current_status, is_sealed)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        [body.case_id, body.type_id, barcode, body.description, body.collected_by or op_id, collected_date, body.storage_location, body.current_status, 1 if body.is_sealed else 0],
    )
    log_action(op_id, "LOG_EVIDENCE", "evidence", result["lastID"])
    log_timeline(body.case_id, op_id, "Evidence Logged", f"Barcode {barcode} registered: {body.description or 'No description'}")
    return get("SELECT * FROM evidence WHERE evidence_id = %s", [result["lastID"]])


@app.post("/api/evidence-custody", status_code=201)
def transfer_evidence_custody(body: EvidenceCustodyCreate, current_user: dict = Depends(get_current_user)):
    item = get("SELECT * FROM evidence WHERE evidence_id = %s", [body.evidence_id])
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found")
    if not item.get("is_sealed"):
        raise HTTPException(status_code=400, detail="Evidence must be tamper-sealed before custody transfer.")
    op_id = current_user["user_id"]
    from_user_id = resolve_current_custodian(body.evidence_id, op_id)
    run_db(
        "CALL sp_transfer_custody(%s, %s, %s, %s, %s, %s, %s, @success)",
        [body.evidence_id, from_user_id, body.to_user, body.purpose or "Custody Transfer", body.location, body.remarks or "", "Transferred"],
    )
    custody = get("SELECT * FROM evidence_custody WHERE evidence_id = %s ORDER BY custody_id DESC LIMIT 1", [body.evidence_id])
    if not custody:
        raise HTTPException(status_code=500, detail="Custody transfer transaction failed.")
    log_action(op_id, "TRANSFER_EVIDENCE", "evidence_custody", custody["custody_id"])
    log_timeline(item["case_id"], op_id, "Custody Transferred", f"Evidence {item['barcode']} handed over to User ID {body.to_user}. Location: {body.location}")
    create_notification(body.to_user, "Custody Assigned", f"Evidence {item['barcode']} transferred to you ({body.location}).")
    return custody


@app.get("/api/audit")
def get_audit_logs(current_user: dict = Depends(get_current_user)):
    return query("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT 100")
