import pandas as pd
from app.db import query


def compute_forensic_analytics() -> dict:
    """Compute operational, resolution, custody-risk, and geospatial metrics using pandas."""
    cases_rows = query(
        """SELECT c.case_id, c.case_number, c.title, c.crime_type, c.priority, c.status,
                  c.opened_date, c.closed_date,
                  CONCAT(u.first_name, ' ', u.last_name) AS investigator_name,
                  d.department_name,
                  cs.latitude, cs.longitude, cs.city, cs.address
           FROM cases c
           LEFT JOIN users u ON c.lead_investigator = u.user_id
           LEFT JOIN departments d ON u.department_id = d.department_id
           LEFT JOIN crime_scenes cs ON c.crime_scene_id = cs.scene_id"""
    )
    evidence_rows = query("SELECT evidence_id, case_id, barcode, description, current_status, is_sealed FROM evidence")
    custody_rows = query("SELECT custody_id, evidence_id FROM evidence_custody")
    lab_rows = query("SELECT report_id, report_type FROM lab_reports")

    cases_df = pd.DataFrame(cases_rows)
    evidence_df = pd.DataFrame(evidence_rows)
    custody_df = pd.DataFrame(custody_rows)
    lab_df = pd.DataFrame(lab_rows)

    # 1. Resolution & Closure Metrics
    total_cases = len(cases_df)
    closed_cases = 0
    avg_resolution_days = 0.0
    median_resolution_days = 0.0
    crime_type_labels, crime_type_counts = [], []
    dept_labels, dept_open_counts, dept_closed_counts = [], [], []
    scene_points = []

    if not cases_df.empty:
        cases_df["opened_dt"] = pd.to_datetime(cases_df["opened_date"], errors="coerce", utc=True)
        cases_df["closed_dt"] = pd.to_datetime(cases_df["closed_date"], errors="coerce", utc=True)
        cases_df["resolution_days"] = (cases_df["closed_dt"] - cases_df["opened_dt"]).dt.total_seconds() / 86400.0

        closed_mask = cases_df["status"] == "Closed"
        closed_cases = int(closed_mask.sum())
        valid_res = cases_df.loc[closed_mask & cases_df["resolution_days"].notna(), "resolution_days"]
        if not valid_res.empty:
            avg_resolution_days = round(float(valid_res.mean()), 1)
            median_resolution_days = round(float(valid_res.median()), 1)

        ct_series = cases_df["crime_type"].fillna("Other").value_counts()
        crime_type_labels = ct_series.index.tolist()
        crime_type_counts = [int(x) for x in ct_series.values.tolist()]

        cases_df["dept"] = cases_df["department_name"].fillna("Unassigned")
        cases_df["is_closed"] = cases_df["status"] == "Closed"
        dept_grp = cases_df.groupby("dept")["is_closed"].agg(
            closed="sum",
            total="count",
        )
        dept_grp["open"] = dept_grp["total"] - dept_grp["closed"]
        dept_labels = dept_grp.index.tolist()
        dept_open_counts = [int(x) for x in dept_grp["open"].tolist()]
        dept_closed_counts = [int(x) for x in dept_grp["closed"].tolist()]

        geo_df = cases_df.dropna(subset=["latitude", "longitude"])
        geo_df = geo_df[(geo_df["latitude"] != 0) | (geo_df["longitude"] != 0)]
        for _, row in geo_df.iterrows():
            scene_points.append({
                "case_id": int(row["case_id"]),
                "case_number": row["case_number"],
                "title": row["title"],
                "priority": row["priority"] or "Medium",
                "city": row["city"] or "",
                "address": row["address"] or "",
                "lat": float(row["latitude"]),
                "lng": float(row["longitude"]),
            })

    closure_rate = round((closed_cases / total_cases) * 100, 1) if total_cases > 0 else 0.0

    # 2. Lab Report Distribution
    lab_labels, lab_counts = [], []
    if not lab_df.empty:
        lab_series = lab_df["report_type"].fillna("General").value_counts()
        lab_labels = lab_series.index.tolist()
        lab_counts = [int(x) for x in lab_series.values.tolist()]

    # 3. Custody Risk & Anomaly Flags (unsealed items or high transfer counts)
    custody_anomalies = []
    if not evidence_df.empty:
        if not custody_df.empty:
            xfer_counts = custody_df.groupby("evidence_id").size().rename("transfer_count")
            merged = evidence_df.merge(xfer_counts, on="evidence_id", how="left")
            merged["transfer_count"] = merged["transfer_count"].fillna(0).astype(int)
        else:
            merged = evidence_df.copy()
            merged["transfer_count"] = 0

        merged["risk_flag"] = merged.apply(
            lambda r: "Unsealed Asset" if not r["is_sealed"] else ("High Transfer Frequency" if r["transfer_count"] >= 3 else "Normal"),
            axis=1,
        )
        flagged = merged[merged["risk_flag"] != "Normal"].sort_values(
            by=["is_sealed", "transfer_count"], ascending=[True, False]
        )
        for _, row in flagged.head(15).iterrows():
            custody_anomalies.append({
                "evidence_id": int(row["evidence_id"]),
                "case_id": int(row["case_id"]),
                "barcode": row["barcode"],
                "description": row["description"] or "",
                "current_status": row["current_status"] or "",
                "is_sealed": bool(row["is_sealed"]),
                "transfer_count": int(row["transfer_count"]),
                "risk_flag": row["risk_flag"],
            })

    return {
        "total_cases": total_cases,
        "closed_cases": closed_cases,
        "closure_rate": closure_rate,
        "avg_resolution_days": avg_resolution_days,
        "median_resolution_days": median_resolution_days,
        "total_lab_reports": len(lab_df),
        "crime_type_labels": crime_type_labels,
        "crime_type_counts": crime_type_counts,
        "dept_labels": dept_labels,
        "dept_open_counts": dept_open_counts,
        "dept_closed_counts": dept_closed_counts,
        "lab_labels": lab_labels,
        "lab_counts": lab_counts,
        "scene_points": scene_points,
        "custody_anomalies": custody_anomalies,
    }
