# Federal Forensic Case Management Suite

A secure, pure-Python **Laboratory Operations and Chain-of-Custody Management** system built with **FastAPI**, **Jinja2**, **HTMX**, **Alpine.js**, and **MySQL**.

---

## Technical Architecture

* **Backend & Web Server**: Python FastAPI + Uvicorn (`app/main.py`, `app/web.py`, `app/auth.py`, `app/analytics.py`)
* **Frontend**: Server-rendered Jinja2 templates + HTMX (partial DOM swaps without page reloads) + Alpine.js (lightweight UI state) + Tailwind CSS + Chart.js + Leaflet.js
* **Data Analysis**: `pandas` (`app/analytics.py`) for case resolution metrics, department workload aggregations, custody-risk flags, and geospatial crime-scene mapping
* **Database**: MySQL (`mysql-connector-python` connection pool)
* **Security**: `bcrypt` password hashing, HMAC-SHA256 JWTs in `HttpOnly` cookies (plus `Authorization: Bearer` for `/api/*`), CSRF origin guard middleware, and role-based permissions (Admin/Investigator/Analyst)

---

## Advanced MySQL-Centric Features

1. **Relational View (`v_case_summaries`)**: Offloads multi-table joins and live counts of evidence, suspects, victims, and witnesses to MySQL.
2. **ACID Stored Procedure (`sp_transfer_custody`)**: Atomically inserts custody handover logs into `evidence_custody` and updates `evidence` status/location with `START TRANSACTION` / `COMMIT` / `ROLLBACK`.
3. **Automated Audit Triggers (`trg_case_update`, `trg_evidence_update`)**: Automatically log state, priority, investigator, seal, and location changes to `audit_logs` using NULL-safe comparisons.

---

## Project Structure

```text
├── app/
│   ├── analytics.py     # pandas-powered resolution, workload, risk & geo analytics
│   ├── auth.py          # Password hashing, JWT, HttpOnly cookie & Bearer auth, RBAC
│   ├── db.py            # MySQL pool, schema/seed bootstrap, view, SP, triggers
│   ├── main.py          # FastAPI app, CSRF middleware, static mount, JSON /api/*
│   └── web.py           # Jinja2 pages, HTMX partials, lab reports, CSV exports
├── database/
│   ├── schema.sql       # 20 normalized InnoDB tables
│   └── seed.sql         # Initial roles, departments, evidence types & demo users
├── static/
│   ├── icon.svg
│   └── uploads/
├── templates/           # Jinja2 pages & HTMX partials
├── tests/               # pytest + httpx test suite
├── pyproject.toml       # uv project & dependencies
└── uv.lock              # Locked dependency graph
```

---

## Installation & Setup

1. **Create MySQL Database** (ensure MySQL is running on `localhost:3306`):
   ```sql
   CREATE DATABASE forensic_management_system;
   ```
2. **Configure `.env`**:
   Copy `.env.example` to `.env` and set `DB_PASSWORD` (and optionally `JWT_SECRET`).
3. **Sync Dependencies with `uv`**:
   ```bash
   uv sync
   ```
4. **Run Tests**:
   ```bash
   uv run pytest -v
   ```
5. **Run the Application**:
   ```bash
   uv run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
   ```
   Open `http://127.0.0.1:8000` in your browser.

---

## Initial Demo Accounts

* **Administrator**: `admin@forensics.gov` / `admin123`
* **Lead Investigator**: `investigator@forensics.gov` / `investigator123`
* **Lab Analyst**: `analyst@forensics.gov` / `analyst123`
