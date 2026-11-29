<div align="center">

# 🛡️ Federal Forensic Case Management Suite

**A pure-Python Laboratory Operations, Chain-of-Custody, and Forensic Analytics platform built with FastAPI, Jinja2, HTMX, Alpine.js, Pandas, and MySQL.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![MySQL](https://img.shields.io/badge/MySQL_8-4479A1?style=for-the-badge&logo=mysql&logoColor=white)](https://www.mysql.com/)
[![Pandas](https://img.shields.io/badge/Pandas-150458?style=for-the-badge&logo=pandas&logoColor=white)](https://pandas.pydata.org/)
[![HTMX](https://img.shields.io/badge/HTMX-3366CC?style=for-the-badge&logo=htmx&logoColor=white)](https://htmx.org/)
[![uv](https://img.shields.io/badge/uv-DE5FE9?style=for-the-badge&logo=astral&logoColor=white)](https://docs.astral.sh/uv/)

[Features](#-key-capabilities) · [Screenshots](#-screenshots) · [Architecture](#-architecture) · [Database Engineering](#-advanced-mysql-engineering) · [Quick Start](#-installation--setup) · [Testing](#-testing)

<br />

<img src="docs/images/dashaboard_hub.png" alt="Dashboard Hub" width="100%" />

</div>

---

## ✨ Key Capabilities

| Module | Highlights |
| :--- | :--- |
| **📊 Dashboard Hub** | Live KPI metrics, Chart.js case-status distribution, immutable audit feed, and debounced HTMX universal search. |
| **📁 Case Dossiers** | Geolocated crime-scene intake, team assignments, suspects/victims/witnesses registry, document uploads, milestone timeline, and printable briefings. |
| **🔒 Evidence Locker & Custody** | Barcode tracking, tamper-evident seal toggles, inline editing, atomic custody transfers (`sp_transfer_custody`), unsealed-transfer blocks, and receiver notifications. |
| **🧪 Lab Analysis Reports** | Examiner-filed DNA, Ballistics, Toxicology, and Digital Forensics reports linked directly to case evidence, with case-closure guardrails. |
| **📈 Forensic Analytics (`/analytics`)** | `pandas`-computed mean/median resolution times, department workload `groupby` charts, custody-risk anomaly flags, and an interactive **Leaflet.js** crime-scene map. |
| **🛡️ Security & RBAC** | `bcrypt` password hashing, HMAC-SHA256 JWTs in `HttpOnly` cookies (+ `Bearer` API), CSRF origin/fetch-metadata middleware, and role-based permissions. |
| **📤 CSV Data Exports** | One-click streaming CSV exports for cases (`/export/cases`), evidence (`/export/evidence`), and audit logs (`/export/audit`). |

---

## 📸 Screenshots

| Dossiers & Cases | Evidence Locker & Custody |
| :---: | :---: |
| <img src="docs/images/dossiers_and_cases.png" alt="Dossiers and Cases" width="100%" /> | <img src="docs/images/evidence_locker.png" alt="Evidence Locker" width="100%" /> |
| **User Accounts (Admin RBAC)** | **Secure Sign-In (`HttpOnly` JWT)** |
| <img src="docs/images/user_accounts.png" alt="User Accounts" width="100%" /> | <img src="docs/images/login_page.png" alt="Login Page" width="100%" /> |

<details>
<summary>🔄 View Atomic Custody Transfer Workflow Diagram</summary>
<br />
<img src="docs/images/custody-workflow.svg" alt="Atomic Custody Transfer Workflow" width="100%" />
</details>

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["Browser Client<br/>Jinja2 + HTMX + Alpine.js<br/>Tailwind + Chart.js + Leaflet"] <-->|"HTTP / HTMX Partials<br/>HttpOnly JWT Cookie"| B["FastAPI + Uvicorn<br/>CSRF Guard → JWT & RBAC<br/>web.py / main.py / analytics.py"]
    B <-->|"mysql-connector Pool<br/>Parameterized SQL & SP"| C["MySQL 8 (InnoDB)<br/>20 Tables + v_case_summaries<br/>sp_transfer_custody + Triggers"]
```

* **Backend & Web Server**: Python FastAPI + Uvicorn ([`app/main.py`](app/main.py), [`app/web.py`](app/web.py), [`app/auth.py`](app/auth.py), [`app/analytics.py`](app/analytics.py))
* **Frontend**: Server-rendered Jinja2 templates + HTMX (partial DOM swaps without page reloads) + Alpine.js + Tailwind CSS + Chart.js + Leaflet.js
* **Dependency Management**: [`uv`](https://docs.astral.sh/uv/) (`pyproject.toml` + `uv.lock`)

---

## 🗄️ Advanced MySQL Engineering

This project shifts relational complexity and transaction safety directly into the MySQL engine ([`database/schema.sql`](database/schema.sql) & [`app/db.py`](app/db.py)):

| Construct | Name | Purpose |
| :--- | :--- | :--- |
| **Normalized Schema** | 20 InnoDB Tables | Foreign-key integrity and cascade rules across `cases`, `crime_scenes`, `persons`, `suspects`, `victims`, `witnesses`, `evidence`, `evidence_custody`, `lab_reports`, `documents`, `notifications`, and `audit_logs`. |
| **Relational View** | `v_case_summaries` | Offloads multi-table joins and live counts of linked evidence, suspects, victims, and witnesses to the MySQL query optimizer. |
| **Stored Procedure** | `sp_transfer_custody` | Atomically inserts handover history into `evidence_custody` and updates `evidence` status/location inside `START TRANSACTION` / `COMMIT` / `ROLLBACK`. |
| **Audit Triggers** | `trg_case_update`, `trg_evidence_update` | Uses NULL-safe equality (`<=>`) to automatically log state, priority, investigator, seal, and location changes to `audit_logs`. |

<details>
<summary>🗺️ View 20-Table MySQL ER Schema Diagram</summary>
<br />
<img src="docs/images/database-schema.svg" alt="MySQL Relational Schema" width="100%" />
</details>

---

## 📂 Project Structure

```text
├── app/
│   ├── analytics.py     # pandas-powered resolution, workload, risk & geo analytics
│   ├── auth.py          # bcrypt hashing, HS256 JWT, HttpOnly cookie & Bearer auth, RBAC
│   ├── db.py            # MySQL pool, schema/seed bootstrap, view, SP, triggers
│   ├── main.py          # FastAPI app, CSRF middleware, static mount, JSON /api/*
│   └── web.py           # Jinja2 pages, HTMX partials, lab reports, CSV exports
├── database/
│   ├── schema.sql       # 20 normalized InnoDB tables
│   └── seed.sql         # Initial roles, departments, evidence types & demo users
├── docs/
│   └── images/          # Tracked UI screenshots & architecture/ER diagrams
├── static/
│   ├── icon.svg         # Custom forensic shield favicon
│   └── uploads/         # Uploaded case documents
├── templates/           # Jinja2 pages & HTMX partials
├── tests/               # pytest + httpx test suite
├── pyproject.toml       # uv project & dependencies
└── uv.lock              # Locked dependency graph
```

---

## 🚀 Installation & Setup

### 1. Create the MySQL Database
Ensure MySQL Server is running on `localhost:3306` and execute:
```sql
CREATE DATABASE forensic_management_system;
```

### 2. Configure Environment (`.env`)
Copy `.env.example` to `.env` and set your local MySQL password and JWT secret:
```env
DB_HOST="localhost"
DB_PORT=3306
DB_NAME="forensic_management_system"
DB_USER="root"
DB_PASSWORD="your_mysql_password"
JWT_SECRET="change-this-to-a-32-char-secret"
```

### 3. Sync Dependencies with `uv`
```bash
uv sync
```

### 4. Start the Application
```bash
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
Open **`http://127.0.0.1:8000`** in your browser.

> **Note:** On startup, [`init_database()`](app/db.py) automatically bootstraps `schema.sql`, `seed.sql`, `v_case_summaries`, `sp_transfer_custody`, and the audit triggers.

---

## 🧪 Testing

Run the `pytest` + `httpx` suite (covering health checks, password hashing/JWTs, CSRF blocking, RBAC, and authenticated routes):
```bash
uv run pytest -v
```

---

## 🔑 Initial Demo Accounts

| Role | Email | Password |
| :--- | :--- | :--- |
| **Administrator** | `admin@forensics.gov` | `admin123` |
| **Lead Investigator** | `investigator@forensics.gov` | `investigator123` |
| **Lab Analyst** | `analyst@forensics.gov` | `analyst123` |
