# MySQL Database Architecture

The **Federal Forensic Case Management Suite** uses **MySQL 8 (`InnoDB`, `utf8mb4`)** with relational foreign-key constraints, a summary view, an ACID stored procedure, and NULL-safe audit triggers.

<img src="images/database-schema.svg" alt="MySQL Relational Schema (20 InnoDB Tables)" width="100%" />

---

## 1. 20 Normalized InnoDB Tables

| Domain | Tables | Key Relationships &amp; Integrity |
| :--- | :--- | :--- |
| **Personnel &amp; Alerts** | `roles`, `departments`, `users`, `notifications` | `users` references `roles` and `departments` (`ON DELETE SET NULL`); `notifications` cascades on user delete. |
| **Case Dossiers** | `crime_scenes`, `crime_types`, `cases`, `case_assignments`, `case_timeline` | `cases` links `lead_investigator` (`users`) and `crime_scene_id` (`crime_scenes`); assignments and timeline cascade on case delete. |
| **Participants** | `persons`, `suspects`, `victims`, `witnesses` | Unified `persons` identity registry linked to case-specific `suspects`, `victims`, and `witnesses` (`ON DELETE CASCADE`). |
| **Evidence &amp; Lab** | `evidence_types`, `evidence`, `evidence_custody`, `lab_reports`, `documents`, `reports` | `evidence` tracks `barcode` (`UNIQUE`) and `is_sealed`; `evidence_custody` and `lab_reports` cascade on evidence/case delete. |
| **Security Auditing** | `audit_logs` | Immutable action trail written by both FastAPI (`log_action`) and MySQL triggers. |

---

## 2. Relational View (`v_case_summaries`)

Offloads multi-table joins and live entity counts to the MySQL query optimizer so the cases grid and CSV export read from a single optimized view:
* Joins `cases`, `users` (`lead_investigator_name`), and `crime_scenes` (`scene_address`, `scene_city`).
* Computes live subqueries for `evidence_count`, `suspect_count`, `victim_count`, and `witness_count`.

---

## 3. ACID Stored Procedure (`sp_transfer_custody`)

Encapsulates evidence custody handovers in a database-level transaction (`START TRANSACTION` / `COMMIT` / `ROLLBACK`) with an `EXIT HANDLER FOR SQLEXCEPTION`:

1. Inserts the signed handover record into `evidence_custody` (`from_user`, `to_user`, `purpose`, `location`, `remarks`).
2. Updates `current_status` and `storage_location` on the parent `evidence` row.
3. Rolls back both operations atomically if either step fails.

---

## 4. Automated NULL-Safe Audit Triggers

* **`trg_case_update` (`AFTER UPDATE ON cases`):** Fires when `status`, `priority`, or `lead_investigator` changes using NULL-safe equality (`NOT (OLD.col <=> NEW.col)`) and logs to `audit_logs`.
* **`trg_evidence_update` (`AFTER UPDATE ON evidence`):** Fires when `current_status`, `storage_location`, or `is_sealed` changes using NULL-safe equality (`NOT (OLD.col <=> NEW.col)`).
