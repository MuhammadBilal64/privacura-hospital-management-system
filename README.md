# Privacura Hospital Management System

Privacy-centric hospital dashboard for **Information Security (CS-3002) Assignment 4**.  
Implements the **CIA triad**, **RBAC**, and **GDPR-aligned** processing using **Python + Streamlit + SQLite**.

## Quick start

```powershell
cd "C:\Users\PC\Desktop\Personal_Projects\privacura-hospital-management-system"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

`hospital.db` and `secrets/fernet.key` are created on first run if missing.

## Demo accounts

| Username     | Password  | Role          |
|--------------|-----------|---------------|
| admin        | admin123  | admin         |
| Dr. Bob      | doc123    | doctor        |
| Alice_recep  | rec123    | receptionist  |

Passwords are stored as **SHA-256 hashes** (`hashlib`), not plaintext.

## CIA mapping

- **Confidentiality** — login, RBAC, masking (`ANON_*`, `XXX-XXX-*`, `DIAG_*`), Fernet; plaintext cleared after Anonymize
- **Integrity** — activity logs (who / what / when / why), RBAC mutation checks, Admin **Integrity Audit Log**
- **Availability** — try/except on login & DB errors, CSV export, uptime + last sync footer

## GDPR / bonus

- Consent banner before login
- Data retention timer + Admin purge
- Activity graphs (actions per day)
- Fernet encrypt/decrypt for Admin

## Project files

- `app.py` — Streamlit UI
- `auth.py` — password hashing
- `database.py` — SQLite schema & CRUD
- `privacy.py` — masking + Fernet
- `audit.py` — integrity logs
- `Assignment4.ipynb` — commented walkthrough
- `hospital.db` — SQLite database
- `Assignment4_Report.docx` — submission report
- `screenshots/` — capture evidence used in the report

## Submission pack

| Deliverable | Status |
|-------------|--------|
| Source `.py` + `hospital.db` | Ready |
| `Assignment4.ipynb` | Ready |
| Report (3–5 pages) | `Assignment4_Report.docx` (export to PDF if GCR requires `.pdf`) |
| Demo video | Optional |

## Demo workflow

1. `streamlit run app.py` → accept consent → login  
2. As `Alice_recep`: sensitive columns hidden; add/edit OK  
3. As `admin`: **Anonymize Data** → Fernet decrypt demo  
4. As `Dr. Bob`: anonymized columns only  
5. As `admin`: **Integrity Audit Log** + CSV export  
