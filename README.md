# Privacura Hospital Management System

Privacy-centric hospital dashboard for **Information Security (CS-3002) Assignment 4**.  
Implements the **CIA triad**, **RBAC**, **GDPR-aligned** processing (consent, minimization, retention, auditability), using **Python + Streamlit + SQLite**.

Inspired by RSA 2024 *Privacy Past and Present* (trust, transparency, control; “right to be let alone” → modern GDPR/CCPA rights).

## Quick start

```powershell
cd "C:\Users\PC\Desktop\Personal_Projects\privacura-hospital-management-system"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

`hospital.db` and `secrets/fernet.key` are created on first run.

## Demo accounts

| Username     | Password  | Role          |
|--------------|-----------|---------------|
| admin        | admin123  | admin         |
| Dr. Bob      | doc123    | doctor        |
| Alice_recep  | rec123    | receptionist  |

Passwords are stored as **SHA-256 hashes** (hashlib), not plaintext.

## CIA mapping

- **Confidentiality** — login, RBAC, masking (`ANON_*`, `XXX-XXX-*`, `DIAG_*`), Fernet encryption; **plaintext cleared** after Anonymize
- **Integrity** — activity logs (who / what / when / why), RBAC mutation checks, Admin **Integrity Audit Log**
- **Availability** — try/except on login & DB errors, CSV export, uptime + last sync footer

## GDPR / bonus

- Consent banner before login
- Data retention timer + Admin purge (force-expire demo available)
- Activity graphs (actions per day)
- Fernet encrypt/decrypt for Admin

## Project files

- `app.py` — Streamlit UI
- `auth.py` — password hashing
- `database.py` — SQLite schema & CRUD
- `privacy.py` — masking + Fernet
- `audit.py` — integrity logs
- `Assignment4.ipynb` — commented walkthrough
- `hospital.db` — generated SQLite database

## Submission pack

| Deliverable | Status |
|-------------|--------|
| Source `.py` + `hospital.db` | Ready |
| `Assignment4.ipynb` (commented steps) | Ready — run top to bottom |
| PDF report (3–5 pages) | Draft in `Assignment4_Report_Draft.md` → export to PDF after screenshots |
| Demo video | Optional |

### PDF checklist
1. CIA-layer system diagram (already in draft)
2. Screenshots: consent/login, Anonymize Data, Integrity Audit Log
3. CIA + GDPR discussion (already drafted; edit with your name)
4. Optional Drive demo link

## Demo workflow (for screenshots)

1. `streamlit run app.py` → accept consent → login  
2. As `Alice_recep`: confirm sensitive columns hidden; add/edit OK  
3. As `admin`: **Anonymize Data** → decrypt demo  
4. As `Dr. Bob`: anonymized columns only  
5. As `admin`: **Integrity Audit Log** + CSV export  
