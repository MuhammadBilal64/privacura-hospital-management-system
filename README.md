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

## PDF report checklist (3–5 pages)

1. System overview diagram with **CIA layers**
2. Screenshots: login (+ consent), anonymization, Integrity Audit Log
3. Discussion: CIA implementation + GDPR alignment (link to lecture themes)
4. Optional: Drive link for 2–3 min demo video

## Assignment workflow to demo

1. Accept consent → login as each role  
2. Receptionist adds a patient (cannot see sensitive columns in list)  
3. Admin runs **Anonymize Data**  
4. Doctor views anonymized fields only  
5. Admin opens **Integrity Audit Log** and exports CSV  
