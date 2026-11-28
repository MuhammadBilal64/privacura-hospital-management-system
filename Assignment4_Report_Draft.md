# Assignment 4 Report Draft (CS-3002)
## GDPR-Compliant Mini Hospital Management System Implementing the CIA Triad

**Student:** _[Your Name / Roll No.]_  
**Project:** Privacura Hospital Management System  
**Stack:** Python, Streamlit, SQLite  

> Convert this draft to a 3–5 page PDF. Replace screenshot placeholders with real captures from `streamlit run app.py`.

---

### 1. Introduction

A community hospital is moving from paper records to a digital system. Personal health data must be processed in a **lawful, fair, and transparent** way. This project implements a privacy-centric dashboard that enforces the **CIA triad** and aligns with GDPR-oriented controls.

Pre-assignment learning (RSA 2024 *Privacy Past and Present*) frames privacy as **trust, transparency, and control**, evolving from Warren & Brandeis’s **“right to be let alone” (1890)** to modern laws such as **GDPR** and **CCPA**.

---

### 2. System overview diagram (CIA layers)

```
                    +---------------------------+
                    |   Streamlit Dashboard     |
                    |  Consent · Login · RBAC   |
                    +-------------+-------------+
                                  |
          +-----------------------+-----------------------+
          |                       |                       |
+---------v----------+  +---------v----------+  +---------v----------+
| CONFIDENTIALITY    |  | INTEGRITY          |  | AVAILABILITY       |
| hashlib passwords  |  | activity logs      |  | try/except         |
| RBAC views         |  | role validation    |  | CSV backup/export |
| masking ANON/XXX   |  | Integrity Audit Log|  | uptime + last sync|
| Fernet encrypt     |  | who/what/when/why |  | stable SQLite CRUD |
+--------------------+  +--------------------+  +--------------------+
                                  |
                         +--------v--------+
                         |  SQLite DB      |
                         | users/patients/logs |
                         +-----------------+
```

**Roles**
- Admin: raw/recovered + anonymized data, anonymize, audit log, export, retention
- Doctor: anonymized data only (read-only)
- Receptionist: add/edit; cannot view sensitive fields

---

### 3. Screenshots

**Figure 1 — Consent banner + Login**  
_[Paste screenshot]_

**Figure 2 — Admin Anonymize Data**  
_[Paste screenshot]_

**Figure 3 — Integrity Audit Log**  
_[Paste screenshot]_

**Figure 4 (optional) — Doctor anonymized view**  
_[Paste screenshot]_

---

### 4. CIA implementation

**Confidentiality**  
User authentication with salted SHA-256 password hashes; RBAC-restricted views; masking (`ANON_*`, `XXX-XXX-*`, `DIAG_*`); Fernet encryption; plaintext PII cleared from the database after anonymization.

**Integrity**  
Mutations limited to Admin/Receptionist; Doctor cannot edit; anonymized records cannot be casually rewritten by Receptionist (Admin must explicitly reset); activity logs record role, timestamp, action (`login`, `anonymization`, `update`, `view`), and purpose in `details`; Admin-only Integrity Audit Log; denied access attempts are logged.

**Availability**  
Exception handling for failed logins and DB errors; CSV export of patients and logs for recovery; dashboard footer shows uptime and last DB sync time.

---

### 5. GDPR alignment

| Principle (practical) | Feature in Privacura |
|-----------------------|----------------------|
| Transparency & control | Consent banner; clear role limits |
| Data minimization (lean data) | Field hiding; anonymize; retention purge |
| Accountability | Integrity Audit Log + secure CSV export |
| Storage limitation | `retention_until` timer + purge |
| Security of processing | Hashing, encryption, access control |

This matches the lecture’s future-proofing advice: use stringent laws (GDPR) as a baseline, keep only necessary data, and monitor processing with auditability.

---

### 6. Bonus features

- Fernet reversible anonymization (Admin decrypt demo)
- Activity graphs (actions per day)
- Data retention timer + purge
- User consent banner

---

### 7. Conclusion

Privacura demonstrates that a small hospital system can embed privacy by design: protect confidentiality, prove integrity through logs, and remain available to authorized staff—while reflecting modern privacy expectations of trust, transparency, and control.

---

### Optional demo video
Drive link: _[paste link here]_
