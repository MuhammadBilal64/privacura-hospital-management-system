"""SQLite connection, schema, seed data, and patient CRUD."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator, Optional

from auth import hash_password

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "hospital.db"

# GDPR-style retention window for demo (days from date_added)
DEFAULT_RETENTION_DAYS = 365

SEED_USERS = [
    (1, "admin", "admin123", "admin"),
    (2, "Dr. Bob", "doc123", "doctor"),
    (3, "Alice_recep", "rec123", "receptionist"),
]


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create tables and seed demo users if missing."""
    with db_session() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id   INTEGER PRIMARY KEY,
                username  TEXT NOT NULL UNIQUE,
                password  TEXT NOT NULL,
                role      TEXT NOT NULL CHECK (role IN ('admin', 'doctor', 'receptionist'))
            );

            CREATE TABLE IF NOT EXISTS patients (
                patient_id            INTEGER PRIMARY KEY AUTOINCREMENT,
                name                  TEXT,
                contact               TEXT,
                diagnosis             TEXT,
                anonymized_name       TEXT,
                anonymized_contact    TEXT,
                anonymized_diagnosis  TEXT,
                encrypted_name        TEXT,
                encrypted_contact     TEXT,
                encrypted_diagnosis   TEXT,
                is_anonymized         INTEGER NOT NULL DEFAULT 0,
                consent_given         INTEGER NOT NULL DEFAULT 0,
                retention_until       TEXT,
                date_added            TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS logs (
                log_id    INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id   INTEGER,
                role      TEXT NOT NULL,
                action    TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                details   TEXT,
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );
            """
        )

        for user_id, username, plaintext, role in SEED_USERS:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            if not existing:
                conn.execute(
                    "INSERT INTO users (user_id, username, password, role) VALUES (?, ?, ?, ?)",
                    (user_id, username, hash_password(plaintext), role),
                )


def authenticate_user(username: str, password: str) -> Optional[dict[str, Any]]:
    from auth import verify_password

    with db_session() as conn:
        row = conn.execute(
            "SELECT user_id, username, password, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if row is None:
            return None
        if not verify_password(password, row["password"]):
            return None
        return {
            "user_id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
        }


def touch_sync() -> str:
    """Return ISO timestamp used as last DB synchronization marker."""
    return datetime.now().isoformat(timespec="seconds")


def add_patient(
    name: str,
    contact: str,
    diagnosis: str,
    consent_given: bool = True,
    retention_days: int = DEFAULT_RETENTION_DAYS,
) -> int:
    now = datetime.now()
    retention_until = (now + timedelta(days=retention_days)).date().isoformat()
    with db_session() as conn:
        cur = conn.execute(
            """
            INSERT INTO patients (
                name, contact, diagnosis,
                consent_given, retention_until, date_added, is_anonymized
            ) VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (
                name.strip(),
                contact.strip(),
                diagnosis.strip(),
                1 if consent_given else 0,
                retention_until,
                now.isoformat(timespec="seconds"),
            ),
        )
        return int(cur.lastrowid)


def update_patient(
    patient_id: int,
    name: str,
    contact: str,
    diagnosis: str,
    *,
    allow_anonymized_reset: bool = False,
) -> str:
    """
    Update raw patient fields.
    Returns: 'ok' | 'missing' | 'blocked_anonymized'
    Anonymized records cannot be silently rewritten (Integrity/Confidentiality).
    Only Admin may reset them via allow_anonymized_reset=True.
    """
    with db_session() as conn:
        row = conn.execute(
            "SELECT is_anonymized FROM patients WHERE patient_id = ?",
            (patient_id,),
        ).fetchone()
        if row is None:
            return "missing"
        if row["is_anonymized"] and not allow_anonymized_reset:
            return "blocked_anonymized"
        conn.execute(
            """
            UPDATE patients
            SET name = ?, contact = ?, diagnosis = ?,
                anonymized_name = NULL,
                anonymized_contact = NULL,
                anonymized_diagnosis = NULL,
                encrypted_name = NULL,
                encrypted_contact = NULL,
                encrypted_diagnosis = NULL,
                is_anonymized = 0
            WHERE patient_id = ?
            """,
            (name.strip(), contact.strip(), diagnosis.strip(), patient_id),
        )
        return "ok"


def get_patient(patient_id: int) -> Optional[dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute(
            "SELECT * FROM patients WHERE patient_id = ?", (patient_id,)
        ).fetchone()
        return dict(row) if row else None


def list_patients() -> list[dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(
            "SELECT * FROM patients ORDER BY patient_id"
        ).fetchall()
        return [dict(r) for r in rows]


def list_patients_for_role(role: str) -> list[dict[str, Any]]:
    """
    Confidentiality: do not SELECT plaintext/ciphertext columns for non-admin roles.
    """
    with db_session() as conn:
        if role == "admin":
            rows = conn.execute(
                "SELECT * FROM patients ORDER BY patient_id"
            ).fetchall()
        elif role == "doctor":
            rows = conn.execute(
                """
                SELECT patient_id, anonymized_name, anonymized_contact,
                       anonymized_diagnosis, is_anonymized, date_added
                FROM patients
                ORDER BY patient_id
                """
            ).fetchall()
        elif role == "receptionist":
            rows = conn.execute(
                """
                SELECT patient_id, consent_given, is_anonymized,
                       retention_until, date_added
                FROM patients
                ORDER BY patient_id
                """
            ).fetchall()
        else:
            return []
        return [dict(r) for r in rows]


def save_anonymization(
    patient_id: int,
    anonymized_name: str,
    anonymized_contact: str,
    anonymized_diagnosis: str,
    encrypted_name: str,
    encrypted_contact: str,
    encrypted_diagnosis: str,
) -> None:
    """
    Mask + encrypt, then CLEAR plaintext PII columns.
    Confidentiality: stolen DB should not expose clear name/contact/diagnosis.
    Admin recovers raw values via Fernet decrypt of encrypted_* fields.
    """
    with db_session() as conn:
        conn.execute(
            """
            UPDATE patients
            SET name = NULL,
                contact = NULL,
                diagnosis = NULL,
                anonymized_name = ?,
                anonymized_contact = ?,
                anonymized_diagnosis = ?,
                encrypted_name = ?,
                encrypted_contact = ?,
                encrypted_diagnosis = ?,
                is_anonymized = 1
            WHERE patient_id = ?
            """,
            (
                anonymized_name,
                anonymized_contact,
                anonymized_diagnosis,
                encrypted_name,
                encrypted_contact,
                encrypted_diagnosis,
                patient_id,
            ),
        )


def list_expired_patients() -> list[dict[str, Any]]:
    today = datetime.now().date().isoformat()
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT * FROM patients
            WHERE retention_until IS NOT NULL AND retention_until < ?
            ORDER BY retention_until
            """,
            (today,),
        ).fetchall()
        return [dict(r) for r in rows]


def purge_expired_patients() -> int:
    today = datetime.now().date().isoformat()
    with db_session() as conn:
        cur = conn.execute(
            "DELETE FROM patients WHERE retention_until IS NOT NULL AND retention_until < ?",
            (today,),
        )
        return cur.rowcount


def force_expire_patient(patient_id: int) -> bool:
    """Demo helper: set retention_until to yesterday so purge can be demonstrated."""
    yesterday = (datetime.now().date() - timedelta(days=1)).isoformat()
    with db_session() as conn:
        cur = conn.execute(
            "UPDATE patients SET retention_until = ? WHERE patient_id = ?",
            (yesterday, patient_id),
        )
        return cur.rowcount > 0


def patients_as_rows_for_export() -> list[dict[str, Any]]:
    return list_patients()
