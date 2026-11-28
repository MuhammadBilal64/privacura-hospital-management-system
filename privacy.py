"""Data masking, Fernet encryption, and retention helpers (Confidentiality + GDPR)."""

from __future__ import annotations

import re
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = Path(__file__).resolve().parent
KEY_PATH = BASE_DIR / "secrets" / "fernet.key"


def ensure_fernet_key() -> bytes:
    """
    Load or create a Fernet key for reversible encryption (bonus).
    Never silently rotate an existing key path — deleting the key makes old
    ciphertext permanently unrecoverable.
    """
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if KEY_PATH.exists():
        raw = KEY_PATH.read_bytes().strip()
        if not raw:
            raise ValueError(
                f"Fernet key file is empty: {KEY_PATH}. "
                "Restore secrets/fernet.key or re-anonymize patients after creating a new key."
            )
        # Validate key format early
        Fernet(raw)
        return raw
    key = Fernet.generate_key()
    KEY_PATH.write_bytes(key)
    return key


def get_fernet() -> Fernet:
    return Fernet(ensure_fernet_key())


def encrypt_text(plaintext: str | None) -> str:
    if plaintext is None:
        plaintext = ""
    if plaintext == "":
        # Avoid writing empty ciphertext over real blobs by accident in notebooks.
        raise ValueError("Refusing to encrypt empty plaintext for patient PII.")
    token = get_fernet().encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_text(token: str | None) -> str:
    if not token:
        return ""
    try:
        return get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return (
            "[decrypt-error: wrong or missing Fernet key — "
            "do not delete secrets/fernet.key; re-run Admin Anonymize after restoring key]"
        )


def mask_name(patient_id: int) -> str:
    """Assignment example: Name → ANON_1021"""
    return f"ANON_{patient_id}"


def mask_contact(contact: str | None) -> str:
    """Assignment example: Contact → XXX-XXX-4592 (keep last 4 digits if present)."""
    digits = re.sub(r"\D", "", contact or "")
    last4 = digits[-4:] if len(digits) >= 4 else (digits or "0000").zfill(4)
    return f"XXX-XXX-{last4}"


def mask_diagnosis(patient_id: int) -> str:
    """Mask diagnosis identifiers (assignment lists diagnoses as sensitive)."""
    return f"DIAG_{patient_id}"


def anonymize_patient_fields(patient: dict) -> dict:
    """
    Build anonymized + Fernet-encrypted payloads for Admin Anonymize Data action.
    Caller must clear plaintext columns after save (see database.save_anonymization).
    """
    pid = int(patient["patient_id"])
    name = patient.get("name") or ""
    contact = patient.get("contact") or ""
    diagnosis = patient.get("diagnosis") or ""

    return {
        "anonymized_name": mask_name(pid),
        "anonymized_contact": mask_contact(contact),
        "anonymized_diagnosis": mask_diagnosis(pid),
        "encrypted_name": encrypt_text(name),
        "encrypted_contact": encrypt_text(contact),
        "encrypted_diagnosis": encrypt_text(diagnosis),
    }
