"""Authentication helpers — password hashing with hashlib (Confidentiality)."""

from __future__ import annotations

import hashlib
import hmac

# Fixed application salt (course demo). In production use per-user salts.
APP_SALT = "privacura-hms-cs3002-salt"


def hash_password(password: str) -> str:
    """Return SHA-256 hex digest of salt + password."""
    payload = f"{APP_SALT}:{password}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_password(password: str, password_hash: str) -> bool:
    """Constant-time comparison of password against stored hash."""
    candidate = hash_password(password)
    return hmac.compare_digest(candidate, password_hash)
