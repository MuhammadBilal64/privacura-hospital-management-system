"""Integrity audit logging — who / what / why / when."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from database import db_session


def write_log(
    user_id: Optional[int],
    role: str,
    action: str,
    details: str = "",
) -> None:
    """
    Record an activity.
    Required action types from assignment: login, anonymization, update, view.
    Extra actions (export, consent, purge, add) strengthen the audit trail.
    `details` captures why/context (scenario: who accesses what and why).
    """
    timestamp = datetime.now().isoformat(timespec="seconds")
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO logs (user_id, role, action, timestamp, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, role, action, timestamp, details),
        )


def fetch_logs(limit: int = 500) -> list[dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT log_id, user_id, role, action, timestamp, details
            FROM logs
            ORDER BY log_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def actions_per_day() -> list[dict[str, Any]]:
    """Aggregate log counts by calendar day for activity graphs (bonus)."""
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT substr(timestamp, 1, 10) AS day, COUNT(*) AS actions
            FROM logs
            GROUP BY substr(timestamp, 1, 10)
            ORDER BY day
            """
        ).fetchall()
        return [dict(r) for r in rows]
