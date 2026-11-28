"""
Privacura — GDPR-aligned Hospital Management Dashboard
Implements CIA triad + RBAC + bonus GDPR / Fernet / activity graphs.
"""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import streamlit as st

import audit
import database as db
import privacy

# ---------------------------------------------------------------------------
# App bootstrap
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="Privacura HMS",
    page_icon="🏥",
    layout="wide",
)

if "app_start" not in st.session_state:
    st.session_state.app_start = datetime.now()
if "last_sync" not in st.session_state:
    st.session_state.last_sync = None
if "consent_accepted" not in st.session_state:
    st.session_state.consent_accepted = False
if "user" not in st.session_state:
    st.session_state.user = None
if "logged_pages" not in st.session_state:
    # Use list (not set) — Streamlit session state should stay JSON-serializable.
    st.session_state.logged_pages = []


def mark_sync() -> None:
    st.session_state.last_sync = db.touch_sync()


def current_user() -> dict | None:
    return st.session_state.user


def require_role(*roles: str) -> bool:
    user = current_user()
    return bool(user and user["role"] in roles)


def deny_access(reason: str) -> None:
    user = current_user()
    st.error(reason)
    if user:
        audit.write_log(
            user["user_id"],
            user["role"],
            "view",
            f"DENIED: {reason}",
        )


def assert_can_mutate() -> bool:
    """Integrity: only admin/receptionist may add or edit patient records."""
    if require_role("admin", "receptionist"):
        return True
    deny_access("Unauthorized modification blocked (RBAC / Integrity).")
    return False


def log_page_view_once(page_key: str, details: str) -> None:
    """Avoid flooding Integrity Audit Log on every Streamlit rerun."""
    user = current_user()
    if not user:
        return
    logged = list(st.session_state.get("logged_pages") or [])
    if page_key in logged:
        return
    audit.write_log(user["user_id"], user["role"], "view", details)
    logged.append(page_key)
    st.session_state.logged_pages = logged
    mark_sync()


def render_footer() -> None:
    uptime = datetime.now() - st.session_state.app_start
    hours, rem = divmod(int(uptime.total_seconds()), 3600)
    minutes, seconds = divmod(rem, 60)
    sync = st.session_state.last_sync or "—"
    st.markdown("---")
    st.caption(
        f"Availability · Uptime {hours:02d}:{minutes:02d}:{seconds:02d} "
        f"| Last DB sync: {sync} | Privacura HMS · CIA + GDPR demo"
    )


def show_consent_banner() -> None:
    """GDPR bonus: user consent before processing."""
    st.title("Privacura Hospital Management System")
    st.info(
        "**GDPR Consent Notice**\n\n"
        "This system processes patient personal data for healthcare administration. "
        "Processing is limited to authorized roles, logged for accountability, "
        "masked/encrypted for confidentiality, and subject to a retention period. "
        "By continuing you acknowledge lawful, fair, and transparent processing "
        "(trust, transparency, and control)."
    )
    accepted = st.checkbox(
        "I understand and consent to privacy-aware processing of data in this demo system."
    )
    if st.button("Continue to Login", type="primary", disabled=not accepted):
        st.session_state.consent_accepted = True
        audit.write_log(
            None,
            "system",
            "consent",
            "User accepted GDPR consent banner before login",
        )
        mark_sync()
        st.rerun()
    render_footer()


def show_login() -> None:
    st.title("Privacura — Secure Login")
    st.caption("Confidentiality: authenticate before accessing patient records.")

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login")

    if submitted:
        try:
            user = db.authenticate_user(username.strip(), password)
            mark_sync()
            if user is None:
                audit.write_log(
                    None,
                    "unknown",
                    "login",
                    f"Failed login attempt for username='{username.strip()}'",
                )
                st.error("Login failed. Invalid username or password.")
            else:
                st.session_state.user = user
                st.session_state.logged_pages = []
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "login",
                    f"Successful login for {user['username']} (role={user['role']})",
                )
                mark_sync()
                st.rerun()
        except Exception as exc:
            st.error(f"Login error (database/auth): {exc}")

    with st.expander("Demo accounts"):
        st.code(
            "admin / admin123\n"
            "Dr. Bob / doc123\n"
            "Alice_recep / rec123",
            language=None,
        )
    render_footer()


def logout() -> None:
    user = current_user()
    if user:
        audit.write_log(
            user["user_id"],
            user["role"],
            "login",
            f"Logout for {user['username']} (session end)",
        )
    st.session_state.user = None
    st.session_state.logged_pages = []
    # Keep consent_accepted for this browser session (banner already accepted).
    st.rerun()


def patients_for_role(role: str) -> pd.DataFrame:
    rows = db.list_patients_for_role(role)
    mark_sync()
    if not rows:
        return pd.DataFrame()

    if role == "admin":
        # Show real DB plaintext (empty after anonymize) + separate Fernet recovery
        # so screenshots prove both "cleared" and Admin full access.
        view = []
        for r in rows:
            recovered_name = recovered_contact = recovered_diagnosis = ""
            if r.get("is_anonymized"):
                recovered_name = privacy.decrypt_text(r.get("encrypted_name"))
                recovered_contact = privacy.decrypt_text(r.get("encrypted_contact"))
                recovered_diagnosis = privacy.decrypt_text(
                    r.get("encrypted_diagnosis")
                )
            view.append(
                {
                    "patient_id": r["patient_id"],
                    "name": r.get("name"),
                    "contact": r.get("contact"),
                    "diagnosis": r.get("diagnosis"),
                    "anonymized_name": r["anonymized_name"],
                    "anonymized_contact": r["anonymized_contact"],
                    "anonymized_diagnosis": r["anonymized_diagnosis"],
                    "recovered_name": recovered_name or None,
                    "recovered_contact": recovered_contact or None,
                    "recovered_diagnosis": recovered_diagnosis or None,
                    "is_anonymized": r["is_anonymized"],
                    "consent_given": r["consent_given"],
                    "retention_until": r["retention_until"],
                    "date_added": r["date_added"],
                }
            )
        return pd.DataFrame(view)

    if role == "doctor":
        view = []
        for r in rows:
            view.append(
                {
                    "patient_id": r["patient_id"],
                    "anonymized_name": r["anonymized_name"]
                    or "(pending Admin anonymize)",
                    "anonymized_contact": r["anonymized_contact"]
                    or "(pending Admin anonymize)",
                    # Assignment: Doctor → anonymized data only (incl. diagnosis)
                    "anonymized_diagnosis": r.get("anonymized_diagnosis")
                    or "(pending Admin anonymize)",
                    "is_anonymized": r["is_anonymized"],
                    "date_added": r["date_added"],
                }
            )
        return pd.DataFrame(view)

    # Receptionist: metadata only (no PII / no masks / no ciphertext)
    view = []
    for r in rows:
        view.append(
            {
                "patient_id": r["patient_id"],
                "consent_given": r["consent_given"],
                "is_anonymized": r["is_anonymized"],
                "retention_until": r["retention_until"],
                "date_added": r["date_added"],
                "note": "Sensitive fields hidden (RBAC)",
            }
        )
    return pd.DataFrame(view)


def page_patients() -> None:
    user = current_user()
    role = user["role"]
    st.subheader("Patient Records")
    st.caption(f"RBAC view for role: **{role}**")
    log_page_view_once(
        f"patients:{role}",
        f"Viewed patient list as {role} (why: clinical/admin workflow)",
    )

    if role == "admin":
        try:
            counts = db.dashboard_counts()
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Patients", counts["patients"])
            c2.metric("Anonymized", counts["anonymized"])
            c3.metric("Pending anonymize", counts["pending"])
            c4.metric("Audit log entries", counts["logs"])
            st.caption(
                "After Anonymize, `name` / `contact` / `diagnosis` stay empty in the "
                "table; Admin recovers them via `recovered_*` (Fernet)."
            )
        except Exception as exc:
            st.warning(f"Could not load dashboard totals: {exc}")

    try:
        df = patients_for_role(role)
        if df.empty:
            st.warning("No patient records yet.")
        else:
            st.dataframe(df, width="stretch")
    except Exception as exc:
        st.error(f"Database error while loading patients: {exc}")

    if role == "doctor":
        st.info(
            "Doctor sees anonymized data only (ANON_* / XXX-XXX-* / DIAG_*). "
            "No add/edit/audit access."
        )
        return

    if not assert_can_mutate():
        return

    st.markdown("#### Add patient")
    with st.form("add_patient"):
        name = st.text_input("Name")
        contact = st.text_input("Contact")
        diagnosis = st.text_input("Diagnosis")
        consent = st.checkbox("Patient consent obtained", value=False)
        retention_days = st.number_input(
            "Retention days (GDPR)",
            min_value=1,
            max_value=3650,
            value=db.DEFAULT_RETENTION_DAYS,
        )
        if st.form_submit_button("Add record"):
            if not assert_can_mutate():
                pass
            else:
                err = db.validate_patient_fields(name, contact, diagnosis)
                if err:
                    st.error(err)
                elif not consent:
                    st.error("Consent required before creating a record (GDPR).")
                else:
                    try:
                        pid = db.add_patient(
                            name,
                            contact,
                            diagnosis,
                            consent_given=True,
                            retention_days=int(retention_days),
                        )
                        audit.write_log(
                            user["user_id"],
                            role,
                            "update",
                            f"Added patient_id={pid} (why: registration)",
                        )
                        mark_sync()
                        st.success(f"Patient #{pid} added.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Failed to add patient: {exc}")

    st.markdown("#### Edit patient")
    st.caption(
        "Receptionist may edit **non-anonymized** records only (typed fresh; "
        "no stored sensitive values are shown). "
        "Admin may reset an anonymized record (must re-anonymize after)."
    )
    try:
        # Role-safe ID list — never SELECT * for receptionist
        editable_ids = db.list_editable_patient_ids(role)
    except Exception as exc:
        editable_ids = []
        st.error(f"Could not load patient IDs: {exc}")

    if not editable_ids:
        st.info("No editable patients available for your role.")
    else:
        with st.form("edit_patient"):
            pid = st.selectbox("Patient ID", editable_ids)
            name = st.text_input("New name")
            contact = st.text_input("New contact")
            diagnosis = st.text_input("New diagnosis")
            admin_reset = False
            if role == "admin":
                admin_reset = st.checkbox(
                    "Allow reset of anonymized record (Admin only)",
                    value=False,
                )
            if st.form_submit_button("Save changes"):
                if not assert_can_mutate():
                    pass
                else:
                    err = db.validate_patient_fields(name, contact, diagnosis)
                    if err:
                        st.error(err)
                    else:
                        try:
                            status = db.update_patient(
                                pid,
                                name,
                                contact,
                                diagnosis,
                                allow_anonymized_reset=(
                                    role == "admin" and admin_reset
                                ),
                            )
                            if status == "ok":
                                audit.write_log(
                                    user["user_id"],
                                    role,
                                    "update",
                                    f"Updated patient_id={pid} "
                                    "(why: record correction)",
                                )
                                mark_sync()
                                st.success("Patient updated.")
                                st.rerun()
                            elif status == "blocked_anonymized":
                                audit.write_log(
                                    user["user_id"],
                                    role,
                                    "update",
                                    f"DENIED edit patient_id={pid} "
                                    "(why: record already anonymized)",
                                )
                                st.error(
                                    "Blocked: record is anonymized. "
                                    "Receptionist cannot edit it; "
                                    "Admin must enable reset."
                                )
                            else:
                                st.error("Patient not found.")
                        except Exception as exc:
                            st.error(f"Update failed: {exc}")


def page_anonymize() -> None:
    if not require_role("admin"):
        deny_access("Unauthorized. Admin only.")
        return

    user = current_user()
    st.subheader("Anonymize Data")
    st.caption(
        "Admin action: mask identifiers (ANON_*, XXX-XXX-*), "
        "Fernet-encrypt raw fields, then **clear plaintext** from the database."
    )
    log_page_view_once(
        "anonymize",
        "Viewed Anonymize Data page (why: data protection workflow)",
    )

    patients = db.list_patients()
    mark_sync()
    pending = [p for p in patients if not p["is_anonymized"]]
    done = [p for p in patients if p["is_anonymized"]]

    st.write(
        f"Pending anonymization: **{len(pending)}** | "
        f"Already anonymized: **{len(done)}**"
    )

    if st.button("Anonymize Data", type="primary", disabled=not pending):
        try:
            privacy.ensure_fernet_key()
            for p in pending:
                payload = privacy.anonymize_patient_fields(p)
                db.save_anonymization(p["patient_id"], **payload)
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "anonymization",
                    f"Anonymized patient_id={p['patient_id']} "
                    "(why: minimize exposure / replace plaintext with mask+Fernet)",
                )
            mark_sync()
            st.success(
                f"Anonymized {len(pending)} record(s). Plaintext PII cleared from DB."
            )
            st.rerun()
        except Exception as exc:
            st.error(f"Anonymization failed: {exc}")

    if done:
        st.markdown("#### Fernet decrypt demo (Admin / reversible bonus)")
        choice = st.selectbox(
            "Select anonymized patient",
            [p["patient_id"] for p in done],
        )
        if st.button("Decrypt selected"):
            row = db.get_patient(choice)
            if row:
                st.json(
                    {
                        "plaintext_in_db": {
                            "name": row["name"],
                            "contact": row["contact"],
                            "diagnosis": row["diagnosis"],
                        },
                        "masked_name": row["anonymized_name"],
                        "masked_contact": row["anonymized_contact"],
                        "masked_diagnosis": row["anonymized_diagnosis"],
                        "decrypted_name": privacy.decrypt_text(row["encrypted_name"]),
                        "decrypted_contact": privacy.decrypt_text(
                            row["encrypted_contact"]
                        ),
                        "decrypted_diagnosis": privacy.decrypt_text(
                            row["encrypted_diagnosis"]
                        ),
                    }
                )
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "view",
                    f"Admin decrypted Fernet fields for patient_id={choice} "
                    "(why: verification of reversible anonymization)",
                )


def page_audit_log() -> None:
    if not require_role("admin"):
        deny_access("Unauthorized. Integrity Audit Log is Admin only.")
        return

    user = current_user()
    st.subheader("Integrity Audit Log")
    st.caption("Accountability: who accessed what, when, and why.")
    log_page_view_once(
        "audit_log",
        "Admin viewed Integrity Audit Log (why: compliance review)",
    )

    try:
        logs = audit.fetch_logs()
        mark_sync()
        if not logs:
            st.info("No log entries yet.")
        else:
            st.dataframe(pd.DataFrame(logs), width="stretch")

        csv = (
            pd.DataFrame(logs).to_csv(index=False).encode("utf-8") if logs else b""
        )
        if st.download_button(
            "Export audit logs (CSV)",
            data=csv,
            file_name="integrity_audit_logs.csv",
            mime="text/csv",
            disabled=not logs,
        ):
            audit.write_log(
                user["user_id"],
                user["role"],
                "export",
                "Exported Integrity Audit Log CSV (why: secure backup)",
            )
            mark_sync()
    except Exception as exc:
        st.error(f"Failed to load audit log: {exc}")


def page_export() -> None:
    if not require_role("admin"):
        deny_access("Unauthorized. Export is Admin only.")
        return

    user = current_user()
    st.subheader("Backup / CSV Export")
    st.caption(
        "Availability: recoverable exports. "
        "Prefer anonymized export for sharing; full export is Admin recovery only."
    )
    log_page_view_once(
        "export",
        "Admin opened Backup/Export page (why: recovery planning)",
    )

    try:
        patients = db.patients_as_rows_for_export()
        logs = audit.fetch_logs(limit=5000)
        mark_sync()

        anon_rows = [
            {
                "patient_id": p["patient_id"],
                "anonymized_name": p["anonymized_name"],
                "anonymized_contact": p["anonymized_contact"],
                "anonymized_diagnosis": p["anonymized_diagnosis"],
                "is_anonymized": p["is_anonymized"],
                "consent_given": p["consent_given"],
                "retention_until": p["retention_until"],
                "date_added": p["date_added"],
            }
            for p in patients
        ]

        full_csv = (
            pd.DataFrame(patients).to_csv(index=False).encode("utf-8")
            if patients
            else b""
        )
        anon_csv = (
            pd.DataFrame(anon_rows).to_csv(index=False).encode("utf-8")
            if anon_rows
            else b""
        )
        l_csv = (
            pd.DataFrame(logs).to_csv(index=False).encode("utf-8") if logs else b""
        )

        c1, c2, c3 = st.columns(3)
        with c1:
            if st.download_button(
                "Anonymized patients CSV",
                data=anon_csv,
                file_name="patients_anonymized.csv",
                mime="text/csv",
                disabled=not anon_rows,
            ):
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "export",
                    "Exported anonymized patients CSV (why: minimized backup)",
                )
        with c2:
            if st.download_button(
                "Full Admin recovery CSV",
                data=full_csv,
                file_name="patients_full_backup.csv",
                mime="text/csv",
                disabled=not patients,
            ):
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "export",
                    "Exported FULL patients CSV (why: admin disaster recovery)",
                )
        with c3:
            if st.download_button(
                "Download logs CSV",
                data=l_csv,
                file_name="logs_backup.csv",
                mime="text/csv",
                disabled=not logs,
            ):
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "export",
                    "Exported logs CSV securely (why: audit backup)",
                )
    except Exception as exc:
        st.error(f"Export failed: {exc}")


def page_activity() -> None:
    if not require_role("admin"):
        deny_access("Unauthorized. Admin only.")
        return

    st.subheader("Activity Graphs")
    st.caption("Bonus: user actions per day from the integrity log.")
    log_page_view_once(
        "activity",
        "Admin viewed activity graphs (why: monitoring)",
    )
    try:
        import matplotlib.pyplot as plt

        series = audit.actions_per_day()
        mark_sync()
        if not series:
            st.info("No activity to chart yet.")
        else:
            chart_df = pd.DataFrame(series)
            fig, ax = plt.subplots(figsize=(10, 4.2))
            ax.bar(chart_df["day"], chart_df["actions"], color="#2F6FED")
            ax.set_xlabel("Day")
            ax.set_ylabel("Actions")
            ax.set_title("User actions per day")
            ax.tick_params(axis="x", rotation=30)
            fig.tight_layout()
            st.pyplot(fig, clear_figure=True)
            st.dataframe(chart_df, width="stretch", hide_index=True)
    except Exception as exc:
        st.error(f"Graph error: {exc}")


def page_retention() -> None:
    if not require_role("admin"):
        deny_access("Unauthorized. Admin only.")
        return

    user = current_user()
    st.subheader("Data Retention Timer")
    st.caption(
        f"GDPR bonus / lean data: default retention is "
        f"{db.DEFAULT_RETENTION_DAYS} days after date_added."
    )
    log_page_view_once(
        "retention",
        "Admin viewed retention panel (why: storage limitation / lean data)",
    )

    try:
        patients = db.list_patients()
        if patients:
            st.dataframe(
                pd.DataFrame(patients)[
                    [
                        "patient_id",
                        "anonymized_name",
                        "retention_until",
                        "date_added",
                        "is_anonymized",
                    ]
                ],
                width="stretch",
            )

        expired = db.list_expired_patients()
        mark_sync()
        if expired:
            st.warning(f"{len(expired)} record(s) past retention.")
            st.dataframe(pd.DataFrame(expired), width="stretch")
        else:
            st.success("No expired records.")

        st.markdown("#### Demo: force-expire a record")
        ids = [p["patient_id"] for p in patients]
        if ids:
            expire_id = st.selectbox("Patient to mark expired", ids)
            if st.button("Set retention to yesterday"):
                if db.force_expire_patient(expire_id):
                    audit.write_log(
                        user["user_id"],
                        user["role"],
                        "update",
                        f"Force-expired patient_id={expire_id} "
                        "(why: retention demo)",
                    )
                    mark_sync()
                    st.success(f"Patient #{expire_id} marked expired.")
                    st.rerun()

        if st.button("Purge expired records", type="primary", disabled=not expired):
            count = db.purge_expired_patients()
            audit.write_log(
                user["user_id"],
                user["role"],
                "purge",
                f"Purged {count} expired patient(s) "
                "(why: retention / data minimization)",
            )
            mark_sync()
            st.success(f"Purged {count} record(s).")
            st.rerun()
    except Exception as exc:
        st.error(f"Retention panel error: {exc}")


def main_dashboard() -> None:
    user = current_user()
    role = user["role"]

    st.sidebar.title("Privacura")
    st.sidebar.write(f"**{user['username']}**")
    st.sidebar.write(f"Role: `{role}`")

    pages = ["Patients"]
    if role == "admin":
        pages += [
            "Anonymize Data",
            "Integrity Audit Log",
            "Activity Graphs",
            "Data Retention",
            "Backup / Export",
        ]

    choice = st.sidebar.selectbox("Navigate", pages, key="nav_select")
    if st.sidebar.button("Logout"):
        logout()

    st.title("Privacy-Centric Hospital Dashboard")
    st.caption("CIA Triad · RBAC · GDPR-aligned processing")

    if choice == "Patients":
        page_patients()
    elif choice == "Anonymize Data":
        page_anonymize()
    elif choice == "Integrity Audit Log":
        page_audit_log()
    elif choice == "Activity Graphs":
        page_activity()
    elif choice == "Data Retention":
        page_retention()
    elif choice == "Backup / Export":
        page_export()

    render_footer()


def main() -> None:
    try:
        db.init_db()
        privacy.ensure_fernet_key()
        mark_sync()
    except Exception as exc:
        st.error(f"Failed to initialize database: {exc}")
        render_footer()
        return

    if not st.session_state.consent_accepted:
        show_consent_banner()
        return

    if st.session_state.user is None:
        show_login()
        return

    main_dashboard()


if __name__ == "__main__":
    main()
