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


def mark_sync() -> None:
    st.session_state.last_sync = db.touch_sync()


def require_role(*roles: str) -> bool:
    user = st.session_state.user
    return bool(user and user["role"] in roles)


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


def show_consent_banner() -> bool:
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
    return False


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
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "login",
                    f"Successful login for {user['username']} (role={user['role']})",
                )
                mark_sync()
                st.success(f"Welcome, {user['username']} ({user['role']})")
                st.rerun()
        except Exception as exc:  # Availability: catch DB/auth errors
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
    st.session_state.user = None
    st.rerun()


# ---------------------------------------------------------------------------
# Role-filtered patient views
# ---------------------------------------------------------------------------

def patients_for_role(role: str) -> pd.DataFrame:
    rows = db.list_patients()
    mark_sync()
    if not rows:
        return pd.DataFrame()

    if role == "admin":
        cols = [
            "patient_id",
            "name",
            "contact",
            "diagnosis",
            "anonymized_name",
            "anonymized_contact",
            "anonymized_diagnosis",
            "is_anonymized",
            "consent_given",
            "retention_until",
            "date_added",
        ]
        return pd.DataFrame(rows)[cols]

    if role == "doctor":
        # Anonymized data only
        view = []
        for r in rows:
            view.append(
                {
                    "patient_id": r["patient_id"],
                    "anonymized_name": r["anonymized_name"] or "(not anonymized yet)",
                    "anonymized_contact": r["anonymized_contact"] or "(not anonymized yet)",
                    "anonymized_diagnosis": r["anonymized_diagnosis"] or "(not anonymized yet)",
                    "is_anonymized": r["is_anonymized"],
                    "date_added": r["date_added"],
                }
            )
        return pd.DataFrame(view)

    # Receptionist: cannot view sensitive or masked PII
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
    user = st.session_state.user
    role = user["role"]
    st.subheader("Patient Records")
    st.caption(f"RBAC view for role: **{role}**")

    try:
        df = patients_for_role(role)
        audit.write_log(
            user["user_id"],
            role,
            "view",
            f"Viewed patient list as {role} (why: clinical/admin workflow)",
        )
        mark_sync()
        if df.empty:
            st.warning("No patient records yet.")
        else:
            st.dataframe(df, use_container_width=True)
    except Exception as exc:
        st.error(f"Database error while loading patients: {exc}")

    if role in ("admin", "receptionist"):
        st.markdown("#### Add patient")
        with st.form("add_patient"):
            name = st.text_input("Name")
            contact = st.text_input("Contact")
            diagnosis = st.text_input("Diagnosis")
            consent = st.checkbox("Patient consent obtained", value=True)
            if st.form_submit_button("Add record"):
                if not name.strip() or not contact.strip() or not diagnosis.strip():
                    st.error("All fields are required (validation).")
                elif not consent:
                    st.error("Consent required before creating a record (GDPR).")
                else:
                    try:
                        pid = db.add_patient(name, contact, diagnosis, consent_given=True)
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
        try:
            all_ids = [r["patient_id"] for r in db.list_patients()]
        except Exception as exc:
            all_ids = []
            st.error(f"Could not load patient IDs: {exc}")

        if all_ids:
            with st.form("edit_patient"):
                pid = st.selectbox("Patient ID", all_ids)
                name = st.text_input("New name")
                contact = st.text_input("New contact")
                diagnosis = st.text_input("New diagnosis")
                if st.form_submit_button("Save changes"):
                    if not name.strip() or not contact.strip() or not diagnosis.strip():
                        st.error("All fields are required (validation).")
                    else:
                        try:
                            ok = db.update_patient(pid, name, contact, diagnosis)
                            if ok:
                                audit.write_log(
                                    user["user_id"],
                                    role,
                                    "update",
                                    f"Updated patient_id={pid} (why: record correction; anonymization reset)",
                                )
                                mark_sync()
                                st.success("Patient updated. Re-run Anonymize if needed.")
                                st.rerun()
                            else:
                                st.error("Patient not found.")
                        except Exception as exc:
                            st.error(f"Update failed: {exc}")

    if role == "doctor":
        st.info("Doctor access is read-only anonymized data (Confidentiality / least privilege).")


def page_anonymize() -> None:
    if not require_role("admin"):
        st.error("Unauthorized. Admin only.")
        return

    user = st.session_state.user
    st.subheader("Anonymize Data")
    st.caption(
        "Admin action: mask identifiers (ANON_*, XXX-XXX-*, DIAG_*) "
        "and Fernet-encrypt raw fields for reversible recovery."
    )

    patients = db.list_patients()
    mark_sync()
    pending = [p for p in patients if not p["is_anonymized"]]
    done = [p for p in patients if p["is_anonymized"]]

    st.write(f"Pending anonymization: **{len(pending)}** | Already anonymized: **{len(done)}**")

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
                    f"(why: minimize exposure / GDPR data protection)",
                )
            mark_sync()
            st.success(f"Anonymized {len(pending)} record(s).")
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
                        "masked_name": row["anonymized_name"],
                        "masked_contact": row["anonymized_contact"],
                        "masked_diagnosis": row["anonymized_diagnosis"],
                        "decrypted_name": privacy.decrypt_text(row["encrypted_name"]),
                        "decrypted_contact": privacy.decrypt_text(row["encrypted_contact"]),
                        "decrypted_diagnosis": privacy.decrypt_text(row["encrypted_diagnosis"]),
                    }
                )
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "view",
                    f"Admin decrypted Fernet fields for patient_id={choice} (why: verification)",
                )


def page_audit_log() -> None:
    if not require_role("admin"):
        st.error("Unauthorized. Integrity Audit Log is Admin only.")
        return

    user = st.session_state.user
    st.subheader("Integrity Audit Log")
    st.caption("Accountability: who accessed what, when, and why.")

    try:
        logs = audit.fetch_logs()
        mark_sync()
        audit.write_log(
            user["user_id"],
            user["role"],
            "view",
            "Admin viewed Integrity Audit Log (why: compliance review)",
        )
        if not logs:
            st.info("No log entries yet.")
        else:
            st.dataframe(pd.DataFrame(logs), use_container_width=True)

        csv = pd.DataFrame(logs).to_csv(index=False).encode("utf-8") if logs else b""
        st.download_button(
            "Export audit logs (CSV)",
            data=csv,
            file_name="integrity_audit_logs.csv",
            mime="text/csv",
            disabled=not logs,
        )
        if logs and st.session_state.get("_export_logs_clicked"):
            pass
    except Exception as exc:
        st.error(f"Failed to load audit log: {exc}")


def page_export() -> None:
    if not require_role("admin"):
        st.error("Unauthorized. Export is Admin only.")
        return

    user = st.session_state.user
    st.subheader("Backup / CSV Export")
    st.caption("Availability: recoverable exports of patients and logs.")

    try:
        patients = db.patients_as_rows_for_export()
        logs = audit.fetch_logs(limit=5000)
        mark_sync()

        p_csv = pd.DataFrame(patients).to_csv(index=False).encode("utf-8") if patients else b""
        l_csv = pd.DataFrame(logs).to_csv(index=False).encode("utf-8") if logs else b""

        c1, c2 = st.columns(2)
        with c1:
            if st.download_button(
                "Download patients CSV",
                data=p_csv,
                file_name="patients_backup.csv",
                mime="text/csv",
                disabled=not patients,
            ):
                audit.write_log(
                    user["user_id"],
                    user["role"],
                    "export",
                    "Exported patients CSV (why: backup/recovery)",
                )
        with c2:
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
        st.error("Unauthorized.")
        return

    st.subheader("Activity Graphs")
    st.caption("Bonus: user actions per day from the integrity log.")
    try:
        series = audit.actions_per_day()
        mark_sync()
        if not series:
            st.info("No activity to chart yet.")
        else:
            chart_df = pd.DataFrame(series).set_index("day")
            st.bar_chart(chart_df)
    except Exception as exc:
        st.error(f"Graph error: {exc}")


def page_retention() -> None:
    if not require_role("admin"):
        st.error("Unauthorized.")
        return

    user = st.session_state.user
    st.subheader("Data Retention Timer")
    st.caption(
        f"GDPR bonus / lean data: records expire {db.DEFAULT_RETENTION_DAYS} days after date_added."
    )

    try:
        expired = db.list_expired_patients()
        mark_sync()
        if expired:
            st.warning(f"{len(expired)} record(s) past retention.")
            st.dataframe(pd.DataFrame(expired), use_container_width=True)
        else:
            st.success("No expired records.")

        if st.button("Purge expired records", type="primary", disabled=not expired):
            count = db.purge_expired_patients()
            audit.write_log(
                user["user_id"],
                user["role"],
                "purge",
                f"Purged {count} expired patient(s) (why: retention / data minimization)",
            )
            mark_sync()
            st.success(f"Purged {count} record(s).")
            st.rerun()
    except Exception as exc:
        st.error(f"Retention panel error: {exc}")


def main_dashboard() -> None:
    user = st.session_state.user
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

    choice = st.sidebar.radio("Navigate", pages)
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
