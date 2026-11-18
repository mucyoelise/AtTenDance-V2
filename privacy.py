"""Consent records, the audit log and data retention."""
import hashlib
import json
import logging
import os
from datetime import date, datetime, timedelta

from database import get_db

log = logging.getLogger(__name__)

# ---------------------------------------------------------------- consent

# Change the version whenever the wording changes, so each stored consent
# records exactly which text the person agreed to.
CONSENT_VERSION = "2026-11-18"
CONSENT_TEXT = (
    "With your consent, the app stores face encodings for recognition. "
    "It does not save camera images. When you check in, the camera also asks "
    "you to blink or turn your head to confirm a real person is present. "
    "An administrator can delete your profile and attendance history at any time."
)
CONSENT_STATEMENT = "I consent to face recognition for attendance."


def consent_sha256(text=None):
    text = text if text is not None else f"{CONSENT_TEXT}\n{CONSENT_STATEMENT}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def record_consent(db, person_id, recorded_by="admin"):
    db.execute(
        "INSERT INTO consents (person_id, version, text_sha256, given_at, recorded_by) VALUES (?, ?, ?, ?, ?)",
        person_id, CONSENT_VERSION, consent_sha256(), datetime.now().isoformat(timespec="seconds"), recorded_by,
    )


# ---------------------------------------------------------------- audit log

# Human-readable labels for the audit page; unknown actions show as-is.
AUDIT_ACTIONS = {
    "login": "Signed in",
    "login_failed": "Failed sign-in",
    "login_locked": "Login locked after repeated failures",
    "logout": "Signed out",
    "password_changed": "Password changed",
    "password_reset": "Password reset from the command line",
    "owner_created": "Platform owner account created",
    "admin_created": "Organization admin account created",
    "person_registered": "Person registered",
    "person_updated": "Person details changed",
    "person_removed": "Person removed",
    "attendance_exported": "Attendance exported",
    "liveness_failed": "Liveness check failed",
    "retention_purge": "Expired records deleted",
    "faces_encrypted": "Face data encrypted",
    "faces_decrypted": "Face data decrypted",
    "schedule_updated": "Weekly schedule changed",
    "schedule_exception_saved": "Schedule exception saved",
    "schedule_exception_removed": "Schedule exception removed",
    "org_timezone_changed": "Organization time zone changed",
}


def audit(action, actor, person_id=None, details=None, ip=None, org_id=None, user_id=None):
    """Append an audit event. Never pass biometric data in details.

    org_id is the organization the event concerns; None marks a platform-wide
    event such as encrypting all face data or the retention purge.
    """
    try:
        get_db().execute(
            "INSERT INTO audit_log (at, actor, action, person_id, details, ip, org_id, user_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            datetime.now().isoformat(timespec="seconds"), actor, action, person_id,
            json.dumps(details, sort_keys=True) if details else None, ip, org_id, user_id,
        )
    except Exception:
        # Auditing must never break check-in or admin work.
        log.exception("Could not write audit event %s", action)


def audit_entries(org_id, action=None, limit=200):
    """Recent events for one organization, plus platform-wide events.

    Platform-wide events (org_id NULL) are shown while every admin manages the
    Default organization; once organization admins exist they move to the
    platform owner's view.
    """
    db = get_db()
    select = ("SELECT audit_log.*, users.email AS user_email FROM audit_log "
              "LEFT JOIN users ON users.id = audit_log.user_id "
              "WHERE (audit_log.org_id = ? OR audit_log.org_id IS NULL)")
    if action:
        rows = db.execute(f"{select} AND audit_log.action = ? ORDER BY audit_log.id DESC LIMIT ?", org_id, action, limit)
    else:
        rows = db.execute(f"{select} ORDER BY audit_log.id DESC LIMIT ?", org_id, limit)
    for row in rows:
        row["label"] = AUDIT_ACTIONS.get(row["action"], row["action"])
        row["details"] = json.loads(row["details"]) if row["details"] else {}
    return rows


# ---------------------------------------------------------------- retention

DEFAULT_AUDIT_RETENTION_DAYS = 365


def retention_days(name, default=None):
    """Read a retention period in days from the environment; None means keep forever."""
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    if value in {"0", "never", "forever", "off"}:
        return None
    try:
        days = int(value)
    except ValueError:
        raise RuntimeError(f"{name} must be a whole number of days, or 'never'") from None
    if days < 1:
        raise RuntimeError(f"{name} must be at least 1 day, or 'never'")
    return days


def retention_policy():
    return {
        "attendance": retention_days("ATTENDANCE_RETENTION_DAYS"),
        "audit": retention_days("AUDIT_RETENTION_DAYS", DEFAULT_AUDIT_RETENTION_DAYS),
    }


def purge_expired(today=None):
    """Delete attendance and audit records older than the retention policy. Returns counts."""
    today = today or date.today()
    policy = retention_policy()
    db = get_db()
    counts = {"attendance": 0, "audit": 0}
    if policy["attendance"]:
        cutoff = (today - timedelta(days=policy["attendance"])).isoformat()
        counts["attendance"] = db.execute("DELETE FROM attendance WHERE date < ?", cutoff)
    if policy["audit"]:
        cutoff = (datetime.combine(today, datetime.min.time()) - timedelta(days=policy["audit"])).isoformat()
        counts["audit"] = db.execute("DELETE FROM audit_log WHERE at < ?", cutoff)
    if any(counts.values()):
        audit("retention_purge", "system", details={
            "attendance_deleted": counts["attendance"], "audit_deleted": counts["audit"],
            "attendance_days": policy["attendance"], "audit_days": policy["audit"]})
    return counts
