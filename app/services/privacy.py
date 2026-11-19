"""Consent records, the audit log and data retention."""
import hashlib
import json
import logging
import os
from datetime import date, datetime, timedelta

from app.models import attendance as attendance_model
from app.models import audit as audit_model
from app.models import people as people_model
from app.security.face_encryption import encryption_enabled
from app.services.faces import encryption_counts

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


def record_consent(person_id, recorded_by="admin"):
    people_model.add_consent(person_id, CONSENT_VERSION, consent_sha256(),
                             datetime.now().isoformat(timespec="seconds"), recorded_by)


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
    "owner_setup_link_issued": "Owner setup link made on the command line",
    "owner_recovery_link_issued": "Owner recovery link made on the command line",
    "owner_recovered": "Owner account recovered (new password, two-step removed)",
    "mfa_reset_by_owner": "Two-step verification reset by the platform owner",
    "admin_invited": "Administrator invited by email",
    "admin_invite_accepted": "Administrator invitation accepted",
    "member_promoted": "Member made an administrator",
    "admin_demoted": "Administrator made a member",
    "passkey_added": "Passkey added",
    "passkey_add_failed": "Passkey could not be added",
    "passkey_removed": "Passkey removed",
    "passkey_login_failed": "Failed sign-in with a passkey",
    "organization_requested": "Organization requested",
    "organization_approved": "Organization approved",
    "organization_rejected": "Organization request declined",
    "organization_suspended": "Organization suspended",
    "organization_reactivated": "Organization reactivated",
    "invite_code_rotated": "New invite code created",
    "invite_code_disabled": "Invite code turned off",
    "join_approval_changed": "Approval of new members changed",
    "join_locked": "Joining locked after invalid invite codes",
    "member_joined": "Member joined with the invite code",
    "member_approved": "Member approved",
    "member_removed": "Member removed",
    "member_face_reset": "Member's face samples deleted",
    "face_self_registered": "Member registered their own face",
    "login_refused_disabled": "Sign-in refused: account disabled",
    "recent_auth_confirmed": "Password confirmed for a sensitive action",
    "recent_auth_failed": "Wrong password when confirming a sensitive action",
    "session_revoked": "Another device signed out",
    "sessions_revoked": "All other devices signed out",
    "account_disabled": "Account disabled",
    "account_enabled": "Account re-enabled",
    "verification_sent": "Verification link sent again",
    "email_verified": "Email address verified",
    "password_reset_requested": "Password reset asked for",
    "password_reset_link": "Password reset with an emailed link",
    "name_changed": "Name changed",
    "email_change_requested": "Email change asked for",
    "email_changed": "Email address changed",
    "mfa_enabled": "Two-step verification turned on",
    "mfa_replaced": "Authenticator app replaced",
    "mfa_disabled": "Two-step verification turned off",
    "recovery_codes_generated": "New recovery codes made",
    "login_mfa_failed": "Wrong two-step verification code at sign-in",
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
        audit_model.insert(datetime.now().isoformat(timespec="seconds"), actor, action, person_id,
                           json.dumps(details, sort_keys=True) if details else None, ip, org_id, user_id)
    except Exception:
        # Auditing must never break check-in or admin work.
        log.exception("Could not write audit event %s", action)


def _labelled(rows):
    for row in rows:
        row["label"] = AUDIT_ACTIONS.get(row["action"], row["action"])
        row["details"] = json.loads(row["details"]) if row["details"] else {}
    return rows


def audit_entries(org_id, action=None, limit=200):
    """Recent events of one organization, for its admins' privacy page."""
    return _labelled(audit_model.entries(org_id, action, limit))


def platform_audit_entries(action=None, limit=200):
    """Recent platform-wide events (no organization), for the platform owner."""
    return _labelled(audit_model.platform_entries(action, limit))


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
    counts = {"attendance": 0, "audit": 0}
    if policy["attendance"]:
        cutoff = (today - timedelta(days=policy["attendance"])).isoformat()
        counts["attendance"] = attendance_model.delete_before(cutoff)
    if policy["audit"]:
        cutoff = (datetime.combine(today, datetime.min.time()) - timedelta(days=policy["audit"])).isoformat()
        counts["audit"] = audit_model.delete_before(cutoff)
    if any(counts.values()):
        audit("retention_purge", "system", details={
            "attendance_deleted": counts["attendance"], "audit_deleted": counts["audit"],
            "attendance_days": policy["attendance"], "audit_days": policy["audit"]})
    return counts


# ---------------------------------------------------------------- privacy page

def summary(org_id, liveness_mode):
    """Counts and settings for an organization's privacy page."""
    encrypted, total = encryption_counts(org_id)
    return {
        "people": people_model.count(org_id),
        "without_consent": people_model.count_without_consent(org_id),
        "encodings": total,
        "encrypted": encrypted,
        "key_set": encryption_enabled(),
        "liveness": liveness_mode,
        "retention": retention_policy(),
        "consent_version": CONSENT_VERSION,
    }
