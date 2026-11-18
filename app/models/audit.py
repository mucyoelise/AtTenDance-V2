"""The audit log of administrative and security events."""
from app.models.db import get_db


def insert(at, actor, action, person_id, details_json, ip, org_id, user_id):
    get_db().execute("INSERT INTO audit_log (at, actor, action, person_id, details, ip, org_id, user_id) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", at, actor, action, person_id, details_json, ip, org_id, user_id)


_SELECT = ("SELECT audit_log.*, users.email AS user_email FROM audit_log "
           "LEFT JOIN users ON users.id = audit_log.user_id ")


def entries(org_id, action=None, limit=200):
    """Recent events of one organization only, newest first."""
    if action:
        return get_db().execute(f"{_SELECT} WHERE audit_log.org_id = ? AND audit_log.action = ? "
                                "ORDER BY audit_log.id DESC LIMIT ?", org_id, action, limit)
    return get_db().execute(f"{_SELECT} WHERE audit_log.org_id = ? ORDER BY audit_log.id DESC LIMIT ?",
                            org_id, limit)


def platform_entries(action=None, limit=200):
    """Recent platform-wide events (org_id NULL): sign-in failures, the owner's account,
    face-data encryption, retention clean-ups."""
    if action:
        return get_db().execute(f"{_SELECT} WHERE audit_log.org_id IS NULL AND audit_log.action = ? "
                                "ORDER BY audit_log.id DESC LIMIT ?", action, limit)
    return get_db().execute(f"{_SELECT} WHERE audit_log.org_id IS NULL ORDER BY audit_log.id DESC LIMIT ?", limit)


def delete_before(cutoff):
    """Delete events before an ISO timestamp, in every organization. Returns the count."""
    return get_db().execute("DELETE FROM audit_log WHERE at < ?", cutoff)
