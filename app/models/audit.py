"""The audit log of administrative and security events."""
from app.models.db import get_db


def insert(at, actor, action, person_id, details_json, ip, org_id, user_id):
    get_db().execute("INSERT INTO audit_log (at, actor, action, person_id, details, ip, org_id, user_id) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", at, actor, action, person_id, details_json, ip, org_id, user_id)


def entries(org_id, action=None, limit=200):
    """Recent events of one organization and platform-wide events (org_id NULL), newest first."""
    select = ("SELECT audit_log.*, users.email AS user_email FROM audit_log "
              "LEFT JOIN users ON users.id = audit_log.user_id "
              "WHERE (audit_log.org_id = ? OR audit_log.org_id IS NULL)")
    if action:
        return get_db().execute(f"{select} AND audit_log.action = ? ORDER BY audit_log.id DESC LIMIT ?",
                                org_id, action, limit)
    return get_db().execute(f"{select} ORDER BY audit_log.id DESC LIMIT ?", org_id, limit)


def delete_before(cutoff):
    """Delete events before an ISO timestamp, in every organization. Returns the count."""
    return get_db().execute("DELETE FROM audit_log WHERE at < ?", cutoff)
