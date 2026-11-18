"""Signed-in browsers and devices (user_sessions)."""
from app.models.db import get_db


def create(session_id, user_id, now, ip, user_agent):
    get_db().execute("INSERT INTO user_sessions (id, user_id, created_at, last_seen_at, ip, user_agent) "
                     "VALUES (?, ?, ?, ?, ?, ?)", session_id, user_id, now, now, ip, user_agent)


def get(session_id):
    rows = get_db().execute("SELECT * FROM user_sessions WHERE id = ?", session_id)
    return rows[0] if rows else None


def touch(session_id, now, ip):
    get_db().execute("UPDATE user_sessions SET last_seen_at = ?, ip = ? WHERE id = ? AND revoked_at IS NULL",
                     now, ip, session_id)


def active_for(user_id):
    return get_db().execute("SELECT * FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL "
                            "ORDER BY last_seen_at DESC", user_id)


def revoke(user_id, session_id, now):
    """Sign out one of this user's sessions. Returns True if one was active."""
    return get_db().execute("UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND user_id = ? "
                            "AND revoked_at IS NULL", now, session_id, user_id) == 1


def revoke_all(user_id, now, keep=None):
    """Sign out all of this user's sessions (except keep). Returns how many."""
    if keep:
        return get_db().execute("UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL "
                                "AND id != ?", now, user_id, keep)
    return get_db().execute("UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                            now, user_id)


def delete_stale(before):
    """Forget sessions that ended, or were last used, before a time. Returns the count."""
    return get_db().execute("DELETE FROM user_sessions WHERE last_seen_at < ? OR revoked_at < ?", before, before)
