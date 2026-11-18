"""One-time tokens (stored as hashes only)."""
from app.models.db import get_db


def insert(purpose, token_hash, user_id, data_json, created_at, expires_at):
    return get_db().execute(
        "INSERT INTO auth_tokens (purpose, token_hash, user_id, data, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        purpose, token_hash, user_id, data_json, created_at, expires_at)


def find_usable(purpose, token_hash, now):
    rows = get_db().execute("SELECT * FROM auth_tokens WHERE purpose = ? AND token_hash = ? "
                            "AND used_at IS NULL AND expires_at > ?", purpose, token_hash, now)
    return rows[0] if rows else None


def mark_used(token_id, now):
    """Use a token once. Returns True only for the one caller that used it."""
    return get_db().execute("UPDATE auth_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?",
                            now, token_id, now) == 1


def cancel_unused(purpose, user_id, now):
    """Make every outstanding token of this purpose for this user unusable."""
    if user_id is None:
        return get_db().execute("UPDATE auth_tokens SET used_at = ? WHERE purpose = ? AND user_id IS NULL "
                                "AND used_at IS NULL", now, purpose)
    return get_db().execute("UPDATE auth_tokens SET used_at = ? WHERE purpose = ? AND user_id = ? AND used_at IS NULL",
                            now, purpose, user_id)


def delete_stale(before):
    """Remove tokens that expired or were used before a time. Returns the count."""
    return get_db().execute("DELETE FROM auth_tokens WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?)",
                            before, before)
