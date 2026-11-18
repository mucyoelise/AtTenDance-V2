"""Passkeys (WebAuthn credentials): public keys only."""
from app.models.db import get_db

_COLUMNS = "id, user_id, credential_id, public_key, sign_count, name, backed_up, transports, created_at, last_used_at"


def of_user(user_id):
    return get_db().execute(f"SELECT {_COLUMNS} FROM passkeys WHERE user_id = ? ORDER BY id", user_id)


def get(user_id, passkey_id):
    rows = get_db().execute(f"SELECT {_COLUMNS} FROM passkeys WHERE user_id = ? AND id = ?", user_id, passkey_id)
    return rows[0] if rows else None


def find(credential_id):
    rows = get_db().execute(f"SELECT {_COLUMNS} FROM passkeys WHERE credential_id = ?", bytes(credential_id))
    return rows[0] if rows else None


def add(user_id, credential_id, public_key, sign_count, name, backed_up, transports, created_at):
    return get_db().execute(
        "INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, name, backed_up, transports, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", user_id, bytes(credential_id), bytes(public_key), sign_count, name,
        int(backed_up), transports, created_at)


def record_use(passkey_id, sign_count, backed_up, at):
    get_db().execute("UPDATE passkeys SET sign_count = ?, backed_up = ?, last_used_at = ? WHERE id = ?",
                     sign_count, int(backed_up), at, passkey_id)


def delete(user_id, passkey_id):
    return get_db().execute("DELETE FROM passkeys WHERE user_id = ? AND id = ?", user_id, passkey_id) == 1


def delete_all(user_id):
    return get_db().execute("DELETE FROM passkeys WHERE user_id = ?", user_id)


def set_handle(user_id, handle):
    get_db().execute("UPDATE users SET passkey_handle = ? WHERE id = ? AND passkey_handle IS NULL", handle, user_id)
