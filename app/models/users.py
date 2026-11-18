"""Sign-in accounts and their organization memberships."""
from app.models.db import get_db


def get(user_id):
    rows = get_db().execute("SELECT * FROM users WHERE id = ?", user_id)
    return rows[0] if rows else None


def find(email):
    rows = get_db().execute("SELECT * FROM users WHERE email = ?", email)
    return rows[0] if rows else None


def owner_exists():
    return bool(get_db().execute("SELECT 1 FROM users WHERE is_platform_owner = 1 LIMIT 1"))


def any_exist():
    return bool(get_db().execute("SELECT 1 FROM users LIMIT 1"))


def create(email, name, password_hash, owner, created_at):
    return get_db().execute(
        "INSERT INTO users (email, name, password_hash, is_platform_owner, created_at) VALUES (?, ?, ?, ?, ?)",
        email, name, password_hash, 1 if owner else 0, created_at)


def set_password_hash(user_id, password_hash):
    """Store a new hash and bump session_epoch (signing out other sessions). Returns the new epoch."""
    db = get_db()
    db.execute("UPDATE users SET password_hash = ?, session_epoch = session_epoch + 1 WHERE id = ?",
               password_hash, user_id)
    return db.execute("SELECT session_epoch FROM users WHERE id = ?", user_id)[0]["session_epoch"]


def record_login(user_id, at):
    get_db().execute("UPDATE users SET last_login_at = ? WHERE id = ?", at, user_id)


def membership(user_id):
    """The user's membership with its organization's name, slug and status, or None."""
    rows = get_db().execute(
        "SELECT memberships.user_id, memberships.org_id, memberships.role, organizations.name AS org_name, "
        "organizations.slug AS org_slug, organizations.status AS org_status FROM memberships "
        "JOIN organizations ON organizations.id = memberships.org_id WHERE memberships.user_id = ?", user_id)
    return rows[0] if rows else None


def add_membership(user_id, org_id, role, created_at):
    get_db().execute("INSERT INTO memberships (user_id, org_id, role, created_at) VALUES (?, ?, ?, ?)",
                     user_id, org_id, role, created_at)
