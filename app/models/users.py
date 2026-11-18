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
        "SELECT memberships.user_id, memberships.org_id, memberships.role, memberships.status, "
        "organizations.name AS org_name, "
        "organizations.slug AS org_slug, organizations.status AS org_status FROM memberships "
        "JOIN organizations ON organizations.id = memberships.org_id WHERE memberships.user_id = ?", user_id)
    return rows[0] if rows else None


def add_membership(user_id, org_id, role, created_at, status="active"):
    get_db().execute("INSERT INTO memberships (user_id, org_id, role, created_at, status) VALUES (?, ?, ?, ?, ?)",
                     user_id, org_id, role, created_at, status)


def members_of(org_id):
    """An organization's accounts with role, status and whether they registered a face."""
    return get_db().execute(
        "SELECT users.id, users.name, users.email, users.last_login_at, memberships.role, memberships.status, "
        "memberships.created_at AS joined_at, people.id AS person_id, "
        "(SELECT COUNT(*) FROM face_encodings WHERE face_encodings.person_id = people.id) AS samples "
        "FROM memberships JOIN users ON users.id = memberships.user_id "
        "LEFT JOIN people ON people.user_id = users.id AND people.org_id = memberships.org_id "
        "WHERE memberships.org_id = ? "
        # A request to join is shown only once its email address is verified.
        "AND NOT (memberships.status = 'pending' AND users.email_verified_at IS NULL) "
        "ORDER BY memberships.status = 'active', memberships.role = 'member', users.name", org_id)


def member(org_id, user_id):
    rows = get_db().execute("SELECT * FROM memberships WHERE org_id = ? AND user_id = ?", org_id, user_id)
    return rows[0] if rows else None


def activate_member(org_id, user_id):
    """Approve a pending member of this organization. Returns True if one changed."""
    return get_db().execute("UPDATE memberships SET status = 'active' WHERE org_id = ? AND user_id = ? "
                            "AND role = 'member' AND status = 'pending' AND user_id IN "
                            "(SELECT id FROM users WHERE email_verified_at IS NOT NULL)", org_id, user_id) == 1


def remove_member(org_id, user_id):
    """Take a member (never an admin) out of this organization. Returns True if one was removed."""
    return get_db().execute("DELETE FROM memberships WHERE org_id = ? AND user_id = ? AND role = 'member'",
                            org_id, user_id) == 1


def set_disabled(user_id, at):
    """Disable (at = time) or re-enable (at = None) an account."""
    return get_db().execute("UPDATE users SET disabled_at = ? WHERE id = ?", at, user_id) == 1


def bump_session_epoch(user_id):
    get_db().execute("UPDATE users SET session_epoch = session_epoch + 1 WHERE id = ?", user_id)


def set_verified(user_id, at):
    get_db().execute("UPDATE users SET email_verified_at = ? WHERE id = ?", at, user_id)


def set_name(user_id, name):
    get_db().execute("UPDATE users SET name = ? WHERE id = ?", name, user_id)


def set_email(user_id, email, verified_at):
    """Change the address (it must be free; the UNIQUE index refuses a taken one)."""
    get_db().execute("UPDATE users SET email = ?, email_verified_at = ? WHERE id = ?", email, verified_at, user_id)


def set_mfa(user_id, encrypted_secret, enabled_at, last_step):
    get_db().execute("UPDATE users SET mfa_secret = ?, mfa_enabled_at = ?, mfa_last_step = ? WHERE id = ?",
                     encrypted_secret, enabled_at, last_step, user_id)


def clear_mfa(user_id):
    get_db().execute("UPDATE users SET mfa_secret = NULL, mfa_enabled_at = NULL, mfa_last_step = NULL WHERE id = ?",
                     user_id)
    get_db().execute("DELETE FROM recovery_codes WHERE user_id = ?", user_id)


def advance_mfa_step(user_id, step):
    """Record a used code's time step, only if it is newer than the last one (no replay)."""
    return get_db().execute("UPDATE users SET mfa_last_step = ? WHERE id = ? AND "
                            "(mfa_last_step IS NULL OR mfa_last_step < ?)", step, user_id, step) == 1


def replace_recovery_codes(user_id, code_hashes, created_at):
    db = get_db()
    db.execute("DELETE FROM recovery_codes WHERE user_id = ?", user_id)
    for code_hash in code_hashes:
        db.execute("INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
                   user_id, code_hash, created_at)


def use_recovery_code(user_id, code_hash, at):
    """Use one recovery code once. Returns True only for the call that used it."""
    return get_db().execute("UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? "
                            "AND used_at IS NULL", at, user_id, code_hash) == 1


def recovery_codes_left(user_id):
    return get_db().execute("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
                            user_id)[0]["n"]


def active_admin_count(org_id):
    """Admins of an organization who can sign in (approved, account not disabled)."""
    return get_db().execute("SELECT COUNT(*) AS n FROM memberships JOIN users ON users.id = memberships.user_id "
                            "WHERE memberships.org_id = ? AND memberships.role = 'admin' "
                            "AND memberships.status = 'active' AND users.disabled_at IS NULL", org_id)[0]["n"]


def make_admin(org_id, user_id):
    """Turn an existing membership of this organization into an active admin one."""
    return get_db().execute("UPDATE memberships SET role = 'admin', status = 'active' WHERE org_id = ? AND user_id = ?",
                            org_id, user_id) == 1


def search(query, limit):
    """Accounts for the platform owner's Accounts page, newest first, optionally filtered."""
    like = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    return get_db().execute(
        "SELECT users.id, users.email, users.name, users.is_platform_owner, users.created_at, users.last_login_at, "
        "users.email_verified_at, users.disabled_at, users.mfa_enabled_at, memberships.role, memberships.status, "
        "(SELECT COUNT(*) FROM passkeys WHERE passkeys.user_id = users.id) AS passkeys, "
        "organizations.name AS org_name FROM users "
        "LEFT JOIN memberships ON memberships.user_id = users.id "
        "LEFT JOIN organizations ON organizations.id = memberships.org_id "
        "WHERE users.email LIKE ? ESCAPE '\\' OR users.name LIKE ? ESCAPE '\\' "
        "ORDER BY users.is_platform_owner DESC, users.id DESC LIMIT ?", like, like, limit)


def promote_member(org_id, user_id):
    """Make an approved member (verified, not disabled) an admin. Returns True if one changed."""
    return get_db().execute("UPDATE memberships SET role = 'admin' WHERE org_id = ? AND user_id = ? "
                            "AND role = 'member' AND status = 'active' AND user_id IN "
                            "(SELECT id FROM users WHERE email_verified_at IS NOT NULL AND disabled_at IS NULL)",
                            org_id, user_id) == 1


def demote_admin(org_id, user_id):
    """Make an admin a member, only if another admin who can sign in remains (checked in the
    same statement, so two admins demoting each other at once cannot both succeed)."""
    return get_db().execute(
        "UPDATE memberships SET role = 'member' WHERE org_id = ? AND user_id = ? AND role = 'admin' "
        "AND (SELECT COUNT(*) FROM memberships AS m JOIN users ON users.id = m.user_id "
        "     WHERE m.org_id = ? AND m.user_id != ? AND m.role = 'admin' AND m.status = 'active' "
        "     AND users.disabled_at IS NULL) >= 1", org_id, user_id, org_id, user_id) == 1
