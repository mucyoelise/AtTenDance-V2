"""User accounts, password hashing and organization memberships.

Roles:
- platform owner (users.is_platform_owner): approves organizations and assigns
  their first admin. Created only from the command line, never by sign-up.
- admin / member (memberships.role): a user's role in their one organization.
  Roles are only set by server code; no request field ever chooses one.
"""
import re
from datetime import datetime

from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db

ROLES = ("admin", "member")
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 256
EMAIL_MAX_LENGTH = 254
NAME_MAX_LENGTH = 100
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Checked when an email is unknown, so a failed login takes the same time
# whether or not the account exists.
_DUMMY_HASH = generate_password_hash("not-a-real-password-just-for-timing")


class AccountError(ValueError):
    """A user-facing reason an account could not be created or changed."""


def normalize_email(value):
    return (value or "").strip().lower()


def check_email(email):
    if len(email) > EMAIL_MAX_LENGTH or not _EMAIL.match(email):
        raise AccountError("Enter a valid email address.")


def check_name(name):
    name = (name or "").strip()
    if not name or len(name) > NAME_MAX_LENGTH:
        raise AccountError(f"Enter a name of 1 to {NAME_MAX_LENGTH} characters.")
    return name


def check_password(password, email=""):
    if len(password) < PASSWORD_MIN_LENGTH:
        raise AccountError(f"Use a password of at least {PASSWORD_MIN_LENGTH} characters.")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise AccountError(f"Use a password of at most {PASSWORD_MAX_LENGTH} characters.")
    if email and password.strip().lower() == email:
        raise AccountError("Your password must not be your email address.")


def _now():
    return datetime.now().isoformat(timespec="seconds")


# ---------------------------------------------------------------- users

def get_user(user_id):
    rows = get_db().execute("SELECT * FROM users WHERE id = ?", user_id)
    return rows[0] if rows else None


def find_user(email):
    rows = get_db().execute("SELECT * FROM users WHERE email = ?", normalize_email(email))
    return rows[0] if rows else None


def authenticate(email, password):
    """The user if email and password match, else None (in similar time either way)."""
    user = find_user(email) if email else None
    valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
    return user if user and valid else None


def owner_exists():
    return bool(get_db().execute("SELECT 1 FROM users WHERE is_platform_owner = 1 LIMIT 1"))


def create_user(email, name, password, owner=False):
    """Create an account. Returns its id. Raises AccountError for invalid input."""
    email = normalize_email(email)
    check_email(email)
    name = check_name(name)
    check_password(password, email)
    if find_user(email):
        raise AccountError("An account with that email already exists.")
    return get_db().execute(
        "INSERT INTO users (email, name, password_hash, is_platform_owner, created_at) VALUES (?, ?, ?, ?, ?)",
        email, name, generate_password_hash(password), 1 if owner else 0, _now())


def set_password(user_id, password):
    """Change a password and sign out the user's other sessions. Returns the new epoch."""
    user = get_user(user_id)
    if not user:
        raise AccountError("That account does not exist.")
    check_password(password, user["email"])
    db = get_db()
    db.execute("UPDATE users SET password_hash = ?, session_epoch = session_epoch + 1 WHERE id = ?",
               generate_password_hash(password), user_id)
    return db.execute("SELECT session_epoch FROM users WHERE id = ?", user_id)[0]["session_epoch"]


def record_login(user_id):
    get_db().execute("UPDATE users SET last_login_at = ? WHERE id = ?", _now(), user_id)


# ---------------------------------------------------------------- memberships

def membership_of(user_id):
    """The user's membership with its organization's name, slug and status, or None."""
    rows = get_db().execute(
        "SELECT memberships.user_id, memberships.org_id, memberships.role, organizations.name AS org_name, "
        "organizations.slug AS org_slug, organizations.status AS org_status FROM memberships "
        "JOIN organizations ON organizations.id = memberships.org_id WHERE memberships.user_id = ?", user_id)
    return rows[0] if rows else None


def add_membership(user_id, org_id, role):
    """Put a user in an organization. One organization per user; owners have none."""
    if role not in ROLES:
        raise AccountError(f"Unknown role {role!r}.")
    user = get_user(user_id)
    if not user:
        raise AccountError("That account does not exist.")
    if user["is_platform_owner"]:
        raise AccountError("The platform owner account cannot also belong to an organization.")
    if membership_of(user_id):
        raise AccountError("That account already belongs to an organization.")
    get_db().execute("INSERT INTO memberships (user_id, org_id, role, created_at) VALUES (?, ?, ?, ?)",
                     user_id, org_id, role, _now())
