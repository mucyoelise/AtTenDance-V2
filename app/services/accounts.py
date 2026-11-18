"""User accounts, password hashing and organization memberships.

Roles:
- platform owner (users.is_platform_owner): approves organizations and assigns
  their first admin. Created only from the command line, never by sign-up.
- admin / member (memberships.role): a user's role in their one organization.
  Roles are only set by server code; no request field ever chooses one.
"""
import re
from datetime import datetime

from app.models import sessions as sessions_model
from app.models import users as users_model
from app.models.db import transaction
from app.security.passwords import hash_password, verify_password

ROLES = ("admin", "member")
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 256
EMAIL_MAX_LENGTH = 254
NAME_MAX_LENGTH = 100
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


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
    return users_model.get(user_id)


def find_user(email):
    return users_model.find(normalize_email(email))


def authenticate(email, password):
    """The user if email and password match, else None (in similar time either way)."""
    user = find_user(email) if email else None
    valid = verify_password(user["password_hash"] if user else None, password)
    return user if user and valid else None


def owner_exists():
    return users_model.owner_exists()


def any_account_exists():
    return users_model.any_exist()


def create_user(email, name, password, owner=False, verified=False):
    """Create an account. Returns its id. Raises AccountError for invalid input.

    New accounts start unverified, except ones created by the server operator
    (verified=True: the command line, or tests).
    """
    email = normalize_email(email)
    check_email(email)
    name = check_name(name)
    check_password(password, email)
    if find_user(email):
        raise AccountError("An account with that email already exists.")
    user_id = users_model.create(email, name, hash_password(password), owner, _now())
    if verified:
        users_model.set_verified(user_id, _now())
    return user_id


def mark_verified(user_id):
    users_model.set_verified(user_id, _now())


def change_name(user_id, name):
    users_model.set_name(user_id, check_name(name))


def set_password(user_id, password):
    """Change a password and sign out the user's other sessions. Returns the new epoch."""
    user = get_user(user_id)
    if not user:
        raise AccountError("That account does not exist.")
    check_password(password, user["email"])
    return users_model.set_password_hash(user_id, hash_password(password))


def record_login(user_id):
    users_model.record_login(user_id, _now())


def disable(user_id):
    """Disable an account: it cannot sign in, and its sessions end on their next request."""
    if not users_model.set_disabled(user_id, _now()):
        raise AccountError("That account does not exist.")
    users_model.bump_session_epoch(user_id)
    sessions_model.revoke_all(user_id, _now())


def end_all_sessions(user_id):
    """Sign an account out everywhere (e.g. after a password reset)."""
    users_model.bump_session_epoch(user_id)
    return sessions_model.revoke_all(user_id, _now())


def enable(user_id):
    if not users_model.set_disabled(user_id, None):
        raise AccountError("That account does not exist.")


# ---------------------------------------------------------------- memberships

def membership_of(user_id):
    """The user's membership with its organization's name, slug and status, or None."""
    return users_model.membership(user_id)


def add_membership(user_id, org_id, role, status="active"):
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
    users_model.add_membership(user_id, org_id, role, _now(), status)


def create_org_admin(email, name, password, org_id):
    """Create an account and make it an administrator of org_id, in one transaction."""
    with transaction():
        user_id = create_user(email, name, password, verified=True)
        add_membership(user_id, org_id, "admin")
    return user_id
