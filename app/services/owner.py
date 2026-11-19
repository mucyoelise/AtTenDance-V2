"""The platform owner: first setup, emergency recovery, account control and admin invitations.

- First setup: `flask setup-token` prints a one-time link (60 minutes) that
  creates the platform owner on a web page. Neither the command nor the page
  works once an owner exists.
- Emergency recovery: `flask recover-owner` prints a one-time link (30
  minutes) that sets a new owner password and removes their two-step
  verification (they set it up again at the next sign-in). Running the
  command needs access to the server, which is the proof of identity.
- The owner can disable and re-enable accounts, and reset someone's two-step
  verification when they lost their phone and recovery codes.
- The owner can invite an administrator by email to an active organization
  that has none who can sign in.
"""
from app.models import users as users_model
from app.models.db import transaction
from app.services import accounts, mfa, notifications, passkeys, tokens
from app.services import organizations as orgs


class OwnerError(ValueError):
    """A user-facing reason an owner action could not be done."""


# ---------------------------------------------------------------- first setup

def issue_setup_token():
    """A one-time link token for creating the platform owner (older ones stop working)."""
    if accounts.owner_exists():
        raise OwnerError("A platform owner already exists. Use recover-owner if they cannot sign in.")
    return tokens.issue(tokens.OWNER_SETUP)


def setup_link_valid(token):
    return not accounts.owner_exists() and tokens.check(tokens.OWNER_SETUP, token) is not None


def create_owner(token, email, name, password):
    """Use a setup link to create the platform owner. Returns their user id, or None if
    the link is not valid (any more). Raises AccountError for invalid details, without
    using up the link."""
    email = accounts.normalize_email(email)
    accounts.check_email(email)
    name = accounts.check_name(name)
    accounts.check_password(password, email)
    with transaction():
        if accounts.owner_exists() or not tokens.consume(tokens.OWNER_SETUP, token):
            return None
        # Chosen by the person running the server, so it counts as verified.
        return accounts.create_user(email, name, password, owner=True, verified=True)


# ---------------------------------------------------------------- emergency recovery

def issue_recovery_token(email):
    user = accounts.find_user(email) if email else None
    if not user or not user["is_platform_owner"]:
        raise OwnerError("No platform owner account has that email address.")
    return user, tokens.issue(tokens.OWNER_RECOVERY, user["id"])


def recovery_user(token):
    row = tokens.check(tokens.OWNER_RECOVERY, token)
    user = accounts.get_user(row["user_id"]) if row else None
    return user if user and user["is_platform_owner"] else None


def recover_owner(token, password):
    """Use a recovery link: new password, two-step verification removed (to be set up
    again), every session ended, and the account enabled. Returns the owner, or None."""
    user = recovery_user(token)
    if not user:
        return None
    accounts.check_password(password, user["email"])
    with transaction():
        if not tokens.consume(tokens.OWNER_RECOVERY, token):
            return None
        accounts.set_password(user["id"], password)
        mfa.disable(user["id"])
        passkeys.remove_all(user["id"])   # a lost device may hold one
        accounts.enable(user["id"])
        accounts.end_all_sessions(user["id"])
        tokens.cancel(tokens.RESET_PASSWORD, user["id"])
    user = accounts.get_user(user["id"])
    notifications.owner_recovered(user)
    return user


# ---------------------------------------------------------------- accounts

ACCOUNT_LIST_LIMIT = 200


def find_accounts(query=""):
    return users_model.search((query or "").strip()[:254], ACCOUNT_LIST_LIMIT)


def _target(owner, user_id):
    user = accounts.get_user(user_id)
    if not user:
        raise OwnerError("That account does not exist.")
    if user["id"] == owner["id"] or user["is_platform_owner"]:
        raise OwnerError("The platform owner's own account cannot be changed here.")
    return user


def disable_account(owner, user_id):
    """Disable an account (it is signed out everywhere). Returns (user, admins left in its
    organization or None when it was not an admin)."""
    user = _target(owner, user_id)
    if user["disabled_at"]:
        raise OwnerError(f"{user['email']} is already disabled.")
    with transaction():
        accounts.disable(user["id"])
    notifications.account_disabled(user)
    membership = accounts.membership_of(user["id"])
    left = users_model.active_admin_count(membership["org_id"]) if membership and membership["role"] == "admin" else None
    return user, left


def enable_account(owner, user_id):
    user = _target(owner, user_id)
    if not user["disabled_at"]:
        raise OwnerError(f"{user['email']} is not disabled.")
    accounts.enable(user["id"])
    notifications.account_enabled(user)
    return user


def reset_mfa(owner, user_id):
    """Remove someone's two-step verification and passkeys (lost phone and recovery codes). They are
    signed out everywhere and, as an admin, must set it up again at their next sign-in."""
    user = _target(owner, user_id)
    if not mfa.enabled(user) and not passkeys.of_user(user["id"]):
        raise OwnerError(f"{user['email']} does not use two-step verification or passkeys.")
    with transaction():
        mfa.disable(user["id"])
        passkeys.remove_all(user["id"])   # a lost phone may hold one
        accounts.end_all_sessions(user["id"])
    notifications.mfa_reset(user)
    return user


# ---------------------------------------------------------------- admin invitations

def invite_admin(org_id, email):
    """Email an invitation to become the administrator of an active organization that has
    no administrator who can sign in. Returns the organization."""
    email = accounts.normalize_email(email)
    accounts.check_email(email)
    org = orgs.get_org(org_id)
    if not org or org["status"] != "active":
        raise OwnerError("Administrators can only be invited to an active organization.")
    if users_model.active_admin_count(org_id):
        raise OwnerError(f"{org['name']} already has an administrator.")
    existing = accounts.find_user(email)
    if existing:
        membership = accounts.membership_of(existing["id"])
        if existing["is_platform_owner"]:
            raise OwnerError("The platform owner cannot also be an organization's administrator.")
        if membership and membership["org_id"] != org_id:
            raise OwnerError(f"{email} already belongs to another organization.")
        if existing["disabled_at"]:
            raise OwnerError(f"{email} is disabled. Enable the account first.")
    # Several invitations may be open at once; the first one accepted makes the admin.
    token = tokens.issue(tokens.ADMIN_INVITE, data={"org_id": org_id, "email": email}, replace=False)
    notifications.admin_invitation(email, org, token)
    return org


def invitation(token):
    """What an invitation link offers: {org, email, user (existing account or None)}, or
    None if the link is not valid or the organization got an admin in the meantime."""
    row = tokens.check(tokens.ADMIN_INVITE, token)
    if not row:
        return None
    org = orgs.get_org(row["data"].get("org_id"))
    if not org or org["status"] != "active" or users_model.active_admin_count(org["id"]):
        return None
    email = row["data"].get("email")
    return {"org": org, "email": email, "user": accounts.find_user(email)}


def accept_invitation(token, name=None, password=None):
    """Use an invitation. A new address gets an account (name and password); an existing
    account confirms with its password. Returns the user id, or None if the link is no
    longer valid. Raises AccountError or OwnerError for details the person can correct,
    without using up the link."""
    offer = invitation(token)
    if not offer:
        return None
    org, email, user = offer["org"], offer["email"], offer["user"]
    if user is None:
        name = accounts.check_name(name)
        accounts.check_password(password, email)
    else:
        if not accounts.authenticate(email, password or ""):
            raise OwnerError("That password is not right for this account.")
        if user["disabled_at"]:
            raise OwnerError("This account is disabled.")
        membership = accounts.membership_of(user["id"])
        if user["is_platform_owner"] or (membership and membership["org_id"] != org["id"]):
            raise OwnerError("This account belongs to another organization, so it cannot accept.")
    with transaction():
        if users_model.active_admin_count(org["id"]) or not tokens.consume(tokens.ADMIN_INVITE, token):
            return None
        if user is None:
            # The link was sent to this address, so it is verified.
            user_id = accounts.create_user(email, name, password, verified=True)
            accounts.add_membership(user_id, org["id"], "admin")
        else:
            user_id = user["id"]
            if accounts.membership_of(user_id):
                users_model.make_admin(org["id"], user_id)
            else:
                accounts.add_membership(user_id, org["id"], "admin")
            if not user["email_verified_at"]:
                accounts.mark_verified(user_id)
    return user_id
