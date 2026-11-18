"""Signing up, email verification, password reset and email change.

Account enumeration: a visitor must not learn whether an address has an
account. Sign-up, "forgot password" and "change email" answer the same way
whether or not the address is taken, and the owner of a taken address gets a
notice by email instead. Sign-up also hashes the password either way, so the
answer takes about as long.

Verification gate: new accounts start unverified. They can sign in but only
reach the verification page (app.security.auth), and their membership or
organization request is not shown for approval until they verify.
"""
from datetime import datetime

from app.models import users as users_model
from app.models.db import transaction
from app.security.passwords import hash_password
from app.services import accounts, members, notifications, tokens
from app.services import organizations as orgs
from app.timezones import valid_timezone


class SignupError(ValueError):
    """Input the person can correct (never says whether an address is taken)."""


def _check_signup(name, email, password):
    email = accounts.normalize_email(email)
    accounts.check_email(email)
    name = accounts.check_name(name)
    accounts.check_password(password, email)
    return name, email


def register_member(name, email, password, invite_code):
    """Create an account that asks to join the organization of an invite code.

    Raises AccountError for invalid details and members.InvalidInviteCode for a
    code that matches no active organization. An address that already has an
    account gets a notice instead, and the caller answers the same way.
    """
    name, email = _check_signup(name, email, password)
    if not members.organization_for_code(invite_code):
        raise members.InvalidInviteCode("That invite code is not valid. Check it with your organization's administrator.")
    if accounts.find_user(email):
        hash_password(password)  # the same work as creating an account
        notifications.account_exists(email)
        return None
    with transaction():
        user_id = accounts.create_user(email, name, password)
        org, status = members.join(user_id, invite_code)
    send_verification(user_id)
    return {"user_id": user_id, "org": org, "status": status}


def register_organization(name, email, password, org_name, timezone):
    """Create an account that asks for a new organization (pending the owner's approval).

    Raises AccountError or OrganizationError for invalid details. An address that
    already has an account gets a notice instead, and the caller answers the same way.
    """
    name, email = _check_signup(name, email, password)
    org_name = orgs.check_org_name(org_name)
    if not valid_timezone(timezone):
        raise orgs.OrganizationError("Choose your organization's time zone from the list.")
    if accounts.find_user(email):
        hash_password(password)
        notifications.account_exists(email)
        return None
    with transaction():
        user_id = accounts.create_user(email, name, password)
        org_id = orgs.request_organization(user_id, org_name, timezone)
    send_verification(user_id)
    return {"user_id": user_id, "org_id": org_id}


# ---------------------------------------------------------------- verification

def send_verification(user_id):
    user = accounts.get_user(user_id)
    if not user or user["email_verified_at"]:
        return False
    token = tokens.issue(tokens.VERIFY_EMAIL, user_id, data={"email": user["email"]})
    return notifications.verification(user, token)


def verification_link_valid(token):
    return tokens.check(tokens.VERIFY_EMAIL, token) is not None


def verify_email(token):
    """Use a verification link. Returns the verified user, or None if the link is invalid.

    The link only verifies the address it was sent to: if the account's address
    changed since, it does nothing.
    """
    row = tokens.consume(tokens.VERIFY_EMAIL, token)
    if not row:
        return None
    user = accounts.get_user(row["user_id"])
    if not user or user["email"] != row["data"].get("email"):
        return None
    if not user["email_verified_at"]:
        accounts.mark_verified(user["id"])
    return accounts.get_user(user["id"])


# ---------------------------------------------------------------- password reset

def request_password_reset(email):
    """Email a reset link if the address has an enabled account. Says nothing either way."""
    user = accounts.find_user(email) if email else None
    if user and not user["disabled_at"]:
        token = tokens.issue(tokens.RESET_PASSWORD, user["id"])
        notifications.password_reset(user, token)
        return user
    return None


def reset_link_valid(token):
    row = tokens.check(tokens.RESET_PASSWORD, token)
    user = accounts.get_user(row["user_id"]) if row else None
    return bool(user and not user["disabled_at"])


def reset_password(token, new_password):
    """Set a new password with a reset link. Returns the user, or None if the link is invalid.

    The password is checked before the link is used up, so a mistake in it does not
    waste the link. Every session of the account ends; using the link also proves
    the address works, so it counts as verified.
    """
    row = tokens.check(tokens.RESET_PASSWORD, token)
    user = accounts.get_user(row["user_id"]) if row else None
    if not user or user["disabled_at"]:
        return None
    accounts.check_password(new_password, user["email"])
    if not tokens.consume(tokens.RESET_PASSWORD, token):
        return None
    accounts.set_password(user["id"], new_password)
    accounts.end_all_sessions(user["id"])
    tokens.cancel(tokens.RESET_PASSWORD, user["id"])
    if not user["email_verified_at"]:
        accounts.mark_verified(user["id"])
    user = accounts.get_user(user["id"])
    notifications.password_changed(user)
    return user


# ---------------------------------------------------------------- email change

def request_email_change(user, new_email):
    """Send a confirmation link to a new address (the caller has checked the password).

    Raises AccountError for an invalid address. A taken address gets a notice instead
    of a link, and the caller answers the same way.
    """
    new_email = accounts.normalize_email(new_email)
    accounts.check_email(new_email)
    if new_email == user["email"]:
        raise accounts.AccountError("That is already your email address.")
    if accounts.find_user(new_email):
        notifications.email_in_use(new_email)
        return
    token = tokens.issue(tokens.CHANGE_EMAIL, user["id"], data={"email": new_email})
    notifications.email_change_link(user, new_email, token)
    notifications.email_change_requested(user, new_email)


def email_change_link_valid(token):
    return tokens.check(tokens.CHANGE_EMAIL, token) is not None


def confirm_email_change(token):
    """Use an email-change link. Returns (user, old_email), or None if the link is
    invalid or the address was taken in the meantime."""
    row = tokens.consume(tokens.CHANGE_EMAIL, token)
    if not row:
        return None
    user = accounts.get_user(row["user_id"])
    new_email = row["data"].get("email")
    if not user or not new_email or accounts.find_user(new_email):
        return None
    old_email = user["email"]
    try:
        users_model.set_email(user["id"], new_email, datetime.now().isoformat(timespec="seconds"))
    except ValueError:  # taken at the same moment (UNIQUE)
        return None
    # Old verification and reset links were for the old address.
    tokens.cancel(tokens.VERIFY_EMAIL, user["id"])
    tokens.cancel(tokens.RESET_PASSWORD, user["id"])
    user = accounts.get_user(user["id"])
    notifications.email_changed(old_email, user)
    return user, old_email
