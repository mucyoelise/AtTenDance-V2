"""Who is signed in, which organization they act for, and role checks.

load_identity() runs before every request and reloads the user and membership
from the database, so a removed account, changed role, suspended organization
or changed password takes effect on the next request.

current_org_id() is the only source of the organization a request acts for.
Routes read it and pass it to services; it never comes from request data.
"""
import os
from functools import wraps

from flask import current_app, g, redirect, request, session, url_for

from app.models.db import DEFAULT_ORG_ID
from app.errors import apology
from app.services import accounts
from app.services.privacy import audit


def legacy_login_enabled():
    """Setup mode: ADMIN_PASSWORD signs in as the Default organization's admin
    until a platform owner account exists (`flask create-owner`)."""
    return bool(os.environ.get("ADMIN_PASSWORD")) and not accounts.owner_exists()


def load_identity():
    """Before every request: load the signed-in user and membership from the database."""
    g.user = g.membership = None
    g.legacy_admin = False
    if request.endpoint in {"static", "public.healthz"}:
        return
    user_id = session.get("user_id")
    if user_id:
        user = accounts.get_user(user_id)
        if not user or user["session_epoch"] != session.get("epoch"):
            session.clear()
            return
        g.user = user
        g.membership = accounts.membership_of(user_id)
    elif session.get("admin"):
        if legacy_login_enabled():
            g.legacy_admin = True
        else:
            session.clear()


# These read g with defaults: error pages (e.g. a CSRF rejection) can render
# before load_identity has run.
def current_user():
    return getattr(g, "user", None)


def signed_in():
    return current_user() is not None or getattr(g, "legacy_admin", False)


def active_membership():
    """The signed-in user's membership if it gives access: approved, in an active organization."""
    membership = getattr(g, "membership", None)
    if membership and membership["status"] == "active" and membership["org_status"] == "active":
        return membership
    return None


def is_org_admin():
    if getattr(g, "legacy_admin", False):
        return True
    membership = active_membership()
    return bool(membership and membership["role"] == "admin")


def is_platform_owner():
    user = current_user()
    return bool(user and user["is_platform_owner"])


def current_org_id():
    """The organization the signed-in user acts for, or None.

    Always derived on the server from the user's membership (loaded fresh on
    every request), never from a URL, form or request body. A membership
    waiting for approval, or in an organization that is not active, gives no
    access.
    """
    if getattr(g, "legacy_admin", False):
        return DEFAULT_ORG_ID
    membership = active_membership()
    return membership["org_id"] if membership else None


def kiosk_org_id():
    """The organization whose people the check-in page recognizes.

    The signed-in user's organization; for visitors who are not signed in,
    the Default organization, until members sign in to check in (phase 5g).
    """
    return current_org_id() or DEFAULT_ORG_ID


def _require(check, message):
    """Decorator: sign-in needed (redirect to login), then check() (else 403)."""
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not signed_in():
                return redirect(url_for("auth.login", next=request.path))
            if not check():
                return apology(message, 403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator


org_admin_required = _require(is_org_admin, "Only your organization's administrators can open this page.")
platform_owner_required = _require(is_platform_owner, "Only the platform owner can open this page.")
account_required = _require(lambda: current_user() is not None, "Sign in with your own account to open this page.")
member_required = _require(lambda: current_user() is not None and active_membership() is not None,
                           "This page is for approved members of an active organization.")


def sign_in(user):
    """Start a fresh session for user (a new session id stops session fixation)."""
    session.clear()
    session["user_id"] = user["id"]
    session["epoch"] = user["session_epoch"]
    current_app.session_interface.regenerate(session)
    accounts.record_login(user["id"])
    g.user, g.membership, g.legacy_admin = user, accounts.membership_of(user["id"]), False


def sign_in_legacy():
    """Setup mode: sign in as the Default organization's admin without an account."""
    session.clear()
    session["admin"] = True
    current_app.session_interface.regenerate(session)
    g.legacy_admin = True


def actor_role():
    """How the current request is signed in, for the audit log."""
    user = getattr(g, "user", None)
    if user:
        if user["is_platform_owner"]:
            return "owner"
        membership = getattr(g, "membership", None)
        return membership["role"] if membership else "user"
    return "admin" if getattr(g, "legacy_admin", False) else "public"


def log_event(action, person_id=None, org_id=None, **details):
    """Audit an action taken in the current request, by the signed-in user."""
    user = getattr(g, "user", None)
    audit(action, actor_role(), person_id=person_id, details=details or None, ip=request.remote_addr,
          org_id=org_id if org_id is not None else current_org_id(), user_id=user["id"] if user else None)
