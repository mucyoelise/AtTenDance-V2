"""Who is signed in, which organization they act for, and role checks.

load_identity() runs before every request and reloads the user and membership
from the database, so a removed account, changed role, suspended organization
or changed password takes effect on the next request.

current_org_id() is the only source of the organization a request acts for.
Routes read it and pass it to services; it never comes from request data.
"""
import time
from functools import wraps
from urllib.parse import urlsplit

from flask import current_app, g, jsonify, redirect, request, session, url_for

from app import config
from app.errors import apology
from app.messages import notify
from app.security import sessions
from app.services import accounts, mfa
from app.services.privacy import audit


def load_identity():
    """Before every request: load the signed-in user and membership from the database."""
    g.user = g.membership = None
    if request.endpoint in {"static", "public.healthz"}:
        return
    user_id = session.get("user_id")
    if user_id:
        user = accounts.get_user(user_id)
        if not user or user["session_epoch"] != session.get("epoch") or not sessions.is_valid(user_id):
            session.clear()
            return
        if user["disabled_at"]:
            sessions.revoke_all(user_id)
            session.clear()
            return
        g.user = user
        g.membership = accounts.membership_of(user_id)
    elif session.get("admin"):
        # A session from the removed ADMIN_PASSWORD setup mode: sign it out.
        session.clear()


# Pages an account can use before its email address is verified.
UNVERIFIED_ALLOWED = {"static", "public.healthz", "auth.verify_pending", "auth.resend_verification",
                      "auth.verify_email", "auth.logout", "auth.forgot_password", "auth.reset_password",
                      "setup.owner_setup", "setup.recover_owner", "setup.accept_invite",
                      "passkeys.login_options", "passkeys.login"}


def require_verified_email():
    """Before every request (after load_identity): an unverified account can only verify."""
    user = getattr(g, "user", None)
    if user is None or user["email_verified_at"] or request.endpoint in UNVERIFIED_ALLOWED:
        return None
    if request.path.startswith("/api/"):
        return jsonify(error="unverified", message="Confirm your email address first."), 403
    return redirect(url_for("auth.verify_pending"))


# Pages an owner or admin can use before setting up two-step verification.
MFA_SETUP_ALLOWED = UNVERIFIED_ALLOWED | {"auth.mfa_setup", "auth.confirm"}


def require_mfa_enrollment():
    """Before every request: owners and organization admins must set up two-step
    verification before they can use anything else."""
    user = getattr(g, "user", None)
    if user is None or mfa.enabled(user) or request.endpoint in MFA_SETUP_ALLOWED:
        return None
    if not mfa.required_for(user, getattr(g, "membership", None)):
        return None
    if request.path.startswith("/api/"):
        return jsonify(error="mfa_required", message="Set up two-step verification first."), 403
    return redirect(url_for("auth.mfa_setup"))


MFA_CHALLENGE_SECONDS = 5 * 60


def start_mfa_challenge(user):
    """After a correct password, when the account uses two-step verification: remember
    (for a few minutes) who is signing in, without signing them in yet."""
    session.clear()
    session["mfa_pending"] = {"user_id": user["id"], "epoch": user["session_epoch"], "at": time.time()}
    current_app.session_interface.regenerate(session)


def pending_mfa_user():
    """The account waiting for its second step in this browser, or None (also when it expired)."""
    pending = session.get("mfa_pending")
    if not pending or time.time() - pending.get("at", 0) > MFA_CHALLENGE_SECONDS:
        session.pop("mfa_pending", None)
        return None
    user = accounts.get_user(pending["user_id"])
    if not user or user["session_epoch"] != pending["epoch"] or user["disabled_at"]:
        session.pop("mfa_pending", None)
        return None
    return user


# These read g with defaults: error pages (e.g. a CSRF rejection) can render
# before load_identity has run.
def current_user():
    return getattr(g, "user", None)


def signed_in():
    return current_user() is not None


def active_membership():
    """The signed-in user's membership if it gives access: approved, in an active organization."""
    membership = getattr(g, "membership", None)
    if membership and membership["status"] == "active" and membership["org_status"] == "active":
        return membership
    return None


def is_org_admin():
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
    membership = active_membership()
    return membership["org_id"] if membership else None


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
    session["sid"] = sessions.start(user["id"])
    session["auth_at"] = time.time()
    current_app.session_interface.regenerate(session)
    accounts.record_login(user["id"])
    g.user, g.membership = user, accounts.membership_of(user["id"])


def sign_out():
    """End this browser's session (its row is revoked, so it cannot come back)."""
    sessions.revoke_current()
    session.clear()


def recently_authenticated():
    """True if the password was checked within RECENT_AUTH_MINUTES in this session."""
    auth_at = session.get("auth_at")
    return bool(auth_at) and time.time() - auth_at <= config.RECENT_AUTH_MINUTES * 60


def mark_recently_authenticated():
    session["auth_at"] = time.time()


def recent_auth_required(fn):
    """Decorator for sensitive actions: a state-changing request (POST) needs a password
    check within the last few minutes; otherwise the user confirms it first."""
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if request.method == "POST" and not recently_authenticated():
            # Come back to the page the form was on (a POST cannot be repeated).
            referrer = urlsplit(request.referrer or "")
            back = referrer.path + (f"?{referrer.query}" if referrer.query else "")
            if referrer.netloc and referrer.netloc != request.host:
                back = ""
            notify("For your security, confirm your password, then try again.", "info")
            return redirect(url_for("auth.confirm", next=back or request.path))
        return fn(*args, **kwargs)
    return wrapped


def actor_role():
    """How the current request is signed in, for the audit log."""
    user = getattr(g, "user", None)
    if user:
        if user["is_platform_owner"]:
            return "owner"
        membership = getattr(g, "membership", None)
        return membership["role"] if membership else "user"
    return "public"


def log_event(action, person_id=None, org_id=None, user=None, **details):
    """Audit an action taken in the current request.

    The actor is the signed-in user, or `user` for actions taken through an
    emailed link (verification, password reset), where nobody is signed in.
    """
    signed_in_user = getattr(g, "user", None)
    acting = user or signed_in_user
    if org_id is None:
        org_id = current_org_id()
        if org_id is None and acting:
            membership = accounts.membership_of(acting["id"])
            org_id = membership["org_id"] if membership else None
    actor = actor_role() if signed_in_user else ("self" if user else "public")
    audit(action, actor, person_id=person_id, details=details or None, ip=request.remote_addr,
          org_id=org_id, user_id=acting["id"] if acting else None)
