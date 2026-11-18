"""Signing in and out, and the user's own account page."""
from urllib.parse import unquote, urlsplit

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from app.messages import notify
from app.security import throttle
from app import config
from app.security import sessions
from app.security.auth import (account_required, active_membership, is_org_admin, is_platform_owner, log_event,
                               mark_recently_authenticated, sign_in, sign_out)
from app.services import accounts, members, people
from app.services import organizations as orgs


bp = Blueprint("auth", __name__)


def home_for_current_user():
    if is_platform_owner():
        return url_for("platform.platform_home")
    if is_org_admin():
        return url_for("reports.admin_home")
    return url_for("auth.account")


def safe_next(value):
    """A path on this site to go to after signing in, or None.

    Only plain local paths are kept: no scheme or host, no "//" or backslash
    (which browsers may read as "//"), and no control characters.
    """
    if not value or not value.startswith("/") or value.startswith("//"):
        return None
    if "\\" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return None
    if unquote(value).replace("\\", "/").startswith("//"):
        return None
    return value


def login_page(code=200, email=""):
    setup = not accounts.any_account_exists()
    return render_template("login.html", setup_required=setup, email=email), 503 if setup else code


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return login_page()
    client = request.remote_addr or "unknown"
    email = accounts.normalize_email(request.form.get("email"))[:accounts.EMAIL_MAX_LENGTH]
    password = request.form.get("password", "")
    # Oversized input cannot be a valid password: refuse it without hashing it.
    plausible = len(password) <= accounts.PASSWORD_MAX_LENGTH
    keys = throttle.keys_for(client, email)
    if throttle.is_locked(keys):
        notify("Too many failed attempts. Wait 15 minutes and try again.", "danger")
        return login_page(429, email)

    user = accounts.authenticate(email, password) if email and plausible else None
    if user and user["disabled_at"]:
        # Said only after the correct password, so it reveals nothing to a guesser.
        throttle.clear(keys)
        log_event("login_refused_disabled", org_id=_org_of(user), user_email=user["email"])
        notify("This account is disabled. Contact your organization's administrator.", "danger")
        return login_page(403, email)
    if user:
        throttle.clear(keys)
        sign_in(user)
        log_event("login")
        return redirect(safe_next(request.args.get("next")) or home_for_current_user())

    locked = throttle.record_failure(keys)
    # A failure for an organization's account shows on that organization's
    # Privacy page; one that matches no organization is a platform event.
    target = accounts.find_user(email) if email else None
    org_id = _org_of(target)
    log_event("login_failed", org_id=org_id, **({"email": email} if email else {}))
    if locked:
        log_event("login_locked", org_id=org_id, minutes=throttle.LOGIN_WINDOW_SECONDS // 60)
    notify("That email or password was not correct.", "danger")
    return login_page(200, email)


def _org_of(user):
    membership = accounts.membership_of(user["id"]) if user else None
    return membership["org_id"] if membership else None


def password_matches(user, password):
    """Check the signed-in user's own password, counting failures against their lockout."""
    keys = throttle.keys_for(request.remote_addr or "unknown", user["email"])
    if throttle.is_locked(keys):
        return None  # locked: the caller says so
    if len(password) <= accounts.PASSWORD_MAX_LENGTH and accounts.authenticate(user["email"], password):
        throttle.clear(keys)
        return True
    if throttle.record_failure(keys):
        log_event("login_locked", minutes=throttle.LOGIN_WINDOW_SECONDS // 60)
    return False


@bp.route("/logout", methods=["POST"])
def logout():
    log_event("logout")
    sign_out()
    return redirect(url_for("auth.login"))


@bp.route("/account/confirm", methods=["GET", "POST"])
@account_required
def confirm():
    """Confirm the password before a sensitive action (recent authentication)."""
    destination = safe_next(request.args.get("next")) or home_for_current_user()
    if request.method == "POST":
        result = password_matches(g.user, request.form.get("password", "")[:accounts.PASSWORD_MAX_LENGTH + 1])
        if result:
            mark_recently_authenticated()
            log_event("recent_auth_confirmed")
            return redirect(destination)
        log_event("recent_auth_failed")
        flash("Too many failed attempts. Wait 15 minutes and try again." if result is None
              else "That password was not correct.", "danger")
    return render_template("confirm.html", next_url=destination, minutes=config.RECENT_AUTH_MINUTES)


@bp.route("/account/security")
@account_required
def security():
    return render_template("security.html", user=g.user, devices=sessions.active(g.user["id"]))


@bp.route("/account/sessions/<session_id>/revoke", methods=["POST"])
@account_required
def revoke_session(session_id):
    if session_id == sessions.current_id():
        flash("To end this session, log out.", "info")
    elif sessions.revoke(g.user["id"], session_id):
        log_event("session_revoked")
        flash("That device has been signed out.")
    return redirect(url_for("auth.security"))


@bp.route("/account/sessions/revoke-others", methods=["POST"])
@account_required
def revoke_other_sessions():
    count = sessions.revoke_all(g.user["id"], keep_current=True)
    log_event("sessions_revoked", count=count)
    flash(f"Signed out of {count} other device{'s' if count != 1 else ''}." if count else "No other devices were signed in.")
    return redirect(url_for("auth.security"))


@bp.route("/account", methods=["GET", "POST"])
@account_required
def account():
    if request.method == "POST":
        current = request.form.get("current_password", "")[:accounts.PASSWORD_MAX_LENGTH + 1]
        new = request.form.get("new_password", "")
        # Wrong current passwords count against the account's sign-in lockout, so a
        # stolen session cannot be used to guess the password.
        matches = password_matches(g.user, current)
        if matches is None:
            flash("Too many failed attempts. Wait 15 minutes and try again.", "danger")
        elif not matches:
            flash("Your current password was not correct.", "danger")
        elif new != request.form.get("confirm_password", ""):
            flash("The new passwords do not match.", "danger")
        else:
            try:
                session["epoch"] = accounts.set_password(g.user["id"], new)
            except accounts.AccountError as error:
                flash(str(error), "danger")
            else:
                signed_out = sessions.revoke_all(g.user["id"], keep_current=True)
                mark_recently_authenticated()
                log_event("password_changed", other_sessions_ended=signed_out)
                flash("Password changed. Your other sessions have been signed out.")
                return redirect(url_for("auth.account"))
    org_request = None if g.membership or g.user["is_platform_owner"] else orgs.latest_request_by(g.user["id"])
    active = active_membership()
    person = people.of_user(active["org_id"], g.user["id"]) if active else None
    return render_template("account.html", user=g.user, membership=g.membership, org_request=org_request,
                           can_request=orgs.can_request(g.user), can_join=members.can_join(g.user),
                           active=active is not None, person=person, min_length=accounts.PASSWORD_MIN_LENGTH)
