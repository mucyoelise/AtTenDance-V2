"""Signing in and out, and the user's own account page."""
from urllib.parse import unquote, urlsplit

from flask import Blueprint, flash, g, make_response, redirect, render_template, request, session, url_for

from app.messages import notify
from app.security import throttle
from app import config
from app.security import sessions
from app.security.auth import (account_required, active_membership, current_user, is_org_admin, is_platform_owner,
                               log_event, mark_recently_authenticated, pending_mfa_user, recent_auth_required,
                               sign_in, sign_out, start_mfa_challenge)
from app.services import accounts, members, mfa, notifications, passkeys, people, registration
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
    return render_template("login.html", setup_required=setup, email=email,
                           passkeys_available=passkeys.available()), 503 if setup else code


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
    if user and mfa.enabled(user):
        # The password was right; the account also needs its second step.
        throttle.clear(keys)
        start_mfa_challenge(user)
        destination = safe_next(request.args.get("next"))
        return redirect(url_for("auth.login_mfa", **({"next": destination} if destination else {})))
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
    """Confirm the password (and the authenticator code, with two-step verification)
    before a sensitive action (recent authentication)."""
    destination = safe_next(request.args.get("next")) or home_for_current_user()
    needs_code = mfa.enabled(g.user)
    if request.method == "POST":
        result = password_matches(g.user, request.form.get("password", "")[:accounts.PASSWORD_MAX_LENGTH + 1])
        if result and needs_code and not mfa.check_second_factor(g.user, request.form.get("code", "")):
            keys = throttle.keys_for(request.remote_addr or "unknown", g.user["email"])
            throttle.record_failure(keys)
            log_event("recent_auth_failed", step="code")
            flash("That code was not right.", "danger")
        elif result:
            mark_recently_authenticated()
            log_event("recent_auth_confirmed", mfa=needs_code)
            return redirect(destination)
        else:
            log_event("recent_auth_failed")
            flash("Too many failed attempts. Wait 15 minutes and try again." if result is None
                  else "That password was not correct.", "danger")
    return render_template("confirm.html", next_url=destination, minutes=config.RECENT_AUTH_MINUTES,
                           needs_code=needs_code)


@bp.route("/account/security")
@account_required
def security():
    return render_template("security.html", user=g.user, devices=sessions.active(g.user["id"]),
                           passkey_list=passkeys.of_user(g.user["id"]), passkeys_available=passkeys.available(),
                           mfa_on=mfa.enabled(g.user), mfa_required=mfa.required_for(g.user, g.membership),
                           codes_left=mfa.recovery_codes_left(g.user["id"]) if mfa.enabled(g.user) else 0)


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
    if request.method == "POST" and request.form.get("action") == "name":
        try:
            accounts.change_name(g.user["id"], request.form.get("name", ""))
        except accounts.AccountError as error:
            flash(str(error), "danger")
        else:
            log_event("name_changed")
            flash("Your name has been updated.")
        return redirect(url_for("auth.account"))
    if request.method == "POST" and request.form.get("action") == "email":
        matches = password_matches(g.user, request.form.get("current_password", "")[:accounts.PASSWORD_MAX_LENGTH + 1])
        if matches is None:
            flash("Too many failed attempts. Wait 15 minutes and try again.", "danger")
        elif not matches:
            flash("Your current password was not correct.", "danger")
        elif not throttle.allow("email-change", g.user["id"], 3, 60 * 60):
            flash("Too many email changes asked for. Try again in an hour.", "danger")
        else:
            try:
                registration.request_email_change(g.user, request.form.get("new_email", ""))
            except accounts.AccountError as error:
                flash(str(error), "danger")
            else:
                mark_recently_authenticated()
                log_event("email_change_requested")
                flash("We sent a confirmation link to the new address. Your email changes once you open it.")
        return redirect(url_for("auth.account"))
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
                notifications.password_changed(accounts.get_user(g.user["id"]))
                flash("Password changed. Your other sessions have been signed out.")
                return redirect(url_for("auth.account"))
    org_request = None if g.membership or g.user["is_platform_owner"] else orgs.latest_request_by(g.user["id"])
    active = active_membership()
    person = people.of_user(active["org_id"], g.user["id"]) if active else None
    return render_template("account.html", user=g.user, membership=g.membership, org_request=org_request,
                           can_request=orgs.can_request(g.user), can_join=members.can_join(g.user),
                           active=active is not None, person=person, min_length=accounts.PASSWORD_MIN_LENGTH)


# ---------------------------------------------------------------- sign-up and verification

@bp.route("/signup")
def signup():
    """Choose how to sign up: join an organization with its invite code, or register a new one."""
    if current_user():
        return redirect(home_for_current_user())
    return render_template("signup.html")


@bp.route("/account/verify")
@account_required
def verify_pending():
    if g.user["email_verified_at"]:
        return redirect(home_for_current_user())
    return render_template("verify_pending.html", email=g.user["email"])


@bp.route("/account/verify/resend", methods=["POST"])
@account_required
def resend_verification():
    if not g.user["email_verified_at"]:
        if throttle.allow("verify-resend", g.user["id"], 3, 60 * 60):
            registration.send_verification(g.user["id"])
            log_event("verification_sent")
        flash("If you have not received it within a few minutes, check your spam folder. "
              "We send at most 3 links an hour.", "info")
    return redirect(url_for("auth.verify_pending"))


def _link_page(kind, token, valid):
    return render_template("confirm_link.html", kind=kind, token=token, valid=valid), 200 if valid else 400


@bp.route("/verify-email", methods=["GET", "POST"])
def verify_email():
    """An emailed verification link. Opening it shows a button; only pressing it
    verifies, so link scanners in mail systems cannot use it up."""
    token = (request.form.get("token") if request.method == "POST" else request.args.get("token")) or ""
    if request.method == "GET":
        return _link_page("verify", token, registration.verification_link_valid(token))
    user = registration.verify_email(token)
    if not user:
        return _link_page("verify", token, False)
    log_event("email_verified", user=user)
    if current_user() and current_user()["id"] == user["id"]:
        g.user = user
        notify("Thank you, your email address is confirmed.", "success")
        return redirect(home_for_current_user())
    notify("Your email address is confirmed. You can log in now.", "success")
    return redirect(url_for("auth.login"))


# ---------------------------------------------------------------- password reset

@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "GET":
        return render_template("forgot_password.html", sent=False)
    email = accounts.normalize_email(request.form.get("email"))[:accounts.EMAIL_MAX_LENGTH]
    client = request.remote_addr or "unknown"
    # Limits apply silently: the answer is the same, so it reveals nothing.
    if email and throttle.allow("forgot-ip", client, 10, 60 * 60) and throttle.allow("forgot-email", email, 3, 60 * 60):
        user = registration.request_password_reset(email)
        log_event("password_reset_requested", user=user, **({} if user else {"email": email}))
    return render_template("forgot_password.html", sent=True, email=email)


@bp.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    token = (request.form.get("token") if request.method == "POST" else request.args.get("token")) or ""
    if not registration.reset_link_valid(token):
        return render_template("reset_password.html", valid=False, token=""), 400
    if request.method == "POST":
        password = request.form.get("new_password", "")
        if password != request.form.get("confirm_password", ""):
            flash("The passwords do not match.", "danger")
        else:
            try:
                user = registration.reset_password(token, password)
            except accounts.AccountError as error:
                flash(str(error), "danger")
            else:
                if not user:
                    return render_template("reset_password.html", valid=False, token=""), 400
                if current_user():
                    sign_out()
                log_event("password_reset_link", user=user)
                notify("Your password has been changed and every device signed out. Log in with the new password.",
                       "success")
                return redirect(url_for("auth.login"))
    return render_template("reset_password.html", valid=True, token=token, min_length=accounts.PASSWORD_MIN_LENGTH)


# ---------------------------------------------------------------- email change

@bp.route("/confirm-email-change", methods=["GET", "POST"])
def confirm_email_change():
    token = (request.form.get("token") if request.method == "POST" else request.args.get("token")) or ""
    if request.method == "GET":
        return _link_page("email", token, registration.email_change_link_valid(token))
    result = registration.confirm_email_change(token)
    if not result:
        return _link_page("email", token, False)
    user, old_email = result
    log_event("email_changed", user=user)
    notify(f"Your account now uses {user['email']}.", "success")
    return redirect(url_for("auth.account") if current_user() else url_for("auth.login"))



# ---------------------------------------------------------------- two-step verification

def no_store(body):
    """A page holding a secret (setup key, recovery codes): never cached by browsers or proxies."""
    response = make_response(body)
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/login/mfa", methods=["GET", "POST"])
def login_mfa():
    """The second step of signing in: an authenticator code or a recovery code."""
    user = pending_mfa_user()
    if user is None:
        notify("Please log in again.", "info")
        return redirect(url_for("auth.login"))
    destination = safe_next(request.args.get("next")) or None
    if request.method == "POST":
        keys = throttle.keys_for(request.remote_addr or "unknown", user["email"])
        if throttle.is_locked(keys):
            session.clear()
            notify("Too many failed attempts. Wait 15 minutes and try again.", "danger")
            return redirect(url_for("auth.login"))
        method = mfa.check_second_factor(user, request.form.get("code", "")[:40])
        if method:
            throttle.clear(keys)
            sign_in(accounts.get_user(user["id"]))
            log_event("login", mfa=method)
            if method == "recovery":
                left = mfa.recovery_codes_left(user["id"])
                flash(f"You used a recovery code; {left} left. Make new ones on the Security page if you are running out.",
                      "warning")
            return redirect(destination or home_for_current_user())
        if throttle.record_failure(keys):
            log_event("login_locked", user=user, minutes=throttle.LOGIN_WINDOW_SECONDS // 60)
        log_event("login_mfa_failed", user=user)
        notify("That code was not right. Try the current code from your app, or a recovery code.", "danger")
    return render_template("login_mfa.html")


@bp.route("/account/mfa/setup", methods=["GET", "POST"])
@account_required
@recent_auth_required
def mfa_setup():
    """Set up (or replace) the authenticator app. Required for owners and admins."""
    replacing = mfa.enabled(g.user)
    if not mfa.available():
        return render_template("mfa_setup.html", unavailable=True, replacing=replacing), 503
    secret = session.get("mfa_setup_secret")
    if request.method == "POST" and secret:
        try:
            codes = mfa.enable(g.user["id"], secret, request.form.get("code", ""))
        except mfa.MfaError as error:
            flash(str(error), "danger")
        else:
            session.pop("mfa_setup_secret", None)
            mark_recently_authenticated()
            log_event("mfa_replaced" if replacing else "mfa_enabled")
            return no_store(render_template("recovery_codes.html", codes=codes, first_time=True))
    if not secret or request.method == "GET":
        secret = mfa.new_secret()
        session["mfa_setup_secret"] = secret
    uri = mfa.provisioning_uri(g.user["email"], secret)
    return no_store(render_template("mfa_setup.html", unavailable=False, replacing=replacing, qr=mfa.qr_svg(uri),
                                    secret=mfa.format_secret(secret),
                                    required=mfa.required_for(g.user, g.membership)))


@bp.route("/account/mfa/recovery-codes", methods=["POST"])
@account_required
@recent_auth_required
def new_recovery_codes():
    if not mfa.enabled(g.user):
        return redirect(url_for("auth.security"))
    codes = mfa.new_recovery_codes(g.user["id"])
    log_event("recovery_codes_generated")
    return no_store(render_template("recovery_codes.html", codes=codes, first_time=False))


@bp.route("/account/mfa/disable", methods=["POST"])
@account_required
@recent_auth_required
def mfa_disable():
    if mfa.required_for(g.user, g.membership):
        flash("Two-step verification is required for your role and cannot be turned off.", "warning")
    elif mfa.enabled(g.user):
        mfa.disable(g.user["id"])
        log_event("mfa_disabled")
        flash("Two-step verification is off.")
    return redirect(url_for("auth.security"))
