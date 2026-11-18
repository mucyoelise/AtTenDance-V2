"""Passkeys: adding and removing them (Security page), and signing in with one.

The browser side is app/static/passkeys.js. JSON requests carry the CSRF token
in the X-CSRF-Token header, like the camera uploads.
"""
import time

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, session, url_for

from app.routes.auth import home_for_current_user, safe_next
from app.security import throttle
from app.security.auth import (account_required, log_event, recent_auth_required, recently_authenticated, sign_in)
from app.services import accounts, passkeys

bp = Blueprint("passkeys", __name__)

REGISTRATION_KEY = "passkey_registration"
OPTIONS_PER_WINDOW = 30          # sign-in challenges per address
OPTIONS_WINDOW_SECONDS = 10 * 60


def _json_error(message, status=400, error="passkey"):
    return jsonify(error=error, message=message), status


# ---------------------------------------------------------------- adding and removing

@bp.route("/account/passkeys/new")
@account_required
def new_passkey():
    if not recently_authenticated():
        return redirect(url_for("auth.confirm", next=url_for("passkeys.new_passkey")))
    return render_template("passkey_new.html", available=passkeys.available(),
                           max_length=passkeys.NAME_MAX_LENGTH)


@bp.route("/api/passkeys/register/options", methods=["POST"])
@account_required
def registration_options():
    if not recently_authenticated():
        return _json_error("Confirm your password again first.", 403, "recent_auth_required")
    try:
        options, challenge = passkeys.registration_options(accounts.get_user(g.user["id"]))
    except passkeys.PasskeyError as error:
        return _json_error(str(error))
    session[REGISTRATION_KEY] = {"challenge": challenge, "at": time.time()}
    return options, 200, {"Content-Type": "application/json", "Cache-Control": "no-store"}


@bp.route("/api/passkeys/register", methods=["POST"])
@account_required
def register():
    if not recently_authenticated():
        return _json_error("Confirm your password again first.", 403, "recent_auth_required")
    pending = session.pop(REGISTRATION_KEY, None)   # one attempt per challenge
    if not pending or time.time() - pending.get("at", 0) > passkeys.CHALLENGE_SECONDS:
        return _json_error("Adding the passkey took too long. Try again.")
    body = request.get_json(silent=True) or {}
    credential = body.get("credential")
    try:
        name = passkeys.check_name(body.get("name"))
        passkeys.register(g.user, credential if isinstance(credential, str) else None, pending["challenge"], name)
    except passkeys.PasskeyError as error:
        log_event("passkey_add_failed")
        return _json_error(str(error))
    log_event("passkey_added", name=name)
    flash(f"Passkey “{name}” added. You can now sign in with it.", "success")
    return jsonify(redirect=url_for("auth.security"))


@bp.route("/account/passkeys/<int:passkey_id>/delete", methods=["POST"])
@account_required
@recent_auth_required
def delete(passkey_id):
    try:
        name = passkeys.remove(g.user["id"], passkey_id)
    except passkeys.PasskeyError as error:
        flash(str(error), "danger")
    else:
        log_event("passkey_removed", name=name)
        flash(f"Passkey “{name}” removed. Also delete it from the device or password manager.")
    return redirect(url_for("auth.security"))


# ---------------------------------------------------------------- signing in

@bp.route("/api/passkeys/login/options", methods=["POST"])
def login_options():
    client = request.remote_addr or "unknown"
    if not passkeys.available():
        return _json_error("Passkeys are not available on this address.", 404)
    if not throttle.allow("passkey-options", client, OPTIONS_PER_WINDOW, OPTIONS_WINDOW_SECONDS):
        return _json_error("Too many attempts. Wait a few minutes and try again.", 429)
    return passkeys.authentication_options(), 200, {"Content-Type": "application/json", "Cache-Control": "no-store"}


@bp.route("/api/passkeys/login", methods=["POST"])
def login():
    client = request.remote_addr or "unknown"
    keys = [f"passkey:{client}"]
    if throttle.is_locked(keys):
        return _json_error("Too many failed attempts. Wait 15 minutes and try again.", 429)
    body = request.get_json(silent=True) or {}
    credential = body.get("credential")
    try:
        user, passkey = passkeys.authenticate(credential if isinstance(credential, str) else None)
    except passkeys.PasskeyError as error:
        if throttle.record_failure(keys):
            log_event("login_locked", minutes=throttle.LOGIN_WINDOW_SECONDS // 60)
        log_event("passkey_login_failed")
        return _json_error(str(error))
    if user["disabled_at"]:
        log_event("login_refused_disabled", user=user, user_email=user["email"])
        return _json_error("This account is disabled. Contact your organization's administrator.", 403)
    throttle.clear(keys)
    sign_in(user)
    log_event("login", method="passkey", passkey=passkey["name"])
    return jsonify(redirect=safe_next(body.get("next")) or home_for_current_user())
