"""Signing in and out, and the user's own account page."""
import hmac
import os

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from app.security import throttle
from app.security.auth import (account_required, active_membership, is_org_admin, is_platform_owner,
                               legacy_login_enabled, log_event, sign_in, sign_in_legacy)
from app.services import accounts, members, people
from app.services import organizations as orgs

bp = Blueprint("auth", __name__)


def home_for_current_user():
    if is_platform_owner():
        return url_for("platform.platform_home")
    if is_org_admin():
        return url_for("reports.admin_home")
    return url_for("auth.account")


def login_page(code=200, email=""):
    setup = not os.environ.get("ADMIN_PASSWORD") and not accounts.any_account_exists()
    return render_template("login.html", setup_required=setup, legacy=legacy_login_enabled(), email=email), \
        503 if setup else code


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return login_page()
    client = request.remote_addr or "unknown"
    email = accounts.normalize_email(request.form.get("email"))[:accounts.EMAIL_MAX_LENGTH]
    password = request.form.get("password", "")
    keys = throttle.keys_for(client, email)
    if throttle.is_locked(keys):
        flash("Too many failed attempts. Wait 15 minutes and try again.", "danger")
        return login_page(429, email)

    user = accounts.authenticate(email, password) if email else None
    legacy = not email and legacy_login_enabled() and \
        hmac.compare_digest(password.encode(), os.environ["ADMIN_PASSWORD"].encode())
    if user or legacy:
        throttle.clear(keys)
        if user:
            sign_in(user)
        else:
            sign_in_legacy()
        log_event("login")
        destination = request.args.get("next", "")
        if not destination.startswith("/") or destination.startswith("//"):
            destination = home_for_current_user()
        return redirect(destination)

    locked = throttle.record_failure(keys)
    # A failure for an organization's account shows on that organization's
    # Privacy page; one that matches no organization is a platform event.
    target = accounts.find_user(email) if email else None
    membership = accounts.membership_of(target["id"]) if target else None
    org_id = membership["org_id"] if membership else None
    log_event("login_failed", org_id=org_id, **({"email": email} if email else {}))
    if locked:
        log_event("login_locked", org_id=org_id, minutes=throttle.LOGIN_WINDOW_SECONDS // 60)
    flash("That email or password was not correct." if email or not legacy_login_enabled()
          else "That password was not correct.", "danger")
    return login_page(200, email)


@bp.route("/logout", methods=["POST"])
def logout():
    log_event("logout")
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/account", methods=["GET", "POST"])
@account_required
def account():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        if not accounts.authenticate(g.user["email"], current):
            flash("Your current password was not correct.", "danger")
        elif new != request.form.get("confirm_password", ""):
            flash("The new passwords do not match.", "danger")
        else:
            try:
                session["epoch"] = accounts.set_password(g.user["id"], new)
            except accounts.AccountError as error:
                flash(str(error), "danger")
            else:
                log_event("password_changed")
                flash("Password changed. Your other sessions have been signed out.")
                return redirect(url_for("auth.account"))
    org_request = None if g.membership or g.user["is_platform_owner"] else orgs.latest_request_by(g.user["id"])
    active = active_membership()
    person = people.of_user(active["org_id"], g.user["id"]) if active else None
    return render_template("account.html", user=g.user, membership=g.membership, org_request=org_request,
                           can_request=orgs.can_request(g.user), can_join=members.can_join(g.user),
                           active=active is not None, person=person, min_length=accounts.PASSWORD_MIN_LENGTH)
