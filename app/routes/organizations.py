"""Asking for a new organization, and an organization admin's settings page."""
from flask import Blueprint, flash, redirect, render_template, request, url_for

from app import timezones
from app.messages import notify
from app.security import throttle
from app.security.auth import current_org_id, current_user, log_event, org_admin_required, recent_auth_required
from app.services import accounts, members, registration
from app.services import organizations as orgs


bp = Blueprint("organizations", __name__)


def _request_form(form=None, code=200):
    return render_template("organization_request.html", form=form or {}, user=current_user(),
                           zones=timezones.choices(), default_zone=timezones.default_timezone(),
                           min_length=accounts.PASSWORD_MIN_LENGTH), code


@bp.route("/organizations/new", methods=["GET", "POST"])
def request_organization():
    """Anyone can ask for an organization; the platform owner approves it.

    Visitors create their account in the same step. A signed-in account can
    ask if it has no organization and no request waiting.
    """
    user = current_user()
    if (user and not orgs.can_request(user)):
        notify("This account already belongs to an organization or has a request waiting.", "warning")
        return redirect(url_for("auth.account") if user else url_for("public.index"))
    if request.method == "GET":
        return _request_form()

    form = {key: request.form.get(key, "").strip() for key in ("org_name", "timezone", "name", "email")}
    client = request.remote_addr or "unknown"
    try:
        if user:
            org_id = orgs.request_organization(user["id"], form["org_name"], form["timezone"])
        else:
            if not throttle.signup_allowed(client):
                notify("Too many new accounts from this address. Try again in an hour.", "danger")
                return _request_form(form, 429)
            password = request.form.get("password", "")
            if password != request.form.get("confirm_password", ""):
                raise accounts.AccountError("The passwords do not match.")
            # The account and its request are created together, or neither is. The
            # answer is the same whether or not the address already has an account.
            created = registration.register_organization(form["name"], form["email"], password,
                                                         form["org_name"], form["timezone"])
            throttle.record_signup(client)
            if created:
                log_event("organization_requested", org_id=created["org_id"],
                          name=orgs.get_org(created["org_id"])["name"], user=accounts.get_user(created["user_id"]))
            return render_template("check_email.html", email=accounts.normalize_email(form["email"]))
    except (accounts.AccountError, orgs.OrganizationError) as error:
        notify(str(error), "danger")
        return _request_form(form)
    log_event("organization_requested", org_id=org_id, name=orgs.get_org(org_id)["name"])
    notify("Your request has been sent. The platform owner will review it; you can follow it on this page.")
    return redirect(url_for("auth.account"))


@bp.route("/organization", methods=["GET", "POST"])
@org_admin_required
@recent_auth_required
def settings():
    """The admin's view of their organization: its ID and the members' invite code."""
    org_id = current_org_id()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "rotate":
            orgs.new_invite_code(org_id)
            log_event("invite_code_rotated")  # never log the code itself
            flash("New invite code created. The previous code no longer works.")
        elif action == "disable":
            orgs.disable_invite_code(org_id)
            log_event("invite_code_disabled")
            flash("Invite code turned off. Nobody can join until you create a new one.")
        elif action == "timezone":
            zone = request.form.get("timezone", "")
            try:
                previous = orgs.set_timezone(org_id, zone)
            except ValueError as error:
                flash(str(error), "danger")
            else:
                if previous != zone:
                    log_event("org_timezone_changed", **{"from": previous, "to": zone})
                flash(f"Time zone set to {zone}. Check-in dates and times now use it.")
        elif action in {"approval_on", "approval_off"}:
            required = action == "approval_on"
            members.set_join_approval(org_id, required)
            log_event("join_approval_changed", required=required)
            flash("New members now wait for an administrator's approval." if required
                  else "New members can use the organization as soon as they join.")
        return redirect(url_for("organizations.settings"))
    org = orgs.get_org(org_id)
    return render_template("organization.html", org=org, invite_code=orgs.format_invite_code(org["invite_code"]),
                           zones=timezones.choices())
