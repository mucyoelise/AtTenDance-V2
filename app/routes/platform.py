"""The platform owner's pages: organizations and requests awaiting review."""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.security.auth import log_event, platform_owner_required, recent_auth_required
from app.services import accounts, owner, privacy
from app.services import organizations as orgs

bp = Blueprint("platform", __name__)

# Decision in the URL -> audit event.
DECISIONS = {"approve": "organization_approved", "reject": "organization_rejected",
             "suspend": "organization_suspended", "reactivate": "organization_reactivated"}


@bp.route("/platform")
@platform_owner_required
def platform_home():
    return render_template("platform.html", orgs=orgs.organizations_overview(), requests=orgs.pending_requests())


@bp.route("/platform/audit")
@platform_owner_required
def platform_audit():
    """Platform-wide events: sign-ins that matched no organization, the owner's own
    actions, face-data encryption and retention clean-ups."""
    action = request.args.get("action") or None
    if action not in privacy.AUDIT_ACTIONS:
        action = None
    return render_template("platform_audit.html", entries=privacy.platform_audit_entries(action),
                           actions=privacy.AUDIT_ACTIONS, selected_action=action)


@bp.route("/platform/organizations/<int:org_id>/<decision>", methods=["POST"])
@platform_owner_required
@recent_auth_required
def decide(org_id, decision):
    org = orgs.get_org(org_id)
    if decision not in DECISIONS or not org:
        flash("That organization or action does not exist.", "danger")
        return redirect(url_for("platform.platform_home"))
    owner_id, note = g.user["id"], request.form.get("note", "")
    try:
        if decision == "approve":
            requester = orgs.approve(org_id, owner_id)
            message = f"{org['name']} is active. {requester['email']} is its administrator."
        elif decision == "reject":
            orgs.reject(org_id, owner_id, note)
            message = f"The request for {org['name']} was declined."
        elif decision == "suspend":
            orgs.suspend(org_id, owner_id, note)
            message = f"{org['name']} is suspended. Its people can sign in but open nothing."
        else:
            orgs.reactivate(org_id, owner_id)
            message = f"{org['name']} is active again."
    except orgs.OrganizationError as error:
        flash(str(error), "danger")
        return redirect(url_for("platform.platform_home"))
    log_event(DECISIONS[decision], org_id=org_id, name=org["name"])
    flash(message)
    return redirect(url_for("platform.platform_home"))


# ---------------------------------------------------------------- accounts

ACCOUNT_ACTIONS = {"disable": "account_disabled", "enable": "account_enabled", "reset-mfa": "mfa_reset_by_owner"}


@bp.route("/platform/accounts")
@platform_owner_required
def platform_accounts():
    query = request.args.get("q", "")[:254]
    found = owner.find_accounts(query)
    return render_template("platform_accounts.html", accounts=found, query=query,
                           limit=owner.ACCOUNT_LIST_LIMIT)


@bp.route("/platform/accounts/<int:user_id>/<action>", methods=["POST"])
@platform_owner_required
@recent_auth_required
def account_action(user_id, action):
    back = redirect(url_for("platform.platform_accounts", q=request.form.get("q", "")[:254] or None))
    if action not in ACCOUNT_ACTIONS:
        flash("That action does not exist.", "danger")
        return back
    try:
        if action == "disable":
            user, admins_left = owner.disable_account(g.user, user_id)
            message = f"{user['email']} is disabled and signed out everywhere."
            if admins_left == 0:
                message += " Their organization has no administrator now: invite one from the Organizations page."
        elif action == "enable":
            user = owner.enable_account(g.user, user_id)
            message = f"{user['email']} can sign in again."
        else:
            user = owner.reset_mfa(g.user, user_id)
            message = (f"Two-step verification and passkeys of {user['email']} were removed and they were signed out. "
                       "They set it up again at their next sign-in.")
    except owner.OwnerError as error:
        flash(str(error), "danger")
        return back
    membership = accounts.membership_of(user["id"])
    log_event(ACCOUNT_ACTIONS[action], org_id=membership["org_id"] if membership else None, target=user["email"])
    flash(message)
    return back


@bp.route("/platform/organizations/<int:org_id>/invite", methods=["POST"])
@platform_owner_required
@recent_auth_required
def invite_admin(org_id):
    email = request.form.get("email", "")[:accounts.EMAIL_MAX_LENGTH]
    try:
        org = owner.invite_admin(org_id, email)
    except (accounts.AccountError, owner.OwnerError) as error:
        flash(str(error), "danger")
    else:
        log_event("admin_invited", org_id=org_id, target=accounts.normalize_email(email))
        flash(f"An invitation to administer {org['name']} was emailed to {accounts.normalize_email(email)}. "
              "It works for 3 days.")
    return redirect(url_for("platform.platform_home"))
