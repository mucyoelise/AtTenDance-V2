"""The platform owner's pages: organizations and requests awaiting review."""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.security.auth import log_event, platform_owner_required, recent_auth_required
from app.services import organizations as orgs
from app.services import privacy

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
