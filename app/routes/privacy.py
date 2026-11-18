"""An organization's privacy settings summary and audit log."""
from flask import Blueprint, render_template, request

from app import config
from app.security.auth import current_org_id, org_admin_required
from app.services import privacy

bp = Blueprint("privacy", __name__)


@bp.route("/privacy")
@org_admin_required
def privacy_page():
    action = request.args.get("action") or None
    if action not in privacy.AUDIT_ACTIONS:
        action = None
    org_id = current_org_id()
    return render_template("privacy.html", entries=privacy.audit_entries(org_id, action),
                           actions=privacy.AUDIT_ACTIONS, selected_action=action,
                           summary=privacy.summary(org_id, config.LIVENESS_MODE))
