"""The platform owner's pages."""
from flask import Blueprint, render_template

from app.security.auth import platform_owner_required
from app.services.organizations import organizations_overview

bp = Blueprint("platform", __name__)


@bp.route("/platform")
@platform_owner_required
def platform_home():
    return render_template("platform.html", orgs=organizations_overview())
