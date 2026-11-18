"""The landing page and the health check."""
from flask import Blueprint, current_app, jsonify, render_template

from app.models.db import get_db
from app.models.migrations import SCHEMA_VERSION

bp = Blueprint("public", __name__)


@bp.route("/")
def index():
    return render_template("landing.html")


@bp.route("/healthz")
def healthz():
    """Liveness probe for Docker or a load balancer: checks the database answers."""
    try:
        get_db().execute("SELECT 1")
    except Exception:
        current_app.logger.exception("Health check failed")
        return jsonify(status="error"), 503
    return jsonify(status="ok", schema=SCHEMA_VERSION, version=current_app.config["APP_VERSION"])
