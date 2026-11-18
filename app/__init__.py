"""AtTenDance V2: a Flask attendance app with face recognition for several organizations.

create_app() builds the application. Flask finds it automatically, so
`python -m flask --app app <command>` works, and Gunicorn serves wsgi:app.

Layout: routes (blueprints) -> services (business rules) -> models (SQL).
security handles who is signed in and request protections; recognition is
the face-recognition code, independent of Flask and the database.
"""
import os
import threading
from datetime import date

from flask import Flask, current_app, jsonify, request
from flask_session import Session
from werkzeug.middleware.proxy_fix import ProxyFix

from app import config
from app.cli import COMMANDS
from app.routes import BLUEPRINTS
from app.errors import apology
from app.messages import page_messages
from app.routes.helpers import TEMPLATE_FILTERS
from app.security import auth, sessions
from app.security.csrf import csrf_protect, csrf_token, set_visitor_cookie
from app.security.headers import csp_nonce, security_headers
from app.services import privacy, tokens

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_VERSION = open(os.path.join(PROJECT_DIR, "VERSION")).read().strip()

_last_purge = None
_purge_lock = threading.Lock()


def purge_daily():
    """Before a request: apply the retention policy once per day per process."""
    global _last_purge
    today = date.today()
    if _last_purge == today:
        return
    with _purge_lock:
        if _last_purge == today:
            return
        _last_purge = today
    try:
        privacy.purge_expired(today)
    except Exception:
        current_app.logger.exception("Retention purge failed")
    try:
        tokens.delete_stale()
        sessions.delete_stale()
    except Exception:
        current_app.logger.exception("Clean-up of old sign-in tokens and sessions failed")


def too_large(error):
    if request.path.startswith("/api/"):
        return jsonify(error="too_large", message="The camera image is too large."), 413
    return apology("That upload is too large.", 413)


def create_app():
    app = Flask(__name__)
    app.config.update(config.flask_settings(), APP_VERSION=APP_VERSION)
    Session(app)
    if config.TRUSTED_PROXIES:
        n = config.TRUSTED_PROXIES
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)

    # Order matters: the purge, then CSRF, then loading who is signed in.
    app.before_request(purge_daily)
    app.before_request(csrf_protect)
    app.before_request(auth.load_identity)
    app.before_request(auth.require_verified_email)
    app.before_request(auth.require_mfa_enrollment)
    app.after_request(security_headers)
    app.after_request(set_visitor_cookie)
    app.register_error_handler(413, too_large)

    for blueprint in BLUEPRINTS:
        app.register_blueprint(blueprint)
    for command in COMMANDS:
        app.cli.add_command(command)

    app.jinja_env.filters.update(TEMPLATE_FILTERS)
    app.jinja_env.globals.update(
        csrf_token=csrf_token, camera_source=lambda: config.CAMERA_SOURCE,
        is_org_admin=auth.is_org_admin, is_platform_owner=auth.is_platform_owner,
        active_membership=auth.active_membership,
        signed_in=auth.signed_in, current_user=auth.current_user, page_messages=page_messages,
        csp_nonce=csp_nonce)
    return app
