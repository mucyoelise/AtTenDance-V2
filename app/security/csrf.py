"""Cross-site request forgery protection: a per-session token on every form and camera upload."""
import hmac
import secrets

from flask import jsonify, request, session

from app.errors import apology


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def csrf_protect():
    """Before every request: refuse a state-changing request without the session's token."""
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("_csrf_token")
        # Forms send a field; the camera script sends a header with raw image bodies.
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(supplied, expected):
            if request.path.startswith("/api/"):
                return jsonify(error="expired", message="Reload the page and try again."), 400
            return apology("This form has expired. Go back, reload the page, and try again.", 400)
