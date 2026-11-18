"""Cross-site request forgery protection: a token on every form and camera upload.

Signed-in users' tokens live in their server-side session. Visitors who are not
signed in get no server-side session at all (so loading the login page cannot
fill the session store): their token is signed with the app's secret and tied
to a random value in a cookie of their own (a "signed double-submit" token).
A page on another site can neither read that cookie nor forge the signature.
"""
import hmac
import secrets

from flask import current_app, g, jsonify, request, session
from itsdangerous import BadSignature, URLSafeTimedSerializer

from app.errors import apology

VISITOR_COOKIE = "attendance_v2_csrf"
VISITOR_TOKEN_MAX_AGE = 12 * 60 * 60   # a login or join form stays usable this long


def _serializer():
    return URLSafeTimedSerializer(current_app.secret_key, salt="visitor-csrf")


def _visitor_nonce():
    """This visitor's random cookie value, created (and later set) if missing."""
    nonce = getattr(g, "visitor_csrf_nonce", None)
    if nonce is None:
        cookie = request.cookies.get(VISITOR_COOKIE, "")
        nonce = cookie if 20 <= len(cookie) <= 64 and cookie.replace("-", "").replace("_", "").isalnum() else None
        if nonce is None:
            nonce = secrets.token_urlsafe(24)
            g.set_visitor_cookie = True
        g.visitor_csrf_nonce = nonce
    return nonce


def csrf_token():
    if "user_id" in session or "_csrf_token" in session:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token
    return _serializer().dumps(_visitor_nonce())


def _visitor_token_valid(supplied):
    cookie = request.cookies.get(VISITOR_COOKIE)
    if not cookie or not supplied:
        return False
    try:
        nonce = _serializer().loads(supplied, max_age=VISITOR_TOKEN_MAX_AGE)
    except BadSignature:
        return False
    return isinstance(nonce, str) and hmac.compare_digest(nonce, cookie)


def csrf_protect():
    """Before every request: refuse a state-changing request without a valid token."""
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("_csrf_token")
        # Forms send a field; the camera script sends a header with raw image bodies.
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        valid = (expected and hmac.compare_digest(supplied, expected)) or _visitor_token_valid(supplied)
        if not valid:
            if request.path.startswith("/api/"):
                return jsonify(error="expired", message="Reload the page and try again."), 400
            return apology("This form has expired. Go back, reload the page, and try again.", 400)


def set_visitor_cookie(response):
    """After a request: give a new visitor the cookie their form token is tied to."""
    if getattr(g, "set_visitor_cookie", False):
        cfg = current_app.config
        response.set_cookie(VISITOR_COOKIE, g.visitor_csrf_nonce, httponly=True,
                            samesite=cfg["SESSION_COOKIE_SAMESITE"], secure=cfg["SESSION_COOKIE_SECURE"])
    return response
