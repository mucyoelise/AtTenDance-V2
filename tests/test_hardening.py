"""Phase 5h: security hardening regressions."""
import logging
import os
import re
from datetime import timedelta

import pytest

from app import config as app_config
from app.security import csrf as csrf_mod
from app.security import throttle
from app.services import privacy
from conftest import enable_mfa, ACCOUNT_PASSWORD, add_member_person, csrf_from, fake_encoding, flask_app, make_user, sign_in

SESSION_COOKIE = "attendance_v2_session"


def stored_sessions():
    cache = flask_app.config["SESSION_CACHELIB"]
    return len([f for f in os.listdir(cache._path) if not f.startswith("__")])


# ---------------------------------------------------------------- visitors get no server-side session

def test_visitors_never_create_a_server_side_session(db):
    make_user("ana@example.org", role="admin")
    before = stored_sessions()
    visitor = flask_app.test_client()
    for path in ("/", "/login", "/join", "/organizations/new", "/healthz", "/attendance"):
        visitor.get(path)
    sign_in(visitor, "ana@example.org", "wrong password!")                 # a failed sign-in
    visitor.post("/join", data={"code": "AAAA-BBBB-CCCC", "csrf_token": csrf_from(visitor)})  # a failed join
    assert visitor.get_cookie(SESSION_COOKIE) is None
    assert stored_sessions() == before


def test_a_flood_of_visitors_cannot_sign_anyone_out(db):
    """Before 5h, 500 visits to /login filled the session store and signed admins out."""
    make_user("ana@example.org", role="admin")
    admin = flask_app.test_client()
    sign_in(admin, "ana@example.org")
    for _ in range(700):
        flask_app.test_client().get("/login")
    for n in range(50):
        sign_in(flask_app.test_client(), f"nobody{n}@example.org", "wrong password!")
    assert admin.get("/known").status_code == 200


def test_messages_for_visitors_are_shown_without_a_session(client, db):
    make_user("ana@example.org", role="admin")
    response = sign_in(client, "ana@example.org", "wrong password!")
    assert "That email or password was not correct." in response.get_data(as_text=True)
    assert "not correct" not in client.get("/login").get_data(as_text=True), "shown once, not stored"
    html = client.post("/join", data={"code": "AAAA-BBBB-CCCC", "name": "Mo", "email": "mo@example.org",
                                      "password": ACCOUNT_PASSWORD, "confirm_password": ACCOUNT_PASSWORD,
                                      "csrf_token": csrf_from(client)}).get_data(as_text=True)
    assert "invite code is not valid" in html
    assert client.get_cookie(SESSION_COOKIE) is None


def test_signed_in_sessions_expire_and_the_store_is_large():
    assert flask_app.config["PERMANENT_SESSION_LIFETIME"] == timedelta(hours=12)
    assert flask_app.config["SESSION_CACHELIB"]._threshold == app_config.SESSION_STORE_LIMIT == 10_000


# ---------------------------------------------------------------- visitor CSRF tokens

def test_visitor_token_works_with_its_own_cookie_only(db):
    make_user("ana@example.org", role="admin")
    first, second = flask_app.test_client(), flask_app.test_client()
    token = csrf_from(first, "/login")
    csrf_from(second, "/login")  # the second browser gets a cookie of its own
    data = {"email": "ana@example.org", "password": ACCOUNT_PASSWORD, "csrf_token": token}
    assert second.post("/login", data=data).status_code == 400, "a token from another browser is refused"
    no_cookie = flask_app.test_client()
    assert no_cookie.post("/login", data=data).status_code == 400, "a token without its cookie is refused"
    assert first.post("/login", data={**data, "csrf_token": token[:-2] + "xx"}).status_code == 400
    assert first.post("/login", data=data).status_code == 302


def test_visitor_tokens_expire(db, monkeypatch):
    make_user("ana@example.org", role="admin")
    client = flask_app.test_client()
    token = csrf_from(client, "/login")
    monkeypatch.setattr(csrf_mod, "VISITOR_TOKEN_MAX_AGE", -1)
    response = client.post("/login", data={"email": "ana@example.org", "password": ACCOUNT_PASSWORD, "csrf_token": token})
    assert response.status_code == 400


def test_visitor_cookie_is_http_only_and_same_site(client):
    response = client.get("/join")
    header = next(h for h in response.headers.getlist("Set-Cookie") if h.startswith(csrf_mod.VISITOR_COOKIE))
    assert "HttpOnly" in header and "SameSite=Lax" in header


def test_signed_in_users_keep_their_session_token(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    token = csrf_from(client, "/account")
    with client.session_transaction() as sess:
        assert sess["_csrf_token"] == token


# ---------------------------------------------------------------- the server webcam

def test_server_webcam_cannot_be_opened_in_browser_camera_mode(client, db, monkeypatch):
    opened = []
    monkeypatch.setattr("app.routes.kiosk.VideoCamera", lambda *a, **k: opened.append(a) or pytest.fail("opened"))
    add_member_person(client, db, "Ana", "Uwase", None, fake_encoding(1))
    db.execute("UPDATE memberships SET role = 'admin'")
    enable_mfa(db.execute("SELECT user_id FROM memberships")[0]["user_id"])  # required for admins
    assert app_config.CAMERA_SOURCE == "browser"
    for mode in ("attendance", "register", "self"):
        assert client.get(f"/video_feed/{mode}").status_code == 404, mode
    assert opened == []


# ---------------------------------------------------------------- Content-Security-Policy

def script_src(response):
    policy = response.headers["Content-Security-Policy"]
    return next(part for part in policy.split(";") if part.strip().startswith("script-src")).split()


def test_inline_scripts_need_this_responses_nonce(client, db, monkeypatch):
    add_member_person(client, db, "Ana", "Uwase", None, fake_encoding(1))
    db.execute("UPDATE memberships SET role = 'admin'")
    enable_mfa(db.execute("SELECT user_id FROM memberships")[0]["user_id"])  # required for admins
    pages = ["/attendance", "/register", "/remove", "/known", "/"]
    nonces = set()
    for path in pages:
        response = client.get(path)
        src = script_src(response)
        assert "'unsafe-inline'" not in src, path
        nonce = next(v for v in src if v.startswith("'nonce-"))[7:-1]
        nonces.add(nonce)
        html = response.get_data(as_text=True)
        for tag in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html):
            assert f'nonce="{nonce}"' in tag, f"{path}: inline script without this response's nonce: {tag}"
    assert len(nonces) == len(pages), "each response has its own nonce"
    monkeypatch.setattr(app_config, "CAMERA_SOURCE", "server")
    html = client.get("/attendance").get_data(as_text=True)
    assert "onerror=" not in html and 'id="server-camera"' in html


def test_templates_have_no_inline_event_handlers():
    folder = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "templates")
    for name in os.listdir(folder):
        text = open(os.path.join(folder, name), encoding="utf-8").read()
        assert not re.search(r"\son[a-z]+\s*=\s*[\"']", text), f"{name} has an inline event handler"


# ---------------------------------------------------------------- passwords

def test_guessing_the_current_password_on_the_account_page_is_throttled(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")

    def change(current):
        return client.post("/account", data={"csrf_token": csrf_from(client, "/account"), "current_password": current,
                                             "new_password": "a brand new password",
                                             "confirm_password": "a brand new password"})
    for n in range(throttle.LOGIN_MAX_FAILURES):
        assert "current password was not correct" in change(f"guess {n}").get_data(as_text=True)
    assert "Too many failed attempts" in change(ACCOUNT_PASSWORD).get_data(as_text=True)
    assert privacy.audit_entries(1, "login_locked")
    fresh = flask_app.test_client()
    assert sign_in(fresh, "ana@example.org").status_code == 429, "the account is locked for sign-in too"


# ---------------------------------------------------------------- configuration

def test_missing_secret_key_is_reported(monkeypatch, caplog):
    monkeypatch.delenv("FLASK_SECRET_KEY", raising=False)
    with caplog.at_level(logging.WARNING, logger="app"):
        key = app_config.secret_key()
    assert len(key) == 64 and "FLASK_SECRET_KEY is not set" in caplog.text
    monkeypatch.setenv("FLASK_SECRET_KEY", "from the environment")
    assert app_config.secret_key() == "from the environment"
