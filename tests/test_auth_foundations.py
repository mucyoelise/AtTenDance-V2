"""Phase 6a: account-security foundations — schema v10, one-time tokens, email,
per-device sessions, disabled accounts and recent authentication."""
import os
import smtplib
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta

import pytest

from app import config as app_config
from app.models import migrations
from app.models.db import DEFAULT_ORG_ID
from app.security import sessions as sessions_mod
from app.services import accounts, mailer, privacy, tokens
from app.services import organizations as orgs
from conftest import mfa_code, ACCOUNT_PASSWORD, csrf_from, flask_app, make_user, sign_in

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def device(user_agent):
    client = flask_app.test_client()
    client.environ_base["HTTP_USER_AGENT"] = user_agent
    return client


# ---------------------------------------------------------------- schema v10

def test_v9_database_upgrade_keeps_accounts_and_marks_them_verified(tmp_path):
    path = str(tmp_path / "v9.db")
    conn = sqlite3.connect(path)
    conn.executescript(migrations._V9_SCHEMA)
    conn.executescript("""
        INSERT INTO organizations (id, name, slug, status, timezone, created_at) VALUES (1, 'D', 'default', 'active', 'UTC', 'x');
        INSERT INTO users (id, email, name, password_hash, created_at) VALUES (1, 'a@example.org', 'A', 'scrypt:hash', '2026-11-01T08:00:00');
        INSERT INTO memberships (user_id, org_id, role, created_at) VALUES (1, 1, 'admin', 'x');
        PRAGMA user_version = 9;
    """)
    conn.close()
    assert migrations.init_db(path)
    conn = sqlite3.connect(path)
    try:
        row = conn.execute("SELECT password_hash, email_verified_at, disabled_at, mfa_secret FROM users").fetchone()
        assert row == ("scrypt:hash", "2026-11-01T08:00:00", None, None), "hash kept; verified as of creation"
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"auth_tokens", "recovery_codes", "user_sessions"} <= tables
        assert conn.execute("SELECT role FROM memberships").fetchall() == [("admin",)]
    finally:
        conn.close()


def test_new_accounts_start_unverified(db):
    user_id = accounts.create_user("new@example.org", "New", ACCOUNT_PASSWORD)
    assert accounts.get_user(user_id)["email_verified_at"] is None


# ---------------------------------------------------------------- one-time tokens

def test_tokens_are_stored_only_as_hashes(db):
    user = make_user("a@example.org")
    token = tokens.issue(tokens.RESET_PASSWORD, user)
    assert len(token) >= 40
    stored = db.execute("SELECT token_hash FROM auth_tokens")[0]["token_hash"]
    assert token not in stored and stored == tokens.hash_token(token)


def test_tokens_work_once_and_only_for_their_purpose(db):
    user = make_user("a@example.org")
    token = tokens.issue(tokens.RESET_PASSWORD, user, data={"note": "x"})
    assert tokens.check(tokens.VERIFY_EMAIL, token) is None, "a reset link is not a verification link"
    assert tokens.check(tokens.RESET_PASSWORD, token)["user_id"] == user, "checking does not use it up"
    used = tokens.consume(tokens.RESET_PASSWORD, token)
    assert used["user_id"] == user and used["data"] == {"note": "x"}
    assert tokens.consume(tokens.RESET_PASSWORD, token) is None, "a used link cannot be reused"
    assert tokens.check(tokens.RESET_PASSWORD, "made-up-token") is None
    assert tokens.check(tokens.RESET_PASSWORD, "x" * 5000) is None


def test_tokens_expire(db, monkeypatch):
    user = make_user("a@example.org")
    token = tokens.issue(tokens.RESET_PASSWORD, user, minutes=30)
    later = (datetime.now() + timedelta(minutes=31)).isoformat(timespec="seconds")
    monkeypatch.setattr(tokens, "_now", lambda: later)
    assert tokens.consume(tokens.RESET_PASSWORD, token) is None


def test_a_new_token_replaces_the_previous_one(db):
    user = make_user("a@example.org")
    first = tokens.issue(tokens.RESET_PASSWORD, user)
    second = tokens.issue(tokens.RESET_PASSWORD, user)
    assert tokens.check(tokens.RESET_PASSWORD, first) is None
    assert tokens.check(tokens.RESET_PASSWORD, second)
    tokens.cancel(tokens.RESET_PASSWORD, user)
    assert tokens.check(tokens.RESET_PASSWORD, second) is None


def test_racing_requests_cannot_both_use_a_token(db):
    user = make_user("a@example.org")
    token = tokens.issue(tokens.RESET_PASSWORD, user)
    results = []
    start = threading.Barrier(8)

    def use():
        start.wait()
        results.append(tokens.consume(tokens.RESET_PASSWORD, token) is not None)

    threads = [threading.Thread(target=use) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert results.count(True) == 1


def test_old_tokens_are_cleaned_up(db):
    user = make_user("a@example.org")
    tokens.issue(tokens.RESET_PASSWORD, user, minutes=-60 * 24 * 10)
    keep = tokens.issue(tokens.VERIFY_EMAIL, user)
    assert tokens.delete_stale(days=7) == 1
    assert tokens.check(tokens.VERIFY_EMAIL, keep)


def test_owner_setup_tokens_need_no_account(db):
    token = tokens.issue(tokens.OWNER_SETUP)
    assert tokens.consume(tokens.OWNER_SETUP, token)["user_id"] is None


# ---------------------------------------------------------------- email

@pytest.fixture
def outbox(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(app_config, "MAIL_BACKEND", "file")
    return tmp_path / "outbox"


def test_file_backend_writes_private_eml_files(outbox):
    assert mailer.send("ana@example.org", "Reset your password", "Use this link: https://x/reset")
    files = list(outbox.iterdir())
    assert len(files) == 1 and files[0].suffix == ".eml"
    assert stat.S_IMODE(os.stat(outbox).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(files[0]).st_mode) == 0o600
    text = files[0].read_text()
    assert "To: ana@example.org" in text and "Subject: Reset your password" in text and "https://x/reset" in text


def test_headers_cannot_be_injected(outbox):
    assert mailer.send("ana@example.org\nBcc: everyone@example.org", "Hi", "body") is False
    assert mailer.send("ana@example.org", "Hi\r\nBcc: everyone@example.org", "body") is False
    assert not outbox.exists() or not list(outbox.iterdir())


def test_links_use_the_configured_address_not_the_request_host(monkeypatch):
    monkeypatch.setattr(app_config, "PUBLIC_BASE_URL", "https://attendance.example.org")
    with flask_app.test_request_context("/", headers={"Host": "evil.example"}):
        url = mailer.link("/reset", token="abc def")
    assert url == "https://attendance.example.org/reset?token=abc+def"


def test_smtp_backend_uses_starttls_and_login(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port, timeout))
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False
        def starttls(self, context):
            calls.append(("starttls", context.verify_mode))
        def login(self, user, password):
            calls.append(("login", user))
        def send_message(self, message):
            calls.append(("send", message["To"]))

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    for name, value in {"MAIL_BACKEND": "smtp", "MAIL_SERVER": "smtp.example.org", "MAIL_PORT": 587,
                        "MAIL_SECURITY": "starttls", "MAIL_USERNAME": "me", "MAIL_PASSWORD": "secret"}.items():
        monkeypatch.setattr(app_config, name, value)
    assert mailer.send("ana@example.org", "Hi", "body")
    import ssl
    assert calls == [("connect", "smtp.example.org", 587, app_config.MAIL_TIMEOUT), ("starttls", ssl.CERT_REQUIRED),
                     ("login", "me"), ("send", "ana@example.org")]


def test_smtp_failures_are_reported_without_the_password(monkeypatch, caplog):
    class Broken:
        def __init__(self, *a, **k):
            raise smtplib.SMTPAuthenticationError(535, b"bad credentials secret-password")

    monkeypatch.setattr(smtplib, "SMTP", Broken)
    monkeypatch.setattr(app_config, "MAIL_BACKEND", "smtp")
    monkeypatch.setattr(app_config, "MAIL_PASSWORD", "secret-password")
    assert mailer.send("ana@example.org", "Hi", "body") is False
    assert "secret-password" not in caplog.text and "SMTPAuthenticationError" in caplog.text


@pytest.mark.parametrize("env, message", [
    ({"MAIL_BACKEND": "pigeon"}, "MAIL_BACKEND must be"),
    ({"MAIL_BACKEND": "smtp", "PUBLIC_BASE_URL": "https://x.example"}, "needs MAIL_SERVER"),
    ({"MAIL_BACKEND": "smtp", "MAIL_SERVER": "smtp.example.org"}, "needs PUBLIC_BASE_URL"),
    ({"PUBLIC_BASE_URL": "attendance.example.org"}, "must start with https://"),
    ({"MAIL_SECURITY": "maybe"}, "MAIL_SECURITY must be"),
])
def test_invalid_email_settings_stop_startup(tmp_path, env, message):
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("MAIL_", "PUBLIC_BASE_URL"))}
    result = subprocess.run([sys.executable, "-c", "import app.config"], cwd=PROJECT, capture_output=True, text=True,
                            env={**clean, **env, "ATTENDANCE_DB": str(tmp_path / "a.db"), "DATA_DIR": str(tmp_path)})
    assert result.returncode != 0 and message in result.stderr


# ---------------------------------------------------------------- sessions

def test_each_sign_in_is_listed_and_can_be_signed_out(db):
    make_user("ana@example.org", "Ana", role="admin")
    laptop = device("Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/130.0")
    phone = device("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/129.0 Mobile Safari/537.36")
    sign_in(laptop, "ana@example.org")
    sign_in(phone, "ana@example.org")
    html = laptop.get("/account/security").get_data(as_text=True)
    assert "Firefox on Linux" in html and "Chrome on Android" in html and "This device" in html
    phone_session = [d for d in sessions_mod_active("ana@example.org") if "Android" in d["device"]][0]
    laptop.post(f"/account/sessions/{phone_session['id']}/revoke", data={"csrf_token": csrf_from(laptop, "/account")})
    assert phone.get("/known").status_code == 302, "the phone is signed out on its next request"
    assert laptop.get("/known").status_code == 200
    assert privacy.audit_entries(DEFAULT_ORG_ID, "session_revoked")


def sessions_mod_active(email):
    with flask_app.test_request_context("/"):
        return sessions_mod.active(accounts.find_user(email)["id"])


def test_sign_out_all_other_devices(db):
    make_user("ana@example.org", role="admin")
    clients = [flask_app.test_client() for _ in range(3)]
    for c in clients:
        sign_in(c, "ana@example.org")
    clients[0].post("/account/sessions/revoke-others", data={"csrf_token": csrf_from(clients[0], "/account")})
    assert [c.get("/known").status_code for c in clients] == [200, 302, 302]


def test_nobody_can_sign_out_someone_elses_session(db):
    make_user("ana@example.org", role="admin")
    make_user("bo@example.org", role="admin")
    ana, bo = flask_app.test_client(), flask_app.test_client()
    sign_in(ana, "ana@example.org")
    sign_in(bo, "bo@example.org")
    bo_session = sessions_mod_active("bo@example.org")[0]["id"]
    ana.post(f"/account/sessions/{bo_session}/revoke", data={"csrf_token": csrf_from(ana, "/account")})
    assert bo.get("/known").status_code == 200
    assert "bo@example.org" not in ana.get("/account/security").get_data(as_text=True)


def test_password_change_signs_out_other_devices_but_not_this_one(db):
    make_user("ana@example.org", role="admin")
    here, there = flask_app.test_client(), flask_app.test_client()
    sign_in(here, "ana@example.org")
    sign_in(there, "ana@example.org")
    here.post("/account", data={"csrf_token": csrf_from(here, "/account"), "current_password": ACCOUNT_PASSWORD,
                                "new_password": "a brand new password", "confirm_password": "a brand new password"})
    assert here.get("/known").status_code == 200 and there.get("/known").status_code == 302
    assert len(sessions_mod_active("ana@example.org")) == 1


def test_logout_revokes_the_session_even_if_the_cookie_was_copied(db):
    make_user("ana@example.org", role="admin")
    original = flask_app.test_client()
    sign_in(original, "ana@example.org")
    cookie = original.get_cookie("attendance_v2_session").value
    copy = flask_app.test_client()
    copy.set_cookie("attendance_v2_session", cookie)
    assert copy.get("/known").status_code == 200
    original.post("/logout", data={"csrf_token": csrf_from(original, "/account")})
    assert copy.get("/known").status_code == 302


def test_sessions_from_before_the_upgrade_are_signed_out_once(client, db):
    user = make_user("ana@example.org", role="admin")
    client.get("/join")
    with client.session_transaction() as sess:  # what a pre-6a session holds: no device id
        sess["user_id"] = user
        sess["epoch"] = 0
    assert client.get("/known").status_code == 302
    assert sign_in(client, "ana@example.org").status_code == 302 and client.get("/known").status_code == 200


def test_idle_sessions_expire(client, db, monkeypatch):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    later = datetime.now() + timedelta(hours=app_config.SESSION_LIFETIME_HOURS, minutes=1)
    monkeypatch.setattr(sessions_mod, "_now", lambda: later)
    assert client.get("/known").status_code == 302


def test_last_seen_is_not_written_on_every_request(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    before = db.execute("SELECT last_seen_at FROM user_sessions")[0]["last_seen_at"]
    db.execute("UPDATE user_sessions SET last_seen_at = ?", before)
    for _ in range(5):
        client.get("/known")
    assert db.execute("SELECT last_seen_at FROM user_sessions")[0]["last_seen_at"] == before


# ---------------------------------------------------------------- disabled accounts

def test_disabling_an_account_ends_its_sessions_at_once(client, db):
    user = make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    accounts.disable(user)
    assert client.get("/known").status_code == 302
    assert db.execute("SELECT COUNT(*) AS n FROM user_sessions WHERE revoked_at IS NULL")[0]["n"] == 0


def test_disabled_accounts_cannot_sign_in(client, db):
    user = make_user("ana@example.org", role="admin")
    accounts.disable(user)
    wrong = sign_in(client, "ana@example.org", "not the password!")
    assert "That email or password was not correct." in wrong.get_data(as_text=True), "a guesser learns nothing"
    right = sign_in(client, "ana@example.org")
    assert right.status_code == 403 and "This account is disabled" in right.get_data(as_text=True)
    assert client.get("/known").status_code == 302
    accounts.enable(user)
    assert sign_in(client, "ana@example.org").status_code == 302


# ---------------------------------------------------------------- recent authentication

def age_password_check(client, minutes):
    with client.session_transaction() as sess:
        sess["auth_at"] = time.time() - minutes * 60


@pytest.fixture
def owner():
    client = flask_app.test_client()
    make_user("owner@example.org", owner=True)
    sign_in(client, "owner@example.org")
    return client


def test_sensitive_actions_need_a_recent_password_check(owner, db):
    requester = make_user("req@example.org")
    org_id = orgs.request_organization(requester, "Kigali School", "UTC")
    age_password_check(owner, app_config.RECENT_AUTH_MINUTES + 1)
    assert owner.get("/platform").status_code == 200, "viewing is not affected"
    response = owner.post(f"/platform/organizations/{org_id}/approve", data={"csrf_token": csrf_from(owner, "/platform")},
                          headers={"Referer": "http://localhost/platform"})
    assert response.status_code == 302 and response.headers["Location"].startswith("/account/confirm?next=/platform")
    assert orgs.get_org(org_id)["status"] == "pending", "nothing happened yet"
    page = owner.get(response.headers["Location"]).get_data(as_text=True)
    assert "Confirm it&#39;s you" in page or "Confirm it's you" in page
    wrong = owner.post("/account/confirm?next=/platform", data={"csrf_token": csrf_from(owner, "/account"),
                                                                "password": "not my password"})
    assert "That password was not correct." in wrong.get_data(as_text=True)
    ok = owner.post("/account/confirm?next=/platform", data={"csrf_token": csrf_from(owner, "/account"),
                                                             "password": ACCOUNT_PASSWORD,
                                                             "code": mfa_code("owner@example.org")})
    assert ok.headers["Location"].endswith("/platform")
    owner.post(f"/platform/organizations/{org_id}/approve", data={"csrf_token": csrf_from(owner, "/platform")})
    assert orgs.get_org(org_id)["status"] == "active"
    assert privacy.platform_audit_entries("recent_auth_confirmed")


@pytest.mark.parametrize("path, data", [
    ("/members/999/approve", {}), ("/organization", {"action": "rotate"}), ("/remove", {"person_id": 1})])
def test_admin_actions_need_a_recent_password_check(admin, path, data):
    age_password_check(admin, app_config.RECENT_AUTH_MINUTES + 1)
    response = admin.post(path, data={**data, "csrf_token": csrf_from(admin, "/account")})
    assert response.status_code == 302 and "/account/confirm" in response.headers["Location"]
    assert orgs.get_org(DEFAULT_ORG_ID)["invite_code"] is None


def test_confirm_page_never_sends_people_off_site(owner):
    response = owner.post("/account/confirm?next=//evil.example", data={"csrf_token": csrf_from(owner, "/account"),
                                                                       "password": ACCOUNT_PASSWORD,
                                                             "code": mfa_code("owner@example.org")})
    assert response.headers["Location"].endswith("/platform")


def test_wrong_confirmations_count_towards_the_lockout(owner):
    from app.security import throttle
    for _ in range(throttle.LOGIN_MAX_FAILURES):
        owner.post("/account/confirm", data={"csrf_token": csrf_from(owner, "/account"), "password": "guess guess"})
    locked = owner.post("/account/confirm", data={"csrf_token": csrf_from(owner, "/account"), "password": ACCOUNT_PASSWORD,
                                                             "code": mfa_code("owner@example.org")})
    assert "Too many failed attempts" in locked.get_data(as_text=True)


# ---------------------------------------------------------------- emergency command

def test_reset_password_command_ends_every_session(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    result = flask_app.test_cli_runner().invoke(args=["reset-password", "--email", "ana@example.org",
                                                      "--password", "a new password!!"])
    assert result.exit_code == 0
    assert client.get("/known").status_code == 302
    assert db.execute("SELECT COUNT(*) AS n FROM user_sessions WHERE revoked_at IS NULL")[0]["n"] == 0


def test_links_stay_readable_in_the_raw_email(outbox):
    link = "https://attendance.example.org/reset-password?token=" + "A" * 43
    mailer.send("ana@example.org", "Reset", f"Hello,\n\n{link}\n")
    raw = next(outbox.iterdir()).read_text()
    assert link in raw and "=3D" not in raw
    mailer.send("ana@example.org", "Bonjour", "Bonjour Éric,\n\nça marche.")
    assert any("quoted-printable" in f.read_text() for f in outbox.iterdir())


def test_real_notifications_keep_their_links_readable(outbox, db):
    from app.services import notifications
    user = accounts.get_user(make_user("ana@example.org", "Ana"))
    notifications.password_reset(user, "T" * 43)
    raw = next(outbox.iterdir()).read_text()
    assert "/reset-password?token=" + "T" * 43 in raw and "Content-Transfer-Encoding: 7bit" in raw
