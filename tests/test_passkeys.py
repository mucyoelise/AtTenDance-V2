"""PR 6f: passkeys (WebAuthn): adding, removing and signing in."""
import json
import sqlite3
import time

import pytest

from app import config
from app.models import migrations
from app.models.db import DEFAULT_ORG_ID
from app.services import accounts, mfa, owner, passkeys, privacy
from conftest import csrf_from, flask_app, make_user, sign_in
from soft_authenticator import SoftAuthenticator

SITE = "https://attendance.example.org"


@pytest.fixture(autouse=True)
def https_site(monkeypatch):
    monkeypatch.setattr(config, "PUBLIC_BASE_URL", SITE)


def api(client, path, body=None, token=None):
    token = token or csrf_from(client, "/join")
    return client.post(path, data=json.dumps(body or {}), content_type="application/json",
                       headers={"X-CSRF-Token": token})


def add_passkey(client, device=None, name="My phone", **create):
    """Add a passkey for the signed-in account, as the page's script does. Returns (device, response)."""
    device = device or SoftAuthenticator()
    token = csrf_from(client, "/account")
    options = api(client, "/api/passkeys/register/options", token=token)
    assert options.status_code == 200, options.get_data(as_text=True)
    response = api(client, "/api/passkeys/register", {"name": name, "credential": device.create(options.get_json(), **create)},
                   token=token)
    return device, response


def passkey_sign_in(client, device, next_url=None, **get):
    options = api(client, "/api/passkeys/login/options")
    assert options.status_code == 200, options.get_data(as_text=True)
    body = {"credential": device.get(options.get_json(), **get)}
    if next_url:
        body["next"] = next_url
    return api(client, "/api/passkeys/login", body)


@pytest.fixture
def member(db):
    make_user("mo@example.org", "Mo Member", role="member")
    client = flask_app.test_client()
    sign_in(client, "mo@example.org")
    return client


def stored(db):
    return db.execute("SELECT * FROM passkeys")


# ---------------------------------------------------------------- adding

def test_add_a_passkey(member, db):
    assert member.get("/account/passkeys/new").status_code == 200
    device, response = add_passkey(member)
    assert response.status_code == 200 and response.get_json()["redirect"] == "/account/security"
    rows = stored(db)
    assert len(rows) == 1 and rows[0]["name"] == "My phone" and rows[0]["backed_up"] == 1
    assert bytes(rows[0]["credential_id"]) == device.credential_id
    user = accounts.find_user("mo@example.org")
    assert len(user["passkey_handle"]) == 32 and device.user_handle == bytes(user["passkey_handle"])
    assert str(user["id"]).encode() != device.user_handle and b"mo@example.org" not in device.user_handle
    page = member.get("/account/security").get_data(as_text=True)
    assert "My phone" in page and "Synced" in page
    assert privacy.audit_entries(DEFAULT_ORG_ID, "passkey_added")[0]["details"] == {"name": "My phone"}


def test_adding_needs_a_recent_password_check(member, db):
    with member.session_transaction() as sess:
        sess["auth_at"] = time.time() - 3600
    assert "/account/confirm" in member.get("/account/passkeys/new").headers["Location"]
    response = api(member, "/api/passkeys/register/options", token=csrf_from(member, "/account"))
    assert response.status_code == 403 and response.get_json()["error"] == "recent_auth_required"


def test_registration_refuses_bad_answers(member, db):
    for create, reason in (({"origin": "https://evil.example"}, "another site"),
                           ({"verified": False}, "no fingerprint, face or PIN"),
                           ({"rp_id": "evil.example"}, "a key for another site")):
        _, response = add_passkey(member, **create)
        assert response.status_code == 400, reason
    assert not stored(db)


def test_a_registration_challenge_works_once(member, db):
    token = csrf_from(member, "/account")
    options = api(member, "/api/passkeys/register/options", token=token).get_json()
    first, second = SoftAuthenticator(), SoftAuthenticator()
    assert api(member, "/api/passkeys/register", {"name": "A", "credential": first.create(options)}, token).status_code == 200
    again = api(member, "/api/passkeys/register", {"name": "B", "credential": second.create(options)}, token)
    assert again.status_code == 400 and len(stored(db)) == 1


def test_the_same_passkey_cannot_be_added_twice(member, db):
    device, _ = add_passkey(member)
    _, response = add_passkey(member, device=device, name="Again")
    assert response.status_code == 400 and "already registered" in response.get_json()["message"]


def test_name_and_number_limits(member, db, monkeypatch):
    _, response = add_passkey(member, name="  ")
    assert response.status_code == 400 and "name" in response.get_json()["message"]
    _, response = add_passkey(member, name="x" * 51)
    assert response.status_code == 400
    monkeypatch.setattr(passkeys, "MAX_PER_ACCOUNT", 1)
    add_passkey(member)
    response = api(member, "/api/passkeys/register/options", token=csrf_from(member, "/account"))
    assert response.status_code == 400 and "Remove one first" in response.get_json()["message"]


# ---------------------------------------------------------------- signing in

def test_sign_in_with_a_passkey(member, db):
    device, _ = add_passkey(member)
    visitor = flask_app.test_client()
    page = visitor.get("/login").get_data(as_text=True)
    assert "Sign in with a passkey" in page and "passkeys.js" in page
    response = passkey_sign_in(visitor, device, next_url="/account/attendance")
    assert response.status_code == 200 and response.get_json()["redirect"] == "/account/attendance"
    assert visitor.get("/account").status_code == 200
    entry = privacy.audit_entries(DEFAULT_ORG_ID, "login")[0]
    assert entry["details"] == {"method": "passkey", "passkey": "My phone"}
    assert stored(db)[0]["last_used_at"] and stored(db)[0]["sign_count"] == 1


def test_an_admin_signs_in_without_the_code_step(db):
    make_user("admin@example.org", role="admin")
    admin = flask_app.test_client()
    sign_in(admin, "admin@example.org")
    device, _ = add_passkey(admin)
    visitor = flask_app.test_client()
    assert passkey_sign_in(visitor, device).get_json()["redirect"] == "/admin"
    assert visitor.get("/members").status_code == 200, "the passkey counts as both factors"


def test_unsafe_next_is_ignored(member, db):
    device, _ = add_passkey(member)
    response = passkey_sign_in(flask_app.test_client(), device, next_url="//evil.example")
    assert response.get_json()["redirect"] == "/account"


def test_an_answer_cannot_be_replayed(member, db):
    device, _ = add_passkey(member)
    visitor = flask_app.test_client()
    options = api(visitor, "/api/passkeys/login/options").get_json()
    answer = device.get(options)
    assert api(visitor, "/api/passkeys/login", {"credential": answer}).status_code == 200
    attacker = flask_app.test_client()
    replay = api(attacker, "/api/passkeys/login", {"credential": answer})
    assert replay.status_code == 400 and "took too long" in replay.get_json()["message"]
    assert attacker.get("/account").status_code == 302


@pytest.mark.parametrize("get, reason", [
    ({"origin": "https://attendance.example.org.evil.example"}, "a phishing site"),
    ({"verified": False}, "no fingerprint, face or PIN"),
    ({"rp_id": "evil.example"}, "signed for another site"),
    ({"user_handle": b"x" * 32}, "another account's handle"),
])
def test_bad_sign_in_answers_are_refused(member, db, get, reason):
    device, _ = add_passkey(member)
    visitor = flask_app.test_client()
    response = passkey_sign_in(visitor, device, **get)
    assert response.status_code == 400, reason
    assert visitor.get("/account").status_code == 302
    assert privacy.audit_entries(DEFAULT_ORG_ID, "passkey_login_failed") or \
        privacy.platform_audit_entries("passkey_login_failed")


def test_a_forged_signature_is_refused(member, db):
    device, _ = add_passkey(member)
    impostor = SoftAuthenticator()
    impostor.credential_id, impostor.user_handle = device.credential_id, device.user_handle   # copied id, other key
    assert passkey_sign_in(flask_app.test_client(), impostor).status_code == 400


def test_a_cloned_key_is_refused_by_its_counter(member, db):
    device, _ = add_passkey(member)
    assert passkey_sign_in(flask_app.test_client(), device, count_step=5).status_code == 200
    # A copy of the key that is behind the real one (same or lower counter).
    assert passkey_sign_in(flask_app.test_client(), device, count_step=-2).status_code == 400


def test_an_expired_challenge_is_refused(member, db):
    device, _ = add_passkey(member)
    visitor = flask_app.test_client()
    options = api(visitor, "/api/passkeys/login/options").get_json()
    db.execute("UPDATE auth_tokens SET expires_at = '2000-01-01T00:00:00' WHERE purpose = 'passkey_login'")
    response = api(visitor, "/api/passkeys/login", {"credential": device.get(options)})
    assert response.status_code == 400


def test_a_disabled_account_cannot_sign_in_with_a_passkey(member, db):
    device, _ = add_passkey(member)
    accounts.disable(accounts.find_user("mo@example.org")["id"])
    visitor = flask_app.test_client()
    assert passkey_sign_in(visitor, device).status_code == 403
    assert visitor.get("/account").status_code == 302


def test_garbage_is_refused_without_errors(client, db):
    for body in ({}, {"credential": "not json"}, {"credential": json.dumps({"id": "x"})},
                 {"credential": ["a"]}, {"credential": "x" * 20000}):
        assert api(client, "/api/passkeys/login", body).status_code == 400


def test_repeated_failures_lock_passkey_sign_in(client, db):
    from app.security import throttle
    for _ in range(throttle.LOGIN_MAX_FAILURES):
        api(client, "/api/passkeys/login", {"credential": "bad"})
    assert api(client, "/api/passkeys/login", {"credential": "bad"}).status_code == 429


def test_sign_in_challenges_are_rate_limited(client, db, monkeypatch):
    from app.routes import passkeys as passkey_routes
    monkeypatch.setattr(passkey_routes, "OPTIONS_PER_WINDOW", 3)
    codes = [api(client, "/api/passkeys/login/options").status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


# ---------------------------------------------------------------- removing

def test_remove_a_passkey(member, db):
    device, _ = add_passkey(member)
    passkey_id = stored(db)[0]["id"]
    member.post(f"/account/passkeys/{passkey_id}/delete", data={"csrf_token": csrf_from(member, "/account")})
    assert not stored(db)
    response = passkey_sign_in(flask_app.test_client(), device)
    assert response.status_code == 400 and "not registered" in response.get_json()["message"]
    assert privacy.audit_entries(DEFAULT_ORG_ID, "passkey_removed")


def test_nobody_can_remove_someone_elses_passkey(member, db):
    add_passkey(member)
    passkey_id = stored(db)[0]["id"]
    make_user("other@example.org", role="member")
    other = flask_app.test_client()
    sign_in(other, "other@example.org")
    html = other.post(f"/account/passkeys/{passkey_id}/delete", data={"csrf_token": csrf_from(other, "/account")},
                      follow_redirects=True).get_data(as_text=True)
    assert "does not exist" in html and len(stored(db)) == 1


def test_owner_recovery_and_reset_remove_passkeys(db):
    from app.services import tokens
    make_user("owner@example.org", owner=True)
    owner_client = flask_app.test_client()
    sign_in(owner_client, "owner@example.org")
    add_passkey(owner_client, name="Owner laptop")
    make_user("mo@example.org", role="member")
    mo = flask_app.test_client()
    sign_in(mo, "mo@example.org")
    mo_device, _ = add_passkey(mo)
    mo_id = accounts.find_user("mo@example.org")["id"]
    html = owner_client.get("/platform/accounts").get_data(as_text=True)
    assert "1 passkey" in html and "Reset two-step" in html, "a member with only a passkey can be reset"
    owner_client.post(f"/platform/accounts/{mo_id}/reset-mfa", data={"csrf_token": csrf_from(owner_client, "/platform")})
    assert passkeys.of_user(mo_id) == [] and passkey_sign_in(flask_app.test_client(), mo_device).status_code == 400

    owner_id = accounts.find_user("owner@example.org")["id"]
    token = tokens.issue(tokens.OWNER_RECOVERY, owner_id)
    assert owner.recover_owner(token, "a recovered password")
    assert passkeys.of_user(owner_id) == [] and not mfa.enabled(accounts.get_user(owner_id))


# ---------------------------------------------------------------- where passkeys work

@pytest.mark.parametrize("base", ["http://127.0.0.1:5001", "https://192.168.1.20:8443", "http://attendance.example.org"])
def test_passkeys_are_off_where_browsers_refuse_them(base, member, db, monkeypatch):
    monkeypatch.setattr(config, "PUBLIC_BASE_URL", base)
    assert not passkeys.available()
    assert "not available on this address" in member.get("/account/passkeys/new").get_data(as_text=True)
    visitor = flask_app.test_client()
    assert "Sign in with a passkey" not in visitor.get("/login").get_data(as_text=True)
    assert api(visitor, "/api/passkeys/login/options").status_code == 404


def test_localhost_works_for_development(monkeypatch):
    monkeypatch.setattr(config, "PUBLIC_BASE_URL", "http://localhost:5001")
    assert passkeys.relying_party() == ("localhost", "http://localhost:5001")
    monkeypatch.setattr(config, "PUBLIC_BASE_URL", "https://attendance.example.org:8443")
    assert passkeys.relying_party() == ("attendance.example.org", "https://attendance.example.org:8443")


def test_an_admin_without_an_authenticator_app_sets_that_up_first(db):
    make_user("admin@example.org", role="admin", mfa=False)
    client = flask_app.test_client()
    sign_in(client, "admin@example.org")
    assert client.get("/account/passkeys/new").headers["Location"].endswith("/account/mfa/setup")
    response = api(client, "/api/passkeys/register/options", token=csrf_from(client, "/account/mfa/setup"))
    assert response.status_code == 403 and response.get_json()["error"] == "mfa_required"


def test_upgrade_from_v10_keeps_accounts(tmp_path):
    path = tmp_path / "v10.db"
    conn = sqlite3.connect(path, isolation_level=None)
    conn.executescript(migrations._V10_SCHEMA)
    conn.execute("INSERT INTO organizations (id, name, slug, status, timezone, created_at) "
                 "VALUES (1, 'Default organization', 'default', 'active', 'UTC', '2026-11-18T08:00:00')")
    conn.execute("INSERT INTO users (email, name, password_hash, created_at, mfa_secret) "
                 "VALUES ('ada@example.org', 'Ada', 'hash', '2026-11-18T08:00:00', 'ATS1:kept')")
    conn.execute("INSERT INTO people (org_id, first_name, last_name) VALUES (1, 'Ana', 'Uwase')")
    conn.execute("PRAGMA user_version = 10")
    conn.close()
    backup = migrations.init_db(str(path))
    assert backup
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 11
    assert conn.execute("SELECT email, mfa_secret, passkey_handle FROM users").fetchall() == [("ada@example.org", "ATS1:kept", None)]
    assert conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0] == 0
    conn.close()


def test_the_delete_statement_only_touches_the_owners_passkey(member, db):
    from app.models import passkeys as passkeys_model
    add_passkey(member)
    passkey_id = stored(db)[0]["id"]
    other = make_user("other@example.org", role="member")
    assert passkeys_model.delete(other, passkey_id) is False and len(stored(db)) == 1
