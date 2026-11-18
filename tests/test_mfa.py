"""PR 6c: two-step verification (authenticator app and recovery codes)."""
import re
import time

import pyotp
import pytest

from app.models.db import DEFAULT_ORG_ID
from app.security import secrets_box
from app.security import auth as auth_mod
from app.services import accounts, mfa, privacy, registration
from conftest import (ACCOUNT_PASSWORD, csrf_from, emails, enable_mfa, flask_app, link_in, make_user, mfa_code,
                      sign_in)


def secret_of(email):
    return secrets_box.decrypt(accounts.find_user(email)["mfa_secret"])


def password_step(client, email, password=ACCOUNT_PASSWORD, next_url=""):
    query = f"?next={next_url}" if next_url else ""
    return client.post(f"/login{query}", data={"email": email, "password": password, "csrf_token": csrf_from(client)})


def code_step(client, code, location="/login/mfa"):
    # The form token comes from a page that always has a form (the code page itself
    # redirects away once the challenge has expired).
    return client.post(location, data={"code": code, "csrf_token": csrf_from(client, "/join")})


# ---------------------------------------------------------------- setting up

def test_member_sets_up_an_authenticator(client, db):
    user = make_user("mo@example.org", role="member")
    sign_in(client, "mo@example.org")
    page = client.get("/account/mfa/setup")
    html = page.get_data(as_text=True)
    assert page.headers["Cache-Control"] == "no-store"
    assert "<svg" in html and "Turn on" in html
    key = re.search(r'class="mfa-key">([A-Z2-7 ]+)<', html).group(1).replace(" ", "")
    wrong = client.post("/account/mfa/setup", data={"code": "000000", "csrf_token": csrf_from(client, "/account")})
    assert "That code is not right" in wrong.get_data(as_text=True) and not mfa.enabled(accounts.get_user(user))
    done = client.post("/account/mfa/setup", data={"code": pyotp.TOTP(key).now(), "csrf_token": csrf_from(client, "/account")})
    html = done.get_data(as_text=True)
    assert done.headers["Cache-Control"] == "no-store" and "shown only now" in html
    codes = re.findall(r"<code>([A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4})</code>", html)
    assert len(codes) == 10 == len(set(codes))
    row = db.execute("SELECT mfa_secret, mfa_enabled_at FROM users WHERE id = ?", user)[0]
    assert row["mfa_enabled_at"] and row["mfa_secret"].startswith("ATS1:") and key not in row["mfa_secret"]
    stored = [r["code_hash"] for r in db.execute("SELECT code_hash FROM recovery_codes WHERE user_id = ?", user)]
    assert len(stored) == 10 and not any(code.replace("-", "") in h for code in codes for h in stored)
    entry = privacy.audit_entries(DEFAULT_ORG_ID, "mfa_enabled")[0]
    assert key not in str(entry) and codes[0] not in str(entry)


def test_setup_without_an_encryption_key_explains_what_is_missing(client, db, monkeypatch):
    make_user("mo@example.org", role="member")
    sign_in(client, "mo@example.org")
    monkeypatch.delenv("SECRETS_ENCRYPTION_KEY")
    page = client.get("/account/mfa/setup")
    assert page.status_code == 503 and "SECRETS_ENCRYPTION_KEY" in page.get_data(as_text=True)


def test_startup_refuses_a_key_that_cannot_read_the_secrets(db, monkeypatch):
    make_user("admin@example.org", role="admin")
    from cryptography.fernet import Fernet
    monkeypatch.setenv("SECRETS_ENCRYPTION_KEY", Fernet.generate_key().decode())
    with pytest.raises(secrets_box.SecretsKeyError, match="cannot be decrypted"):
        secrets_box.check(db)
    monkeypatch.delenv("SECRETS_ENCRYPTION_KEY")
    with pytest.raises(secrets_box.SecretsKeyError, match="not set"):
        secrets_box.check(db)


# ---------------------------------------------------------------- signing in

def test_sign_in_needs_the_code_after_the_password(db):
    make_user("admin@example.org", role="admin")
    client = flask_app.test_client()
    response = password_step(client, "admin@example.org", next_url="/dashboard")
    assert response.status_code == 302 and response.headers["Location"].startswith("/login/mfa")
    assert client.get("/known").status_code == 302, "not signed in after the password alone"
    done = code_step(client, mfa_code("admin@example.org"), response.headers["Location"])
    assert done.headers["Location"].endswith("/dashboard"), "the destination survives the code step"
    assert client.get("/known").status_code == 200
    assert privacy.audit_entries(DEFAULT_ORG_ID, "login")[0]["details"] == {"mfa": "totp"}


def test_wrong_codes_count_towards_the_lockout(db):
    from app.security import throttle
    make_user("admin@example.org", role="admin")
    client = flask_app.test_client()
    password_step(client, "admin@example.org")
    for _ in range(throttle.LOGIN_MAX_FAILURES):
        assert "not right" in code_step(client, "123456").get_data(as_text=True)
    locked = code_step(client, mfa_code("admin@example.org"))
    assert locked.headers["Location"].endswith("/login")
    assert password_step(flask_app.test_client(), "admin@example.org").status_code == 429
    assert privacy.audit_entries(DEFAULT_ORG_ID, "login_mfa_failed")


def test_the_code_step_expires(db, monkeypatch):
    make_user("admin@example.org", role="admin")
    client = flask_app.test_client()
    password_step(client, "admin@example.org")
    later = time.time() + auth_mod.MFA_CHALLENGE_SECONDS + 1
    monkeypatch.setattr(auth_mod.time, "time", lambda: later)
    response = code_step(client, mfa_code("admin@example.org"))
    assert response.headers["Location"].endswith("/login")
    assert client.get("/login/mfa").headers["Location"].endswith("/login")


def test_a_disabled_account_cannot_finish_the_code_step(db):
    user = make_user("admin@example.org", role="admin")
    client = flask_app.test_client()
    password_step(client, "admin@example.org")
    accounts.disable(user)
    assert code_step(client, mfa_code("admin@example.org")).headers["Location"].endswith("/login")
    assert client.get("/known").status_code == 302


@pytest.mark.real_mfa_window
def test_a_code_cannot_be_used_twice(db):
    user = make_user("admin@example.org", role="admin")
    # As if MFA was set up a while ago (turning it on used up the current step's code).
    db.execute("UPDATE users SET mfa_last_step = ? WHERE id = ?", int(time.time() // mfa.STEP_SECONDS) - 1, user)
    code = pyotp.TOTP(secret_of("admin@example.org")).now()
    first, second = flask_app.test_client(), flask_app.test_client()
    password_step(first, "admin@example.org")
    password_step(second, "admin@example.org")
    assert code_step(first, code).status_code == 302 and first.get("/known").status_code == 200
    assert "not right" in code_step(second, code).get_data(as_text=True), "a seen code is refused"


@pytest.mark.real_mfa_window
def test_codes_from_far_in_the_past_or_future_are_refused(db):
    make_user("admin@example.org", role="admin")
    totp = pyotp.TOTP(secret_of("admin@example.org"))
    client = flask_app.test_client()
    password_step(client, "admin@example.org")
    for offset in (-120, 120):
        assert "not right" in code_step(client, totp.at(time.time() + offset)).get_data(as_text=True)


def test_recovery_codes_work_once(db):
    user = make_user("admin@example.org", role="admin", mfa=False)
    codes = enable_mfa(user)
    client = flask_app.test_client()
    password_step(client, "admin@example.org")
    response = code_step(client, codes[0].lower().replace("-", " "))  # forgiving about case and spacing
    assert response.status_code == 302
    page = client.get(response.headers["Location"])
    assert page.status_code == 200 and "9 left" in page.get_data(as_text=True)
    other = flask_app.test_client()
    password_step(other, "admin@example.org")
    assert "not right" in code_step(other, codes[0]).get_data(as_text=True)
    assert mfa.recovery_codes_left(user) == 9


# ---------------------------------------------------------------- required for owners and admins

def test_owners_and_admins_must_set_it_up_before_anything_else(db):
    make_user("owner@example.org", owner=True, mfa=False)
    make_user("admin@example.org", role="admin", mfa=False)
    for email, pages in {"owner@example.org": ["/platform", "/account", "/account/security"],
                         "admin@example.org": ["/admin", "/known", "/members", "/account"]}.items():
        client = flask_app.test_client()
        sign_in(client, email)
        for path in pages:
            response = client.get(path)
            assert response.status_code == 302 and response.headers["Location"].endswith("/account/mfa/setup"), path
        api = client.post("/api/frames/register", headers={"X-CSRF-Token": csrf_from(client, "/account/mfa/setup")})
        assert api.status_code == 403 and api.get_json()["error"] == "mfa_required"
        assert "Your role requires two-step verification" in client.get("/account/mfa/setup").get_data(as_text=True)
        enable_mfa(accounts.find_user(email)["id"])
        assert client.get(pages[0]).status_code == 200


def test_members_can_turn_it_off_but_admins_cannot(db):
    member = make_user("mo@example.org", role="member")
    enable_mfa(member)
    client = flask_app.test_client()
    sign_in(client, "mo@example.org")
    client.post("/account/mfa/disable", data={"csrf_token": csrf_from(client, "/account")})
    assert not mfa.enabled(accounts.get_user(member))
    assert db.execute("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ?", member)[0]["n"] == 0
    admin_id = make_user("admin@example.org", role="admin")
    admin = flask_app.test_client()
    sign_in(admin, "admin@example.org")
    html = admin.post("/account/mfa/disable", data={"csrf_token": csrf_from(admin, "/account")},
                      follow_redirects=True).get_data(as_text=True)
    assert "required for your role" in html and mfa.enabled(accounts.get_user(admin_id))
    assert "Turn off" not in admin.get("/account/security").get_data(as_text=True)


# ---------------------------------------------------------------- changing it

def age_password_check(client, minutes=60):
    with client.session_transaction() as sess:
        sess["auth_at"] = time.time() - minutes * 60


def test_sensitive_changes_need_the_password_and_a_code(db):
    make_user("admin@example.org", role="admin")
    client = flask_app.test_client()
    sign_in(client, "admin@example.org")
    age_password_check(client)
    response = client.post("/account/mfa/recovery-codes", data={"csrf_token": csrf_from(client, "/account")})
    assert "/account/confirm" in response.headers["Location"]
    page = client.get(response.headers["Location"]).get_data(as_text=True)
    assert "Code from your authenticator app" in page
    only_password = client.post("/account/confirm", data={"password": ACCOUNT_PASSWORD, "code": "000000",
                                                           "csrf_token": csrf_from(client, "/account")})
    assert "code was not right" in only_password.get_data(as_text=True)
    ok = client.post("/account/confirm", data={"password": ACCOUNT_PASSWORD, "code": mfa_code("admin@example.org"),
                                               "csrf_token": csrf_from(client, "/account")})
    assert ok.status_code == 302
    assert privacy.audit_entries(DEFAULT_ORG_ID, "recent_auth_confirmed")[0]["details"] == {"mfa": True}


def test_new_recovery_codes_replace_the_old_ones(db):
    user = make_user("admin@example.org", role="admin", mfa=False)
    old = enable_mfa(user)
    client = flask_app.test_client()
    sign_in(client, "admin@example.org")
    html = client.post("/account/mfa/recovery-codes", data={"csrf_token": csrf_from(client, "/account")}).get_data(as_text=True)
    new = re.findall(r"<code>([A-Z2-9-]{19})</code>", html)
    assert len(new) == 10 and not set(new) & set(old)
    assert not mfa.use_recovery_code(accounts.get_user(user), old[0])
    assert mfa.use_recovery_code(accounts.get_user(user), new[0])


def test_replacing_the_authenticator_stops_the_old_one(db):
    make_user("admin@example.org", role="admin")
    old_secret = secret_of("admin@example.org")
    client = flask_app.test_client()
    sign_in(client, "admin@example.org")
    html = client.get("/account/mfa/setup").get_data(as_text=True)
    assert "Replace your authenticator app" in html
    key = re.search(r'class="mfa-key">([A-Z2-7 ]+)<', html).group(1).replace(" ", "")
    client.post("/account/mfa/setup", data={"code": pyotp.TOTP(key).now(), "csrf_token": csrf_from(client, "/account")})
    assert secret_of("admin@example.org") == key != old_secret
    assert privacy.audit_entries(DEFAULT_ORG_ID, "mfa_replaced")


def test_a_password_reset_keeps_two_step_verification(db):
    make_user("admin@example.org", role="admin")
    registration.request_password_reset("admin@example.org")
    registration.reset_password(link_in(emails(to="admin@example.org")[-1], "/reset-password"), "a brand new password")
    client = flask_app.test_client()
    response = password_step(client, "admin@example.org", "a brand new password")
    assert response.headers["Location"].startswith("/login/mfa"), "the second step is still required"


def test_code_step_needs_a_pending_sign_in(client):
    assert client.get("/login/mfa").headers["Location"].endswith("/login")
    response = client.post("/login/mfa", data={"code": "123456", "csrf_token": csrf_from(client)})
    assert response.headers["Location"].endswith("/login")
