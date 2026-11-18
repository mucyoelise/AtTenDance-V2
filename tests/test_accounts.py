"""Phase 5c: accounts, roles, sign-in and the setup-mode transition."""
import sqlite3

import pytest

from app.services import accounts
from app.services import privacy
from app.models import db as db_module
from app.models import migrations
from app.security import throttle
from conftest import flask_app
from conftest import (ACCOUNT_PASSWORD, add_org, add_person, csrf_from, fake_encoding,
                      make_user, sign_in)

DEFAULT = db_module.DEFAULT_ORG_ID
ADMIN_PAGES = ["/admin", "/known", "/dashboard", "/schedule", "/privacy", "/register", "/remove",
               "/attendance.csv", "/dashboard.csv"]


def session_id(client):
    cookie = client.get_cookie(flask_app.config["SESSION_COOKIE_NAME"])
    return cookie.value if cookie else None


# ---------------------------------------------------------------- schema

def test_v5_database_gains_accounts(tmp_path):
    path = str(tmp_path / "v5.db")
    conn = sqlite3.connect(path)
    conn.executescript(migrations._V5_SCHEMA)
    conn.execute("INSERT INTO organizations (id, name, slug, status, timezone, created_at) "
                 "VALUES (1, 'Default organization', 'default', 'active', 'UTC', '2026-11-18T08:00:00')")
    conn.execute("INSERT INTO people (id, org_id, first_name, last_name) VALUES (5, 1, 'Ana', 'Uwase')")
    conn.execute("INSERT INTO audit_log (at, actor, action, org_id) VALUES ('2026-11-18T08:00:00', 'admin', 'login', 1)")
    conn.execute("PRAGMA user_version = 5")
    conn.commit()
    conn.close()

    assert migrations.init_db(path), "the upgrade makes a backup"
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == migrations.SCHEMA_VERSION
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"users", "memberships"} <= tables
        assert conn.execute("SELECT action, org_id, user_id FROM audit_log").fetchall() == [("login", 1, None)]
        assert conn.execute("SELECT first_name FROM people").fetchall() == [("Ana",)]
    finally:
        conn.close()


def test_database_refuses_unknown_roles_and_second_memberships(db):
    user_id = make_user("a@example.org")
    with pytest.raises(ValueError, match="CHECK"):
        db.execute("INSERT INTO memberships (user_id, org_id, role, created_at) VALUES (?, 1, 'owner', 'x')", user_id)
    accounts.add_membership(user_id, DEFAULT, "member")
    with pytest.raises(ValueError, match="UNIQUE"):
        db.execute("INSERT INTO memberships (user_id, org_id, role, created_at) VALUES (?, 1, 'admin', 'x')", user_id)


# ---------------------------------------------------------------- accounts

@pytest.mark.real_hashing
def test_passwords_are_stored_as_scrypt_hashes(db):
    user_id = make_user("ana@example.org")
    stored = db.execute("SELECT password_hash FROM users WHERE id = ?", user_id)[0]["password_hash"]
    assert stored.startswith("scrypt:") and ACCOUNT_PASSWORD not in stored
    assert accounts.authenticate("ana@example.org", ACCOUNT_PASSWORD)["id"] == user_id


def test_account_validation(db):
    make_user("Ana@Example.org ")
    assert accounts.find_user("ana@example.ORG")["email"] == "ana@example.org"
    cases = [
        (("ANA@example.org", "Ana", ACCOUNT_PASSWORD), "already exists"),
        (("not-an-email", "Ana", ACCOUNT_PASSWORD), "valid email"),
        (("b@example.org", "", ACCOUNT_PASSWORD), "name"),
        (("b@example.org", "B", "short"), "at least 12"),
        (("b@example.org", "B", "x" * 257), "at most 256"),
        (("long.address@example.org", "B", "LONG.ADDRESS@example.org"), "not be your email"),
    ]
    for args, message in cases:
        with pytest.raises(accounts.AccountError, match=message):
            accounts.create_user(*args)


def test_memberships_are_one_per_user_and_never_for_the_owner(db):
    owner = make_user("owner@example.org", owner=True)
    with pytest.raises(accounts.AccountError, match="platform owner"):
        accounts.add_membership(owner, DEFAULT, "admin")
    user = make_user("ana@example.org", role="member")
    with pytest.raises(accounts.AccountError, match="already belongs"):
        accounts.add_membership(user, DEFAULT, "admin")
    with pytest.raises(accounts.AccountError, match="Unknown role"):
        accounts.add_membership(make_user("b@example.org"), DEFAULT, "owner")


# ---------------------------------------------------------------- sign-in

@pytest.mark.parametrize("role, owner, home", [("admin", False, "/admin"), ("member", False, "/account"),
                                                (None, True, "/platform")])
def test_each_role_lands_on_its_home(client, db, role, owner, home):
    make_user("user@example.org", role=role, owner=owner)
    response = sign_in(client, "user@example.org")
    assert response.status_code == 302 and response.headers["Location"].endswith(home)
    assert client.get(home).status_code == 200


def test_wrong_password_and_unknown_email_look_the_same(client, db):
    make_user("ana@example.org", role="admin")
    wrong = sign_in(client, "ana@example.org", "not the right password")
    unknown = sign_in(client, "nobody@example.org", "not the right password")
    for response in (wrong, unknown):
        assert response.status_code == 200
        assert "That email or password was not correct." in response.get_data(as_text=True)
    assert client.get("/admin").status_code == 302


def test_sign_in_starts_a_new_session(client, db):
    make_user("ana@example.org", role="admin")
    client.get("/login")
    with client.session_transaction() as sess:
        sess["attendance_token"] = "planted"  # a session an attacker created and planted
    before = session_id(client)
    assert before
    sign_in(client, "ana@example.org")
    assert session_id(client) not in (None, before), "session fixation: the session id must change"
    with client.session_transaction() as sess:
        assert "attendance_token" not in sess


def test_one_account_is_locked_after_failures_from_many_addresses(client, db):
    make_user("ana@example.org", role="admin")
    for n in range(throttle.LOGIN_MAX_FAILURES):
        sign_in(client, "ana@example.org", "wrong password!", environ_base={"REMOTE_ADDR": f"198.51.100.{n}"})
    locked = sign_in(client, "ana@example.org", environ_base={"REMOTE_ADDR": "198.51.100.200"})
    assert locked.status_code == 429
    actions = [e["action"] for e in privacy.audit_entries(DEFAULT)]
    assert actions.count("login_locked") == 1
    other = make_user("bo@example.org", role="admin")
    assert other and sign_in(client, "bo@example.org", environ_base={"REMOTE_ADDR": "198.51.100.201"}).status_code == 302


def test_sign_in_is_audited_with_the_user(client, db):
    user_id = make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    entry = privacy.audit_entries(DEFAULT, "login")[0]
    assert (entry["actor"], entry["user_id"], entry["user_email"], entry["org_id"]) == (
        "admin", user_id, "ana@example.org", DEFAULT)
    assert "ana@example.org" in client.get("/privacy").get_data(as_text=True)
    sign_in(flask_app.test_client(), "ana@example.org", "wrong password!")
    failed = privacy.audit_entries(DEFAULT, "login_failed")[0]
    assert failed["details"] == {"email": "ana@example.org"} and failed["user_id"] is None


# ---------------------------------------------------------------- roles

def test_members_cannot_open_admin_pages(client, db):
    make_user("member@example.org", role="member")
    sign_in(client, "member@example.org")
    for path in ADMIN_PAGES + ["/platform"]:
        assert client.get(path).status_code == 403, path
    frame = client.post("/api/frames/register", headers={"X-CSRF-Token": csrf_from(client, "/account")})
    assert frame.status_code == 401
    html = client.get("/account").get_data(as_text=True)
    assert "Member" in html and "Default organization" in html
    assert "Known People" not in html, "members see no admin navigation"


def test_platform_owner_is_not_an_organization_admin(client, db):
    make_user("owner@example.org", owner=True)
    sign_in(client, "owner@example.org")
    for path in ADMIN_PAGES:
        assert client.get(path).status_code == 403, path
    html = client.get("/platform").get_data(as_text=True)
    org = db.execute("SELECT timezone FROM organizations WHERE id = ?", DEFAULT)[0]
    assert "Default organization" in html and org["timezone"] in html


def test_admins_cannot_open_the_platform_page(admin):
    assert admin.get("/platform").status_code == 403


def test_admin_works_only_on_their_own_organization(client, db):
    other = add_org(db, "Other school", "other")
    ours = add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    theirs = add_person(db, "Zed", "Outsider", None, fake_encoding(5), org_id=other)
    make_user("other-admin@example.org", role="admin", org_id=other)
    sign_in(client, "other-admin@example.org")
    html = client.get("/known").get_data(as_text=True)
    assert "Outsider" in html and "Uwase" not in html
    assert client.get(f"/person/{theirs}").status_code == 200
    assert client.get(f"/person/{ours}").status_code == 404
    token = csrf_from(client, "/schedule")
    client.post("/schedule", data={"csrf_token": token, "day2": "on", "start2": "10:00", "grace2": "0"})
    assert db.execute("SELECT org_id FROM schedule") == [{"org_id": other}]
    assert privacy.audit_entries(other, "schedule_updated")[0]["org_id"] == other


def test_suspended_organization_gives_no_access(client, db):
    other = add_org(db, "Paused school", "paused", status="suspended")
    make_user("paused@example.org", role="admin", org_id=other)
    assert sign_in(client, "paused@example.org").status_code == 302
    assert client.get("/known").status_code == 403
    assert "suspended" in client.get("/account").get_data(as_text=True)


def test_role_and_account_changes_apply_on_the_next_request(admin, db):
    user_id = accounts.find_user("admin@example.org")["id"]
    assert admin.get("/known").status_code == 200
    db.execute("UPDATE memberships SET role = 'member' WHERE user_id = ?", user_id)
    assert admin.get("/known").status_code == 403
    db.execute("DELETE FROM memberships WHERE user_id = ?", user_id)
    assert admin.get("/known").status_code == 403
    db.execute("DELETE FROM users WHERE id = ?", user_id)
    response = admin.get("/known")
    assert response.status_code == 302 and "/login" in response.headers["Location"]


# ---------------------------------------------------------------- passwords

def test_changing_password_signs_out_other_sessions(db):
    make_user("ana@example.org", role="admin")
    first, second = flask_app.test_client(), flask_app.test_client()
    sign_in(first, "ana@example.org")
    sign_in(second, "ana@example.org")

    def change(current, new, confirm=None):
        return first.post("/account", data={"csrf_token": csrf_from(first, "/account"), "current_password": current,
                                            "new_password": new, "confirm_password": confirm or new})

    assert "current password was not correct" in change("wrong", "a brand new password").get_data(as_text=True)
    assert "do not match" in change(ACCOUNT_PASSWORD, "a brand new password", "different").get_data(as_text=True)
    assert "at least 12" in change(ACCOUNT_PASSWORD, "short").get_data(as_text=True)
    assert change(ACCOUNT_PASSWORD, "a brand new password").status_code == 302
    assert first.get("/known").status_code == 200, "the session that changed it stays signed in"
    assert second.get("/known").status_code == 302, "other sessions are signed out"
    assert sign_in(second, "ana@example.org", "a brand new password").status_code == 302
    assert privacy.audit_entries(DEFAULT, "password_changed")


# ---------------------------------------------------------------- no setup mode (removed in 5h)

def test_setup_page_until_the_first_account_exists(client, db):
    response = client.get("/login")
    html = response.get_data(as_text=True)
    assert response.status_code == 503 and "create-owner" in html and "create-admin" in html
    make_user("ana@example.org", role="admin")
    assert client.get("/login").status_code == 200
    assert sign_in(client, "ana@example.org").status_code == 302


def test_admin_password_no_longer_signs_anyone_in(client, db, monkeypatch):
    monkeypatch.setenv("ADMIN_PASSWORD", "an old setup password")
    make_user("ana@example.org", role="admin")
    attempt = client.post("/login", data={"password": "an old setup password", "csrf_token": csrf_from(client)})
    assert attempt.status_code == 200 and "not correct" in attempt.get_data(as_text=True)
    assert client.get("/known").status_code == 302


def test_old_setup_mode_sessions_are_signed_out(client, db):
    make_user("ana@example.org", role="admin")
    client.get("/join")
    with client.session_transaction() as sess:
        sess["admin"] = True  # what an ADMIN_PASSWORD sign-in used to store
    assert client.get("/known").status_code == 302
    with client.session_transaction() as sess:
        assert "admin" not in sess


# ---------------------------------------------------------------- command line

def run(*args, input=None):
    return flask_app.test_cli_runner().invoke(args=list(args), input=input)


def test_create_owner_and_admin_commands(db):
    result = run("create-owner", "--email", "Owner@Example.org", "--name", "Olive Owner", "--password", ACCOUNT_PASSWORD)
    assert result.exit_code == 0, result.output
    assert accounts.find_user("owner@example.org")["is_platform_owner"] == 1
    assert "already exists" in run("create-owner", "--email", "owner@example.org", "--name", "X",
                                   "--password", ACCOUNT_PASSWORD).output

    result = run("create-admin", "--email", "ada@example.org", "--name", "Ada", "--password", ACCOUNT_PASSWORD)
    assert result.exit_code == 0, result.output
    membership = accounts.membership_of(accounts.find_user("ada@example.org")["id"])
    assert (membership["org_id"], membership["role"]) == (DEFAULT, "admin")
    assert "No organization" in run("create-admin", "--email", "x@example.org", "--name", "X", "--org", "nope",
                                    "--password", ACCOUNT_PASSWORD).output
    add_org(db, "Waiting", "waiting", status="pending")
    assert "not active" in run("create-admin", "--email", "x@example.org", "--name", "X", "--org", "waiting",
                               "--password", ACCOUNT_PASSWORD).output
    assert "at least 12" in run("create-admin", "--email", "x@example.org", "--name", "X",
                                "--password", "short").output
    assert accounts.find_user("x@example.org") is None, "a failed command leaves no half-made account"
    assert [e["action"] for e in privacy.audit_entries(DEFAULT) if e["actor"] == "cli"] == ["admin_created"]
    assert [e["action"] for e in privacy.platform_audit_entries() if e["actor"] == "cli"] == ["owner_created"]


def test_create_owner_prompts_for_a_hidden_password(db):
    result = run("create-owner", "--email", "o@example.org", "--name", "O",
                 input=f"{ACCOUNT_PASSWORD}\n{ACCOUNT_PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert ACCOUNT_PASSWORD not in result.output


def test_reset_password_command_signs_out_sessions(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    assert run("reset-password", "--email", "ana@example.org", "--password", "a reset password!").exit_code == 0
    assert client.get("/known").status_code == 302
    assert sign_in(client, "ana@example.org", "a reset password!").status_code == 302
    assert "No account" in run("reset-password", "--email", "nobody@example.org", "--password", "x" * 12).output


def test_failure_tracking_is_bounded(client, monkeypatch):
    monkeypatch.setattr(throttle, "LOGIN_TRACKED_KEYS", 5)
    for n in range(12):
        sign_in(client, f"made-up-{n}@example.org", "wrong password!")
    assert len(throttle._login_failures) <= 5
