"""Phase 5d: organization requests, the platform owner's review, and invite codes."""
import re
import sqlite3

import pytest

from app.models import migrations
from app.models.db import DEFAULT_ORG_ID
from app.security import throttle
from app.services import accounts, privacy
from app.services import organizations as orgs
from conftest import enable_mfa, ACCOUNT_PASSWORD, emails, finish_signup, add_org, add_person, csrf_from, fake_encoding, flask_app, make_user, sign_in

NEW_ORG = {"org_name": "Kigali High School", "timezone": "Africa/Kigali", "name": "Hana Head",
           "email": "head@khs.example.org", "password": ACCOUNT_PASSWORD, "confirm_password": ACCOUNT_PASSWORD}


def request_org(client, verify=True, **changes):
    """Sign up and request an organization; with verify, also confirm the email and log in."""
    data = {**NEW_ORG, **changes, "csrf_token": csrf_from(client, "/organizations/new")}
    response = client.post("/organizations/new", data=data)
    if verify and "Check your email" in response.get_data(as_text=True) and emails(to=data["email"]):
        finish_signup(client, data["email"], data["password"])
    return response


def org_named(db, name):
    rows = db.execute("SELECT * FROM organizations WHERE name = ?", name)
    return rows[0] if rows else None


@pytest.fixture
def owner():
    client = flask_app.test_client()
    make_user("owner@example.org", "Olive Owner", owner=True)
    assert sign_in(client, "owner@example.org").status_code == 302
    return client


def decide(client, org_id, decision, note=""):
    token = csrf_from(client, "/platform")
    return client.post(f"/platform/organizations/{org_id}/{decision}", data={"csrf_token": token, "note": note})


# ---------------------------------------------------------------- schema

def test_v6_database_gains_request_and_invite_columns(tmp_path):
    path = str(tmp_path / "v6.db")
    conn = sqlite3.connect(path)
    conn.executescript(migrations._V6_SCHEMA)
    conn.execute("INSERT INTO organizations (id, name, slug, status, timezone, created_at) "
                 "VALUES (1, 'Default organization', 'default', 'active', 'UTC', '2026-11-18T08:00:00')")
    conn.execute("PRAGMA user_version = 6")
    conn.commit()
    conn.close()
    assert migrations.init_db(path)
    conn = sqlite3.connect(path)
    try:
        columns = {r[1] for r in conn.execute("PRAGMA table_info(organizations)")}
        assert {"requested_by", "reviewed_by", "reviewed_at", "review_note", "invite_code",
                "invite_code_created_at"} <= columns
        assert conn.execute("SELECT name, status, invite_code FROM organizations").fetchall() == [
            ("Default organization", "active", None)]
        conn.execute("UPDATE organizations SET invite_code = 'AAAA' WHERE id = 1")
        conn.execute("INSERT INTO organizations (name, slug, created_at) VALUES ('B', 'b', 'x')")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE organizations SET invite_code = 'AAAA' WHERE slug = 'b'")
    finally:
        conn.close()


def test_one_pending_request_per_account_in_the_database(db):
    user = make_user("a@example.org")
    db.execute("INSERT INTO organizations (name, slug, created_at, requested_by) VALUES ('A', 'a', 'x', ?)", user)
    with pytest.raises(ValueError, match="UNIQUE"):
        db.execute("INSERT INTO organizations (name, slug, created_at, requested_by) VALUES ('B', 'b', 'x', ?)", user)


# ---------------------------------------------------------------- requesting

def test_visitor_requests_an_organization_with_a_new_account(client, db):
    response = request_org(client)
    assert response.status_code == 200 and "Check your email" in response.get_data(as_text=True)
    org = org_named(db, "Kigali High School")
    user = accounts.find_user("head@khs.example.org")
    assert (org["status"], org["slug"], org["timezone"], org["requested_by"]) == (
        "pending", "kigali-high-school", "Africa/Kigali", user["id"])
    assert org["invite_code"] is None, "no invite code before approval"
    assert accounts.membership_of(user["id"]) is None, "no admin role before approval"
    html = client.get("/account").get_data(as_text=True)
    assert "waiting for the platform owner" in html
    assert client.get("/known").status_code == 403
    assert privacy.audit_entries(org["id"], "organization_requested")[0]["user_id"] == user["id"]


def test_invalid_requests_leave_nothing_behind(client, db):
    cases = [({"org_name": ""}, "organization name"), ({"timezone": "Mars/Base"}, "time zone"),
             ({"confirm_password": "something else!"}, "do not match"), ({"password": "short", "confirm_password": "short"}, "at least 12"),
             ({"email": "not-an-email"}, "valid email")]
    for changes, message in cases:
        html = request_org(client, **changes).get_data(as_text=True)
        assert message in html, changes
    assert db.execute("SELECT COUNT(*) AS n FROM organizations")[0]["n"] == 1
    assert accounts.find_user("head@khs.example.org") is None, "the account is not created without its request"


def test_existing_email_cannot_sign_up_again(client, db):
    make_user("head@khs.example.org")
    html = request_org(client, verify=False).get_data(as_text=True)
    assert "Check your email" in html and "already exists" not in html, "the page does not reveal the account"
    assert org_named(db, "Kigali High School") is None
    notice = emails(to="head@khs.example.org")[-1]
    assert notice["Subject"] == "Someone tried to sign up with your email"


def test_signed_in_account_without_organization_can_request_once(client, db):
    make_user("solo@example.org", "Solo")
    sign_in(client, "solo@example.org")
    html = client.get("/organizations/new").get_data(as_text=True)
    assert "solo@example.org" in html and 'name="password"' not in html
    token = csrf_from(client, "/organizations/new")
    client.post("/organizations/new", data={"org_name": "Solo Co", "timezone": "UTC", "csrf_token": token})
    assert org_named(db, "Solo Co")["status"] == "pending"
    again = client.get("/organizations/new")
    assert again.status_code == 302 and again.headers["Location"].endswith("/account")


def test_members_admins_and_the_owner_cannot_request(admin, owner, db):
    for client in (admin, owner):
        assert client.get("/organizations/new").status_code == 302
    with pytest.raises(orgs.OrganizationError):
        orgs.request_organization(accounts.find_user("admin@example.org")["id"], "Second", "UTC")


def test_slugs_are_readable_and_unique(db):
    assert orgs.slugify("  École Saint-Joseph (Kigali)! ") == "cole-saint-joseph-kigali"
    assert orgs.slugify("!!!") == "organization"
    first = orgs.request_organization(make_user("a@example.org"), "Green Hills", "UTC")
    second = orgs.request_organization(make_user("b@example.org"), "Green  Hills", "UTC")
    assert [orgs.get_org(i)["slug"] for i in (first, second)] == ["green-hills", "green-hills-2"]
    assert orgs.get_org(second)["name"] == "Green Hills", "spaces are tidied"


def test_signups_are_limited_per_address(client, db, monkeypatch):
    monkeypatch.setattr(throttle, "SIGNUP_MAX_PER_WINDOW", 2)
    for n in range(2):
        request_org(client, email=f"head{n}@example.org", org_name=f"School {n}")
        client.post("/logout", data={"csrf_token": csrf_from(client, "/account")})
    blocked = request_org(client, email="head9@example.org", org_name="School 9")
    assert blocked.status_code == 429 and accounts.find_user("head9@example.org") is None


# ---------------------------------------------------------------- review

def test_owner_approves_and_the_requester_becomes_admin(client, owner, db):
    request_org(client)
    org = org_named(db, "Kigali High School")
    html = owner.get("/platform").get_data(as_text=True)
    assert "Kigali High School" in html and "head@khs.example.org" in html
    response = decide(owner, org["id"], "approve")
    assert client.get("/known").headers["Location"].endswith("/account/mfa/setup"), "a new admin sets up MFA first"
    enable_mfa(accounts.find_user("head@khs.example.org")["id"])
    assert response.status_code == 302
    org = orgs.get_org(org["id"])
    assert org["status"] == "active" and org["approved_at"] and org["reviewed_by"]
    assert re.fullmatch(f"[{orgs.INVITE_ALPHABET}]{{12}}", org["invite_code"])
    user = accounts.find_user("head@khs.example.org")
    membership = accounts.membership_of(user["id"])
    assert (membership["org_id"], membership["role"]) == (org["id"], "admin")
    # The requester's next request uses their new role, without signing in again.
    assert client.get("/known").status_code == 200
    assert "Uwase" not in client.get("/known").get_data(as_text=True)
    page = client.get("/organization").get_data(as_text=True)
    assert orgs.format_invite_code(org["invite_code"]) in page and "kigali-high-school" in page
    assert privacy.audit_entries(org["id"], "organization_approved")[0]["actor"] == "owner"


def test_new_organization_is_isolated_from_the_default_one(client, owner, db):
    add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    request_org(client)
    decide(owner, org_named(db, "Kigali High School")["id"], "approve")
    enable_mfa(accounts.find_user("head@khs.example.org")["id"])
    html = client.get("/known").get_data(as_text=True)
    assert "Uwase" not in html
    assert client.get("/person/1").status_code == 404


def test_owner_declines_with_a_reason_and_the_requester_may_ask_again(client, owner, db):
    request_org(client)
    org = org_named(db, "Kigali High School")
    decide(owner, org["id"], "reject", note="Please use your school's official name.")
    assert orgs.get_org(org["id"])["status"] == "rejected"
    html = client.get("/account").get_data(as_text=True)
    assert "was declined" in html and "official name" in html and "Register an organization" in html
    assert accounts.membership_of(accounts.find_user("head@khs.example.org")["id"]) is None
    token = csrf_from(client, "/organizations/new")
    client.post("/organizations/new", data={"org_name": "Kigali High School Ltd", "timezone": "UTC", "csrf_token": token})
    assert org_named(db, "Kigali High School Ltd")["status"] == "pending"


def test_decisions_only_apply_to_the_right_status(client, owner, db):
    request_org(client)
    org_id = org_named(db, "Kigali High School")["id"]
    refused = owner.get(decide(owner, org_id, "suspend").headers["Location"]).get_data(as_text=True)
    assert "Only an active organization can be suspended." in refused
    assert orgs.get_org(org_id)["status"] == "pending"
    decide(owner, org_id, "approve")
    again = owner.get(decide(owner, org_id, "approve").headers["Location"]).get_data(as_text=True)
    assert "no longer waiting" in again
    assert orgs.get_org(org_id)["status"] == "active"
    assert decide(owner, org_id, "dance").status_code == 302
    assert decide(owner, 9999, "approve").status_code == 302


def test_suspend_and_reactivate(client, owner, db):
    request_org(client)
    org_id = org_named(db, "Kigali High School")["id"]
    decide(owner, org_id, "approve")
    enable_mfa(accounts.find_user("head@khs.example.org")["id"])
    decide(owner, org_id, "suspend", note="Unpaid")
    assert orgs.get_org(org_id)["status"] == "suspended"
    assert client.get("/known").status_code == 403
    assert "suspended" in client.get("/account").get_data(as_text=True)
    decide(owner, org_id, "reactivate")
    assert client.get("/known").status_code == 200
    events = [e["action"] for e in privacy.audit_entries(org_id)]
    assert {"organization_suspended", "organization_reactivated"} <= set(events)


def test_only_the_owner_can_decide(client, admin, db):
    org_id = add_org(db, "Waiting", "waiting", status="pending")
    make_user("member@example.org", role="member")
    member = flask_app.test_client()
    sign_in(member, "member@example.org")
    for someone in (admin, member):
        token = csrf_from(someone, "/account")
        response = someone.post(f"/platform/organizations/{org_id}/approve", data={"csrf_token": token})
        assert response.status_code == 403
    anonymous = flask_app.test_client()
    token = csrf_from(anonymous, "/join")
    response = anonymous.post(f"/platform/organizations/{org_id}/approve", data={"csrf_token": token})
    assert response.status_code == 302 and "/login" in response.headers["Location"]
    assert orgs.get_org(org_id)["status"] == "pending"


def test_approval_needs_the_requester_account(owner, db):
    user = make_user("gone@example.org")
    org_id = orgs.request_organization(user, "Ghost School", "UTC")
    db.execute("UPDATE organizations SET requested_by = NULL WHERE id = ?", org_id)
    html = owner.get(decide(owner, org_id, "approve").headers["Location"]).get_data(as_text=True)
    assert "no longer exists" in html and orgs.get_org(org_id)["status"] == "pending"


# ---------------------------------------------------------------- invite codes

def test_invite_codes_are_random_unique_and_readable():
    codes = {orgs.generate_invite_code() for _ in range(500)}
    assert len(codes) == 500
    assert all(re.fullmatch(f"[{orgs.INVITE_ALPHABET}]{{12}}", c) for c in codes)
    assert not set("ILO01") & set(orgs.INVITE_ALPHABET)
    assert orgs.format_invite_code("ABCD2345EFGH") == "ABCD-2345-EFGH"
    assert orgs.normalize_invite_code(" abcd-2345 efgh ") == "ABCD2345EFGH"


def test_admin_rotates_and_disables_the_invite_code(admin, db):
    assert "Joining with a code is turned off" in admin.get("/organization").get_data(as_text=True)
    token = csrf_from(admin, "/organization")
    admin.post("/organization", data={"csrf_token": token, "action": "rotate"})
    first = orgs.get_org(DEFAULT_ORG_ID)["invite_code"]
    assert first and orgs.format_invite_code(first) in admin.get("/organization").get_data(as_text=True)
    admin.post("/organization", data={"csrf_token": token, "action": "rotate"})
    second = orgs.get_org(DEFAULT_ORG_ID)["invite_code"]
    assert second and second != first
    admin.post("/organization", data={"csrf_token": token, "action": "disable"})
    assert orgs.get_org(DEFAULT_ORG_ID)["invite_code"] is None
    events = privacy.audit_entries(DEFAULT_ORG_ID)
    rotated = [e for e in events if e["action"] == "invite_code_rotated"]
    assert len(rotated) == 2 and all(first not in str(e["details"]) for e in events), "codes are never logged"


def test_only_the_organizations_admins_see_its_invite_code(client, owner, db):
    other = add_org(db, "Other school", "other")
    code = orgs.new_invite_code(other)
    make_user("member@example.org", role="member")
    sign_in(client, "member@example.org")
    assert client.get("/organization").status_code == 403
    assert owner.get("/organization").status_code == 403
    make_user("ada@example.org", role="admin")
    admin = flask_app.test_client()
    sign_in(admin, "ada@example.org")
    assert code not in admin.get("/organization").get_data(as_text=True)
    token = csrf_from(admin, "/organization")
    admin.post("/organization", data={"csrf_token": token, "action": "disable"})
    assert orgs.get_org(other)["invite_code"] == code, "an admin only changes their own organization"


def test_landing_page_follows_the_role(admin):
    html = flask_app.test_client().get("/").get_data(as_text=True)
    assert "Sign up" in html and "Log in" in html
    assert "Attendance records" in admin.get("/").get_data(as_text=True)
