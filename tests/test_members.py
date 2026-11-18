"""Phase 5e: joining with an invite code, members registering their own face,
and the admin's Members page."""
import sqlite3

import numpy as np
import pytest

from app.models import migrations
from app.models.db import DEFAULT_ORG_ID
from app.routes.members import SELF_ENROLL_TOKEN
from app.security import throttle
from app.services import accounts, members, privacy
from app.services import faces as faces_service
from app.services import organizations as orgs
from app.services import people as people_service
from conftest import (ACCOUNT_PASSWORD, emails, finish_signup, add_org, add_person, csrf_from, default_gallery, fake_encoding, flask_app,
                      make_user, sign_in)


def distinct(n, seed=21):
    base = fake_encoding(seed)
    return [base + np.eye(128)[i] * 0.1 for i in range(n)]


@pytest.fixture
def code(db):
    """The Default organization's invite code, with approval of new members turned off."""
    members.set_join_approval(DEFAULT_ORG_ID, False)
    return orgs.new_invite_code(DEFAULT_ORG_ID)


def join(client, code, verify=True, **changes):
    """Sign up with an invite code; with verify (and a valid code), also confirm the email and log in."""
    data = {"code": code, "name": "Mo Member", "email": "mo@example.org", "password": ACCOUNT_PASSWORD,
            "confirm_password": ACCOUNT_PASSWORD, **changes, "csrf_token": csrf_from(client, "/join")}
    response = client.post("/join", data=data)
    if verify and "Check your email" in response.get_data(as_text=True) and emails(to=data["email"]):
        finish_signup(client, data["email"])
    return response


def membership(email):
    return accounts.membership_of(accounts.find_user(email)["id"])


def feed_self_enrollment(client, *encodings):
    client.get("/account/face")
    with client.session_transaction() as sess:
        token = sess[SELF_ENROLL_TOKEN]
    enrollment = people_service.enrollments.get(token)
    for i, enc in enumerate(encodings):
        enrollment.offer(1, encoding=enc, existing=None, now=1000 + i)
    return enrollment


def submit_face(client, **changes):
    data = {"f_name": "Mo", "l_name": "Member", "contact": "", "consent": "yes",
            "consent_version": privacy.CONSENT_VERSION, **changes, "csrf_token": csrf_from(client, "/account")}
    return client.post("/account/face", data=data)


# ---------------------------------------------------------------- schema

def test_v7_database_gains_member_status_and_linked_people(tmp_path):
    path = str(tmp_path / "v7.db")
    conn = sqlite3.connect(path)
    conn.executescript(migrations._V7_SCHEMA)
    conn.executescript("""
        INSERT INTO organizations (id, name, slug, status, timezone, created_at) VALUES (1, 'D', 'default', 'active', 'UTC', 'x');
        INSERT INTO users (id, email, name, password_hash, created_at) VALUES (1, 'a@example.org', 'A', 'h', 'x');
        INSERT INTO memberships (user_id, org_id, role, created_at) VALUES (1, 1, 'admin', 'x');
        INSERT INTO people (id, org_id, first_name, last_name) VALUES (1, 1, 'P', 'Q');
        PRAGMA user_version = 7;
    """)
    conn.close()
    assert migrations.init_db(path)
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT role, status FROM memberships").fetchall() == [("admin", "active")]
        assert conn.execute("SELECT join_requires_approval FROM organizations").fetchall() == [(1,)]
        assert conn.execute("SELECT user_id FROM people").fetchall() == [(None,)]
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE memberships SET status = 'banned'")
    finally:
        conn.close()


# ---------------------------------------------------------------- joining

def test_visitor_joins_as_a_member_and_never_as_admin(client, db, code):
    response = join(client, code.lower()[:4] + "-" + code[4:8] + " " + code[8:], role="admin", is_platform_owner="1")
    assert response.status_code == 200 and "Check your email" in response.get_data(as_text=True)
    m = membership("mo@example.org")
    assert (m["org_id"], m["role"], m["status"]) == (DEFAULT_ORG_ID, "member", "active")
    assert accounts.find_user("mo@example.org")["is_platform_owner"] == 0
    for path in ("/known", "/members", "/organization", "/platform"):
        assert client.get(path).status_code == 403, path
    assert "Register my face" in client.get("/account").get_data(as_text=True)
    assert privacy.audit_entries(DEFAULT_ORG_ID, "member_joined")[0]["details"]["status"] == "active"


def test_joining_waits_for_approval_by_default(client, admin, db):
    code = orgs.new_invite_code(DEFAULT_ORG_ID)
    join(client := flask_app.test_client(), code)
    assert membership("mo@example.org")["status"] == "pending"
    assert "will approve your account" in client.get("/account").get_data(as_text=True)
    assert client.get("/account/face").status_code == 403, "no face registration before approval"
    html = admin.get("/members").get_data(as_text=True)
    assert "mo@example.org" in html and "Waiting for approval" in html
    user_id = accounts.find_user("mo@example.org")["id"]
    admin.post(f"/members/{user_id}/approve", data={"csrf_token": csrf_from(admin, "/members")})
    assert membership("mo@example.org")["status"] == "active"
    assert client.get("/account/face").status_code == 200, "approval applies on the member's next request"


def test_admin_turns_approval_on_and_off(admin, db):
    assert orgs.get_org(DEFAULT_ORG_ID)["join_requires_approval"] == 1
    token = csrf_from(admin, "/organization")
    admin.post("/organization", data={"csrf_token": token, "action": "approval_off"})
    assert orgs.get_org(DEFAULT_ORG_ID)["join_requires_approval"] == 0
    admin.post("/organization", data={"csrf_token": token, "action": "approval_on"})
    assert orgs.get_org(DEFAULT_ORG_ID)["join_requires_approval"] == 1
    assert len(privacy.audit_entries(DEFAULT_ORG_ID, "join_approval_changed")) == 2


def test_invalid_codes_and_closed_organizations_are_refused(client, db, code):
    assert "not valid" in join(client, "AAAA-BBBB-CCCC").get_data(as_text=True)
    suspended = add_org(db, "Paused", "paused", status="suspended")
    paused_code = orgs.new_invite_code(suspended)
    assert "not valid" in join(client, paused_code).get_data(as_text=True)
    orgs.disable_invite_code(DEFAULT_ORG_ID)
    assert "not valid" in join(client, code).get_data(as_text=True), "a turned-off code stops working"
    assert accounts.find_user("mo@example.org") is None, "no account is left behind"


def test_rotated_code_stops_working(client, db, code):
    orgs.new_invite_code(DEFAULT_ORG_ID)
    assert "not valid" in join(client, code).get_data(as_text=True)


def test_guessing_codes_is_throttled(client, db, code):
    for n in range(throttle.LOGIN_MAX_FAILURES):
        join(client, f"AAAA-BBBB-CCC{n}", email=f"g{n}@example.org")
    blocked = join(client, code)
    assert blocked.status_code == 429 and accounts.find_user("mo@example.org") is None
    assert privacy.platform_audit_entries("join_locked"), "the address matched no organization"


def test_signed_in_account_without_organization_joins_with_the_code(client, db, code):
    make_user("solo@example.org", "Solo")
    sign_in(client, "solo@example.org")
    html = client.get("/join").get_data(as_text=True)
    assert "solo@example.org" in html and 'name="password"' not in html
    client.post("/join", data={"code": code, "csrf_token": csrf_from(client, "/join")})
    assert membership("solo@example.org")["role"] == "member"
    assert client.get("/join").status_code == 302, "one organization per account"


def test_owner_admins_and_requesters_cannot_join(admin, db, code):
    owner = make_user("owner@example.org", owner=True)
    requester = make_user("req@example.org")
    orgs.request_organization(requester, "Mine", "UTC")
    for user_id in (owner, requester, accounts.find_user("admin@example.org")["id"]):
        with pytest.raises(members.MemberError):
            members.join(user_id, code)
    assert admin.get("/join").status_code == 302


# ---------------------------------------------------------------- registering your own face

@pytest.fixture
def member(db, code):
    """A member's own browser session (separate from the admin fixture's)."""
    client = flask_app.test_client()
    join(client, code)
    return client


def test_member_registers_their_own_face(member, db):
    feed_self_enrollment(member, *distinct(3))
    response = submit_face(member, contact="0781234567")
    assert response.status_code == 302 and response.headers["Location"].endswith("/account")
    user = accounts.find_user("mo@example.org")
    person = db.execute("SELECT * FROM people WHERE user_id = ?", user["id"])[0]
    assert (person["org_id"], person["first_name"], person["contact"]) == (DEFAULT_ORG_ID, "Mo", "0781234567")
    assert db.execute("SELECT COUNT(*) AS n FROM face_encodings WHERE person_id = ?", person["id"])[0]["n"] == 3
    assert db.execute("SELECT recorded_by FROM consents WHERE person_id = ?", person["id"])[0]["recorded_by"] == "self"
    assert default_gallery().match(distinct(3)[0]).person_id == person["id"], "the kiosk recognizes them now"
    assert "Your face is registered" in member.get("/account/face").get_data(as_text=True)
    assert submit_face(member).status_code == 200, "a second registration is refused"


def test_face_registration_needs_consent_and_samples(member, db):
    feed_self_enrollment(member)
    assert "Consent is required" in submit_face(member, consent="").get_data(as_text=True)
    assert "Not enough face samples" in submit_face(member).get_data(as_text=True)
    assert "digits only" in submit_face(member, contact="07-88").get_data(as_text=True)
    assert not db.execute("SELECT id FROM people")


def test_duplicate_face_never_reveals_whose_it_is(member, db):
    add_person(db, "Secret", "Person", None, fake_encoding(4))
    enrollment = feed_self_enrollment(member)
    enrollment.offer(1, encoding=fake_encoding(4), existing=default_gallery().match(fake_encoding(4)))
    status = member.get("/account/face/status").get_json()
    assert status["duplicate"] == "someone else" and "Secret" not in str(status)
    html = submit_face(member).get_data(as_text=True)
    assert "registered to someone else" in html and "Secret" not in html


def test_self_registration_frames_need_an_active_member(db):
    anonymous = flask_app.test_client()
    t2 = csrf_from(anonymous, "/join")
    assert anonymous.post("/api/frames/self", headers={"X-CSRF-Token": t2}).status_code == 401
    owner = flask_app.test_client()
    make_user("owner@example.org", owner=True)
    sign_in(owner, "owner@example.org")
    assert owner.post("/api/frames/self", headers={"X-CSRF-Token": csrf_from(owner, "/account")}).status_code == 401


def test_member_face_page_uses_the_self_camera(member):
    html = member.get("/account/face").get_data(as_text=True)
    assert 'data-endpoint="/api/frames/self"' in html and "Register my face" in html


# ---------------------------------------------------------------- admin: members

def test_admin_resets_a_members_face_and_they_register_again(member, admin, db):
    feed_self_enrollment(member, *distinct(3))
    submit_face(member)
    user_id = accounts.find_user("mo@example.org")["id"]
    person_id = db.execute("SELECT id FROM people WHERE user_id = ?", user_id)[0]["id"]
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, ?, '2026-11-16', '08:00:00')", person_id)
    admin.post(f"/members/{user_id}/reset-face", data={"csrf_token": csrf_from(admin, "/members")})
    assert db.execute("SELECT COUNT(*) AS n FROM face_encodings")[0]["n"] == 0
    assert default_gallery().match(distinct(3)[0]).status != "known"
    assert len(db.execute("SELECT id FROM attendance WHERE person_id = ?", person_id)) == 1, "history is kept"
    feed_self_enrollment(member, *distinct(3, seed=33))
    submit_face(member)
    assert db.execute("SELECT id FROM people WHERE user_id = ?", user_id) == [{"id": person_id}], "same person"
    assert db.execute("SELECT COUNT(*) AS n FROM face_encodings")[0]["n"] == 3
    assert privacy.audit_entries(DEFAULT_ORG_ID, "member_face_reset")


def test_admin_removes_a_member(member, admin, db):
    feed_self_enrollment(member, *distinct(3))
    submit_face(member)
    user_id = accounts.find_user("mo@example.org")["id"]
    admin.post(f"/members/{user_id}/remove", data={"csrf_token": csrf_from(admin, "/members")})
    assert accounts.membership_of(user_id) is None
    person = db.execute("SELECT user_id FROM people WHERE first_name = 'Mo'")
    assert person == [{"user_id": None}], "the person and history stay, unlinked"
    assert db.execute("SELECT COUNT(*) AS n FROM face_encodings")[0]["n"] == 0, "their face data is deleted"
    assert member.get("/account/face").status_code == 403
    assert "Join with an invite code" in member.get("/account").get_data(as_text=True)


def test_admins_cannot_be_removed_or_changed_from_the_members_page(admin, db):
    other_admin = make_user("second@example.org", role="admin")
    token = csrf_from(admin, "/members")
    for action in ("remove", "approve", "reset-face", "promote"):
        admin.post(f"/members/{other_admin}/{action}", data={"csrf_token": token})
    assert accounts.membership_of(other_admin)["role"] == "admin"
    assert admin.post(f"/members/{other_admin}/make-owner", data={"csrf_token": token}).status_code == 404


def test_members_page_shows_only_this_organization(admin, db):
    other = add_org(db, "Other", "other")
    make_user("outsider@example.org", role="member", org_id=other)
    outsider = accounts.find_user("outsider@example.org")["id"]
    assert "outsider@example.org" not in admin.get("/members").get_data(as_text=True)
    response = admin.post(f"/members/{outsider}/remove", data={"csrf_token": csrf_from(admin, "/members")})
    assert response.status_code == 404 and accounts.membership_of(outsider)["org_id"] == other


def test_members_cannot_manage_members(member, db):
    other = make_user("x@example.org", role="member")
    assert member.get("/members").status_code == 403
    response = member.post(f"/members/{other}/remove", data={"csrf_token": csrf_from(member, "/account")})
    assert response.status_code == 403 and accounts.membership_of(other)


def test_a_members_face_is_matched_only_in_their_organization(db):
    other = add_org(db, "Other", "other")
    user = make_user("far@example.org", role="member", org_id=other)
    people_service.register_self(other, user, "Far", "Away", None, distinct(3, seed=44))
    assert default_gallery().match(distinct(3, seed=44)[0]).status == "unknown"
    assert faces_service.galleries.for_org(other).match(distinct(3, seed=44)[0]).status == "known"
