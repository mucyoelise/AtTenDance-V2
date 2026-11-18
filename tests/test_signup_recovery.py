"""PR 6b: sign-up, email verification, password recovery and profile changes."""
import re

import pytest

from app import config as app_config
from app.models.db import DEFAULT_ORG_ID
from app.services import accounts, members, privacy, registration, tokens
from app.services import organizations as orgs
from conftest import (ACCOUNT_PASSWORD, csrf_from, emails, finish_signup, flask_app, link_in, make_user, sign_in)

NEW_PASSWORD = "a brand new password"


@pytest.fixture
def code(db):
    return orgs.new_invite_code(DEFAULT_ORG_ID)  # approval of new members is on by default


def join_as_visitor(client, code, email="mo@example.org", **changes):
    data = {"code": code, "name": "Mo Member", "email": email, "password": ACCOUNT_PASSWORD,
            "confirm_password": ACCOUNT_PASSWORD, **changes, "csrf_token": csrf_from(client, "/join")}
    return client.post("/join", data=data)


def request_org(client, email="head@example.org"):
    data = {"org_name": "Kigali School", "timezone": "Africa/Kigali", "name": "Hana Head", "email": email,
            "password": ACCOUNT_PASSWORD, "confirm_password": ACCOUNT_PASSWORD,
            "csrf_token": csrf_from(client, "/organizations/new")}
    return client.post("/organizations/new", data=data)


def normalized(html, email):
    html = html.replace(email, "EMAIL")
    return re.sub(r'(name="csrf_token" value=")[^"]+|(nonce-|nonce=")[A-Za-z0-9_-]+', "X", html)


def verify(client, email):
    token = link_in(emails(to=email)[-1], "/verify-email")
    return client.post("/verify-email", data={"token": token, "csrf_token": csrf_from(client)})


# ---------------------------------------------------------------- sign-up

def test_sign_up_page_offers_both_ways(client):
    html = client.get("/signup").get_data(as_text=True)
    assert 'href="/join"' in html and 'href="/organizations/new"' in html


def test_joining_creates_an_unverified_account_and_sends_a_link(client, db, code):
    html = join_as_visitor(client, code).get_data(as_text=True)
    assert "Check your email" in html and "mo@example.org" in html
    assert client.get("/account").status_code == 302, "sign-up does not sign in"
    user = accounts.find_user("mo@example.org")
    assert user["email_verified_at"] is None
    assert accounts.membership_of(user["id"])["status"] == "pending"
    message = emails(to="mo@example.org")[-1]
    assert message["Subject"] == "Confirm your email address for AtTenDance"
    assert f"{app_config.PUBLIC_BASE_URL}/verify-email?token=" in message.get_content()


def test_unverified_requests_are_hidden_from_approvers_until_verified(client, admin, db, code):
    member = flask_app.test_client()
    join_as_visitor(member, code)
    user_id = accounts.find_user("mo@example.org")["id"]
    assert "mo@example.org" not in admin.get("/members").get_data(as_text=True)
    with pytest.raises(members.MemberError, match="not verified"):
        members.approve(DEFAULT_ORG_ID, user_id)
    admin.post(f"/members/{user_id}/approve", data={"csrf_token": csrf_from(admin, "/members")})
    assert accounts.membership_of(user_id)["status"] == "pending"
    verify(member, "mo@example.org")
    assert "mo@example.org" in admin.get("/members").get_data(as_text=True)
    admin.post(f"/members/{user_id}/approve", data={"csrf_token": csrf_from(admin, "/members")})
    assert accounts.membership_of(user_id)["status"] == "active"


def test_unverified_organization_requests_are_hidden_from_the_owner(client, db):
    request_org(client)
    org = db.execute("SELECT * FROM organizations WHERE name = 'Kigali School'")[0]
    make_user("owner@example.org", owner=True)
    owner = flask_app.test_client()
    sign_in(owner, "owner@example.org")
    assert "Kigali School" not in owner.get("/platform").get_data(as_text=True).split("Organizations</h3>")[0]
    with pytest.raises(orgs.OrganizationError, match="not verified"):
        orgs.approve(org["id"], accounts.find_user("owner@example.org")["id"])
    verify(client, "head@example.org")
    assert "Kigali School" in owner.get("/platform").get_data(as_text=True)
    orgs.approve(org["id"], accounts.find_user("owner@example.org")["id"])
    assert orgs.get_org(org["id"])["status"] == "active"


def test_signing_up_with_a_taken_address_reveals_nothing(db, code, monkeypatch):
    from app.services import registration as reg
    make_user("taken@example.org", "Already Here")
    calls = []
    real = reg.hash_password
    monkeypatch.setattr(reg, "hash_password", lambda p: calls.append(p) or real(p))
    new_page = join_as_visitor(flask_app.test_client(), code, email="fresh@example.org").get_data(as_text=True)
    taken_page = join_as_visitor(flask_app.test_client(), code, email="taken@example.org").get_data(as_text=True)
    assert normalized(new_page, "fresh@example.org") == normalized(taken_page, "taken@example.org")
    assert calls == [ACCOUNT_PASSWORD], "the taken path does the same hashing work"
    user = accounts.find_user("taken@example.org")
    assert user["name"] == "Already Here" and accounts.membership_of(user["id"]) is None, "the account is unchanged"
    assert emails(to="taken@example.org")[-1]["Subject"] == "Someone tried to sign up with your email"
    assert not [m for m in emails(to="taken@example.org") if "/verify-email" in m.get_content()]


def test_input_mistakes_are_still_explained(client, db, code):
    assert "not valid" in join_as_visitor(client, "AAAA-BBBB-CCCC").get_data(as_text=True)
    assert "at least 12" in join_as_visitor(client, code, password="short", confirm_password="short").get_data(as_text=True)
    assert accounts.find_user("mo@example.org") is None and emails() == []


# ---------------------------------------------------------------- the verification gate

@pytest.fixture
def unverified(client, db):
    make_user("new@example.org", "New Person", role="member", verified=False)
    sign_in(client, "new@example.org")
    return client


def test_unverified_accounts_only_reach_the_verification_page(unverified):
    for path in ("/account", "/attendance", "/account/face", "/account/security", "/join"):
        response = unverified.get(path)
        assert response.status_code == 302 and response.headers["Location"].endswith("/account/verify"), path
    assert "Confirm your email address" in unverified.get("/account/verify").get_data(as_text=True)
    token = csrf_from(unverified, "/account/verify")
    frame = unverified.post("/api/frames/attendance", headers={"X-CSRF-Token": token})
    assert frame.status_code == 403 and frame.get_json()["error"] == "unverified"
    assert unverified.post("/logout", data={"csrf_token": token}).status_code == 302


def test_new_verification_links_are_limited(unverified, db):
    for _ in range(5):
        unverified.post("/account/verify/resend", data={"csrf_token": csrf_from(unverified, "/account/verify")})
    assert len(emails(to="new@example.org")) == 3
    assert privacy.audit_entries(DEFAULT_ORG_ID, "verification_sent")


def test_verification_link_needs_a_button_press_and_works_once(unverified, db):
    unverified.post("/account/verify/resend", data={"csrf_token": csrf_from(unverified, "/account/verify")})
    token = link_in(emails(to="new@example.org")[-1], "/verify-email")
    page = unverified.get(f"/verify-email?token={token}")
    assert page.status_code == 200 and "Confirm my email" in page.get_data(as_text=True)
    assert accounts.find_user("new@example.org")["email_verified_at"] is None, "opening the link does nothing"
    done = unverified.post("/verify-email", data={"token": token, "csrf_token": csrf_from(unverified, "/account/verify")})
    assert done.status_code == 302 and accounts.find_user("new@example.org")["email_verified_at"]
    assert unverified.get("/account").status_code == 200
    again = unverified.post("/verify-email", data={"token": token, "csrf_token": csrf_from(unverified, "/account")})
    assert again.status_code == 400 and "not valid any more" in again.get_data(as_text=True)
    assert privacy.audit_entries(DEFAULT_ORG_ID, "email_verified")[0]["actor"] == "member"


def test_verifying_from_another_browser_then_logging_in(client, db, code):
    join_as_visitor(client, code)
    other = flask_app.test_client()
    response = verify(other, "mo@example.org")
    assert response.headers["Location"].endswith("/login")
    assert sign_in(other, "mo@example.org").status_code == 302 and other.get("/account").status_code == 200


def test_a_link_for_an_old_address_does_not_verify_a_new_one(db):
    user = make_user("old@example.org", verified=False)
    registration.send_verification(user)
    token = link_in(emails(to="old@example.org")[-1], "/verify-email")
    db.execute("UPDATE users SET email = 'new@example.org' WHERE id = ?", user)
    assert registration.verify_email(token) is None
    assert accounts.get_user(user)["email_verified_at"] is None


# ---------------------------------------------------------------- forgot and reset password

def forgot(client, email):
    return client.post("/forgot-password", data={"email": email, "csrf_token": csrf_from(client, "/forgot-password")})


def reset_link(email):
    return link_in(emails(to=email)[-1], "/reset-password")


def test_forgot_password_answers_the_same_for_any_address(client, db):
    make_user("ana@example.org")
    disabled = make_user("gone@example.org")
    accounts.disable(disabled)
    pages = {email: normalized(forgot(client, email).get_data(as_text=True), email)
             for email in ("ana@example.org", "nobody@example.org", "gone@example.org")}
    assert len(set(pages.values())) == 1
    assert [m["To"] for m in emails()] == ["ana@example.org"], "only an enabled account gets a link"


def test_forgot_password_is_limited_silently(client, db):
    make_user("ana@example.org")
    for _ in range(6):
        assert "If an account uses" in forgot(client, "ana@example.org").get_data(as_text=True)
    assert len(emails(to="ana@example.org")) == 3


def test_reset_password_flow(db):
    make_user("ana@example.org", "Ana", role="admin")
    elsewhere = flask_app.test_client()
    sign_in(elsewhere, "ana@example.org")
    client = flask_app.test_client()
    forgot(client, "ana@example.org")
    token = reset_link("ana@example.org")
    form = client.get(f"/reset-password?token={token}")
    assert form.status_code == 200 and "Choose a new password" in form.get_data(as_text=True)

    def post(password, confirm=None):
        return client.post("/reset-password", data={"token": token, "new_password": password,
                                                    "confirm_password": confirm or password,
                                                    "csrf_token": csrf_from(client, "/forgot-password")})
    assert "do not match" in post(NEW_PASSWORD, "something else").get_data(as_text=True)
    assert "at least 12" in post("short").get_data(as_text=True)
    assert registration.reset_link_valid(token), "mistakes in the form do not use up the link"
    done = post(NEW_PASSWORD)
    assert done.status_code == 302 and done.headers["Location"].endswith("/login")
    assert elsewhere.get("/known").status_code == 302, "every session ends"
    ana = accounts.find_user("ana@example.org")["id"]
    assert db.execute("SELECT COUNT(*) AS n FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", ana)[0]["n"] == 0, \
        "every device is signed out in the device list too"
    assert sign_in(flask_app.test_client(), "ana@example.org").status_code == 200, "the old password stops working"
    assert sign_in(client, "ana@example.org", NEW_PASSWORD).status_code == 302
    assert post(NEW_PASSWORD).status_code == 400, "the link works once"
    assert emails(to="ana@example.org")[-1]["Subject"] == "Your AtTenDance password was changed"
    entry = privacy.audit_entries(DEFAULT_ORG_ID, "password_reset_link")[0]
    assert entry["actor"] == "self" and token not in str(entry)


def test_reset_links_expire_and_newer_ones_replace_older(db, monkeypatch):
    make_user("ana@example.org")
    client = flask_app.test_client()
    forgot(client, "ana@example.org")
    first = reset_link("ana@example.org")
    forgot(client, "ana@example.org")
    second = reset_link("ana@example.org")
    assert client.get(f"/reset-password?token={first}").status_code == 400
    assert client.get(f"/reset-password?token={second}").status_code == 200
    from datetime import datetime, timedelta
    later = (datetime.now() + timedelta(minutes=31)).isoformat(timespec="seconds")
    monkeypatch.setattr(tokens, "_now", lambda: later)
    assert client.get(f"/reset-password?token={second}").status_code == 400


def test_reset_verifies_an_unverified_address_and_refuses_disabled_accounts(db):
    user = make_user("new@example.org", verified=False)
    registration.request_password_reset("new@example.org")
    assert registration.reset_password(reset_link("new@example.org"), NEW_PASSWORD)
    assert accounts.get_user(user)["email_verified_at"]
    other = make_user("gone@example.org")
    registration.request_password_reset("gone@example.org")
    token = reset_link("gone@example.org")
    accounts.disable(other)
    assert not registration.reset_link_valid(token) and registration.reset_password(token, NEW_PASSWORD) is None


def test_links_never_use_the_request_host(db):
    make_user("ana@example.org")
    evil = flask_app.test_client()  # a browser talking to the app under a forged Host name
    page = evil.get("/forgot-password", base_url="http://evil.example").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    evil.post("/forgot-password", data={"email": "ana@example.org", "csrf_token": token}, base_url="http://evil.example")
    body = emails(to="ana@example.org")[-1].get_content()
    assert "evil.example" not in body and f"{app_config.PUBLIC_BASE_URL}/reset-password?token=" in body


# ---------------------------------------------------------------- profile: name and email

def change_email(client, new_email, password=ACCOUNT_PASSWORD):
    return client.post("/account", data={"action": "email", "new_email": new_email, "current_password": password,
                                         "csrf_token": csrf_from(client, "/account")}, follow_redirects=True)


def test_email_change_needs_the_password_and_the_new_address(client, db):
    user = make_user("ana@example.org", "Ana", role="admin")
    sign_in(client, "ana@example.org")
    forgot(flask_app.test_client(), "ana@example.org")
    old_reset = reset_link("ana@example.org")
    assert "not correct" in change_email(client, "ana.new@example.org", "wrong password!").get_data(as_text=True)
    assert "sent a confirmation link" in change_email(client, "ana.new@example.org").get_data(as_text=True)
    assert accounts.get_user(user)["email"] == "ana@example.org", "nothing changes until the link is used"
    assert emails(to="ana@example.org")[-1]["Subject"] == "Your AtTenDance email address is being changed"
    token = link_in(emails(to="ana.new@example.org")[-1], "/confirm-email-change")
    assert "Use this address" in client.get(f"/confirm-email-change?token={token}").get_data(as_text=True)
    client.post("/confirm-email-change", data={"token": token, "csrf_token": csrf_from(client, "/account")})
    assert accounts.get_user(user)["email"] == "ana.new@example.org"
    assert emails(to="ana@example.org")[-1]["Subject"] == "Your AtTenDance email address was changed"
    assert not registration.reset_link_valid(old_reset), "links sent to the old address stop working"
    assert sign_in(flask_app.test_client(), "ana.new@example.org").status_code == 302
    assert sign_in(flask_app.test_client(), "ana@example.org").status_code == 200
    assert privacy.audit_entries(DEFAULT_ORG_ID, "email_changed")


def test_changing_to_a_taken_address_reveals_nothing(client, db):
    make_user("ana@example.org", role="admin")
    make_user("bo@example.org")
    sign_in(client, "ana@example.org")
    taken = change_email(client, "bo@example.org").get_data(as_text=True)
    assert "sent a confirmation link" in taken
    assert emails(to="bo@example.org")[-1]["Subject"] == "Someone tried to use your email address"
    assert not [m for m in emails() if "/confirm-email-change" in m.get_content()]


def test_an_address_taken_before_confirmation_is_refused(client, db):
    user = make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    change_email(client, "free@example.org")
    token = link_in(emails(to="free@example.org")[-1], "/confirm-email-change")
    make_user("free@example.org")
    response = client.post("/confirm-email-change", data={"token": token, "csrf_token": csrf_from(client, "/account")})
    assert response.status_code == 400 and accounts.get_user(user)["email"] == "ana@example.org"


def test_name_change(client, db):
    user = make_user("ana@example.org", "Ana", role="admin")
    sign_in(client, "ana@example.org")
    client.post("/account", data={"action": "name", "name": "  Ana   Uwase ", "csrf_token": csrf_from(client, "/account")})
    assert accounts.get_user(user)["name"] == "Ana   Uwase", "surrounding spaces are trimmed"
    assert "Ana" in client.get("/account").get_data(as_text=True)
    assert privacy.audit_entries(DEFAULT_ORG_ID, "name_changed")


def test_password_change_on_the_account_page_sends_a_notice(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    client.post("/account", data={"action": "password", "current_password": ACCOUNT_PASSWORD, "new_password": NEW_PASSWORD,
                                  "confirm_password": NEW_PASSWORD, "csrf_token": csrf_from(client, "/account")})
    assert emails(to="ana@example.org")[-1]["Subject"] == "Your AtTenDance password was changed"


def test_whole_member_journey(client, admin, db, code):
    """Sign up with a code, verify, wait for approval, then use the organization."""
    member = flask_app.test_client()
    join_as_visitor(member, code)
    finish_signup(member, "mo@example.org")
    assert "will approve your account" in member.get("/account").get_data(as_text=True)
    user_id = accounts.find_user("mo@example.org")["id"]
    admin.post(f"/members/{user_id}/approve", data={"csrf_token": csrf_from(admin, "/members")})
    assert member.get("/account/face").status_code == 200
