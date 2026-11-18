"""PR 6d: the platform owner's web setup, emergency recovery, account control and admin invitations."""
import re

import pyotp
import pytest

from app.models.db import DEFAULT_ORG_ID
from app.services import accounts, mfa, owner, privacy, tokens
from conftest import (ACCOUNT_PASSWORD, add_org, csrf_from, emails, enable_mfa, flask_app, link_in, make_user,
                      sign_in)


def run(*args, input=None):
    return flask_app.test_cli_runner().invoke(args=list(args), input=input)


def token_from(output, path):
    return re.search(rf"{path}\?token=([A-Za-z0-9_-]+)", output).group(1)


def post(client, path, **data):
    return client.post(path, data={"csrf_token": csrf_from(client, "/join"), **data})


def owner_form(token, email="olive@example.org", password=ACCOUNT_PASSWORD, **extra):
    return {"token": token, "name": "Olive Owner", "email": email, "password": password,
            "confirm_password": extra.pop("confirm", password), **extra}


# ---------------------------------------------------------------- first setup

def test_setup_link_creates_the_owner_once(client, db):
    result = run("setup-token")
    assert result.exit_code == 0, result.output
    token = token_from(result.output, "/setup")
    assert tokens.hash_token(token) == db.execute("SELECT token_hash FROM auth_tokens")[0]["token_hash"]
    assert token not in str(db.execute("SELECT * FROM auth_tokens")), "only the hash is stored"
    page = client.get(f"/setup?token={token}")
    assert page.status_code == 200 and "Create the platform owner" in page.get_data(as_text=True)

    short = post(client, "/setup", **owner_form(token, password="short"))
    assert "at least 12" in short.get_data(as_text=True) and not accounts.owner_exists(), "a mistake keeps the link"
    done = post(client, "/setup", **owner_form(token))
    assert done.headers["Location"].endswith("/account/mfa/setup"), "the owner sets up two-step verification next"
    user = accounts.find_user("olive@example.org")
    assert user["is_platform_owner"] and user["email_verified_at"]
    assert client.get("/platform").headers["Location"].endswith("/account/mfa/setup")

    again = flask_app.test_client()
    assert again.get(f"/setup?token={token}").status_code == 400, "the link works once"
    assert post(again, "/setup", **owner_form(token, email="mallory@example.org")).status_code == 400
    assert accounts.find_user("mallory@example.org") is None
    assert "already exists" in run("setup-token").output, "no new link once an owner exists"
    assert [e["action"] for e in privacy.platform_audit_entries()][:2] == ["owner_created", "owner_setup_link_issued"]


def test_setup_link_stops_working_when_an_owner_appears(client, db):
    token = token_from(run("setup-token").output, "/setup")
    make_user("someone@example.org", owner=True)
    assert client.get(f"/setup?token={token}").status_code == 400
    assert post(client, "/setup", **owner_form(token)).status_code == 400
    assert accounts.find_user("olive@example.org") is None


def test_a_new_setup_link_replaces_the_old_one(client, db):
    first = token_from(run("setup-token").output, "/setup")
    second = token_from(run("setup-token").output, "/setup")
    assert client.get(f"/setup?token={first}").status_code == 400
    assert client.get(f"/setup?token={second}").status_code == 200


def test_setup_link_expires(client, db):
    token = token_from(run("setup-token").output, "/setup")
    db.execute("UPDATE auth_tokens SET expires_at = '2000-01-01T00:00:00'")
    assert client.get(f"/setup?token={token}").status_code == 400
    assert client.get("/setup").status_code == 400 and client.get("/setup?token=guess").status_code == 400


def test_old_account_commands_are_gone(db):
    for command in ("create-owner", "create-admin", "reset-password"):
        assert run(command).exit_code != 0


# ---------------------------------------------------------------- emergency recovery

def test_recover_owner_sets_a_new_password_and_removes_mfa(db):
    owner_id = make_user("owner@example.org", owner=True)
    signed_in = flask_app.test_client()
    sign_in(signed_in, "owner@example.org")
    accounts.disable(owner_id)
    assert "No platform owner" in run("recover-owner", "--email", "nobody@example.org").output
    make_user("ada@example.org", role="admin")
    assert "No platform owner" in run("recover-owner", "--email", "ada@example.org").output

    result = run("recover-owner", "--email", "owner@example.org")
    assert result.exit_code == 0, result.output
    token = token_from(result.output, "/recover-owner")
    client = flask_app.test_client()
    assert "owner@example.org" in client.get(f"/recover-owner?token={token}").get_data(as_text=True)
    done = post(client, "/recover-owner", token=token, password="a recovered password", confirm_password="a recovered password")
    assert done.headers["Location"].endswith("/login")
    user = accounts.get_user(owner_id)
    assert not mfa.enabled(user) and not user["disabled_at"]
    assert db.execute("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ?", owner_id)[0]["n"] == 0
    assert signed_in.get("/platform").status_code == 302, "old sessions ended"
    assert sign_in(client, "owner@example.org", "a recovered password").headers["Location"].endswith("/platform")
    assert client.get("/platform").headers["Location"].endswith("/account/mfa/setup"), "set up MFA again"
    assert emails(to="owner@example.org")[-1]["Subject"] == "Your AtTenDance owner account was recovered"
    assert flask_app.test_client().get(f"/recover-owner?token={token}").status_code == 400, "works once"
    actions = [e["action"] for e in privacy.platform_audit_entries()]
    assert "owner_recovered" in actions and "owner_recovery_link_issued" in actions


def test_recover_owner_prompts_for_the_email(db):
    make_user("owner@example.org", owner=True)
    result = run("recover-owner", input="owner@example.org\n")
    assert result.exit_code == 0 and "/recover-owner?token=" in result.output


# ---------------------------------------------------------------- accounts

@pytest.fixture
def owner_client(db):
    make_user("owner@example.org", owner=True)
    client = flask_app.test_client()
    sign_in(client, "owner@example.org")
    return client


def act(client, user_id, action):
    return client.post(f"/platform/accounts/{user_id}/{action}", data={"csrf_token": csrf_from(client, "/platform")},
                       follow_redirects=True).get_data(as_text=True)


def test_owner_lists_and_searches_accounts(owner_client, db):
    make_user("ada@example.org", name="Ada Admin", role="admin")
    make_user("mo@example.org", name="Mo Member", role="member")
    html = owner_client.get("/platform/accounts").get_data(as_text=True)
    assert "ada@example.org" in html and "mo@example.org" in html and "Platform owner" in html
    html = owner_client.get("/platform/accounts?q=Mo").get_data(as_text=True)
    assert "mo@example.org" in html and "ada@example.org" not in html
    assert "No accounts match" in owner_client.get("/platform/accounts?q=%25_").get_data(as_text=True), \
        "LIKE wildcards are searched literally"


def test_owner_disables_and_enables_an_account(owner_client, db):
    ada = make_user("ada@example.org", role="admin")
    ada_client = flask_app.test_client()
    sign_in(ada_client, "ada@example.org")
    html = act(owner_client, ada, "disable")
    assert "is disabled" in html and "no administrator now" in html
    assert ada_client.get("/known").status_code == 302, "signed out at once"
    assert sign_in(flask_app.test_client(), "ada@example.org").status_code == 403
    assert emails(to="ada@example.org")[-1]["Subject"] == "Your AtTenDance account was disabled"
    assert "already disabled" in act(owner_client, ada, "disable")
    assert "can sign in again" in act(owner_client, ada, "enable")
    assert sign_in(flask_app.test_client(), "ada@example.org").status_code == 302
    entries = privacy.audit_entries(DEFAULT_ORG_ID)
    assert {"account_disabled", "account_enabled"} <= {e["action"] for e in entries}


def test_owner_cannot_change_their_own_account_here(owner_client, db):
    me = accounts.find_user("owner@example.org")["id"]
    for action in ("disable", "reset-mfa"):
        assert "cannot be changed here" in act(owner_client, me, action)
    assert not accounts.get_user(me)["disabled_at"] and mfa.enabled(accounts.get_user(me))
    assert "does not exist" in act(owner_client, 9999, "disable")
    assert "does not exist" in act(owner_client, me, "promote")


def test_owner_resets_someones_two_step_verification(owner_client, db):
    ada = make_user("ada@example.org", role="admin")
    ada_client = flask_app.test_client()
    sign_in(ada_client, "ada@example.org")
    assert "were removed" in act(owner_client, ada, "reset-mfa")
    assert not mfa.enabled(accounts.get_user(ada))
    assert db.execute("SELECT COUNT(*) AS n FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", ada)[0]["n"] == 0
    assert ada_client.get("/known").headers["Location"].startswith("/login"), "signed out"
    fresh = flask_app.test_client()
    sign_in(fresh, "ada@example.org")
    assert fresh.get("/known").headers["Location"].endswith("/account/mfa/setup"), "an admin sets it up again"
    assert emails(to="ada@example.org")[-1]["Subject"] == "Your AtTenDance two-step verification was reset"
    assert "does not use two-step verification or passkeys" in act(owner_client, ada, "reset-mfa")


def test_account_actions_need_a_recent_check_with_a_code(owner_client, db):
    import time
    ada = make_user("ada@example.org", role="admin")
    with owner_client.session_transaction() as sess:
        sess["auth_at"] = time.time() - 3600
    response = owner_client.post(f"/platform/accounts/{ada}/disable", data={"csrf_token": csrf_from(owner_client, "/platform")})
    assert "/account/confirm" in response.headers["Location"] and not accounts.get_user(ada)["disabled_at"]


# ---------------------------------------------------------------- admin invitations

def invite(client, org_id, email):
    return client.post(f"/platform/organizations/{org_id}/invite", data={"email": email,
                       "csrf_token": csrf_from(client, "/platform")}, follow_redirects=True).get_data(as_text=True)


def test_invite_a_new_admin_to_an_organization_without_one(owner_client, db):
    assert "Invite admin" in owner_client.get("/platform").get_data(as_text=True), "Default has no admin yet"
    assert "was emailed" in invite(owner_client, DEFAULT_ORG_ID, "Head@School.example.org")
    link = link_in(emails(to="head@school.example.org")[-1], "/accept-invite")
    client = flask_app.test_client()
    page = client.get(f"/accept-invite?token={link}").get_data(as_text=True)
    assert "Default organization" in page and "Your name" in page
    mismatch = post(client, "/accept-invite", token=link, name="Hana", password=ACCOUNT_PASSWORD, confirm_password="other")
    assert "do not match" in mismatch.get_data(as_text=True)
    done = post(client, "/accept-invite", token=link, name="Hana Head", password=ACCOUNT_PASSWORD,
                confirm_password=ACCOUNT_PASSWORD)
    assert done.headers["Location"].endswith("/account/mfa/setup")
    user = accounts.find_user("head@school.example.org")
    membership = accounts.membership_of(user["id"])
    assert (membership["org_id"], membership["role"], membership["status"]) == (DEFAULT_ORG_ID, "admin", "active")
    assert user["email_verified_at"], "the link proved the address"
    assert client.get("/known").headers["Location"].endswith("/account/mfa/setup")
    assert flask_app.test_client().get(f"/accept-invite?token={link}").status_code == 400, "works once"
    assert "already has an administrator" in invite(owner_client, DEFAULT_ORG_ID, "second@example.org")
    assert "Invite admin" not in owner_client.get("/platform").get_data(as_text=True)
    actions = {e["action"] for e in privacy.audit_entries(DEFAULT_ORG_ID)}
    assert {"admin_invited", "admin_invite_accepted"} <= actions


def test_an_existing_member_accepts_with_their_password(owner_client, db):
    mo = make_user("mo@example.org", role="member")
    invite(owner_client, DEFAULT_ORG_ID, "mo@example.org")
    link = link_in(emails(to="mo@example.org")[-1], "/accept-invite")
    client = flask_app.test_client()
    assert "already have an account" in client.get(f"/accept-invite?token={link}").get_data(as_text=True)
    wrong = post(client, "/accept-invite", token=link, password="not the password")
    assert "password is not right" in wrong.get_data(as_text=True) and accounts.membership_of(mo)["role"] == "member"
    assert post(client, "/accept-invite", token=link, password=ACCOUNT_PASSWORD).status_code == 302
    assert accounts.membership_of(mo)["role"] == "admin"


def test_only_one_of_several_invitations_makes_the_admin(owner_client, db):
    invite(owner_client, DEFAULT_ORG_ID, "first@example.org")
    invite(owner_client, DEFAULT_ORG_ID, "second@example.org")
    first = link_in(emails(to="first@example.org")[-1], "/accept-invite")
    second = link_in(emails(to="second@example.org")[-1], "/accept-invite")
    client = flask_app.test_client()
    post(client, "/accept-invite", token=first, name="First", password=ACCOUNT_PASSWORD, confirm_password=ACCOUNT_PASSWORD)
    other = flask_app.test_client()
    assert other.get(f"/accept-invite?token={second}").status_code == 400
    assert post(other, "/accept-invite", token=second, name="Second", password=ACCOUNT_PASSWORD,
                confirm_password=ACCOUNT_PASSWORD).status_code == 400
    assert accounts.find_user("second@example.org") is None


def test_invitations_that_cannot_work_are_refused(owner_client, db):
    other_org = add_org(db, "Other", "other")
    make_user("taken@example.org", role="member", org_id=other_org)
    assert "another organization" in invite(owner_client, DEFAULT_ORG_ID, "taken@example.org")
    assert "cannot also be" in invite(owner_client, DEFAULT_ORG_ID, "owner@example.org")
    waiting = add_org(db, "Waiting", "waiting", status="pending")
    assert "active organization" in invite(owner_client, waiting, "x@example.org")
    assert "was emailed" not in invite(owner_client, DEFAULT_ORG_ID, "not-an-address")
    assert not emails(to="taken@example.org") and not emails(to="x@example.org")


def test_a_disabled_admin_does_not_count(owner_client, db):
    ada = make_user("ada@example.org", role="admin")
    assert "already has an administrator" in invite(owner_client, DEFAULT_ORG_ID, "new@example.org")
    accounts.disable(ada)
    assert "was emailed" in invite(owner_client, DEFAULT_ORG_ID, "new@example.org")


def test_invitation_link_is_checked_before_use(client, db):
    assert client.get("/accept-invite?token=nothing").status_code == 400
    assert post(client, "/accept-invite", token="nothing", name="X", password=ACCOUNT_PASSWORD,
                confirm_password=ACCOUNT_PASSWORD).status_code == 400


def test_new_admin_sets_up_mfa_then_works(owner_client, db):
    invite(owner_client, DEFAULT_ORG_ID, "head@example.org")
    link = link_in(emails(to="head@example.org")[-1], "/accept-invite")
    client = flask_app.test_client()
    post(client, "/accept-invite", token=link, name="Hana", password=ACCOUNT_PASSWORD, confirm_password=ACCOUNT_PASSWORD)
    html = client.get("/account/mfa/setup").get_data(as_text=True)
    key = re.search(r'class="mfa-key">([A-Z2-7 ]+)<', html).group(1).replace(" ", "")
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    client.post("/account/mfa/setup", data={"code": pyotp.TOTP(key).now(), "csrf_token": token})
    assert client.get("/members").status_code == 200


def test_owner_setup_works_without_any_account(client, db):
    assert client.get("/login").status_code == 503
    token = token_from(run("setup-token").output, "/setup")
    post(client, "/setup", **owner_form(token))
    enable_mfa(accounts.find_user("olive@example.org")["id"])
    assert client.get("/platform").status_code == 200
    assert client.get("/login").status_code == 200


# ---------------------------------------------------------------- races (both requests passed the page's check)

def test_two_requests_with_one_setup_link_make_one_owner(db):
    token = owner.issue_setup_token()
    assert owner.setup_link_valid(token)
    assert owner.create_owner(token, "first@example.org", "First", ACCOUNT_PASSWORD)
    assert owner.create_owner(token, "second@example.org", "Second", ACCOUNT_PASSWORD) is None
    with pytest.raises(owner.OwnerError):
        owner.issue_setup_token()
    assert accounts.find_user("second@example.org") is None


def test_a_second_setup_link_cannot_make_a_second_owner(db):
    token = tokens.issue(tokens.OWNER_SETUP)
    make_user("existing@example.org", owner=True)
    assert owner.create_owner(token, "late@example.org", "Late", ACCOUNT_PASSWORD) is None
    assert accounts.find_user("late@example.org") is None


def test_two_invitations_accepted_at_once_make_one_admin(db, monkeypatch):
    first = tokens.issue(tokens.ADMIN_INVITE, data={"org_id": DEFAULT_ORG_ID, "email": "first@example.org"}, replace=False)
    second = tokens.issue(tokens.ADMIN_INVITE, data={"org_id": DEFAULT_ORG_ID, "email": "second@example.org"}, replace=False)
    offers = {first: owner.invitation(first), second: owner.invitation(second)}   # both checked before either is used
    monkeypatch.setattr(owner, "invitation", lambda token: offers[token])
    assert owner.accept_invitation(first, "First", ACCOUNT_PASSWORD)
    assert owner.accept_invitation(second, "Second", ACCOUNT_PASSWORD) is None
    assert accounts.find_user("second@example.org") is None
