"""PR 6e: admins promote and demote members (never the last admin), and members see their own attendance."""
from datetime import timedelta

from app.models.db import DEFAULT_ORG_ID
from app.services import accounts, members, mfa, privacy
from app.services.organizations import org_today
from conftest import (add_member_person, add_org, add_person, csrf_from, emails, enable_mfa, fake_encoding,
                      flask_app, make_user, sign_in)


def act(client, user_id, action):
    return client.post(f"/members/{user_id}/{action}", data={"csrf_token": csrf_from(client, "/account")},
                       follow_redirects=True)


def role_of(user_id):
    return accounts.membership_of(user_id)["role"]


# ---------------------------------------------------------------- promoting

def test_admin_makes_a_member_an_administrator(admin, db):
    mo = make_user("mo@example.org", "Mo Member", role="member")
    mo_client = flask_app.test_client()
    sign_in(mo_client, "mo@example.org")
    assert "Make administrator" in admin.get("/members").get_data(as_text=True)
    html = act(admin, mo, "promote").get_data(as_text=True)
    assert "is now an administrator" in html and role_of(mo) == "admin"
    assert mo_client.get("/members").headers["Location"].endswith("/account/mfa/setup"), \
        "a new admin sets up two-step verification before anything else"
    enable_mfa(mo)
    assert mo_client.get("/members").status_code == 200
    assert emails(to="mo@example.org")[-1]["Subject"] == "You are now an administrator of Default organization"
    entry = privacy.audit_entries(DEFAULT_ORG_ID, "member_promoted")[0]
    assert entry["details"]["email"] == "mo@example.org"


def test_only_approved_verified_enabled_members_can_be_promoted(admin, db):
    pending = make_user("pending@example.org", role="member")
    db.execute("UPDATE memberships SET status = 'pending' WHERE user_id = ?", pending)
    assert "Approve this person" in act(admin, pending, "promote").get_data(as_text=True)
    disabled = make_user("off@example.org", role="member")
    accounts.disable(disabled)
    assert "cannot be made an administrator" in act(admin, disabled, "promote").get_data(as_text=True)
    unverified = make_user("new@example.org", role="member", verified=False)
    assert "cannot be made an administrator" in act(admin, unverified, "promote").get_data(as_text=True)
    assert {role_of(u) for u in (pending, disabled, unverified)} == {"member"}


def test_admins_of_another_organization_cannot_be_touched(admin, db):
    other = add_org(db, "Other", "other")
    outsider = make_user("outsider@example.org", role="member", org_id=other)
    outsider_admin = make_user("boss@other.example.org", role="admin", org_id=other)
    make_user("helper@other.example.org", role="admin", org_id=other)
    assert act(admin, outsider, "promote").status_code == 404
    assert act(admin, outsider_admin, "demote").status_code == 404
    assert role_of(outsider) == "member" and role_of(outsider_admin) == "admin"


# ---------------------------------------------------------------- demoting

def test_admin_makes_another_admin_a_member(admin, db):
    second = make_user("second@example.org", "Sam Second", role="admin")
    second_client = flask_app.test_client()
    sign_in(second_client, "second@example.org")
    assert "Make member" in admin.get("/members").get_data(as_text=True)
    assert "is now a member" in act(admin, second, "demote").get_data(as_text=True)
    assert role_of(second) == "member"
    assert second_client.get("/members").status_code == 403, "admin pages close at once"
    assert mfa.enabled(accounts.get_user(second)), "two-step verification stays on"
    assert emails(to="second@example.org")[-1]["Subject"].startswith("You are no longer an administrator")
    assert privacy.audit_entries(DEFAULT_ORG_ID, "admin_demoted")


def test_the_last_administrator_cannot_be_demoted(admin, db):
    me = accounts.find_user("admin@example.org")["id"]
    page = admin.get("/members").get_data(as_text=True)
    assert "Step down" not in page and "Make member" not in page, "no button for the only admin"
    assert "last administrator" in act(admin, me, "demote").get_data(as_text=True)
    assert role_of(me) == "admin"


def test_a_disabled_admin_does_not_count_as_the_one_left(admin, db):
    me = accounts.find_user("admin@example.org")["id"]
    other = make_user("second@example.org", role="admin")
    accounts.disable(other)
    assert "last administrator" in act(admin, me, "demote").get_data(as_text=True)
    assert role_of(me) == "admin"
    assert "is now a member" in act(admin, other, "demote").get_data(as_text=True), \
        "a disabled admin can be demoted while an active one remains"


def test_an_admin_can_step_down_when_another_remains(admin, db):
    me = accounts.find_user("admin@example.org")["id"]
    make_user("second@example.org", role="admin")
    assert "Step down" in admin.get("/members").get_data(as_text=True)
    response = admin.post(f"/members/{me}/demote", data={"csrf_token": csrf_from(admin, "/members")})
    assert response.headers["Location"].endswith("/account") and role_of(me) == "member"
    assert admin.get("/members").status_code == 403


def test_two_admins_demoting_each_other_leave_one(db):
    first = make_user("first@example.org", role="admin")
    second = make_user("second@example.org", role="admin")
    # Both checks pass on their own; the statement re-checks, so only one demotion happens.
    members.demote(DEFAULT_ORG_ID, first)
    try:
        members.demote(DEFAULT_ORG_ID, second)
    except members.MemberError as error:
        assert "last administrator" in str(error)
    assert sorted([role_of(first), role_of(second)]) == ["admin", "member"]


def test_role_changes_need_a_recent_check(admin, db):
    import time
    mo = make_user("mo@example.org", role="member")
    with admin.session_transaction() as sess:
        sess["auth_at"] = time.time() - 3600
    response = admin.post(f"/members/{mo}/promote", data={"csrf_token": csrf_from(admin, "/members")})
    assert "/account/confirm" in response.headers["Location"] and role_of(mo) == "member"


def test_members_cannot_change_roles(client, db):
    make_user("admin@example.org", role="admin")
    target = make_user("other@example.org", role="member")
    mo = make_user("mo@example.org", role="member")
    sign_in(client, "mo@example.org")
    for user_id, action in ((target, "promote"), (mo, "promote")):
        response = client.post(f"/members/{user_id}/{action}", data={"csrf_token": csrf_from(client, "/account")})
        assert response.status_code == 403
    assert role_of(target) == role_of(mo) == "member"


# ---------------------------------------------------------------- own attendance

def check_in(db, person_id, day, time="08:05:00", org_id=DEFAULT_ORG_ID):
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (?, ?, ?, ?)",
               org_id, person_id, day.isoformat(), time)


def test_a_member_sees_only_their_own_attendance(client, db):
    today = org_today(DEFAULT_ORG_ID)
    other = add_person(db, "Olga", "Other", None, fake_encoding(2))
    check_in(db, other, today - timedelta(days=2), "07:01:00")
    me = add_member_person(client, db, "Mia", "Member", None, fake_encoding(1))
    check_in(db, me, today - timedelta(days=1), "08:05:00")
    check_in(db, me, today - timedelta(days=200), "09:09:00")   # older than 90 days
    response = client.get("/account/attendance")
    html = response.get_data(as_text=True)
    assert response.status_code == 200 and "My attendance" in html
    assert (today - timedelta(days=1)).strftime("%d %b %Y") in html
    # The other person's check-in day is a session day, so it shows as this member's absence,
    # but never the other person's time or name.
    assert "07:01" not in html and "7:01" not in html and "Olga" not in html
    assert "Absent" in html
    assert "See my attendance" in client.get("/account").get_data(as_text=True)
    assert 'href="/account/attendance"' in html, "in the navigation"


def test_the_page_takes_no_person_from_the_request(client, db):
    today = org_today(DEFAULT_ORG_ID)
    other = add_person(db, "Olga", "Other", None, fake_encoding(2))
    check_in(db, other, today - timedelta(days=2), "07:01:00")
    add_member_person(client, db, "Mia", "Member", None, fake_encoding(1))
    html = client.get(f"/account/attendance?person_id={other}").get_data(as_text=True)
    assert "07:01" not in html and "7:01" not in html


def test_without_a_registered_face_the_page_explains(client, db):
    make_user("mo@example.org", role="member")
    sign_in(client, "mo@example.org")
    html = client.get("/account/attendance").get_data(as_text=True)
    assert "Register your face" in html


def test_admins_with_a_face_see_their_own_attendance_too(client, db):
    today = org_today(DEFAULT_ORG_ID)
    me = add_member_person(client, db, "Ada", "Admin", None, fake_encoding(3))
    db.execute("UPDATE memberships SET role = 'admin'")
    enable_mfa(db.execute("SELECT user_id FROM memberships")[0]["user_id"])
    check_in(db, me, today)
    html = client.get("/account/attendance").get_data(as_text=True)
    assert today.strftime("%d %b %Y") in html


def test_pending_members_and_the_owner_have_no_attendance_page(db):
    pending = make_user("p@example.org", role="member")
    db.execute("UPDATE memberships SET status = 'pending' WHERE user_id = ?", pending)
    client = flask_app.test_client()
    sign_in(client, "p@example.org")
    assert client.get("/account/attendance").status_code == 403
    make_user("owner@example.org", owner=True)
    owner_client = flask_app.test_client()
    sign_in(owner_client, "owner@example.org")
    assert owner_client.get("/account/attendance").status_code == 403
    assert "My attendance" not in owner_client.get("/platform").get_data(as_text=True)


def test_a_removed_member_no_longer_sees_their_old_record(admin, db):
    today = org_today(DEFAULT_ORG_ID)
    mia_client = flask_app.test_client()
    person = add_member_person(mia_client, db, "Mia", "Member", None, fake_encoding(1))
    check_in(db, person, today)
    mia = accounts.find_user("mia.member@example.org")["id"]
    act(admin, mia, "remove")
    assert mia_client.get("/account/attendance").status_code == 403


def test_the_promotion_statement_rechecks_the_member(db):
    """If the account changes between the page's checks and the update (it is disabled,
    or loses its approval), the update itself refuses."""
    from app.models import users as users_model
    pending = make_user("pending@example.org", role="member")
    db.execute("UPDATE memberships SET status = 'pending' WHERE user_id = ?", pending)
    disabled = make_user("off@example.org", role="member")
    accounts.disable(disabled)
    unverified = make_user("new@example.org", role="member", verified=False)
    for user_id in (pending, disabled, unverified):
        assert users_model.promote_member(DEFAULT_ORG_ID, user_id) is False
        assert role_of(user_id) == "member"
    assert users_model.promote_member(DEFAULT_ORG_ID, make_user("ok@example.org", role="member")) is True
