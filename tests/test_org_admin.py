"""Phase 5f: organization admin settings (check-in windows, time zone), the
audit-log split, an access matrix covering every route, and a sweep that tries
every admin route against another organization's data."""
import re
import sqlite3
from datetime import date, time, timedelta

import pytest

from app.models import migrations
from app.models.db import DEFAULT_ORG_ID
from app.services import analytics as an
from app.services import organizations as orgs
from app.services import privacy
from conftest import add_org, add_person, csrf_from, fake_encoding, flask_app, make_user, sign_in

MON = date(2026, 11, 16)


def save_schedule(admin, **fields):
    data = {"csrf_token": csrf_from(admin, "/schedule"), "day0": "on", "start0": "08:00", "grace0": "5", **fields}
    return admin.post("/schedule", data=data, follow_redirects=True)


# ---------------------------------------------------------------- schema

def test_v8_database_gains_check_in_windows(tmp_path):
    path = str(tmp_path / "v8.db")
    conn = sqlite3.connect(path)
    conn.executescript(migrations._V8_SCHEMA)
    conn.executescript("""
        INSERT INTO organizations (id, name, slug, status, timezone, created_at) VALUES (1, 'D', 'default', 'active', 'UTC', 'x');
        INSERT INTO schedule (org_id, weekday, start_time, grace_minutes) VALUES (1, 0, '08:00', 5);
        INSERT INTO schedule_exceptions (org_id, date, start_time, note) VALUES (1, '2026-12-25', NULL, 'Holiday');
        PRAGMA user_version = 8;
    """)
    conn.close()
    assert migrations.init_db(path)
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT start_time, opens_time, closes_time FROM schedule").fetchall() == [("08:00", None, None)]
        assert conn.execute("SELECT note, opens_time, closes_time FROM schedule_exceptions").fetchall() == [
            ("Holiday", None, None)]
    finally:
        conn.close()


# ---------------------------------------------------------------- check-in windows

def test_admin_sets_a_check_in_window(admin, db):
    html = save_schedule(admin, opens0="07:30", closes0="09:00").get_data(as_text=True)
    assert "Schedule saved." in html
    assert db.execute("SELECT start_time, grace_minutes, opens_time, closes_time FROM schedule") == [
        {"start_time": "08:00", "grace_minutes": 5, "opens_time": "07:30", "closes_time": "09:00"}]
    page = admin.get("/schedule").get_data(as_text=True)
    assert 'value="07:30"' in page and 'value="09:00"' in page
    entry = privacy.audit_entries(DEFAULT_ORG_ID, "schedule_updated")[0]
    assert entry["details"]["days"]["Monday"] == "08:00 +5 min, check-in 07:30-09:00"


def test_empty_window_means_no_limit(admin, db):
    save_schedule(admin)
    assert db.execute("SELECT opens_time, closes_time FROM schedule") == [{"opens_time": None, "closes_time": None}]
    session = an.session_days(an.load_schedule(DEFAULT_ORG_ID), MON, MON)[MON]
    assert not session.has_window and session.window_state(time(23, 59)) == "open"


@pytest.mark.parametrize("fields, message", [
    ({"opens0": "08:30"}, "must open at or before the start time"),
    ({"closes0": "08:00"}, "must be after the start time"),
    ({"closes0": "07:00"}, "must be after the start time"),
    ({"opens0": "25:99"}, "valid time when check-in opens"),
    ({"closes0": "noon"}, "valid check-in deadline"),
])
def test_invalid_windows_are_refused(admin, db, fields, message):
    save_schedule(admin, opens0="", closes0="")
    html = save_schedule(admin, **fields).get_data(as_text=True)
    assert message in html
    assert db.execute("SELECT opens_time, closes_time FROM schedule") == [{"opens_time": None, "closes_time": None}], \
        "an invalid form leaves the saved schedule unchanged"


def test_exception_with_its_own_window(admin, db):
    token = csrf_from(admin, "/schedule")
    admin.post("/schedule/exceptions", data={"csrf_token": token, "date": "2026-12-26", "kind": "session",
                                             "start": "10:00", "opens": "09:30", "closes": "11:00", "grace": "0"})
    row = db.execute("SELECT start_time, opens_time, closes_time FROM schedule_exceptions")[0]
    assert (row["start_time"], row["opens_time"], row["closes_time"]) == ("10:00", "09:30", "11:00")
    assert "check-in 09:30–11:00" in admin.get("/schedule").get_data(as_text=True)
    bad = admin.post("/schedule/exceptions", data={"csrf_token": token, "date": "2026-12-27", "kind": "session",
                                                   "start": "10:00", "closes": "09:00"}, follow_redirects=True)
    assert "must be after the start time" in bad.get_data(as_text=True)
    assert len(db.execute("SELECT * FROM schedule_exceptions")) == 1


def test_sessions_carry_their_window():
    schedule = an.Schedule({0: (time(8), 5, time(7, 30), time(9))},
                           {MON + timedelta(days=7): (time(10), None, "Late start", None, time(11))})
    weekly = an.session_days(schedule, MON, MON)[MON]
    assert (weekly.opens, weekly.closes) == (time(7, 30), time(9))
    assert [weekly.window_state(t) for t in (time(7), time(7, 30), time(8, 59), time(9))] == [
        "upcoming", "open", "open", "closed"]
    exception = an.session_days(schedule, MON + timedelta(days=7), MON + timedelta(days=7))[MON + timedelta(days=7)]
    assert (exception.start, exception.opens, exception.closes) == (time(10), None, time(11)), \
        "an exception's window is its own"


def test_admin_page_shows_the_window(admin, db):
    save_schedule(admin, opens0="07:30", closes0="09:00")
    html = admin.get(f"/admin?date={MON.isoformat()}").get_data(as_text=True)
    assert "check-in" in html and "07:30 AM" in html and "09:00 AM" in html


# ---------------------------------------------------------------- time zone

def test_admin_changes_the_time_zone(admin, db):
    token = csrf_from(admin, "/organization")
    admin.post("/organization", data={"csrf_token": token, "action": "timezone", "timezone": "Asia/Tokyo"})
    assert orgs.get_org(DEFAULT_ORG_ID)["timezone"] == "Asia/Tokyo"
    assert "Asia/Tokyo" in admin.get("/schedule").get_data(as_text=True)
    entry = privacy.audit_entries(DEFAULT_ORG_ID, "org_timezone_changed")[0]
    assert entry["details"]["to"] == "Asia/Tokyo"
    html = admin.post("/organization", data={"csrf_token": token, "action": "timezone", "timezone": "Mars/Base"},
                      follow_redirects=True).get_data(as_text=True)
    assert "not a known time zone" in html and orgs.get_org(DEFAULT_ORG_ID)["timezone"] == "Asia/Tokyo"


def test_time_zone_change_only_affects_the_admins_organization(admin, db):
    other = add_org(db, "Other", "other", timezone="Europe/Paris")
    token = csrf_from(admin, "/organization")
    admin.post("/organization", data={"csrf_token": token, "action": "timezone", "timezone": "Asia/Tokyo"})
    assert orgs.get_org(other)["timezone"] == "Europe/Paris"


# ---------------------------------------------------------------- audit log split

def test_privacy_page_shows_only_this_organizations_events(admin, db):
    privacy.audit("faces_encrypted", "cli", details={"rows": 3})
    other = add_org(db, "Other", "other")
    privacy.audit("schedule_updated", "admin", org_id=other, details={"days": {"Friday": "elsewhere"}})
    html = admin.get("/privacy").get_data(as_text=True)
    assert "Face data encrypted" not in html.split("Audit log", 1)[1].split("</select>", 1)[1]
    assert "elsewhere" not in html
    assert "Signed in" in html


def test_owner_sees_platform_events(db):
    privacy.audit("faces_encrypted", "cli", details={"rows": 3})
    privacy.audit("schedule_updated", "admin", org_id=DEFAULT_ORG_ID, details={"days": {"Friday": "org only"}})
    make_user("owner@example.org", owner=True)
    owner = flask_app.test_client()
    sign_in(owner, "owner@example.org")
    html = owner.get("/platform/audit").get_data(as_text=True)
    assert "Face data encrypted" in html and "org only" not in html
    filtered = owner.get("/platform/audit?action=faces_encrypted").get_data(as_text=True)
    assert "rows: 3" in filtered


def test_failed_sign_in_for_an_organizations_account_goes_to_its_log(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org", "wrong password!")
    sign_in(client, "nobody@example.org", "wrong password!")
    assert [e["details"]["email"] for e in privacy.audit_entries(DEFAULT_ORG_ID, "login_failed")] == ["ana@example.org"]
    assert [e["details"]["email"] for e in privacy.platform_audit_entries("login_failed")] == ["nobody@example.org"]


# ---------------------------------------------------------------- access matrix

# Every endpoint and who may use it. A new route must be added here, which
# makes its access rule a conscious decision.
ACCESS = {
    "static": "public", "public.index": "public", "public.healthz": "public", "auth.login": "public",
    "auth.logout": "public", "kiosk.video_feed": "public",
    "organizations.request_organization": "public", "members.join": "public", "auth.signup": "public",
    "auth.verify_email": "public", "auth.forgot_password": "public", "auth.reset_password": "public",
    "auth.confirm_email_change": "public", "auth.verify_pending": "account", "auth.resend_verification": "account",
    "auth.account": "account", "auth.confirm": "account", "auth.security": "account",
    "auth.revoke_session": "account", "auth.revoke_other_sessions": "account", "auth.login_mfa": "public",
    "auth.mfa_setup": "account", "auth.new_recovery_codes": "account", "auth.mfa_disable": "account",
    "members.own_face": "member", "members.own_face_status": "member", "kiosk.self_enroll_frame": "member",
    "kiosk.attendance_page": "member", "kiosk.attendance_status": "member", "kiosk.attendance_frame": "member",
    "kiosk.attendance_done": "member",
    "reports.admin_home": "admin", "reports.export_attendance": "admin", "reports.dashboard": "admin",
    "reports.export_dashboard": "admin", "people.known": "admin", "people.person_detail": "admin",
    "people.edit_person": "admin", "people.remove": "admin", "people.register": "admin",
    "people.register_status": "admin", "kiosk.register_frame": "admin", "schedule.schedule": "admin",
    "schedule.add_schedule_exception": "admin", "schedule.delete_schedule_exception": "admin",
    "privacy.privacy_page": "admin", "organizations.settings": "admin", "members.member_list": "admin",
    "members.member_action": "admin",
    "platform.platform_home": "owner", "platform.platform_audit": "owner", "platform.decide": "owner",
    "platform.platform_accounts": "owner", "platform.account_action": "owner", "platform.invite_admin": "owner",
    "members.own_attendance": "member",
    "passkeys.new_passkey": "account", "passkeys.registration_options": "account", "passkeys.register": "account",
    "passkeys.delete": "account", "passkeys.login_options": "public", "passkeys.login": "public",
    "setup.owner_setup": "public", "setup.recover_owner": "public", "setup.accept_invite": "public",
}
ALLOWED = {"public": {"anonymous", "member", "admin", "owner"}, "account": {"member", "admin", "owner"},
           "member": {"member", "admin"}, "admin": {"admin"}, "owner": {"owner"}}


def test_every_route_has_a_declared_access_level():
    endpoints = {rule.endpoint for rule in flask_app.url_map.iter_rules()}
    assert endpoints == set(ACCESS), f"undeclared: {endpoints - set(ACCESS)}; stale: {set(ACCESS) - endpoints}"


@pytest.fixture
def clients(db):
    """Signed-in sessions for each role, all in the Default organization except the owner."""
    pid = add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    result = {"anonymous": flask_app.test_client()}
    for role, kwargs in {"member": {"role": "member"}, "admin": {"role": "admin"}, "owner": {"owner": True}}.items():
        make_user(f"{role}@example.org", **kwargs)
        result[role] = flask_app.test_client()
        assert sign_in(result[role], f"{role}@example.org").status_code == 302
    return result, pid


def url_for_rule(rule, pid):
    values = {"person_id": pid, "user_id": 1, "org_id": DEFAULT_ORG_ID, "day": "2026-12-25", "decision": "approve",
              "action": "approve", "mode": "selfie", "filename": "styles.css",
              "session_id": "not-a-session", "passkey_id": 1}
    return re.sub(r"<(?:[a-z]+:)?([a-z_]+)>", lambda m: str(values[m.group(1)]), rule.rule)


def test_access_matrix_is_enforced(clients):
    sessions, pid = clients
    for rule in flask_app.url_map.iter_rules():
        level = ACCESS[rule.endpoint]
        if level == "public":
            continue
        url = url_for_rule(rule, pid)
        method = "GET" if "GET" in rule.methods else "POST"
        for who, client in sessions.items():
            token = csrf_from(client, "/join" if who == "anonymous" else "/account")
            response = client.open(url, method=method, data={"csrf_token": token}, headers={"X-CSRF-Token": token})
            allowed = who in ALLOWED[level]
            # A member got past access control when check-in only stops them for their own
            # situation (no face registered yet, window not open).
            past_access = response.is_json and (response.get_json() or {}).get("error") in {"no_face", "closed"}
            refused = not past_access and (response.status_code in (401, 403) or (
                response.status_code == 302 and "/login" in response.headers.get("Location", "")))
            assert refused != allowed, f"{who} {method} {url} ({level}) -> {response.status_code}"


# ---------------------------------------------------------------- cross-organization sweep

@pytest.fixture
def two_orgs(db):
    """Organization A (Default) with data, and a signed-in admin of organization B."""
    pid = add_person(db, "Ana", "Uwase", "0781111111", fake_encoding(1))
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, ?, ?, '08:00:00')",
               pid, orgs.org_today(DEFAULT_ORG_ID).isoformat())
    db.execute("INSERT INTO schedule_exceptions (org_id, date, start_time, note) VALUES (1, '2026-12-25', NULL, 'SecretHoliday')")
    member = make_user("member-a@example.org", "Member Ofa", role="member")
    other = add_org(db, "Org B", "org-b")
    make_user("admin-b@example.org", role="admin", org_id=other)
    admin_b = flask_app.test_client()
    sign_in(admin_b, "admin-b@example.org")
    return admin_b, pid, member


SECRETS = ("Uwase", "0781111111", "SecretHoliday", "member-a@example.org", "Member Ofa")


def test_admin_of_another_organization_sees_nothing_on_any_page(two_orgs):
    admin_b, pid, member = two_orgs
    for rule in flask_app.url_map.iter_rules():
        if ACCESS[rule.endpoint] != "admin" or "GET" not in rule.methods:
            continue
        url = url_for_rule(rule, pid).replace("/members/1/", f"/members/{member}/")
        body = admin_b.get(url).get_data(as_text=True)
        for secret in SECRETS:
            assert secret not in body, f"{url} shows {secret}"


def test_admin_of_another_organization_changes_nothing(two_orgs, db):
    admin_b, pid, member = two_orgs
    token = csrf_from(admin_b, "/known")
    attempts = [
        (f"/person/{pid}/edit", {"first_name": "X", "last_name": "Y", "contact": "1"}),
        ("/remove", {"person_id": pid}),
        ("/schedule/exceptions/2026-12-25/delete", {}),
        (f"/members/{member}/remove", {}),
        (f"/members/{member}/reset-face", {}),
    ]
    for url, data in attempts:
        admin_b.post(url, data={"csrf_token": token, **data})
    assert db.execute("SELECT first_name, last_name, contact FROM people WHERE id = ?", pid) == [
        {"first_name": "Ana", "last_name": "Uwase", "contact": "0781111111"}]
    assert db.execute("SELECT COUNT(*) AS n FROM face_encodings WHERE person_id = ?", pid)[0]["n"] == 1
    assert db.execute("SELECT note FROM schedule_exceptions WHERE org_id = 1") == [{"note": "SecretHoliday"}]
    assert db.execute("SELECT org_id FROM memberships WHERE user_id = ?", member) == [{"org_id": DEFAULT_ORG_ID}]
