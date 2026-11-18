"""Phase 5b: organizations in the schema, the v4 -> v5 upgrade, time zones and
isolation between organizations' data."""
import sqlite3
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from app.services import organizations
from app.services import privacy
from app import timezones
from app.models import db as db_module
from app.models import migrations
from app.security import face_encryption
from app.services import attendance as attendance_service
from app.services import faces as faces_service
from conftest import flask_app
from conftest import add_org, add_person, csrf_from, default_gallery, fake_encoding, make_user, sign_in

DEFAULT = db_module.DEFAULT_ORG_ID
_open = []


def connect(path):
    """sqlite3.connect, closed again after the test."""
    conn = sqlite3.connect(path)
    _open.append(conn)
    return conn


@pytest.fixture(autouse=True)
def close_connections():
    yield
    while _open:
        _open.pop().close()


# ---------------------------------------------------------------- schema and upgrade

def make_v4_db(path):
    """A version-4 database with one of everything, as V1-era installs have."""
    conn = connect(path)
    conn.executescript(migrations._V4_SCHEMA)
    enc = face_encryption.encode_face(fake_encoding(1))
    conn.executescript("""
        INSERT INTO people (id, first_name, last_name, contact, created_at)
            VALUES (3, 'Elise', 'Mucyo', '0781234567', '2026-01-05'), (8, 'Ana', 'Uwase', NULL, '2026-02-01');
        INSERT INTO attendance (id, person_id, date, time) VALUES
            (40, 3, '2026-11-16', '08:01:00'), (41, 8, '2026-11-16', '08:20:00'), (42, 3, '2026-11-17', '07:59:00');
        INSERT INTO consents (person_id, version, text_sha256, given_at, recorded_by)
            VALUES (3, '2026-11-18', 'abc', '2026-01-05T08:00:00', 'admin');
        INSERT INTO audit_log (at, actor, action, person_id) VALUES ('2026-11-17T09:00:00', 'admin', 'login', NULL);
        INSERT INTO schedule (weekday, start_time, grace_minutes) VALUES (0, '08:00', 5), (2, '09:00', 10);
        INSERT INTO schedule_exceptions (date, start_time, grace_minutes, note) VALUES ('2026-12-25', NULL, NULL, 'Holiday');
    """)
    conn.execute("INSERT INTO face_encodings (person_id, encoding, created_at) VALUES (3, ?, '2026-01-05T08:00:00')", (enc,))
    # A deleted check-in: its id (43) must never be reused.
    conn.execute("INSERT INTO attendance (id, person_id, date, time) VALUES (43, 8, '2026-11-17', '08:00:00')")
    conn.execute("DELETE FROM attendance WHERE id = 43")
    conn.execute("PRAGMA user_version = 4")
    conn.commit()
    conn.close()


def rows(conn, sql):
    return conn.execute(sql).fetchall()


def test_fresh_database_has_the_default_organization(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFAULT_TIMEZONE", "Africa/Kigali")
    path = str(tmp_path / "new.db")
    migrations.init_db(path)
    conn = connect(path)
    assert rows(conn, "SELECT id, name, slug, status, timezone FROM organizations") == [
        (DEFAULT, "Default organization", "default", "active", "Africa/Kigali")]


def test_v4_database_moves_into_the_default_organization(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFAULT_TIMEZONE", "Africa/Kigali")
    path = str(tmp_path / "v4.db")
    make_v4_db(path)

    backup = migrations.init_db(path)
    assert backup and connect(backup).execute("PRAGMA user_version").fetchone()[0] == 4

    conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == migrations.SCHEMA_VERSION
    assert rows(conn, "SELECT id, status, timezone FROM organizations") == [(DEFAULT, "active", "Africa/Kigali")]
    # Every record keeps its id and data, now filed under the Default organization.
    assert rows(conn, "SELECT id, org_id, first_name, contact, created_at FROM people ORDER BY id") == [
        (3, DEFAULT, "Elise", "0781234567", "2026-01-05"), (8, DEFAULT, "Ana", None, "2026-02-01")]
    assert rows(conn, "SELECT id, org_id, person_id, date, time FROM attendance ORDER BY id") == [
        (40, DEFAULT, 3, "2026-11-16", "08:01:00"), (41, DEFAULT, 8, "2026-11-16", "08:20:00"),
        (42, DEFAULT, 3, "2026-11-17", "07:59:00")]
    assert rows(conn, "SELECT org_id, weekday, start_time, grace_minutes FROM schedule ORDER BY weekday") == [
        (DEFAULT, 0, "08:00", 5), (DEFAULT, 2, "09:00", 10)]
    assert rows(conn, "SELECT org_id, date, note FROM schedule_exceptions") == [(DEFAULT, "2026-12-25", "Holiday")]
    assert rows(conn, "SELECT org_id, action FROM audit_log") == [(DEFAULT, "login")]
    assert rows(conn, "SELECT person_id FROM face_encodings") == [(3,)]
    assert rows(conn, "SELECT person_id FROM consents") == [(3,)]
    assert rows(conn, "PRAGMA foreign_key_check") == []
    # Faces and consents still point at people, and deleting a person still cascades.
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("DELETE FROM people WHERE id = 3")
    assert rows(conn, "SELECT COUNT(*) FROM face_encodings") == [(0,)]
    assert rows(conn, "SELECT COUNT(*) FROM consents") == [(0,)]
    assert rows(conn, "SELECT person_id FROM attendance") == [(8,)]
    # New check-ins continue after the highest id ever used, including deleted ones.
    conn.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, 8, '2026-11-18', '08:00:00')")
    assert conn.execute("SELECT MAX(id) FROM attendance").fetchone()[0] == 44


def test_upgraded_database_works_in_the_app(tmp_path, monkeypatch, client):
    path = str(tmp_path / "v4.db")
    make_v4_db(path)
    monkeypatch.setenv("ATTENDANCE_DB", path)
    monkeypatch.setattr(db_module, "_db", None)
    make_user("admin@example.org", role="admin")
    sign_in(client, "admin@example.org")
    admin = client
    html = admin.get("/known").get_data(as_text=True)
    assert "Mucyo" in html and "Uwase" in html
    assert admin.get("/person/3").status_code == 200
    assert default_gallery().match(fake_encoding(1)).person_id == 3


def test_invalid_default_timezone_stops_the_upgrade(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFAULT_TIMEZONE", "Mars/Olympus")
    path = str(tmp_path / "v4.db")
    make_v4_db(path)
    with pytest.raises(RuntimeError, match="DEFAULT_TIMEZONE"):
        migrations.init_db(path)
    conn = connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
    assert "org_id" not in {r[1] for r in conn.execute("PRAGMA table_info(people)")}


def test_default_timezone_falls_back_to_the_server_zone(monkeypatch):
    monkeypatch.delenv("DEFAULT_TIMEZONE", raising=False)
    monkeypatch.setenv("TZ", "America/Lima")
    assert timezones.default_timezone() == "America/Lima"


def test_database_refuses_attendance_filed_under_another_organization(db):
    other = add_org(db, "Other school", "other")
    pid = add_person(db, "A", "B", None)
    with pytest.raises(ValueError, match="FOREIGN KEY"):
        db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (?, ?, '2026-11-18', '08:00:00')",
                   other, pid)
    with pytest.raises(ValueError, match="NOT NULL"):
        db.execute("INSERT INTO people (first_name, last_name) VALUES ('No', 'Org')")


# ---------------------------------------------------------------- time zones

def test_org_now_uses_the_organization_time_zone(db):
    far_east = add_org(db, "Kiritimati", "kiritimati", timezone="Pacific/Kiritimati")  # UTC+14
    far_west = add_org(db, "Pago Pago", "pago-pago", timezone="Pacific/Pago_Pago")  # UTC-11
    east, west = organizations.org_now(far_east), organizations.org_now(far_west)
    assert abs(east - datetime.now(ZoneInfo("Pacific/Kiritimati")).replace(tzinfo=None)) < timedelta(seconds=5)
    assert timedelta(hours=24, seconds=-5) < east - west < timedelta(hours=25, seconds=5)


def test_unknown_time_zone_falls_back_to_utc(db):
    broken = add_org(db, "Broken", "broken", timezone="Not/AZone")
    assert organizations.org_timezone(broken) == ZoneInfo("UTC")


def test_check_in_uses_the_persons_organization_and_local_date(db):
    other = add_org(db, "Kiritimati", "kiritimati", timezone="Pacific/Kiritimati")
    pid = add_person(db, "Far", "East", None, org_id=other)
    stored_time, already = attendance_service.record_attendance(pid)
    local = datetime.now(ZoneInfo("Pacific/Kiritimati"))
    row = db.execute("SELECT org_id, date, time FROM attendance WHERE person_id = ?", pid)[0]
    assert already is False and row["org_id"] == other
    assert row["date"] == local.date().isoformat() or local.hour == 0  # tolerate a midnight crossing
    assert row["time"] == stored_time


def test_check_in_for_unknown_person_is_refused(db):
    with pytest.raises(LookupError):
        attendance_service.record_attendance(12345)
    assert db.execute("SELECT COUNT(*) AS n FROM attendance")[0]["n"] == 0


# ---------------------------------------------------------------- isolation

@pytest.fixture
def other_org(db):
    """A second organization with one registered person, a check-in and a schedule."""
    org = add_org(db, "Other school", "other")
    pid = add_person(db, "Zed", "Outsider", "0799999999", fake_encoding(5), org_id=org)
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (?, ?, ?, '08:00:00')",
               org, pid, organizations.org_today(org).isoformat())
    db.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes) VALUES (?, 0, '07:00', 0)", org)
    db.execute("INSERT INTO schedule_exceptions (org_id, date, start_time, note) VALUES (?, '2026-12-25', NULL, 'Theirs')", org)
    privacy.audit("person_registered", "admin", person_id=pid, details={"name": "Zed O."}, org_id=org)
    return {"org": org, "pid": pid}


def test_faces_are_only_matched_within_an_organization(db, other_org):
    add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    assert default_gallery().match(fake_encoding(5)).status == "unknown"
    assert default_gallery().match(fake_encoding(1)).status == "known"
    theirs = faces_service.galleries.for_org(other_org["org"]).match(fake_encoding(5))
    assert theirs.status == "known" and theirs.person_id == other_org["pid"]
    assert faces_service.galleries.for_org(other_org["org"]).match(fake_encoding(1)).status == "unknown"


def test_admin_lists_hide_other_organizations(admin, db, other_org):
    add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    today = organizations.org_today(DEFAULT).isoformat()
    for path in ("/known", "/known?q=Zed", "/known?q=0799", "/remove", f"/admin?date={today}", "/dashboard"):
        assert "Outsider" not in admin.get(path).get_data(as_text=True), path
    assert "Uwase" in admin.get("/known").get_data(as_text=True)
    csv_text = admin.get(f"/attendance.csv?date={today}").get_data(as_text=True)
    assert "Outsider" not in csv_text
    assert "Outsider" not in admin.get("/dashboard.csv").get_data(as_text=True)


def test_other_organizations_people_cannot_be_opened_or_changed(admin, db, other_org):
    pid = other_org["pid"]
    assert admin.get(f"/person/{pid}").status_code == 404
    assert admin.get(f"/person/{pid}/edit").status_code == 404
    token = csrf_from(admin, "/remove")
    edited = admin.post(f"/person/{pid}/edit", data={"first_name": "Hacked", "last_name": "Name", "contact": "1",
                                                     "csrf_token": token})
    assert edited.status_code == 404
    removed = admin.post("/remove", data={"person_id": pid, "csrf_token": token})
    assert removed.status_code == 404
    person = db.execute("SELECT first_name FROM people WHERE id = ?", pid)
    assert person == [{"first_name": "Zed"}], "the other organization's person is untouched"
    assert len(db.execute("SELECT id FROM attendance WHERE person_id = ?", pid)) == 1


def test_schedule_changes_stay_within_the_organization(admin, db, other_org):
    org = other_org["org"]
    token = csrf_from(admin, "/schedule")
    admin.post("/schedule", data={"csrf_token": token, "day1": "on", "start1": "08:30", "grace1": "5"})
    assert db.execute("SELECT weekday, start_time FROM schedule WHERE org_id = ?", DEFAULT) == [
        {"weekday": 1, "start_time": "08:30"}]
    assert db.execute("SELECT weekday, start_time FROM schedule WHERE org_id = ?", org) == [
        {"weekday": 0, "start_time": "07:00"}]
    admin.post("/schedule/exceptions", data={"csrf_token": token, "date": "2026-12-25", "kind": "closed", "note": "Ours"})
    admin.post("/schedule/exceptions/2026-12-25/delete", data={"csrf_token": token})
    assert db.execute("SELECT note FROM schedule_exceptions WHERE org_id = ?", org) == [{"note": "Theirs"}]
    assert db.execute("SELECT * FROM schedule_exceptions WHERE org_id = ?", DEFAULT) == []
    assert "Theirs" not in admin.get("/schedule").get_data(as_text=True)


def test_reports_count_only_the_organizations_people(db, other_org):
    from app.services import analytics
    today = organizations.org_today(DEFAULT)
    pid = add_person(db, "Ana", "Uwase", None)
    attendance_service.record_attendance(pid)
    report = analytics.build_report(DEFAULT, today, today, today=today)
    assert [p.first_name for p in report.people] == ["Ana"]
    overview = analytics.day_overview(DEFAULT, today, today)
    assert [r["first_name"] for r in overview["present"]] == ["Ana"]
    assert analytics.load_schedule(DEFAULT).weekly == {}


def test_privacy_page_and_audit_log_are_per_organization(admin, db, other_org):
    add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    privacy.audit("faces_encrypted", "cli", details={"rows": 0})  # platform-wide
    actions = [(e["action"], e["org_id"]) for e in privacy.audit_entries(DEFAULT)]
    assert all(org == DEFAULT for _, org in actions), "only this organization's events"
    assert "faces_encrypted" not in [a for a, _ in actions]
    assert privacy.platform_audit_entries("faces_encrypted"), "platform-wide events are the owner's"
    assert [e["person_id"] for e in privacy.audit_entries(other_org["org"], "person_registered")] == [other_org["pid"]]
    html = admin.get("/privacy").get_data(as_text=True)
    assert "Zed O." not in html
    assert "1 of 1 encodings" in html or "0 of 1 encodings" in html


def test_admin_events_are_recorded_for_the_organization(admin, db):
    entry = privacy.audit_entries(DEFAULT, "login")[0]
    assert entry["org_id"] == DEFAULT


def test_org_timezone_command(db):
    runner = flask_app.test_cli_runner()
    shown = runner.invoke(args=["org-timezone"])
    assert shown.exit_code == 0 and shown.output.strip() == organizations.get_org(DEFAULT)["timezone"]
    bad = runner.invoke(args=["org-timezone", "Mars/Olympus"])
    assert bad.exit_code != 0 and "not a known time zone" in bad.output
    changed = runner.invoke(args=["org-timezone", "Africa/Kigali"])
    assert changed.exit_code == 0, changed.output
    assert organizations.get_org(DEFAULT)["timezone"] == "Africa/Kigali"
    assert privacy.audit_entries(DEFAULT, "org_timezone_changed")[0]["details"]["to"] == "Africa/Kigali"
