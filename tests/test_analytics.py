import os
import re
import sqlite3
from datetime import date, time, timedelta

import pytest

from app.services import analytics as an
from app.models import migrations
from app.services import people as people_service
from conftest import add_person, csrf_from, fake_encoding

MON = date(2026, 11, 16)          # a Monday
WEEKDAYS_8AM = an.Schedule({d: (time(8, 0), 5) for d in range(5)})


def person(pid=1, created="2026-01-01", first="Ana", last="Uwase"):
    return {"id": pid, "first_name": first, "last_name": last, "created_at": created}


# ---------------------------------------------------------------- schedule rules

def test_weekly_sessions_skip_weekends():
    sessions = an.session_days(WEEKDAYS_8AM, MON, MON + timedelta(days=6))
    assert sorted(sessions) == [MON + timedelta(days=i) for i in range(5)]
    assert sessions[MON].start == time(8, 0) and sessions[MON].grace == 5


def test_exceptions_cancel_and_add_sessions():
    schedule = an.Schedule(WEEKDAYS_8AM.weekly, {
        MON: (None, None, "Holiday"),
        MON + timedelta(days=1): (time(10, 0), None, "Late start"),
        MON + timedelta(days=5): (time(9, 0), 0, "Saturday class"),
    })
    sessions = an.session_days(schedule, MON, MON + timedelta(days=6))
    assert MON not in sessions
    assert sessions[MON + timedelta(days=1)].start == time(10, 0)
    assert sessions[MON + timedelta(days=1)].grace == 5, "inherits the weekday grace"
    assert sessions[MON + timedelta(days=5)].grace == 0
    assert sessions[MON + timedelta(days=5)].note == "Saturday class"


def test_without_schedule_days_with_check_ins_count():
    sessions = an.session_days(an.Schedule(), MON, MON + timedelta(days=6), [MON + timedelta(days=2), MON - timedelta(days=1)])
    assert list(sessions) == [MON + timedelta(days=2)]
    assert sessions[MON + timedelta(days=2)].start is None


@pytest.mark.parametrize("checked_in, expected", [
    ("07:55:00", ("on_time", 0)),
    ("08:05:00", ("on_time", 0)),     # inside the 5-minute grace
    ("08:05:59", ("late", 5)),
    ("08:20:00", ("late", 20)),
])
def test_check_in_status(checked_in, expected):
    session = an.Session(MON, time(8, 0), 5)
    assert an.check_in_status(session, checked_in) == expected


def test_status_without_start_time():
    assert an.check_in_status(an.Session(MON, None, 0), "11:00:00") == ("present", 0)
    assert an.check_in_status(None, "11:00:00") == ("present", 0)


def test_arrival_bins():
    assert an.arrival_bin(-30) == "15+ min early"
    assert an.arrival_bin(-5) == "0–5 min early"
    assert an.arrival_bin(0) == "0–5 min late"
    assert an.arrival_bin(29.9) == "15–30 min late"
    assert an.arrival_bin(120) == "30+ min late"


# ---------------------------------------------------------------- per person

def test_person_stats_rate_lateness_and_streak():
    sessions = an.session_days(WEEKDAYS_8AM, MON, MON + timedelta(days=11))   # 10 weekdays
    today = MON + timedelta(days=11)                                           # Friday of week 2
    check_ins = {MON: "07:58:00", MON + timedelta(days=1): "08:30:00", MON + timedelta(days=2): "08:12:00",
                 MON + timedelta(days=5): "10:00:00",   # Saturday, no session
                 today: "08:01:00"}
    s = an.person_stats(person(), sessions, check_ins, today)
    assert (s.expected, s.present, s.late, s.absences) == (10, 4, 2, 6)
    assert s.rate == 0.4
    assert s.average_minutes_late == 21
    assert s.consecutive_absences == 0, "checked in today, so the run of absences is over"
    assert s.extra == 1 and s.last_seen == today
    assert s.at_risk, "rate 40% is below the threshold"

    del check_ins[today]
    s = an.person_stats(person(), sessions, check_ins, today)
    assert s.consecutive_absences == 6, "Thu wk1 .. Thu wk2 on weekdays; today is still pending"
    assert s.expected == 9


def test_today_without_check_in_is_pending_not_absent():
    sessions = an.session_days(WEEKDAYS_8AM, MON, MON)
    s = an.person_stats(person(), sessions, {}, today=MON)
    assert (s.expected, s.absences) == (0, 0)
    assert an.person_day_statuses(person(), sessions, {}, MON) == [(MON, "pending", 0, None)]


def test_not_expected_before_registration():
    sessions = an.session_days(WEEKDAYS_8AM, MON, MON + timedelta(days=4))
    s = an.person_stats(person(created=(MON + timedelta(days=3)).isoformat() + "T09:00:00"), sessions, {}, MON + timedelta(days=5))
    assert s.expected == 2


def test_at_risk_needs_enough_days():
    sessions = an.session_days(WEEKDAYS_8AM, MON, MON + timedelta(days=1))
    assert not an.person_stats(person(), sessions, {}, MON + timedelta(days=2)).at_risk


# ---------------------------------------------------------------- report

def schedule_weekdays(db, start="08:00", grace=5):
    for weekday in range(5):
        db.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes) VALUES (1, ?, ?, ?)", weekday, start, grace)


def check_in(db, pid, day, when):
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, ?, ?, ?)", pid, day.isoformat(), when)


def test_report_totals_daily_and_arrivals(db):
    schedule_weekdays(db)
    a = add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    b = add_person(db, "Bo", "Kamali", None, fake_encoding(2))
    db.execute("UPDATE people SET created_at = '2026-01-01'")
    check_in(db, a, MON, "07:50:00")
    check_in(db, b, MON, "08:20:00")
    check_in(db, a, MON + timedelta(days=1), "08:02:00")

    report = an.build_report(1, MON, MON + timedelta(days=2), today=MON + timedelta(days=2))
    assert [d["day"] for d in report.daily] == [MON, MON + timedelta(days=1), MON + timedelta(days=2)]
    assert [(d["present"], d["expected"], d["late"]) for d in report.daily] == [(2, 2, 1), (1, 2, 0), (0, 0, 0)]
    assert report.daily[2]["pending"] and report.daily[2]["rate"] is None
    assert (report.expected, report.present, report.late) == (4, 3, 1)
    assert report.rate == 0.75
    counts = {b["label"]: b["count"] for b in report.arrivals}
    assert counts["5–15 min early"] == 1 and counts["0–5 min late"] == 1 and counts["15–30 min late"] == 1
    assert [p.first_name for p in report.people] == ["Bo", "Ana"], "lowest rate first"


def test_report_end_is_capped_at_today(db):
    report = an.build_report(1, MON, MON + timedelta(days=30), today=MON)
    assert report.end == MON


def test_day_overview_lists_absentees(db):
    schedule_weekdays(db)
    a = add_person(db, "Ana", "Uwase", "078", fake_encoding(1))
    b = add_person(db, "Bo", "Kamali", None, fake_encoding(2))
    db.execute("UPDATE people SET created_at = '2026-01-01'")
    check_in(db, a, MON, "08:30:00")
    overview = an.day_overview(1, MON, today=MON + timedelta(days=1))
    assert [(p["first_name"], p["status"], p["minutes_late"]) for p in overview["present"]] == [("Ana", "late", 30)]
    assert [(p["first_name"], p["status"]) for p in overview["missing"]] == [("Bo", "absent")]
    today_view = an.day_overview(1, MON, today=MON)
    assert today_view["missing"][0]["status"] == "pending"
    weekend = an.day_overview(1, MON + timedelta(days=5), today=MON + timedelta(days=6))
    assert weekend["session"] is None and weekend["missing"] == []


def test_column_chart_geometry():
    chart = an.column_chart([0.5, None, 1.0], height=100, top=1)
    assert [round(b["h"]) for b in chart["bars"]] == [50, 0, 100]
    assert all(b["w"] <= 24 for b in chart["bars"])
    assert an.column_chart([])["bars"] == []
    many = an.column_chart([1] * 90)
    assert many["bars"][1]["x"] - many["bars"][0]["x"] >= 6


# ---------------------------------------------------------------- pages

def test_dashboard_page(admin, db):
    schedule_weekdays(db)
    pid = add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    db.execute("UPDATE people SET created_at = '2026-01-01'")
    today = date.today()
    check_in(db, pid, today, "23:59:00")
    html = admin.get("/dashboard?days=7").get_data(as_text=True)
    assert "Attendance dashboard" in html and "Daily attendance rate" in html
    assert 'aria-current="true"' in html and "Last 7 days" in html
    assert "Uwase Ana" in html and "Show as table" in html
    assert "No schedule yet" not in html
    custom = admin.get(f"/dashboard?start={(today - timedelta(days=3)).isoformat()}&end={today.isoformat()}")
    assert custom.status_code == 200
    assert admin.get("/dashboard?days=abc").status_code == 200


def test_dashboard_without_schedule_explains_fallback(admin):
    assert "No schedule yet" in admin.get("/dashboard").get_data(as_text=True)


def test_dashboard_csv(admin, db):
    pid = add_person(db, "=cmd", "Uwase", None, fake_encoding(1))
    check_in(db, pid, date.today(), "08:00:00")
    text = admin.get("/dashboard.csv?days=7").get_data(as_text=True)
    lines = text.strip().splitlines()
    assert lines[0].startswith("First name,Last name,Expected days")
    assert lines[1].startswith("'=cmd,"), "formula-like values are neutralized"


def test_attendance_page_shows_status_and_absentees(admin, db):
    schedule_weekdays(db)
    a = add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    add_person(db, "Bo", "Kamali", None, fake_encoding(2))
    db.execute("UPDATE people SET created_at = '2026-01-01'")
    check_in(db, a, MON, "08:30:00")
    html = admin.get(f"/admin?date={MON.isoformat()}").get_data(as_text=True)
    assert "Late by 30 min" in html and "Absent" in html and "Kamali Bo" in html
    assert "1 present, 1 late" in html
    csv_lines = admin.get(f"/attendance.csv?date={MON.isoformat()}").get_data(as_text=True).splitlines()
    assert csv_lines[1].endswith(",Late,30")


def test_person_page(admin, db):
    schedule_weekdays(db)
    pid = add_person(db, "Ana", "Uwase", "078", fake_encoding(1), fake_encoding(2))
    db.execute("UPDATE people SET created_at = ?", (date.today() - timedelta(days=14)).isoformat())
    last_weekday = date.today() - timedelta(days=1)
    while last_weekday.weekday() > 4:
        last_weekday -= timedelta(days=1)
    check_in(db, pid, last_weekday, "08:20:00")
    html = admin.get(f"/person/{pid}").get_data(as_text=True)
    assert "Ana Uwase" in html and "2 face samples" in html
    assert "Late by 20 min" in html and "Absent" in html
    assert admin.get("/person/999").status_code == 404


def test_people_search(admin, db):
    add_person(db, "Ana", "Uwase", "0781112222", fake_encoding(1))
    add_person(db, "Bo", "Kamali", "0789990000", fake_encoding(2))
    add_person(db, "100%", "Literal", None, fake_encoding(3))

    def names(q):
        html = admin.get("/known", query_string={"q": q}).get_data(as_text=True)
        return re.findall(r'class="person-link" href="/person/\d+">([^<]+)</a></td>\s*<td><a', html)

    assert names("uwa") == ["Ana"]
    assert names("Bo Kam") == ["Bo"]
    assert names("999") == ["Bo"]
    assert names("%") == ["100%"], "LIKE wildcards are matched literally"
    assert "No one matches" in admin.get("/known?q=zzz").get_data(as_text=True)
    assert len(names("")) == 3


def test_remove_link_preselects_person(admin, db):
    pid = add_person(db, "Ana", "Uwase", None, fake_encoding(1))
    html = admin.get(f"/remove?person_id={pid}").get_data(as_text=True)
    assert f'value="{pid}" selected' in html


def test_schedule_editing(admin, db):
    token = csrf_from(admin, "/schedule")
    form = {"csrf_token": token, "day0": "on", "start0": "08:30", "grace0": "10",
            "day2": "on", "start2": "09:00", "grace2": "", "start1": "07:00"}
    assert admin.post("/schedule", data=form).status_code == 302
    rows = db.execute("SELECT * FROM schedule ORDER BY weekday")
    assert [(r["weekday"], r["start_time"], r["grace_minutes"]) for r in rows] == [(0, "08:30", 10), (2, "09:00", 5)]
    html = admin.get("/schedule").get_data(as_text=True)
    assert 'value="08:30"' in html

    bad = admin.post("/schedule", data={"csrf_token": token, "day0": "on", "start0": "", "grace0": "5"},
                     follow_redirects=True).get_data(as_text=True)
    assert "Enter a start time for Monday" in bad
    assert len(db.execute("SELECT * FROM schedule")) == 2, "invalid input leaves the schedule unchanged"
    assert db.execute("SELECT action FROM audit_log WHERE action = 'schedule_updated'")


def test_schedule_exceptions(admin, db):
    token = csrf_from(admin, "/schedule")
    admin.post("/schedule/exceptions", data={"csrf_token": token, "date": "2026-12-25", "kind": "closed", "note": "Christmas"})
    admin.post("/schedule/exceptions", data={"csrf_token": token, "date": "2026-12-26", "kind": "session", "start": "10:00", "grace": "0"})
    rows = db.execute("SELECT * FROM schedule_exceptions ORDER BY date")
    assert [(r["date"], r["start_time"], r["grace_minutes"], r["note"]) for r in rows] == [
        ("2026-12-25", None, None, "Christmas"), ("2026-12-26", "10:00", 0, None)]
    missing_time = admin.post("/schedule/exceptions", data={"csrf_token": token, "date": "2026-12-27", "kind": "session"},
                              follow_redirects=True).get_data(as_text=True)
    assert "Enter the start time" in missing_time
    admin.post("/schedule/exceptions/2026-12-25/delete", data={"csrf_token": token})
    assert [r["date"] for r in db.execute("SELECT date FROM schedule_exceptions")] == ["2026-12-26"]


def test_new_pages_require_admin(client):
    for path in ["/dashboard", "/dashboard.csv", "/schedule", "/person/1"]:
        assert client.get(path).status_code == 302, path


def test_registration_sets_created_at(admin, db):
    admin.get("/register")
    with admin.session_transaction() as sess:
        enrollment = people_service.enrollments.get(sess["enroll_token"])
    import numpy as np
    base = fake_encoding(4)
    for i in range(3):
        enrollment.offer(1, encoding=base + np.eye(128)[i] * 0.1, now=i)
    from app.services import privacy
    admin.post("/register", data={"f_name": "A", "l_name": "B", "contact": "1", "consent": "yes",
                                  "consent_version": privacy.CONSENT_VERSION, "csrf_token": csrf_from(admin, "/known")})
    assert db.execute("SELECT created_at FROM people")[0]["created_at"][:10] == date.today().isoformat()


# ---------------------------------------------------------------- migration

def test_v3_database_upgrade(tmp_path):
    path = str(tmp_path / "v3.db")
    conn = sqlite3.connect(path)
    with open(os.path.join(os.path.dirname(__file__), "fixtures", "schema_v3.sql")) as f:
        conn.executescript(f.read())
    conn.executescript("""
        INSERT INTO people (id, first_name, last_name) VALUES (1, 'Old', 'Timer'), (2, 'New', 'Comer'), (3, 'No', 'Data');
        INSERT INTO attendance (person_id, date, time) VALUES (1, '2021-12-07', '08:00:00');
        INSERT INTO face_encodings (person_id, encoding, created_at) VALUES (1, x'00', '2026-11-10T09:00:00'),
                                                                             (2, x'00', '2026-11-12T09:00:00');
        INSERT INTO consents (person_id, version, text_sha256, given_at, recorded_by) VALUES (2, 'v', 'h', '2026-11-11T10:00:00', 'admin');
        PRAGMA user_version = 3;
    """)
    conn.close()
    assert migrations.init_db(path)
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == migrations.SCHEMA_VERSION
    created = dict(conn.execute("SELECT id, created_at FROM people"))
    assert created[1] == "2021-12-07" and created[2] == "2026-11-11"
    assert created[3] == date.today().isoformat()
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"schedule", "schedule_exceptions"} <= tables
