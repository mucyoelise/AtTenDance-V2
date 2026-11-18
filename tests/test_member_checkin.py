"""Phase 5g: members sign in to check in, only with their own face, and only
inside their organization's check-in window (enforced on the server)."""
from datetime import datetime

import pytest

from app.models.db import DEFAULT_ORG_ID
from app.recognition import kiosk as kiosk_mod
from app.recognition import pipeline as pipeline_mod
from app.recognition.kiosk import CheckInRefused
from app.services import attendance as attendance_service
from app.services import faces as faces_service
from app.services import members
from app.services import organizations as orgs
from app.recognition.gallery import Match
from conftest import enable_mfa, add_member_person, add_org, add_person, csrf_from, fake_encoding, flask_app, make_user, sign_in
from test_deployment import camera_token, post_frame

MONDAY = datetime(2026, 11, 16)


@pytest.fixture(autouse=True)
def no_liveness(monkeypatch):
    monkeypatch.setattr(attendance_service, "LIVENESS_CHALLENGES", None)


@pytest.fixture
def clock(monkeypatch):
    """Set the organization's current time: clock("08:10") on Monday 16 November 2026."""
    def set_time(hhmm, day=MONDAY):
        hour, minute = map(int, hhmm.split(":"))
        now = day.replace(hour=hour, minute=minute)
        monkeypatch.setattr(attendance_service, "org_now", lambda org_id: now)
        monkeypatch.setattr("app.routes.kiosk.org_today", lambda org_id: now.date())
        monkeypatch.setattr(attendance_service, "org_today", lambda org_id: now.date())
        return now
    return set_time


@pytest.fixture
def monday_window(db):
    """Mondays: check-in 07:30-09:00, start 08:00, 5 minutes' grace."""
    db.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes, opens_time, closes_time) "
               "VALUES (1, 0, '08:00', 5, '07:30', '09:00')")


@pytest.fixture
def member(client, db):
    client.person_id = add_member_person(client, db, "Ana", "Uwase", None, fake_encoding(1))
    return client


def camera_sees(monkeypatch, encoding):
    monkeypatch.setattr(pipeline_mod, "detect_faces", lambda frame: (frame, [(20, 120, 120, 20)]))
    monkeypatch.setattr(pipeline_mod, "encode_faces", lambda rgb, locs, jitters=1: [encoding])


def send_frames(client, n=kiosk_mod.CONFIRM_FRAMES):
    token = camera_token(client)
    return [post_frame(client, token) for _ in range(n)]


def check_ins(db):
    return db.execute("SELECT person_id, date, time FROM attendance ORDER BY id")


# ---------------------------------------------------------------- who can check in

def test_visitors_must_sign_in(client, db, monkeypatch):
    response = client.get("/attendance")
    assert response.status_code == 302 and "/login?next=/attendance" in response.headers["Location"]
    assert client.get("/attendance/status").status_code == 302
    token = csrf_from(client, "/join")
    assert client.post("/api/frames/attendance", headers={"X-CSRF-Token": token}).status_code == 401
    monkeypatch.setattr("app.config.CAMERA_SOURCE", "server")
    assert client.get("/video_feed/attendance").status_code == 302
    assert "Mark attendance" in client.get("/").get_data(as_text=True), "the landing page still offers it"


def test_owner_and_pending_members_cannot_check_in(db):
    make_user("owner@example.org", owner=True)
    owner = flask_app.test_client()
    sign_in(owner, "owner@example.org")
    assert owner.get("/attendance").status_code == 403
    code = orgs.new_invite_code(DEFAULT_ORG_ID)
    user = make_user("waiting@example.org")
    members.join(user, code)  # approval is required by default
    waiting = flask_app.test_client()
    sign_in(waiting, "waiting@example.org")
    assert waiting.get("/attendance").status_code == 403


def test_member_without_a_face_is_sent_to_register_it(client, db):
    make_user("new@example.org", "New Member", role="member")
    sign_in(client, "new@example.org")
    html = client.get("/attendance").get_data(as_text=True)
    assert "Register your face before checking in" in html and "data-browser-camera" not in html
    response = post_frame(client, camera_token(client))
    assert response.status_code == 403 and response.get_json()["error"] == "no_face"


def test_admins_with_their_own_face_can_check_in(client, db, monkeypatch):
    add_member_person(client, db, "Ada", "Admin", None, fake_encoding(3))
    db.execute("UPDATE memberships SET role = 'admin'")
    enable_mfa(db.execute("SELECT user_id FROM memberships")[0]["user_id"])  # required for admins
    camera_sees(monkeypatch, fake_encoding(3))
    assert send_frames(client)[-1].get_json()["status"]["state"] == "confirmed"
    assert len(check_ins(db)) == 1


# ---------------------------------------------------------------- only your own face

def test_member_checks_in_with_their_own_face(member, db, monkeypatch):
    camera_sees(monkeypatch, fake_encoding(1))
    data = send_frames(member)[-1].get_json()
    assert data["status"]["state"] == "confirmed" and data["status"]["name"] == "Ana U."
    assert [r["person_id"] for r in check_ins(db)] == [member.person_id]
    html = member.get("/attendance").get_data(as_text=True)
    assert "You checked in today at" in html and "data-browser-camera" not in html


def test_someone_elses_registered_face_never_checks_anyone_in(member, db, monkeypatch):
    other = add_person(db, "Bea", "Other", None, fake_encoding(2))
    camera_sees(monkeypatch, fake_encoding(2))
    responses = send_frames(member, kiosk_mod.CONFIRM_FRAMES * 3)
    data = responses[-1].get_json()
    assert data["status"]["state"] == "unknown"
    assert data["faces"][0]["label"] == "Unknown", "whose face it was is not shown"
    assert "Bea" not in str([r.get_json() for r in responses])
    assert check_ins(db) == [], f"neither the member nor {other} is checked in"


def test_an_unregistered_face_is_refused(member, db, monkeypatch):
    camera_sees(monkeypatch, fake_encoding(99))
    assert send_frames(member)[-1].get_json()["status"]["state"] == "unknown"
    assert check_ins(db) == []


def test_own_face_gallery_only_accepts_that_person(db):
    a = add_person(db, "A", "One", None, fake_encoding(1))
    add_person(db, "B", "Two", None, fake_encoding(2))
    gallery = faces_service.own_face_gallery(DEFAULT_ORG_ID, a)
    assert gallery.match(fake_encoding(1)).person_id == a
    other = gallery.match(fake_encoding(2))
    assert other.status == "unknown" and other.person_id is None and other.name == "Unknown"


def test_a_face_from_another_organization_is_unknown(member, db, monkeypatch):
    far = add_org(db, "Far", "far")
    add_person(db, "Far", "Away", None, fake_encoding(5), org_id=far)
    camera_sees(monkeypatch, fake_encoding(5))
    assert send_frames(member)[-1].get_json()["status"]["state"] == "unknown"
    assert check_ins(db) == []


# ---------------------------------------------------------------- the check-in window

def test_check_in_window_states(db, monday_window, clock):
    for hhmm, state, message in [("07:00", "upcoming", "Check-in opens at 07:30."),
                                 ("07:30", "open", "Check-in is open."),
                                 ("08:59", "open", "Check-in is open."),
                                 ("09:00", "closed", "Check-in closed at 09:00."),
                                 ("15:00", "closed", "Check-in closed at 09:00.")]:
        window = attendance_service.check_in_window(DEFAULT_ORG_ID, clock(hhmm))
        assert (window["state"], window["message"]) == (state, message), hhmm
    tuesday = attendance_service.check_in_window(DEFAULT_ORG_ID, clock("08:00", MONDAY.replace(day=17)))
    assert tuesday["state"] == "none" and "no attendance session today" in tuesday["message"]


def test_no_schedule_means_open(db, clock):
    assert attendance_service.check_in_window(DEFAULT_ORG_ID, clock("03:00"))["state"] == "open"


def test_holiday_exception_closes_the_day(db, monday_window, clock):
    db.execute("INSERT INTO schedule_exceptions (org_id, date, start_time, note) VALUES (1, '2026-11-16', NULL, 'Holiday')")
    assert attendance_service.check_in_window(DEFAULT_ORG_ID, clock("08:00"))["state"] == "none"


def test_page_and_frames_are_refused_before_the_window_opens(member, db, monday_window, clock, monkeypatch):
    clock("07:00")
    html = member.get("/attendance").get_data(as_text=True)
    assert "Check-in opens at 07:30." in html and "data-browser-camera" not in html
    camera_sees(monkeypatch, fake_encoding(1))
    token = csrf_from(member, "/account")
    response = member.post("/api/frames/attendance", data=b"x",
                           headers={"Content-Type": "image/jpeg", "X-CSRF-Token": token})
    assert response.status_code == 403
    body = response.get_json()
    assert body["error"] == "closed" and body["status"]["window"]["state"] == "upcoming"
    monkeypatch.setattr("app.config.CAMERA_SOURCE", "server")
    assert member.get("/video_feed/attendance").status_code == 403
    assert check_ins(db) == []


def test_check_in_inside_the_window_is_recorded_at_the_organizations_time(member, db, monday_window, clock,
                                                                          monkeypatch):
    clock("08:10")
    camera_sees(monkeypatch, fake_encoding(1))
    assert send_frames(member)[-1].get_json()["status"]["state"] == "confirmed"
    assert check_ins(db) == [{"person_id": member.person_id, "date": "2026-11-16", "time": "08:10:00"}]


def test_window_closing_during_a_check_in_refuses_it(member, db, monday_window, clock, monkeypatch):
    """The window is checked again when the check-in is recorded, not only per frame."""
    clock("08:59")
    camera_sees(monkeypatch, fake_encoding(1))
    token = camera_token(member)
    for _ in range(kiosk_mod.CONFIRM_FRAMES - 1):
        post_frame(member, token)
    original = attendance_service.check_in_window
    calls = []

    def closes_at_recording(org_id, now=None):
        calls.append(now)
        window = original(org_id, now)
        # Open for the frame check, closed by the time the check-in is recorded.
        return window if len(calls) == 1 else original(org_id, MONDAY.replace(hour=9))
    monkeypatch.setattr(attendance_service, "check_in_window", closes_at_recording)
    data = post_frame(member, token).get_json()
    assert data["status"]["state"] == "refused" and "Check-in closed at 09:00." in data["status"]["message"]
    assert data["faces"][0]["label"] == "Ana U. - not checked in"
    assert data["status"]["done"] is False
    assert check_ins(db) == []


def test_record_attendance_refuses_outside_the_window(member, db, monday_window, clock):
    clock("09:30")
    with pytest.raises(CheckInRefused, match="closed at 09:00"):
        attendance_service.record_attendance(member.person_id)
    clock("08:00")
    attendance_service.record_attendance(member.person_id)
    clock("09:30")
    assert attendance_service.record_attendance(member.person_id) == ("08:00:00", True), \
        "an existing check-in is still reported after the window closes"


def test_kiosk_state_shows_a_refusal_then_starts_over():
    def refuse(person_id):
        raise CheckInRefused("Check-in closed at 09:00.")

    kiosk = kiosk_mod.KioskState(refuse)
    face = [kiosk_mod.FaceObservation(None, Match("known", 1, "Ana U.", 0.1))]
    states = [kiosk.observe(face, now=t) for t in (1, 2, 3)]
    assert states[-1] == ["refused"]
    assert kiosk.status(now=3) == {"state": "refused", "name": "Ana U.", "message": "Check-in closed at 09:00."}
    assert kiosk.confirmation is None
    assert kiosk.observe(face, now=4) == ["checking"], "the attempt starts over"


# ---------------------------------------------------------------- sessions list

def test_member_sees_this_weeks_sessions(member, db, monday_window, clock):
    db.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes) VALUES (1, 2, '09:00', 0)")
    db.execute("INSERT INTO schedule_exceptions (org_id, date, start_time, note) VALUES (1, '2026-11-18', NULL, 'Holiday')")
    clock("07:00")
    sessions = attendance_service.upcoming_sessions(DEFAULT_ORG_ID)
    assert [s.day.isoformat() for s in sessions] == ["2026-11-16"], \
        "the week is Monday 16 to Sunday 22; Wednesday 18 is a holiday"
    html = member.get("/attendance").get_data(as_text=True)
    assert "Sessions this week" in html and "Today" in html and "07:30 AM to 09:00 AM" in html
    assert "Wednesday 18 November" not in html, "the holiday is not listed"
