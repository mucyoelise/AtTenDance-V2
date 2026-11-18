import dataclasses

import pytest

import numpy as np

from app.recognition import liveness
from app.services import privacy
from app.recognition import gallery as gallery_mod
from app.recognition import kiosk as kiosk_mod
from app.routes import helpers
from app.security import face_encryption
from app.security import throttle
from app.services import attendance as attendance_service
from app.services import people as people_service
from conftest import ACCOUNT_PASSWORD, make_user, add_member_person, add_org, add_person, csrf_from, default_gallery, fake_encoding


def add_check_in(db, person_id, day, time):
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) "
               "SELECT org_id, id, ?, ? FROM people WHERE id = ?", day, time, person_id)


# ---------------------------------------------------------------- access

def test_public_pages_load(client):
    assert client.get("/").status_code == 200
    response = client.get("/attendance")
    assert response.status_code == 302 and "/login?next=/attendance" in response.headers["Location"], \
        "check-in needs a signed-in member"


def test_admin_pages_require_login(client, monkeypatch):
    monkeypatch.setattr("app.config.CAMERA_SOURCE", "server")  # the stream exists only in server-camera mode
    for path in ["/admin", "/known", "/register", "/remove", "/attendance.csv", "/person/1/edit", "/video_feed/register"]:
        response = client.get(path)
        assert response.status_code == 302 and "/login" in response.headers["Location"], path


def test_unknown_camera_mode(client):
    assert client.get("/video_feed/selfie").status_code == 404


# ---------------------------------------------------------------- login

def login(client, password=ACCOUNT_PASSWORD, next_url="", email="admin@example.org"):
    query = f"?next={next_url}" if next_url else ""
    return client.post(f"/login{query}", data={"email": email, "password": password, "csrf_token": csrf_from(client)})


@pytest.fixture
def account(db):
    make_user("admin@example.org", role="admin", mfa=False)


def test_login_rejects_wrong_password(client, account):
    response = login(client, "not the password")
    assert response.status_code == 200
    assert "not correct" in response.get_data(as_text=True)


@pytest.mark.parametrize("target", ["//evil.example", "/\\evil.example", "/%5Cevil.example", "https://evil.example/",
                                    "/\t/evil.example", "javascript:alert(1)", "evil.example"])
def test_login_never_redirects_off_site(client, account, target):
    response = login(client, next_url=target)
    assert response.headers["Location"].endswith("/admin"), target


def test_login_keeps_a_safe_next(client, account):
    assert login(client, next_url="/dashboard?days=7").headers["Location"].endswith("/dashboard?days=7")


def test_login_handles_non_ascii_password(client, account):
    assert login(client, "mot de passe é").status_code == 200


def test_login_refuses_absurdly_long_passwords_without_hashing(client, account, monkeypatch):
    def must_not_hash(*args):
        raise AssertionError("an oversized password must not be hashed")
    monkeypatch.setattr("app.services.accounts.verify_password", must_not_hash)
    response = login(client, "x" * 100_000)
    assert response.status_code == 200 and "not correct" in response.get_data(as_text=True)


def test_login_locks_out_after_repeated_failures(client, account):
    for _ in range(throttle.LOGIN_MAX_FAILURES):
        login(client, "nope")
    assert login(client).status_code == 429


def test_post_without_csrf_token_is_rejected(client, account):
    data = {"email": "admin@example.org", "password": ACCOUNT_PASSWORD}
    assert client.post("/login", data=data).status_code == 400
    client.get("/login")
    assert client.post("/login", data={**data, "csrf_token": "forged"}).status_code == 400


def test_admin_post_without_csrf_is_rejected(admin, db):
    add_person(db, "A", "B", "1", fake_encoding(1))
    response = admin.post("/remove", data={"person_id": 1})
    assert response.status_code == 400
    assert len(db.execute("SELECT id FROM people")) == 1


def test_logout(admin):
    token = csrf_from(admin, "/admin")
    admin.post("/logout", data={"csrf_token": token})
    assert admin.get("/admin").status_code == 302


# ---------------------------------------------------------------- records

def test_attendance_sorted_chronologically(admin, db):
    a = add_person(db, "Morning", "Person", "0780000001", fake_encoding(1))
    b = add_person(db, "Afternoon", "Person", "0780000002", fake_encoding(2))
    add_check_in(db, b, "2026-11-18", "13:30:00")
    add_check_in(db, a, "2026-11-18", "09:15:00")

    html = admin.get("/admin?date=2026-11-18").get_data(as_text=True)
    assert html.index("09:15 AM") < html.index("01:30 PM")
    assert "0780000001" in html

    csv_text = admin.get("/attendance.csv?date=2026-11-18").get_data(as_text=True)
    lines = csv_text.strip().splitlines()
    # Original columns keep their positions; Status and Minutes late are appended.
    assert lines[0] == "First name,Last name,Phone number,Date,Time,Status,Minutes late"
    assert lines[1] == "Morning,Person,0780000001,2026-11-18,09:15 AM,Present,"
    assert lines[2] == "Afternoon,Person,0780000002,2026-11-18,01:30 PM,Present,"


def test_edit_preserves_leading_zero(admin, db):
    pid = add_person(db, "A", "B", "1", fake_encoding(1))
    token = csrf_from(admin, f"/person/{pid}/edit")
    response = admin.post(f"/person/{pid}/edit", data={
        "first_name": "Ana", "last_name": "Uwase", "contact": "0781234567", "csrf_token": token})
    assert response.status_code == 302
    assert db.execute("SELECT contact FROM people WHERE id = ?", pid)[0]["contact"] == "0781234567"
    assert "0781234567" in admin.get("/known").get_data(as_text=True)


def test_edit_validates_input(admin, db):
    pid = add_person(db, "A", "B", "1", fake_encoding(1))
    token = csrf_from(admin, f"/person/{pid}/edit")
    html = admin.post(f"/person/{pid}/edit", data={
        "first_name": "A", "last_name": "B", "contact": "07x", "csrf_token": token}).get_data(as_text=True)
    assert "digits only" in html
    assert admin.get("/person/999/edit").status_code == 404


def test_remove_deletes_person_and_history(admin, db):
    pid = add_person(db, "A", "B", "1", fake_encoding(1))
    add_check_in(db, pid, "2026-11-18", "08:00:00")
    token = csrf_from(admin, "/remove")
    response = admin.post("/remove", data={"person_id": pid, "csrf_token": token})
    assert response.status_code == 302
    assert db.execute("SELECT COUNT(*) AS n FROM people")[0]["n"] == 0
    assert db.execute("SELECT COUNT(*) AS n FROM attendance")[0]["n"] == 0


# ---------------------------------------------------------------- registration

def register_form(admin, **overrides):
    data = {"f_name": "Elise", "l_name": "Mucyo", "contact": "0781234567", "consent": "yes",
            "consent_version": privacy.CONSENT_VERSION}
    data.update(overrides)
    data["csrf_token"] = csrf_from(admin, "/known")
    return admin.post("/register", data=data)


def start_enrollment(admin, *encodings):
    """Open the register page and feed samples into this browser's enrollment."""
    admin.get("/register")
    with admin.session_transaction() as sess:
        token = sess["enroll_token"]
    enrollment = people_service.enrollments.get(token)
    for i, enc in enumerate(encodings):
        enrollment.offer(1, encoding=enc, existing=None, now=1000 + i)
    return enrollment


def distinct(n, seed=7):
    base = fake_encoding(seed)
    return [base + np.eye(128)[i] * 0.1 for i in range(n)]


def test_register_requires_consent_and_samples(admin):
    start_enrollment(admin)
    assert "Consent is required" in register_form(admin, consent="").get_data(as_text=True)
    html = register_form(admin).get_data(as_text=True)
    assert "Not enough face samples" in html
    assert 'value="0781234567"' in html, "form values are kept after an error"


def test_register_stores_every_sample(admin, db):
    samples = distinct(4)
    start_enrollment(admin, *samples)
    assert register_form(admin).status_code == 302
    person = db.execute("SELECT id, contact FROM people")[0]
    assert person["contact"] == "0781234567"
    stored = db.execute("SELECT encoding FROM face_encodings WHERE person_id = ? ORDER BY id", person["id"])
    assert [list(face_encryption.decode_face(r["encoding"])) for r in stored] == [list(s) for s in samples]
    # The new person is recognised straight away (cache invalidated).
    assert default_gallery().match(samples[0]).person_id == person["id"]


def test_register_rejects_known_face(admin, db):
    enrollment = start_enrollment(admin)
    for i, enc in enumerate(distinct(3)):
        enrollment.offer(1, encoding=enc, existing=gallery_mod.Match("known", 9, "Ana U.", 0.1), now=i)
    assert "already registered as Ana U." in register_form(admin).get_data(as_text=True)
    assert not db.execute("SELECT id FROM people")


def test_new_register_visit_starts_a_fresh_capture(admin):
    enrollment = start_enrollment(admin, *distinct(3))
    admin.get("/register")
    assert enrollment.status()["samples"] == 0


def test_register_status_json(admin):
    start_enrollment(admin, *distinct(2))
    status = admin.get("/register/status").get_json()
    assert status["samples"] == 2 and status["ready"] is False and status["minimum"] == 3


def test_register_status_requires_admin(client):
    assert client.get("/register/status").status_code == 302


# ---------------------------------------------------------------- kiosk

OPEN_EYES = liveness.FaceSignals(ear=0.30, yaw=0.0)
CLOSED_EYES = liveness.FaceSignals(ear=0.10, yaw=0.0)


def kiosk_for(client):
    client.get("/attendance/status")
    with client.session_transaction() as sess:
        return attendance_service.kiosks.get(sess["attendance_token"])


def test_kiosk_check_in_flow(client, db):
    pid = add_member_person(client, db, "Elise", "Mucyo", "0781234567", fake_encoding(1))
    kiosk = kiosk_for(client)
    assert client.get("/attendance/status").get_json() == {
        "state": "idle", "done": False, "window": {"state": "open", "message": "Your organization has no schedule, so check-in is open."}}
    match = default_gallery().match(fake_encoding(1))
    assert match.status == "known" and match.name == "Elise M."
    for _ in range(kiosk_mod.CONFIRM_FRAMES):
        kiosk.observe([kiosk_mod.FaceObservation(None, match, OPEN_EYES)])
    status = client.get("/attendance/status").get_json()
    assert status["prompt"] == liveness.PROMPTS[liveness.BLINK]
    assert status["done"] is False, "Done stays disabled until the liveness check passes"
    assert not db.execute("SELECT id FROM attendance"), "nothing is recorded before the blink"
    for signals in (OPEN_EYES, CLOSED_EYES, OPEN_EYES):
        kiosk.observe([kiosk_mod.FaceObservation(None, match, signals)])
    status = client.get("/attendance/status").get_json()
    assert status["state"] == "confirmed" and status["name"] == "Elise M." and status["already"] is False
    assert status["done"] is True
    assert status["time"].endswith(("AM", "PM"))
    assert len(db.execute("SELECT id FROM attendance WHERE person_id = ?", pid)) == 1

    response = press_done(client, follow_redirects=True)
    assert "received, Elise M." in response.get_data(as_text=True)


def test_kiosk_without_liveness(client, db, monkeypatch):
    monkeypatch.setattr(attendance_service, "LIVENESS_CHALLENGES", None)
    add_member_person(client, db, "Elise", "Mucyo", None, fake_encoding(1))
    kiosk = kiosk_for(client)
    match = default_gallery().match(fake_encoding(1))
    for _ in range(kiosk_mod.CONFIRM_FRAMES):
        kiosk.observe([kiosk_mod.FaceObservation(None, match)])
    assert client.get("/attendance/status").get_json()["state"] == "confirmed"


def press_done(client, **kwargs):
    return client.post("/attendance/done", data={"csrf_token": csrf_from(client, "/account")}, **kwargs)


def check_in_without_liveness(client, db, monkeypatch, seed=1):
    """Recognise one registered person at this browser's kiosk. Returns (person_id, kiosk)."""
    monkeypatch.setattr(attendance_service, "LIVENESS_CHALLENGES", None)
    if not attendance_token(client):
        pid = add_member_person(client, db, "Elise", "Mucyo", None, fake_encoding(seed))
    else:
        pid = db.execute("SELECT id FROM people WHERE first_name = 'Elise'")[0]["id"]
    kiosk = kiosk_for(client)
    match = default_gallery().match(fake_encoding(seed))
    for _ in range(kiosk_mod.CONFIRM_FRAMES):
        kiosk.observe([kiosk_mod.FaceObservation(None, match)])
    return pid, kiosk


def attendance_token(client):
    with client.session_transaction() as sess:
        return sess.get("attendance_token")


def test_done_without_check_in_is_not_confirmed(client, db):
    add_member_person(client, db, "Elise", "Mucyo", None, fake_encoding(1))
    kiosk_for(client)
    response = press_done(client)
    assert response.status_code == 302 and response.headers["Location"].endswith("/attendance")
    html = client.get("/attendance").get_data(as_text=True)
    assert "couldn&#39;t confirm" in html or "couldn't confirm" in html


def test_done_button_starts_disabled(client, db):
    add_member_person(client, db, "Elise", "Mucyo", None, fake_encoding(1))
    html = client.get("/attendance").get_data(as_text=True)
    assert 'id="kiosk-done"' in html and 'type="submit" disabled' in html
    assert 'action="/attendance/done" method="post"' in html


def test_done_status_follows_first_time_check_in(client, db, monkeypatch):
    monkeypatch.setattr(attendance_service, "LIVENESS_CHALLENGES", None)
    add_member_person(client, db, "Elise", "Mucyo", None, fake_encoding(1))
    kiosk_for(client)
    assert client.get("/attendance/status").get_json()["done"] is False
    check_in_without_liveness(client, db, monkeypatch)
    assert client.get("/attendance/status").get_json()["done"] is True


def test_done_confirms_and_ends_the_kiosk_session(client, db, monkeypatch):
    check_in_without_liveness(client, db, monkeypatch)
    token = attendance_token(client)
    response = press_done(client)
    assert response.status_code == 302 and response.headers["Location"].endswith("/attendance")
    assert attendance_token(client) is None
    assert attendance_service.kiosks.get(token, create=False) is None
    html = client.get("/attendance").get_data(as_text=True)
    assert "received, Elise M." in html and "You checked in today at" in html


def test_done_is_disabled_and_rejected_when_already_checked_in(client, db, monkeypatch):
    pid, _ = check_in_without_liveness(client, db, monkeypatch)
    press_done(client)
    # Same person again later today, on a fresh kiosk page.
    kiosk = kiosk_for(client)
    match = default_gallery().match(fake_encoding(1))
    for _ in range(kiosk_mod.CONFIRM_FRAMES):
        kiosk.observe([kiosk_mod.FaceObservation(None, match)])
    status = client.get("/attendance/status").get_json()
    assert status["already"] is True and status["done"] is False
    token = attendance_token(client)
    response = press_done(client)
    assert response.headers["Location"].endswith("/attendance")
    assert attendance_token(client) == token, "a rejected Done keeps the kiosk session"
    html = client.get("/attendance").get_data(as_text=True)
    assert "already checked in today, so there is nothing new to confirm" in html
    assert len(db.execute("SELECT id FROM attendance WHERE person_id = ?", pid)) == 1


def test_done_rejected_after_confirmation_window(client, db, monkeypatch):
    _, kiosk = check_in_without_liveness(client, db, monkeypatch)
    late = attendance_service.DONE_CONFIRMATION_SECONDS + 1
    kiosk.confirmation = dataclasses.replace(kiosk.confirmation, at=kiosk.confirmation.at - late)
    assert client.get("/attendance/status").get_json()["done"] is False
    assert press_done(client).headers["Location"].endswith("/attendance")
    assert attendance_token(client) is not None


def test_done_rejected_when_check_in_is_not_from_today(client, db, monkeypatch):
    pid, _ = check_in_without_liveness(client, db, monkeypatch)
    # The check-in happened just before midnight: today's row does not exist.
    db.execute("UPDATE attendance SET date = ? WHERE person_id = ?", "2000-01-01", pid)
    assert client.get("/attendance/status").get_json()["done"] is False
    assert press_done(client).headers["Location"].endswith("/attendance")


def test_done_rejected_when_attendance_row_was_removed(client, db, monkeypatch):
    pid, _ = check_in_without_liveness(client, db, monkeypatch)
    db.execute("DELETE FROM attendance WHERE person_id = ?", pid)
    assert client.get("/attendance/status").get_json()["done"] is False
    assert press_done(client).headers["Location"].endswith("/attendance")


def test_done_requires_csrf_token(client, db, monkeypatch):
    check_in_without_liveness(client, db, monkeypatch)
    response = client.post("/attendance/done")
    assert response.status_code == 400
    assert attendance_token(client) is not None, "nothing is consumed without a valid token"


def test_done_get_reopens_the_kiosk_without_consuming_it(client, db, monkeypatch):
    check_in_without_liveness(client, db, monkeypatch)
    token = attendance_token(client)
    response = client.get("/attendance/done")
    assert response.status_code == 302 and response.headers["Location"].endswith("/attendance")
    assert attendance_token(client) == token
    assert client.get("/attendance/status").get_json()["done"] is True


def test_record_attendance_is_once_per_day(db):
    pid = add_person(db, "A", "B", None, fake_encoding(1))
    first_time, already = attendance_service.record_attendance(pid)
    assert already is False
    assert attendance_service.record_attendance(pid) == (first_time, True)
    assert len(db.execute("SELECT id FROM attendance")) == 1


def test_edit_and_remove_refresh_the_gallery(admin, db):
    pid = add_person(db, "Old", "Name", "1", fake_encoding(3))
    assert default_gallery().match(fake_encoding(3)).name == "Old N."
    token = csrf_from(admin, f"/person/{pid}/edit")
    admin.post(f"/person/{pid}/edit", data={"first_name": "New", "last_name": "Name", "contact": "1", "csrf_token": token})
    assert default_gallery().match(fake_encoding(3)).name == "New N."
    token = csrf_from(admin, "/remove")
    admin.post("/remove", data={"person_id": pid, "csrf_token": token})
    assert default_gallery().match(fake_encoding(3)).status == "unknown"


# ---------------------------------------------------------------- template filter

def test_clock_time_filter():
    assert helpers.clock_time("16:13:00") == "04:13 PM"
    assert helpers.clock_time("odd") == "odd"
