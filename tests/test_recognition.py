import threading
import time

import cv2
import numpy as np
import pytest

import recognition as rec
from conftest import add_person, fake_encoding
from myfunctions import Annotation, FrameAnalyzer, VideoCamera


def vec(value):
    """Encoding whose distance from zeros is |value| * sqrt(128) (~11.3 * value)."""
    return np.full(128, float(value))


def gallery_of(*people):
    """people: (person_id, name, [encodings])"""
    ids, rows, names = [], [], {}
    for person_id, name, encodings in people:
        names[person_id] = name
        for e in encodings:
            ids.append(person_id)
            rows.append(e)
    return rec.FaceGallery(loader=lambda: (np.array(ids), np.array(rows) if rows else np.empty((0, 128)), names))


# ---------------------------------------------------------------- gallery

def test_closest_person_wins():
    g = gallery_of((1, "Far", [vec(0.03)]), (2, "Near", [vec(0.01)]))
    m = g.match(vec(0))
    assert (m.status, m.person_id, m.name) == ("known", 2, "Near")


def test_any_of_a_persons_samples_can_match():
    g = gallery_of((1, "Ana", [vec(0.5), vec(0.01)]))
    assert g.match(vec(0)).person_id == 1


def test_uncertain_band_is_not_accepted():
    g = gallery_of((1, "Ana", [vec(0.044)]))      # distance ~0.50
    m = g.match(vec(0))
    assert m.status == "uncertain" and m.person_id == 1


def test_far_face_is_unknown():
    g = gallery_of((1, "Ana", [vec(0.1)]))        # distance ~1.13
    assert g.match(vec(0)).status == "unknown"


def test_two_close_people_are_ambiguous():
    g = gallery_of((1, "A", [vec(0.020)]), (2, "B", [vec(0.022)]))
    assert g.match(vec(0)).status == "uncertain"


def test_empty_gallery():
    assert gallery_of().match(vec(0)).status == "unknown"


def test_gallery_caches_until_invalidated():
    calls = []

    def loader():
        calls.append(1)
        return np.array([1]), np.array([vec(0)]), {1: "A"}

    g = rec.FaceGallery(loader=loader)
    g.match(vec(0))
    g.match(vec(0))
    assert len(calls) == 1
    g.invalidate()
    g.match(vec(0))
    assert len(calls) == 2


def test_gallery_loads_from_database(db):
    enc1, enc2 = fake_encoding(1), fake_encoding(2)
    pid = add_person(db, "Elise", "Mucyo", "0781234567", enc1, enc2)
    db.execute("INSERT INTO face_encodings (person_id, encoding, created_at) VALUES (?, ?, 'x')", pid, b"bad")
    ids, matrix, names = rec.FaceGallery(org_id=1).snapshot()
    assert list(ids) == [pid, pid]
    assert matrix.shape == (2, 128)
    assert names == {pid: "Elise M."}
    assert rec.FaceGallery(org_id=1).match(enc2).status == "known"


def test_display_name():
    assert rec.display_name("Elise", "Mucyo") == "Elise M."
    assert rec.display_name("Elise", "") == "Elise"


# ---------------------------------------------------------------- kiosk

def seen(*matches):
    return [rec.FaceObservation(None, m) for m in matches]


def known(pid=1, name="Ana U."):
    return rec.Match("known", pid, name, 0.2)


def test_check_in_needs_consecutive_agreement():
    recorded = []
    kiosk = rec.KioskState(lambda pid: (recorded.append(pid) or "08:15:00", False))
    assert kiosk.observe(seen(known()), now=1) == ["checking"]
    assert kiosk.observe(seen(known()), now=2) == ["checking"]
    assert recorded == []
    assert kiosk.observe(seen(known()), now=3) == ["confirmed"]
    assert recorded == [1]
    kiosk.observe(seen(known()), now=4)
    assert recorded == [1], "staying in view must not record again"
    assert kiosk.status(now=4) == {"state": "confirmed", "id": 1, "name": "Ana U.", "time": "08:15:00", "already": False}


def test_interrupted_streak_starts_over():
    recorded = []
    kiosk = rec.KioskState(lambda pid: (recorded.append(pid) or "08:15:00", False))
    kiosk.observe(seen(known()), now=1)
    kiosk.observe(seen(known()), now=2)
    kiosk.observe(seen(rec.Match("unknown")), now=3)
    kiosk.observe(seen(known()), now=4)
    kiosk.observe(seen(known()), now=5)
    assert recorded == []


def test_uncertain_frames_never_record():
    kiosk = rec.KioskState(lambda pid: pytest.fail("should not record"))
    for t in range(10):
        kiosk.observe(seen(rec.Match("uncertain", 1, "A", 0.5)), now=t)
    assert kiosk.status(now=9) == {"state": "uncertain"}


def test_status_states_and_expiry():
    kiosk = rec.KioskState(lambda pid: ("08:00:00", True))
    assert kiosk.status(now=0) == {"state": "idle"}
    kiosk.observe(seen(rec.Match("unknown")), now=1)
    assert kiosk.status(now=1) == {"state": "unknown"}
    assert kiosk.status(now=1 + rec.FACES_STALE_SECONDS + 1) == {"state": "idle"}
    for t in (10, 11, 12):
        kiosk.observe(seen(known()), now=t)
    assert kiosk.status(now=12)["already"] is True
    later = 12 + rec.CONFIRMATION_SHOW_SECONDS + 1
    assert kiosk.status(now=later) == {"state": "idle"}
    assert kiosk.recent_confirmation(120, now=later).person_id == 1
    assert kiosk.recent_confirmation(5, now=later) is None


def test_attendance_processor_labels(monkeypatch):
    g = gallery_of((1, "Ana U.", [vec(0)]))
    kiosk = rec.KioskState(lambda pid: ("08:00:00", False))
    monkeypatch.setattr(rec, "detect_faces", lambda frame: (frame, [(10, 60, 60, 10), (10, 160, 60, 110)]))
    monkeypatch.setattr(rec, "encode_faces", lambda rgb, locs, jitters=1: [vec(0), vec(0.2)])
    process = rec.make_attendance_processor(g, kiosk)
    annotations = process(np.zeros((100, 200, 3), np.uint8))
    assert [a.label for a in annotations] == ["Ana U. ...", "Unknown"]
    process(np.zeros((100, 200, 3), np.uint8))
    assert process(np.zeros((100, 200, 3), np.uint8))[0].label == "Ana U. - checked in"


# ---------------------------------------------------------------- enrolment

def offer_samples(enrollment, encodings, start=0.0):
    return [enrollment.offer(1, encoding=e, existing=rec.Match("unknown"), now=start + i) for i, e in enumerate(encodings)]


def distinct(n):
    base = fake_encoding(42)
    return [base + np.eye(128)[i] * 0.1 for i in range(n)]


def test_enrollment_collects_distinct_samples():
    e = rec.Enrollment()
    offer_samples(e, distinct(3))
    s = e.status()
    assert s["samples"] == 3 and s["ready"] is True and s["duplicate"] is None
    assert s["message"] == rec.ENROLL_PROMPTS[3]


def test_enrollment_stops_at_target():
    e = rec.Enrollment()
    offer_samples(e, distinct(rec.ENROLL_TARGET_SAMPLES + 2))
    assert e.status()["samples"] == rec.ENROLL_TARGET_SAMPLES
    assert len(e.samples()) == rec.ENROLL_TARGET_SAMPLES


def test_enrollment_ignores_near_identical_and_too_fast_samples():
    e = rec.Enrollment()
    first, different = distinct(2)
    e.offer(1, encoding=first, now=0)
    e.offer(1, encoding=first + 0.0001, now=5)                      # too similar
    assert e.status()["samples"] == 1
    assert e.status()["message"] == rec.ENROLL_PROMPTS[1]
    e.offer(1, encoding=different, now=5 + rec.ENROLL_MIN_INTERVAL / 10)  # distinct but soon after
    assert e.status()["samples"] == 2, "interval counts from the last *accepted* sample"
    e.offer(1, encoding=different + np.eye(128)[50] * 0.1, now=5.1)  # distinct, too soon after #2
    assert e.status()["samples"] == 2


def test_enrollment_restarts_when_a_different_face_appears():
    e = rec.Enrollment()
    offer_samples(e, distinct(2))
    e.offer(1, encoding=fake_encoding(99) + 5, existing=rec.Match("unknown"), now=10)
    assert e.status()["samples"] == 1


def test_enrollment_flags_registered_face():
    e = rec.Enrollment()
    e.offer(1, encoding=fake_encoding(1), existing=rec.Match("known", 3, "Ana U.", 0.2), now=0)
    s = e.status()
    assert s["duplicate"] == "Ana U." and s["ready"] is False and "already registered" in s["message"]


def test_enrollment_reports_problems_without_capturing():
    e = rec.Enrollment()
    assert e.offer(0) == "issue"
    assert e.offer(2) == "issue" and "one person" in e.status()["message"]
    assert e.offer(1, issue="Move closer to the camera") == "issue"
    assert e.status() == {**e.status(), "samples": 0, "message": "Move closer to the camera"}
    e.reset()
    assert e.status()["message"] == "Look at the camera"


def test_quality_checks():
    textured = np.random.default_rng(0).integers(60, 200, (300, 300, 3), dtype=np.uint8)
    assert rec.quality_issue(textured, (50, 250, 250, 50)) is None
    assert "closer" in rec.quality_issue(textured, (50, 100, 100, 50))
    assert "dark" in rec.quality_issue(np.full((300, 300, 3), 10, np.uint8), (50, 250, 250, 50))
    assert "bright" in rec.quality_issue(np.full((300, 300, 3), 250, np.uint8), (50, 250, 250, 50))
    assert "blurry" in rec.quality_issue(np.full((300, 300, 3), 128, np.uint8), (50, 250, 250, 50))


def test_registration_processor(monkeypatch):
    g = gallery_of()
    e = rec.Enrollment()
    textured = np.random.default_rng(0).integers(60, 200, (300, 300, 3), dtype=np.uint8)
    monkeypatch.setattr(rec, "detect_faces", lambda frame: (frame, [(50, 250, 250, 50)]))
    monkeypatch.setattr(rec, "encode_faces", lambda rgb, locs, jitters=1: [fake_encoding(5)])
    annotations = rec.make_registration_processor(g, e)(textured)
    assert annotations[0].label == "Captured 1/5"
    monkeypatch.setattr(rec, "detect_faces", lambda frame: (frame, []))
    assert rec.make_registration_processor(g, e)(textured) == []
    assert e.status()["message"] == "Look at the camera"


def test_session_registry_expires_idle_entries(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(rec.time, "monotonic", lambda: clock[0])
    registry = rec.SessionRegistry(rec.Enrollment, ttl_seconds=10)
    first = registry.get("a")
    assert registry.get("a") is first
    assert registry.get("missing", create=False) is None
    clock[0] = 20
    assert registry.get("a", create=False) is None


# ---------------------------------------------------------------- camera

def test_analyzer_runs_in_background_and_skips_busy_frames():
    started, release = threading.Event(), threading.Event()
    seen = []

    def slow(frame):
        seen.append(int(frame[0, 0, 0]))
        started.set()
        release.wait(2)
        return [Annotation((0, 1, 1, 0), "x", (0, 0, 0))]

    analyzer = FrameAnalyzer(slow)
    try:
        frame = np.zeros((4, 4, 3), np.uint8)
        assert analyzer.submit(frame) is True
        frame[0, 0, 0] = 9  # the analyser must have its own copy
        assert started.wait(2)
        assert analyzer.submit(frame) is False, "busy analyser skips frames"
        release.set()
        assert analyzer.wait_idle()
        assert seen == [0]
        assert analyzer.annotations()[0].label == "x"
    finally:
        analyzer.stop()


def test_analyzer_survives_processor_errors():
    analyzer = FrameAnalyzer(lambda frame: 1 / 0)
    try:
        analyzer.submit(np.zeros((2, 2, 3), np.uint8))
        assert analyzer.wait_idle()
        assert analyzer.annotations() == []
    finally:
        analyzer.stop()


def test_camera_streams_frames_and_releases(tmp_path):
    path = str(tmp_path / "clip.avi")
    writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"MJPG"), 10, (64, 48))
    for _ in range(5):
        writer.write(np.full((48, 64, 3), 120, np.uint8))
    writer.release()

    calls = []
    camera = VideoCamera(lambda frame: calls.append(frame.shape) or [], source=path)
    if not camera.video.isOpened():
        camera.close()
        pytest.skip("OpenCV build cannot read test video files")
    chunks = list(camera.frames())
    assert len(chunks) == 5 and all(c.startswith(b"--frame") for c in chunks)
    assert camera.closed
