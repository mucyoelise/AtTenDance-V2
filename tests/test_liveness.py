import random

import numpy as np
import pytest

from app.recognition import gallery as gallery_mod
from app.recognition import kiosk as kiosk_mod
from app.recognition import liveness as lv
from app.recognition import pipeline as pipeline_mod

OPEN = lv.FaceSignals(ear=0.30, yaw=0.0)
HALF = lv.FaceSignals(ear=0.25, yaw=0.0)
SHUT = lv.FaceSignals(ear=0.12, yaw=0.0)
LEFT = lv.FaceSignals(ear=0.30, yaw=0.35)    # nose towards image right
RIGHT = lv.FaceSignals(ear=0.30, yaw=-0.35)


# ---------------------------------------------------------------- geometry

def eye(height, x=0.0):
    """Six landmark points of an eye 10 px wide with the given lid opening."""
    return [(x, 0), (x + 3, -height), (x + 7, -height), (x + 10, 0), (x + 7, height), (x + 3, height)]


def test_eye_aspect_ratio():
    assert lv.eye_aspect_ratio(eye(1.5)) == pytest.approx(0.3)
    assert lv.eye_aspect_ratio(eye(0)) == 0
    assert lv.eye_aspect_ratio([(0, 0)] * 6) is None
    assert lv.eye_aspect_ratio([(0, 0)] * 3) is None


def test_face_signals_from_landmarks():
    landmarks = {"left_eye": eye(1.5, x=0), "right_eye": eye(1.5, x=40), "nose_tip": [(25, 20), (27, 21), (29, 20)]}
    signals = lv.face_signals(landmarks)
    assert signals.ear == pytest.approx(0.3)
    # eye centres at x=5 and x=45 (distance 40); nose at x=27 vs middle 25
    assert signals.yaw == pytest.approx(2 / 40)
    assert lv.face_signals({}) == lv.FaceSignals(None, None)


# ---------------------------------------------------------------- checks

def run(check, *signals):
    for s in signals:
        check.update(s)
    return check.passed


def test_blink_passes():
    assert run(lv.LivenessCheck([lv.BLINK], 0), OPEN, OPEN, SHUT, OPEN)


def test_blink_is_relative_to_the_persons_own_eyes():
    narrow_open = lv.FaceSignals(ear=0.22)
    narrow_shut = lv.FaceSignals(ear=0.15)
    assert run(lv.LivenessCheck([lv.BLINK], 0), narrow_open, narrow_open, narrow_shut, narrow_open)


def test_photo_never_blinks():
    check = lv.LivenessCheck([lv.BLINK], 0)
    assert not run(check, *[OPEN] * 30)
    assert not run(lv.LivenessCheck([lv.BLINK], 0), *[HALF, OPEN] * 10), "small wobble is not a blink"


def test_eyes_must_reopen_and_need_a_baseline():
    assert not run(lv.LivenessCheck([lv.BLINK], 0), OPEN, OPEN, SHUT, SHUT)
    assert not run(lv.LivenessCheck([lv.BLINK], 0), SHUT, OPEN), "no open baseline before closing"


def test_missing_signals_are_ignored():
    check = lv.LivenessCheck([lv.BLINK], 0)
    assert run(check, OPEN, None, lv.FaceSignals(), OPEN, SHUT, OPEN)


def test_head_turns():
    assert run(lv.LivenessCheck([lv.TURN_LEFT], 0), OPEN, LEFT)
    assert not run(lv.LivenessCheck([lv.TURN_LEFT], 0), OPEN, RIGHT)
    assert run(lv.LivenessCheck([lv.TURN_RIGHT], 0), RIGHT)
    assert run(lv.LivenessCheck([lv.TURN_LEFT], 0, mirrored=True), RIGHT)


def test_steps_run_in_order_with_prompts():
    check = lv.LivenessCheck([lv.BLINK, lv.TURN_RIGHT], 0)
    assert check.prompt == lv.PROMPTS[lv.BLINK]
    run(check, RIGHT)
    assert check.index == 0, "turning first does not count"
    run(check, OPEN, OPEN, SHUT, OPEN)
    assert check.step == lv.TURN_RIGHT and check.short_label == "turn right"
    assert run(check, RIGHT)
    assert check.prompt == ""


def test_expiry():
    check = lv.LivenessCheck([lv.BLINK], started_at=100)
    assert not check.expired(100 + lv.LIVENESS_TIMEOUT_SECONDS)
    assert check.expired(100 + lv.LIVENESS_TIMEOUT_SECONDS + 1)


def test_challenge_factory():
    assert lv.challenge_factory("off") is None
    assert lv.challenge_factory("blink")() == [lv.BLINK]
    steps = {tuple(lv.challenge_factory("challenge", random.Random(seed))()) for seed in range(20)}
    assert steps == {(lv.BLINK, lv.TURN_LEFT), (lv.BLINK, lv.TURN_RIGHT)}
    with pytest.raises(RuntimeError):
        lv.challenge_factory("selfie")


# ---------------------------------------------------------------- kiosk with liveness

def person(pid=1, name="Ana U."):
    return gallery_mod.Match("known", pid, name, 0.2)


BOX = (100, 300, 300, 100)


def face(match=None, signals=OPEN, box=BOX):
    return kiosk_mod.FaceObservation(box, match or person(), signals)


def kiosk(steps=(lv.BLINK,), failures=None):
    recorded = []

    def record(pid):
        recorded.append(pid)
        return "08:15:00", False

    k = kiosk_mod.KioskState(record, challenges=lambda: list(steps),
                       on_liveness_failed=(failures.append if failures is not None else None))
    return k, recorded


def identify(k, start=0):
    for i in range(kiosk_mod.CONFIRM_FRAMES):
        state = k.observe([face()], now=start + i * 0.2)
    return state


def test_check_in_waits_for_the_blink():
    k, recorded = kiosk()
    assert identify(k) == ["liveness"]
    status = k.status(now=0.5)
    assert status["state"] == "liveness" and status["name"] == "Ana U." and status["prompt"] == lv.PROMPTS[lv.BLINK]
    assert k.liveness_hint() == "blink"
    k.observe([face(signals=OPEN)], now=0.8)
    assert recorded == []
    k.observe([face(signals=SHUT)], now=1.0)
    assert k.observe([face(signals=OPEN)], now=1.2) == ["confirmed"]
    assert recorded == [1]
    k.observe([face(signals=OPEN)], now=1.4)
    assert recorded == [1], "staying in view records once"
    assert k.status(now=1.4)["state"] == "confirmed"


def test_photo_is_never_recorded_and_failures_are_reported():
    failures = []
    k, recorded = kiosk(failures=failures)
    identify(k)
    t = 1.0
    while t < 2 * lv.LIVENESS_TIMEOUT_SECONDS + 3:
        k.observe([face(signals=OPEN)], now=t)
        t += 0.2
    assert recorded == []
    assert failures == [1, 1]
    assert k.status(now=t - 0.2)["retry"] is True


def test_uncertain_frames_during_the_challenge_keep_tracking():
    k, recorded = kiosk()
    identify(k)
    blurry = gallery_mod.Match("uncertain", 1, "Ana U.", 0.5)
    k.observe([face(signals=OPEN)], now=1.0)
    k.observe([face(blurry, signals=SHUT)], now=1.2)   # closed eyes may lower confidence
    k.observe([face(gallery_mod.Match("unknown"), signals=OPEN)], now=1.4)
    assert recorded == [1]


def test_a_different_person_restarts_the_check():
    k, recorded = kiosk()
    identify(k)
    k.observe([face(signals=OPEN)], now=1.0)
    k.observe([face(signals=SHUT)], now=1.2)
    k.observe([face(person(2, "Bo K."), signals=OPEN)], now=1.4)
    assert recorded == []
    assert k.status(now=1.4)["state"] == "checking"


def test_face_jumping_elsewhere_restarts_the_check():
    k, recorded = kiosk()
    identify(k)
    k.observe([face(signals=OPEN)], now=1.0)
    k.observe([face(signals=SHUT)], now=1.2)
    k.observe([face(signals=OPEN, box=(100, 600, 300, 400))], now=1.4)
    assert recorded == []


def test_losing_the_face_for_long_restarts_the_check():
    k, recorded = kiosk()
    identify(k)
    k.observe([face(signals=OPEN)], now=1.0)
    k.observe([], now=1.2)                                       # one missed detection is fine
    k.observe([face(signals=SHUT)], now=1.4)
    k.observe([face(signals=OPEN)], now=1.6)
    assert recorded == [1]

    k2, recorded2 = kiosk()
    identify(k2)
    k2.observe([face(signals=OPEN)], now=1.0)
    k2.observe([face(signals=SHUT)], now=1.2)
    k2.observe([face(signals=OPEN)], now=1.2 + kiosk_mod.TRACK_LOST_SECONDS + 0.5)
    assert recorded2 == []


def test_one_person_at_a_time():
    k, recorded = kiosk()
    states = k.observe([face(), face(person(2, "Bo K."), box=(100, 700, 300, 500))], now=0)
    assert states == ["multiple", "multiple"]
    assert k.status(now=0) == {"state": "multiple"}


def test_head_turn_challenge():
    k, recorded = kiosk(steps=(lv.BLINK, lv.TURN_LEFT))
    identify(k)
    for t, s in [(1.0, OPEN), (1.2, SHUT), (1.4, OPEN)]:
        k.observe([face(signals=s)], now=t)
    status = k.status(now=1.4)
    assert status["step"] == 2 and status["steps"] == 2 and "left" in status["prompt"]
    k.observe([face(signals=RIGHT)], now=1.6)
    assert recorded == []
    k.observe([face(signals=LEFT)], now=1.8)
    assert recorded == [1]


def test_box_overlap():
    assert kiosk_mod.box_overlap((0, 10, 10, 0), (0, 10, 10, 0)) == 1
    assert kiosk_mod.box_overlap((0, 10, 10, 0), (0, 30, 10, 20)) == 0
    assert kiosk_mod.box_overlap(None, (0, 1, 1, 0)) == 1


def test_processor_uses_landmarks_only_for_a_single_face(monkeypatch):
    gallery = gallery_mod.FaceGallery(loader=lambda: (np.array([1]), np.array([np.zeros(128)]), {1: "Ana U."}))
    k, _ = kiosk()
    calls = []
    monkeypatch.setattr(pipeline_mod, "detect_faces", lambda frame: (frame, [BOX]))
    monkeypatch.setattr(pipeline_mod, "encode_faces", lambda rgb, locs, jitters=1: [np.zeros(128)] * len(locs))
    monkeypatch.setattr(pipeline_mod, "face_landmarks", lambda rgb, locs: calls.append(locs) or [
        {"left_eye": eye(1.5, 0), "right_eye": eye(1.5, 40), "nose_tip": [(25, 20)]}])
    process = pipeline_mod.make_attendance_processor(gallery, k)
    frame = np.zeros((400, 400, 3), np.uint8)
    labels = [process(frame)[0].label for _ in range(kiosk_mod.CONFIRM_FRAMES)]
    assert labels[-1] == "Ana U.: blink"
    assert len(calls) == kiosk_mod.CONFIRM_FRAMES

    monkeypatch.setattr(pipeline_mod, "detect_faces", lambda frame: (frame, [BOX, (100, 700, 300, 500)]))
    calls.clear()
    assert [a.label for a in process(frame)] == ["One person at a time"] * 2
    assert calls == []
