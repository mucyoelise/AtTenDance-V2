"""Active liveness checks: blink detection and head-turn challenges.

A printed photo or a still image on a screen cannot blink, and a pre-recorded
video cannot know which way it will be asked to turn. Both checks use the
68-point face landmarks from face_recognition (dlib).

Geometry
--------
Eye aspect ratio (EAR, Soukupová & Čech 2016) for the six points p0..p5 of an
eye is (|p1-p5| + |p2-p4|) / (2 |p0-p3|): about 0.25-0.35 when open and close
to 0 when shut. Because the camera is sampled only a few times per second, a
blink is detected relative to the person's own open-eye baseline rather than
with a fixed threshold.

Yaw is estimated as the horizontal offset of the nose tip from the midpoint
between the eyes, divided by the distance between the eyes: about 0 when
facing the camera. In an unmirrored camera image, a person turning to *their*
left moves the nose towards the image's right, which gives a positive value.
"""
import random
from collections import deque
from dataclasses import dataclass

import numpy as np

BLINK = "blink"
TURN_LEFT = "turn_left"
TURN_RIGHT = "turn_right"

PROMPTS = {
    BLINK: "please blink",
    TURN_LEFT: "please turn your head slightly to your left",
    TURN_RIGHT: "please turn your head slightly to your right",
}
SHORT_LABELS = {BLINK: "blink", TURN_LEFT: "turn left", TURN_RIGHT: "turn right"}

MODES = {"off", "blink", "challenge"}

# Seconds allowed to complete the whole challenge before it restarts.
LIVENESS_TIMEOUT_SECONDS = 10
# Eyes count as closed below this fraction of the open baseline...
BLINK_CLOSED_RATIO = 0.75
# ...and as reopened above this fraction.
BLINK_OPEN_RATIO = 0.9
# Ratios below this are not used for the open-eye baseline (eyes not visible).
MIN_OPEN_EAR = 0.18
BASELINE_SAMPLES = 8
# |yaw| needed for a head turn (roughly 15-20 degrees).
TURN_THRESHOLD = 0.25


@dataclass(frozen=True)
class FaceSignals:
    ear: float | None = None
    yaw: float | None = None


def eye_aspect_ratio(points):
    p = np.asarray(points, dtype=float)
    if p.shape != (6, 2):
        return None
    horizontal = np.linalg.norm(p[0] - p[3])
    if horizontal == 0:
        return None
    vertical = np.linalg.norm(p[1] - p[5]) + np.linalg.norm(p[2] - p[4])
    return float(vertical / (2.0 * horizontal))


def face_signals(landmarks):
    """Compute FaceSignals from one face_recognition.face_landmarks() result."""
    left, right = landmarks.get("left_eye"), landmarks.get("right_eye")
    nose = landmarks.get("nose_tip")
    ears = [e for e in (eye_aspect_ratio(left) if left else None,
                        eye_aspect_ratio(right) if right else None) if e is not None]
    ear = float(np.mean(ears)) if ears else None
    yaw = None
    if left and right and nose:
        left_center = np.mean(np.asarray(left, float), axis=0)
        right_center = np.mean(np.asarray(right, float), axis=0)
        eye_distance = np.linalg.norm(left_center - right_center)
        if eye_distance > 0:
            middle_x = (left_center[0] + right_center[0]) / 2
            nose_x = float(np.mean(np.asarray(nose, float)[:, 0]))
            yaw = float((nose_x - middle_x) / eye_distance)
    return FaceSignals(ear, yaw)


def challenge_factory(mode, rng=None):
    """Return a function producing a fresh list of steps for each check-in attempt."""
    if mode not in MODES:
        raise RuntimeError(f"LIVENESS_MODE must be one of {', '.join(sorted(MODES))}; got {mode!r}")
    rng = rng or random.SystemRandom()
    if mode == "off":
        return None
    if mode == "blink":
        return lambda: [BLINK]
    return lambda: [BLINK, rng.choice([TURN_LEFT, TURN_RIGHT])]


class LivenessCheck:
    """Tracks one person's progress through a sequence of liveness steps."""

    def __init__(self, steps, started_at, mirrored=False):
        self.steps = list(steps)
        self.index = 0
        self.started_at = started_at
        self.mirrored = mirrored
        self._open_ears = deque(maxlen=BASELINE_SAMPLES)
        self._eyes_closed = False

    @property
    def passed(self):
        return self.index >= len(self.steps)

    @property
    def step(self):
        return None if self.passed else self.steps[self.index]

    @property
    def prompt(self):
        return PROMPTS.get(self.step, "")

    @property
    def short_label(self):
        return SHORT_LABELS.get(self.step, "")

    def expired(self, now):
        return not self.passed and now - self.started_at > LIVENESS_TIMEOUT_SECONDS

    def update(self, signals):
        if self.passed or signals is None:
            return
        done = self._blink(signals.ear) if self.step == BLINK else self._turn(signals.yaw)
        if done:
            self.index += 1
            self._open_ears.clear()
            self._eyes_closed = False

    def _baseline(self):
        return float(np.median(self._open_ears)) if len(self._open_ears) >= 2 else None

    def _blink(self, ear):
        if ear is None:
            return False
        baseline = self._baseline()
        if self._eyes_closed:
            if ear >= BLINK_OPEN_RATIO * baseline:
                return True
            return False
        if baseline is not None and ear < BLINK_CLOSED_RATIO * baseline:
            self._eyes_closed = True
        elif ear >= MIN_OPEN_EAR:
            self._open_ears.append(ear)
        return False

    def _turn(self, yaw):
        if yaw is None:
            return False
        direction = 1 if self.step == TURN_LEFT else -1
        if self.mirrored:
            direction = -direction
        return direction * yaw >= TURN_THRESHOLD
