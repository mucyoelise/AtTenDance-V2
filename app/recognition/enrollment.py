"""Collecting several good face samples of one person for registration."""
import threading
import time

import numpy as np

ENROLL_TARGET_SAMPLES = 5
ENROLL_MIN_SAMPLES = 3
ENROLL_MIN_INTERVAL = 0.5        # seconds between accepted samples
ENROLL_MIN_VARIATION = 0.05      # a new sample must differ this much from all others
ENROLL_MAX_SPREAD = 0.5          # ...but stay this close to the first sample (same person)
ENROLL_JITTERS = 3               # re-sampling passes per enrolment encoding


ENROLL_PROMPTS = [
    "Look straight at the camera",
    "Turn your head slightly to the left",
    "Turn your head slightly to the right",
    "Tilt your chin up a little",
    "Tilt your chin down a little",
]


class Enrollment:
    """Collects several good-quality encodings of one face for registration."""

    def __init__(self):
        self._lock = threading.Lock()
        self.reset()

    def reset(self):
        with self._lock:
            self._samples = []
            self._last_sample_at = float("-inf")
            self._duplicate = None
            self._message = "Look at the camera"

    def offer(self, face_count, issue=None, encoding=None, existing=None, now=None):
        """Consider one analysed frame. Returns "accepted", "issue" or "duplicate"."""
        now = time.monotonic() if now is None else now
        with self._lock:
            if face_count == 0:
                self._message = "Look at the camera"
                return "issue"
            if face_count > 1:
                self._message = "Only one person should be in view"
                return "issue"
            if issue:
                self._message = issue
                return "issue"
            encoding = np.asarray(encoding, dtype=np.float64)
            if self._samples and np.linalg.norm(self._samples[0] - encoding) > ENROLL_MAX_SPREAD:
                self._samples = []
                self._duplicate = None
                self._last_sample_at = float("-inf")
            if existing is not None and existing.status == "known":
                self._duplicate = existing.name
            if self._duplicate:
                self._message = f"This face is already registered as {self._duplicate}"
                return "duplicate"
            if len(self._samples) >= ENROLL_TARGET_SAMPLES:
                self._message = "All samples captured. You can register now."
                return "accepted"
            if now - self._last_sample_at < ENROLL_MIN_INTERVAL:
                return "accepted"
            if self._samples and min(np.linalg.norm(s - encoding) for s in self._samples) < ENROLL_MIN_VARIATION:
                self._message = ENROLL_PROMPTS[len(self._samples)]
                return "accepted"
            self._samples.append(encoding)
            self._last_sample_at = now
            count = len(self._samples)
            self._message = ("All samples captured. You can register now." if count >= ENROLL_TARGET_SAMPLES
                             else ENROLL_PROMPTS[count])
            return "accepted"

    def samples(self):
        with self._lock:
            return [s.copy() for s in self._samples]

    def status(self):
        with self._lock:
            count = len(self._samples)
            return {
                "samples": count,
                "target": ENROLL_TARGET_SAMPLES,
                "minimum": ENROLL_MIN_SAMPLES,
                "ready": count >= ENROLL_MIN_SAMPLES and not self._duplicate,
                "duplicate": self._duplicate,
                "message": self._message,
            }
