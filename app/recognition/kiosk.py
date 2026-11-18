"""Per-browser check-in state: frame agreement, liveness and the latest check-in."""
import threading
import time
from dataclasses import dataclass

from app.recognition.gallery import Match
from app.recognition.liveness import FaceSignals, LivenessCheck

# Consecutive analysed frames that must agree before a check-in is recorded.
CONFIRM_FRAMES = 3


# How long the kiosk shows "Welcome, ..." after a check-in.
CONFIRMATION_SHOW_SECONDS = 6


# Faces seen longer ago than this no longer count as "in view".
FACES_STALE_SECONDS = 2.0


# With liveness on, the person being verified is forgotten after this long
# without a face, or when the face box moves too far between frames.
TRACK_LOST_SECONDS = 1.5
TRACK_MIN_OVERLAP = 0.3


@dataclass(frozen=True)
class FaceObservation:
    location: tuple | None
    match: Match
    signals: FaceSignals | None = None


@dataclass(frozen=True)
class Confirmation:
    id: int
    person_id: int
    name: str
    time: str          # HH:MM:SS of the stored check-in
    already: bool      # True if they had already checked in today
    at: float          # monotonic time of confirmation


class _Subject:
    """The one person a liveness-checking kiosk is currently verifying."""

    def __init__(self, match, location, check, now):
        self.person_id = match.person_id
        self.name = match.name
        self.location = location
        self.check = check
        self.last_seen = now
        self.recorded = False
        self.retries = 0


def box_overlap(a, b):
    """Intersection over union of two (top, right, bottom, left) boxes; 1.0 if either is unknown."""
    if a is None or b is None:
        return 1.0
    top, bottom = max(a[0], b[0]), min(a[2], b[2])
    left, right = max(a[3], b[3]), min(a[1], b[1])
    intersection = max(0, bottom - top) * max(0, right - left)
    area = lambda box: max(0, box[2] - box[0]) * max(0, box[1] - box[3])
    union = area(a) + area(b) - intersection
    return intersection / union if union else 0.0


class CheckInRefused(Exception):
    """Raised by the record function when a check-in is not allowed now
    (for example, the check-in window closed). The message is shown to the person."""


@dataclass(frozen=True)
class Refusal:
    person_id: int
    name: str
    message: str
    at: float          # monotonic time


class KioskState:
    """Per-browser attendance state: frame agreement, liveness and the latest check-in.

    Without liveness (challenges=None), several people can be recognised at
    once and each is recorded after CONFIRM_FRAMES agreeing frames.

    With liveness, one person at a time is recognised, then followed by the
    position of their face (a blink or a head turn can make the match itself
    briefly uncertain) until they complete the challenge.
    """

    def __init__(self, record, challenges=None, on_liveness_failed=None, mirrored=False):
        # record(person_id) -> (stored HH:MM:SS, already_checked_in)
        self._record = record
        self._challenges = challenges
        self._on_liveness_failed = on_liveness_failed
        self._mirrored = mirrored
        self._lock = threading.Lock()
        self._streaks = {}
        self._subject = None
        self._sequence = 0
        self._faces = []
        self._faces_at = 0.0
        self.confirmation = None
        self.refusal = None

    @property
    def liveness_enabled(self):
        return self._challenges is not None

    def observe(self, faces, now=None):
        """Update state from one analysed frame of FaceObservations. Returns a label
        state per face: "confirmed", "checking", "liveness", "multiple",
        "uncertain", "unknown" or "refused" (recognised, but the record
        function refused the check-in)."""
        now = time.monotonic() if now is None else now
        to_record, failed = [], []
        with self._lock:
            if self._subject and now - self._subject.last_seen > TRACK_LOST_SECONDS:
                self._subject = None
            if not faces:
                self._streaks.clear()
                states = []
            elif self.liveness_enabled:
                states = self._observe_one(faces, now, to_record, failed)
            else:
                states = self._observe_many(faces, to_record)
            self._faces = states
            self._faces_at = now
        for person_id in failed:
            if self._on_liveness_failed:
                self._on_liveness_failed(person_id)
        refused = False
        for person_id, name in to_record:
            try:
                stored_time, already = self._record(person_id)
            except CheckInRefused as error:
                refused = True
                with self._lock:
                    self.refusal = Refusal(person_id, name, str(error), now)
                    # Start over: nothing was recorded, so the face is not "checked in".
                    self._subject = None
                    self._streaks.clear()
                continue
            with self._lock:
                self._sequence += 1
                self.confirmation = Confirmation(self._sequence, person_id, name, stored_time, already, now)
                self.refusal = None
        if refused:
            states = ["refused" if state == "confirmed" else state for state in states]
            with self._lock:
                self._faces = states
        return states

    def _observe_many(self, faces, to_record):
        states, seen = [], set()
        for face in faces:
            match = face.match
            if match.status != "known":
                states.append(match.status)
                continue
            seen.add(match.person_id)
            streak = self._streaks.get(match.person_id, 0) + 1
            self._streaks[match.person_id] = streak
            if streak == CONFIRM_FRAMES:
                to_record.append((match.person_id, match.name))
            states.append("confirmed" if streak >= CONFIRM_FRAMES else "checking")
        for person_id in list(self._streaks):
            if person_id not in seen:
                del self._streaks[person_id]
        return states

    def _observe_one(self, faces, now, to_record, failed):
        if len(faces) > 1:
            self._subject = None
            self._streaks.clear()
            return ["multiple"] * len(faces)
        face = faces[0]
        match = face.match
        subject = self._subject
        if subject:
            other_person = match.status == "known" and match.person_id != subject.person_id
            if other_person or box_overlap(face.location, subject.location) < TRACK_MIN_OVERLAP:
                self._subject = subject = None
        if subject:
            subject.location = face.location
            subject.last_seen = now
            if subject.recorded:
                return ["confirmed"]
            subject.check.update(face.signals)
            if subject.check.passed:
                subject.recorded = True
                to_record.append((subject.person_id, subject.name))
                return ["confirmed"]
            if subject.check.expired(now):
                failed.append(subject.person_id)
                subject.check = LivenessCheck(self._challenges(), now, self._mirrored)
                subject.retries += 1
            return ["liveness"]

        # Not following anyone yet: wait for CONFIRM_FRAMES agreeing frames.
        if match.status != "known":
            self._streaks.clear()
            return [match.status]
        streak = self._streaks.get(match.person_id, 0) + 1
        self._streaks = {match.person_id: streak}
        if streak < CONFIRM_FRAMES:
            return ["checking"]
        self._streaks.clear()
        self._subject = _Subject(match, face.location, LivenessCheck(self._challenges(), now, self._mirrored), now)
        self._subject.check.update(face.signals)
        return ["liveness"]

    def liveness_hint(self):
        with self._lock:
            subject = self._subject
            return subject.check.short_label if subject and not subject.recorded else ""

    def status(self, now=None):
        now = time.monotonic() if now is None else now
        with self._lock:
            c = self.confirmation
            faces = self._faces if now - self._faces_at <= FACES_STALE_SECONDS else []
            confirmed = {"state": "confirmed", "id": c.id, "name": c.name, "time": c.time,
                         "already": c.already} if c else None
            r = self.refusal
            if r and now - r.at <= CONFIRMATION_SHOW_SECONDS:
                return {"state": "refused", "name": r.name, "message": r.message}
            if c and now - c.at <= CONFIRMATION_SHOW_SECONDS:
                return confirmed
            if not faces:
                return {"state": "idle"}
            if "confirmed" in faces and confirmed:
                return confirmed
            subject = self._subject
            if "liveness" in faces and subject:
                return {"state": "liveness", "name": subject.name, "prompt": subject.check.prompt,
                        "step": subject.check.index + 1, "steps": len(subject.check.steps),
                        "retry": subject.retries > 0}
        for state in ("multiple", "checking", "uncertain"):
            if state in faces:
                return {"state": state}
        return {"state": "unknown"}

    def recent_confirmation(self, within_seconds, now=None):
        now = time.monotonic() if now is None else now
        with self._lock:
            c = self.confirmation
            return c if c and now - c.at <= within_seconds else None

    def clear_confirmation(self):
        with self._lock:
            self.confirmation = None


class SessionRegistry:
    """Maps a browser session token to its KioskState/Enrollment, expiring idle ones."""

    def __init__(self, factory, ttl_seconds=3600):
        self._factory = factory
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._items = {}

    def get(self, token, create=True):
        now = time.monotonic()
        with self._lock:
            for key, (_, used) in list(self._items.items()):
                if now - used > self._ttl:
                    del self._items[key]
            if token in self._items:
                item = self._items[token][0]
            elif create:
                item = self._factory()
            else:
                return None
            self._items[token] = (item, now)
            return item

    def discard(self, token):
        with self._lock:
            self._items.pop(token, None)

    def clear(self):
        with self._lock:
            self._items.clear()
