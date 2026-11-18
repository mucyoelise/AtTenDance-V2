"""Face detection, matching, enrolment and kiosk check-in logic.

The camera thread calls the processors built here; the web routes read the
resulting state (``KioskState.status()``, ``Enrollment.status()``) as JSON.
Everything except ``detect_faces``/``encode_faces`` is plain Python and numpy,
so it can be tested with synthetic encodings.
"""
import logging
import threading
import time
from dataclasses import dataclass

import cv2
import face_recognition
import numpy as np

from database import ENCODING_LENGTH, EncryptionKeyError, decode_face, get_db
from liveness import FaceSignals, LivenessCheck, face_signals
from myfunctions import Annotation

log = logging.getLogger(__name__)

# ---------------------------------------------------------------- tunables

# Detection runs on a downscaled copy; encodings use the full-resolution frame.
DETECT_SCALE = 0.5
# Face distance accepted as a match (face_recognition's default is 0.6; lower is stricter).
MATCH_TOLERANCE = 0.45
# Between MATCH_TOLERANCE and this, the face looks familiar but is not accepted.
UNCERTAIN_TOLERANCE = 0.55
# The best person must beat the next-best different person by this much.
AMBIGUITY_MARGIN = 0.04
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
# Reload encodings from the database at least this often (covers edits made
# by another process); routes also invalidate the cache after changes.
GALLERY_REFRESH_SECONDS = 60

ENROLL_TARGET_SAMPLES = 5
ENROLL_MIN_SAMPLES = 3
ENROLL_MIN_INTERVAL = 0.5        # seconds between accepted samples
ENROLL_MIN_VARIATION = 0.05      # a new sample must differ this much from all others
ENROLL_MAX_SPREAD = 0.5          # ...but stay this close to the first sample (same person)
ENROLL_JITTERS = 3               # re-sampling passes per enrolment encoding
MIN_FACE_PIXELS = 90
MIN_SHARPNESS = 40.0             # variance of the Laplacian of the face crop
BRIGHTNESS_RANGE = (40, 220)

ENROLL_PROMPTS = [
    "Look straight at the camera",
    "Turn your head slightly to the left",
    "Turn your head slightly to the right",
    "Tilt your chin up a little",
    "Tilt your chin down a little",
]

GREEN = (75, 148, 46)
AMBER = (0, 170, 255)
RED = (59, 67, 234)


def display_name(first, last):
    """Short public name for the kiosk, e.g. "Elise M."."""
    first = (first or "").strip()
    last = (last or "").strip()
    return f"{first} {last[:1]}.".strip() if last else first


# ---------------------------------------------------------------- vision

def detect_faces(frame_bgr):
    """Return (full-size RGB frame, face locations in full-size coordinates)."""
    rgb = cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2RGB)
    small = cv2.resize(rgb, (0, 0), fx=DETECT_SCALE, fy=DETECT_SCALE)
    scale = 1 / DETECT_SCALE
    locations = [tuple(int(round(v * scale)) for v in loc) for loc in face_recognition.face_locations(small)]
    return rgb, locations


def encode_faces(rgb, locations, jitters=1):
    return face_recognition.face_encodings(rgb, locations, num_jitters=jitters)


def quality_issue(frame_bgr, location):
    """Return a short instruction if the face crop is unsuitable for enrolment, else None."""
    top, right, bottom, left = location
    height, width = frame_bgr.shape[:2]
    top, bottom = max(0, top), min(height, bottom)
    left, right = max(0, left), min(width, right)
    if bottom - top < MIN_FACE_PIXELS:
        return "Move closer to the camera"
    crop = frame_bgr[top:bottom, left:right]
    if crop.size == 0:
        return "Center your face in the picture"
    gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
    brightness = float(gray.mean())
    if brightness < BRIGHTNESS_RANGE[0]:
        return "Too dark: add light in front of the face"
    if brightness > BRIGHTNESS_RANGE[1]:
        return "Too bright: avoid strong light behind or on the face"
    if cv2.Laplacian(gray, cv2.CV_64F).var() < MIN_SHARPNESS:
        return "Hold still: the picture is blurry"
    return None


# ---------------------------------------------------------------- matching

@dataclass(frozen=True)
class Match:
    status: str                  # "known", "uncertain" or "unknown"
    person_id: int | None = None
    name: str = "Unknown"
    distance: float | None = None


def _load_gallery_from_db(org_id):
    """Encodings of one organization's people only."""
    db = get_db()
    names = {row["id"]: display_name(row["first_name"], row["last_name"])
             for row in db.execute("SELECT id, first_name, last_name FROM people WHERE org_id = ?", org_id)}
    ids, encodings = [], []
    rows = db.execute("SELECT face_encodings.id, person_id, encoding FROM face_encodings "
                      "JOIN people ON people.id = face_encodings.person_id "
                      "WHERE people.org_id = ? ORDER BY face_encodings.id", org_id)
    for row in rows:
        if row["person_id"] not in names:
            continue
        try:
            encodings.append(decode_face(row["encoding"]))
        except ValueError:
            log.warning("Skipping face encoding %s: stored value is invalid", row["id"])
            continue
        except EncryptionKeyError as error:
            log.error("Skipping face encoding %s: %s", row["id"], error)
            continue
        ids.append(row["person_id"])
    matrix = np.array(encodings) if encodings else np.empty((0, ENCODING_LENGTH))
    return np.array(ids, dtype=np.int64), matrix, names


class FaceGallery:
    """In-memory copy of one organization's encodings, reloaded when invalidated.

    Pass org_id to load from the database, or a loader() returning
    (ids, matrix, names) in tests.
    """

    def __init__(self, org_id=None, loader=None):
        if loader is None:
            if org_id is None:
                raise ValueError("FaceGallery needs an org_id (or a loader)")
            loader = lambda: _load_gallery_from_db(org_id)  # noqa: E731
        self.org_id = org_id
        self._loader = loader
        self._lock = threading.Lock()
        self._loaded_at = None
        self._ids = np.empty(0, dtype=np.int64)
        self._matrix = np.empty((0, ENCODING_LENGTH))
        self._names = {}

    def invalidate(self):
        with self._lock:
            self._loaded_at = None

    def snapshot(self):
        with self._lock:
            now = time.monotonic()
            if self._loaded_at is None or now - self._loaded_at > GALLERY_REFRESH_SECONDS:
                self._ids, self._matrix, self._names = self._loader()
                self._loaded_at = now
            return self._ids, self._matrix, self._names

    def match(self, encoding):
        ids, matrix, names = self.snapshot()
        if len(ids) == 0:
            return Match("unknown")
        distances = np.linalg.norm(matrix - np.asarray(encoding), axis=1)
        order = np.argsort(distances)
        best_index = order[0]
        person_id = int(ids[best_index])
        best = float(distances[best_index])
        runner_up = next((float(distances[i]) for i in order[1:] if ids[i] != person_id), None)
        name = names.get(person_id, "Unknown")
        if best <= MATCH_TOLERANCE and (runner_up is None or runner_up - best >= AMBIGUITY_MARGIN):
            return Match("known", person_id, name, best)
        if best <= UNCERTAIN_TOLERANCE:
            return Match("uncertain", person_id, name, best)
        return Match("unknown", distance=best)


class GalleryRegistry:
    """One FaceGallery per organization, so a face is only ever compared with
    the people of the organization the kiosk or admin belongs to."""

    def __init__(self, factory=FaceGallery):
        self._factory = factory
        self._lock = threading.Lock()
        self._galleries = {}

    def for_org(self, org_id):
        with self._lock:
            gallery = self._galleries.get(org_id)
            if gallery is None:
                gallery = self._galleries[org_id] = self._factory(org_id)
            return gallery

    def invalidate(self, org_id=None):
        """Reload one organization's gallery on next use, or every gallery."""
        with self._lock:
            if org_id is None:
                targets = list(self._galleries.values())
            else:
                targets = [self._galleries[org_id]] if org_id in self._galleries else []
        for gallery in targets:
            gallery.invalidate()

    def clear(self):
        with self._lock:
            self._galleries.clear()


# ---------------------------------------------------------------- kiosk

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

    @property
    def liveness_enabled(self):
        return self._challenges is not None

    def observe(self, faces, now=None):
        """Update state from one analysed frame of FaceObservations. Returns a label
        state per face: "confirmed", "checking", "liveness", "multiple",
        "uncertain" or "unknown"."""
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
        for person_id, name in to_record:
            stored_time, already = self._record(person_id)
            with self._lock:
                self._sequence += 1
                self.confirmation = Confirmation(self._sequence, person_id, name, stored_time, already, now)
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


def face_landmarks(rgb, locations):
    return face_recognition.face_landmarks(rgb, locations)


def make_attendance_processor(gallery, kiosk):
    labels = {"checking": ("{name} ...", AMBER), "confirmed": ("{name} - checked in", GREEN),
              "liveness": ("{name}: {hint}", AMBER), "multiple": ("One person at a time", AMBER),
              "uncertain": ("Hold still", AMBER), "unknown": ("Unknown", RED)}

    def process(frame):
        rgb, locations = detect_faces(frame)
        matches = [gallery.match(e) for e in encode_faces(rgb, locations)]
        signals = [None] * len(locations)
        if kiosk.liveness_enabled and len(locations) == 1:
            signals = [face_signals(points) for points in face_landmarks(rgb, locations)] or [None]
        faces = [FaceObservation(loc, m, sig) for loc, m, sig in zip(locations, matches, signals)]
        states = kiosk.observe(faces)
        hint = kiosk.liveness_hint()
        annotations = []
        for face, state in zip(faces, states):
            text, color = labels[state]
            annotations.append(Annotation(face.location, text.format(name=face.match.name, hint=hint), color))
        return annotations

    return process


# ---------------------------------------------------------------- enrolment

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


def make_registration_processor(gallery, enrollment):
    def process(frame):
        rgb, locations = detect_faces(frame)
        if len(locations) != 1:
            enrollment.offer(len(locations))
            return [Annotation(loc, "One person only", AMBER) for loc in locations]
        location = locations[0]
        issue = quality_issue(frame, location)
        if issue:
            enrollment.offer(1, issue=issue)
            return [Annotation(location, "Adjusting...", AMBER)]
        encoding = encode_faces(rgb, [location], jitters=ENROLL_JITTERS)[0]
        result = enrollment.offer(1, encoding=encoding, existing=gallery.match(encoding))
        if result == "duplicate":
            return [Annotation(location, "Already registered", RED)]
        captured = enrollment.status()["samples"]
        return [Annotation(location, f"Captured {captured}/{ENROLL_TARGET_SAMPLES}", GREEN)]

    return process


# ---------------------------------------------------------------- sessions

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
