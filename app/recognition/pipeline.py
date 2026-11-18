"""Face detection and the processors that turn one camera frame into annotations.

make_attendance_processor and make_registration_processor return a function
taking one BGR frame; it updates the kiosk or enrolment state and returns the
boxes and labels to draw.
"""
from dataclasses import dataclass

import cv2
import face_recognition

from app.recognition.enrollment import ENROLL_JITTERS, ENROLL_TARGET_SAMPLES
from app.recognition.kiosk import FaceObservation
from app.recognition.liveness import face_signals

# Detection runs on a downscaled copy; encodings use the full-resolution frame.
DETECT_SCALE = 0.5
MIN_FACE_PIXELS = 90
MIN_SHARPNESS = 40.0             # variance of the Laplacian of the face crop
BRIGHTNESS_RANGE = (40, 220)
GREEN = (75, 148, 46)
AMBER = (0, 170, 255)
RED = (59, 67, 234)


@dataclass(frozen=True)
class Annotation:
    location: tuple   # (top, right, bottom, left) in frame pixels
    label: str
    color: tuple      # BGR


def detect_faces(frame_bgr):
    """Return (full-size RGB frame, face locations in full-size coordinates)."""
    rgb = cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2RGB)
    small = cv2.resize(rgb, (0, 0), fx=DETECT_SCALE, fy=DETECT_SCALE)
    scale = 1 / DETECT_SCALE
    locations = [tuple(int(round(v * scale)) for v in loc) for loc in face_recognition.face_locations(small)]
    return rgb, locations


def encode_faces(rgb, locations, jitters=1):
    return face_recognition.face_encodings(rgb, locations, num_jitters=jitters)


def face_landmarks(rgb, locations):
    return face_recognition.face_landmarks(rgb, locations)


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


def make_attendance_processor(gallery, kiosk):
    labels = {"checking": ("{name} ...", AMBER), "confirmed": ("{name} - checked in", GREEN),
              "liveness": ("{name}: {hint}", AMBER), "multiple": ("One person at a time", AMBER),
              "uncertain": ("Hold still", AMBER), "unknown": ("Unknown", RED),
              "refused": ("{name} - not checked in", RED)}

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


def hex_color(bgr):
    blue, green, red = bgr
    return f"#{red:02x}{green:02x}{blue:02x}"
