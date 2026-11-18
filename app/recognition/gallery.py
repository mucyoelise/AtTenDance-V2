"""Matching a face encoding against one organization's registered people."""
import threading
import time
from dataclasses import dataclass

import numpy as np

from app.security.face_encryption import ENCODING_LENGTH

# Face distance accepted as a match (face_recognition's default is 0.6; lower is stricter).
MATCH_TOLERANCE = 0.45


# Between MATCH_TOLERANCE and this, the face looks familiar but is not accepted.
UNCERTAIN_TOLERANCE = 0.55


# The best person must beat the next-best different person by this much.
AMBIGUITY_MARGIN = 0.04


# Reload encodings from the database at least this often (covers edits made
# by another process); routes also invalidate the cache after changes.
GALLERY_REFRESH_SECONDS = 60


def display_name(first, last):
    """Short public name for the kiosk, e.g. "Elise M."."""
    first = (first or "").strip()
    last = (last or "").strip()
    return f"{first} {last[:1]}.".strip() if last else first


@dataclass(frozen=True)
class Match:
    status: str                  # "known", "uncertain" or "unknown"
    person_id: int | None = None
    name: str = "Unknown"
    distance: float | None = None


class FaceGallery:
    """In-memory copy of one organization's encodings, reloaded when invalidated.

    loader() returns (person ids, encoding matrix, {person id: display name});
    app.services.faces loads them from the database for one organization.
    """

    def __init__(self, org_id=None, loader=None):
        if loader is None:
            raise ValueError("FaceGallery needs a loader")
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

    def __init__(self, factory):
        # factory(org_id) -> FaceGallery for that organization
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
