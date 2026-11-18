"""Face galleries per organization, and platform-wide face-data encryption."""
import logging

import numpy as np

from app.models import people as people_model
from app.recognition.gallery import FaceGallery, GalleryRegistry, Match, display_name
from app.security.face_encryption import (ENCODING_LENGTH, EncryptionKeyError, decode_face, encode_face,
                                          is_encrypted)

log = logging.getLogger(__name__)


def load_gallery(org_id):
    """(person ids, encoding matrix, names) for one organization's people only."""
    people, rows = people_model.gallery_rows(org_id)
    names = {row["id"]: display_name(row["first_name"], row["last_name"]) for row in people}
    ids, encodings = [], []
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


# Registered encodings, one cached gallery per organization, reloaded after
# that organization's people change.
galleries = GalleryRegistry(lambda org_id: FaceGallery(org_id, loader=lambda: load_gallery(org_id)))


class OwnFaceGallery:
    """Accepts only one person's face: a member checking themselves in.

    The face is compared with the whole organization, and the result counts only
    if the closest match is the member's own registered face. A face closer to
    anyone else (or to nobody) is "unknown", and whose face it was is never said.
    """

    def __init__(self, gallery, person_id):
        self._gallery = gallery
        self.person_id = person_id

    def match(self, encoding):
        result = self._gallery.match(encoding)
        if result.person_id == self.person_id and result.status in ("known", "uncertain"):
            return result
        return Match("unknown", distance=result.distance)


def own_face_gallery(org_id, person_id):
    return OwnFaceGallery(galleries.for_org(org_id), person_id)


def rewrite_all(encrypt):
    """Encrypt (or decrypt) every stored encoding of every organization. Returns how many changed."""
    changed = 0
    for row in people_model.all_faces():
        if is_encrypted(row["encoding"]) == encrypt:
            continue
        people_model.replace_face(row["id"], encode_face(decode_face(row["encoding"]), encrypt=encrypt))
        changed += 1
    galleries.invalidate()
    return changed


def encryption_counts(org_id=None):
    """(encrypted, total) stored encodings, for one organization or all of them."""
    blobs = [r["encoding"] for r in people_model.all_faces()] if org_id is None else people_model.org_face_blobs(org_id)
    return sum(is_encrypted(blob) for blob in blobs), len(blobs)
