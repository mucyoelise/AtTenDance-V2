"""Storage format of face encodings, and their optional encryption at rest.

An encoding is stored as 128 raw little-endian float64 values (never pickle),
or, when FACE_ENCRYPTION_KEY is set, as a marker followed by a Fernet token.
"""
import os

import numpy as np

ENCODING_DTYPE = np.dtype("<f8")
ENCODING_LENGTH = 128


# Encrypted encodings are stored as this marker followed by a Fernet token
# (AES-128-CBC with an HMAC-SHA256 signature). Plain encodings are exactly
# 1024 bytes and never start with it, so both can coexist during a conversion.
ENCRYPTED_PREFIX = b"ATE1:"
_RAW_SIZE = ENCODING_LENGTH * ENCODING_DTYPE.itemsize


class EncryptionKeyError(RuntimeError):
    """Encrypted face data cannot be read with the configured key."""


_fernet_cache = {}


def _fernet():
    key = os.environ.get("FACE_ENCRYPTION_KEY", "").strip()
    if not key:
        return None
    if key not in _fernet_cache:
        from cryptography.fernet import Fernet

        try:
            _fernet_cache[key] = Fernet(key.encode())
        except ValueError:
            raise EncryptionKeyError(
                "FACE_ENCRYPTION_KEY is not a valid key. Generate one with "
                "`python -m flask --app app faces generate-key`."
            ) from None
    return _fernet_cache[key]


def encryption_enabled():
    return _fernet() is not None


def encode_face(encoding, encrypt=None):
    """Serialize a 128-value face encoding as raw float64 bytes.

    The bytes are encrypted when FACE_ENCRYPTION_KEY is set, unless encrypt=False.
    """
    array = np.asarray(encoding, dtype=ENCODING_DTYPE)
    if array.shape != (ENCODING_LENGTH,):
        raise ValueError(f"Expected a {ENCODING_LENGTH}-value face encoding, got shape {array.shape}")
    raw = array.tobytes()
    fernet = _fernet() if encrypt is not False else None
    if encrypt and fernet is None:
        raise EncryptionKeyError("Set FACE_ENCRYPTION_KEY before encrypting face data.")
    return ENCRYPTED_PREFIX + fernet.encrypt(raw) if fernet else raw


def is_encrypted(blob):
    return blob is not None and bytes(blob[:len(ENCRYPTED_PREFIX)]) == ENCRYPTED_PREFIX


def decode_face(blob):
    """Load bytes produced by encode_face, decrypting them if needed."""
    if is_encrypted(blob):
        fernet = _fernet()
        if fernet is None:
            raise EncryptionKeyError("Face data is encrypted but FACE_ENCRYPTION_KEY is not set.")
        from cryptography.fernet import InvalidToken

        try:
            blob = fernet.decrypt(bytes(blob[len(ENCRYPTED_PREFIX):]))
        except InvalidToken:
            raise EncryptionKeyError("Face data cannot be decrypted with the configured FACE_ENCRYPTION_KEY.") from None
    if blob is None or len(blob) != _RAW_SIZE:
        raise ValueError("Stored face encoding has an unexpected size")
    return np.frombuffer(blob, dtype=ENCODING_DTYPE)
