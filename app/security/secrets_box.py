"""Encrypting small secrets at rest (authenticator-app keys), with SECRETS_ENCRYPTION_KEY.

A separate key from FACE_ENCRYPTION_KEY, so either can be rotated on its own.
Values are stored as "ATS1:" followed by a Fernet token (AES-128-CBC with an
HMAC-SHA256 signature).
"""
import os

from cryptography.fernet import Fernet, InvalidToken

PREFIX = "ATS1:"


class SecretsKeyError(RuntimeError):
    """SECRETS_ENCRYPTION_KEY is missing, invalid, or not the key the data was encrypted with."""


_cache = {}


def _fernet():
    key = os.environ.get("SECRETS_ENCRYPTION_KEY", "").strip()
    if not key:
        raise SecretsKeyError("SECRETS_ENCRYPTION_KEY is not set. Generate one with: python -c "
                              "'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'")
    if key not in _cache:
        try:
            _cache[key] = Fernet(key.encode())
        except ValueError:
            raise SecretsKeyError("SECRETS_ENCRYPTION_KEY is not a valid key.") from None
    return _cache[key]


def available():
    try:
        _fernet()
    except SecretsKeyError:
        return False
    return True


def encrypt(text):
    return PREFIX + _fernet().encrypt(text.encode("utf-8")).decode("ascii")


def decrypt(value):
    if not value or not value.startswith(PREFIX):
        raise SecretsKeyError("Stored secret is not in the expected format.")
    try:
        return _fernet().decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except InvalidToken:
        raise SecretsKeyError("Stored secrets cannot be decrypted with the configured SECRETS_ENCRYPTION_KEY.") from None


def check(db):
    """At startup: fail loudly if MFA secrets exist but cannot be read (instead of locking everyone out)."""
    rows = db.execute("SELECT mfa_secret FROM users WHERE mfa_secret IS NOT NULL LIMIT 1")
    if rows:
        decrypt(rows[0]["mfa_secret"])
