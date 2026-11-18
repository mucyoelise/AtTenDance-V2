"""Two-step verification: authenticator-app codes (TOTP) and recovery codes.

- Required for the platform owner and organization admins; optional for members.
- The authenticator secret (160 bits) is stored only encrypted (app.security.secrets_box).
- A code works once: the 30-second step it belongs to is recorded, and only a
  later step is accepted after that (no replay). One step either side is
  accepted for clock drift.
- Recovery codes: 10 per account, 16 characters (about 79 bits) each, stored as
  SHA-256 hashes (random codes this long need no slow hash), each usable once.
"""
import hashlib
import hmac
import re
import secrets
import time
from datetime import datetime

import pyotp
import segno

from app.models import users as users_model
from app.models.db import transaction
from app.security import secrets_box

ISSUER = "AtTenDance"
STEP_SECONDS = 30
VALID_WINDOW = 1           # steps accepted before and after the current one
RECOVERY_CODE_COUNT = 10
_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"   # no I, L, O, 0, 1
_RECOVERY_LENGTH = 16


class MfaError(ValueError):
    """A user-facing reason MFA could not be set up or changed."""


def _now():
    return datetime.now().isoformat(timespec="seconds")


def required_for(user, membership):
    """Owners and organization admins must use two-step verification."""
    if not user:
        return False
    if user["is_platform_owner"]:
        return True
    return bool(membership and membership["role"] == "admin" and membership["status"] == "active")


def enabled(user):
    return bool(user and user["mfa_enabled_at"])


def available():
    """Whether the server can store authenticator secrets (SECRETS_ENCRYPTION_KEY is set)."""
    return secrets_box.available()


# ---------------------------------------------------------------- setting up

def new_secret():
    return pyotp.random_base32()   # 32 base32 characters = 160 bits


def provisioning_uri(email, secret):
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)


def qr_svg(uri):
    """The setup QR code as inline SVG (no image file, no external service)."""
    return segno.make(uri, error="m").svg_inline(scale=5, border=2, dark="#111111", light="#ffffff")


def format_secret(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def _matching_step(secret, code, now=None):
    """The time step a 6-digit code belongs to (within the window), or None."""
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret)
    current = int((now if now is not None else time.time()) // STEP_SECONDS)
    for step in range(current - VALID_WINDOW, current + VALID_WINDOW + 1):
        if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            return step
    return None


def enable(user_id, secret, code):
    """Turn on (or replace) the authenticator after checking a code from it.
    Returns the new recovery codes, shown to the user once."""
    if not available():
        raise MfaError("The server is not set up for two-step verification yet (SECRETS_ENCRYPTION_KEY).")
    step = _matching_step(secret, code)
    if step is None:
        raise MfaError("That code is not right. Check your phone's time, then type the current 6-digit code.")
    with transaction():
        users_model.set_mfa(user_id, secrets_box.encrypt(secret), _now(), step)
        codes = _replace_recovery_codes(user_id)
    return codes


def disable(user_id):
    users_model.clear_mfa(user_id)


# ---------------------------------------------------------------- checking

def verify_code(user, code):
    """True if `code` is the user's current authenticator code and was not used before."""
    if not enabled(user):
        return False
    step = _matching_step(secrets_box.decrypt(user["mfa_secret"]), code)
    return step is not None and users_model.advance_mfa_step(user["id"], step)


def _hash_code(code):
    return hashlib.sha256(code.encode("ascii")).hexdigest()


def _normalize_recovery(code):
    return re.sub(r"[^A-Za-z0-9]", "", code or "").upper()


def use_recovery_code(user, code):
    """True if `code` is one of the user's unused recovery codes (it is then used up)."""
    code = _normalize_recovery(code)
    if not enabled(user) or len(code) != _RECOVERY_LENGTH:
        return False
    return users_model.use_recovery_code(user["id"], _hash_code(code), _now())


def check_second_factor(user, code):
    """Accept an authenticator code or a recovery code. Returns "totp", "recovery" or None."""
    if verify_code(user, code):
        return "totp"
    if use_recovery_code(user, code):
        return "recovery"
    return None


# ---------------------------------------------------------------- recovery codes

def _new_recovery_code():
    raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(_RECOVERY_LENGTH))
    return "-".join(raw[i:i + 4] for i in range(0, _RECOVERY_LENGTH, 4))


def _replace_recovery_codes(user_id):
    codes = [_new_recovery_code() for _ in range(RECOVERY_CODE_COUNT)]
    users_model.replace_recovery_codes(user_id, [_hash_code(_normalize_recovery(c)) for c in codes], _now())
    return codes


def new_recovery_codes(user_id):
    """Replace all recovery codes (the old ones stop working). Returns the new ones, shown once."""
    with transaction():
        return _replace_recovery_codes(user_id)


def recovery_codes_left(user_id):
    return users_model.recovery_codes_left(user_id)
