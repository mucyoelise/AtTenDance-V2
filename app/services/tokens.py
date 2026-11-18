"""One-time tokens for emailed links and setup: verification, password reset,
email change, owner setup and recovery, admin invitations.

A token is 32 random bytes (256 bits), given to the user once. Only its SHA-256
hash is stored, so a copy of the database cannot be used to take over an
account. A token works for one purpose, until it expires, and only once:
consume() marks it used in the same statement that checks it, so two requests
racing with the same link cannot both succeed.
"""
import hashlib
import json
import secrets
from datetime import datetime, timedelta

from app.models import tokens as tokens_model

VERIFY_EMAIL = "verify_email"
RESET_PASSWORD = "reset_password"
CHANGE_EMAIL = "change_email"
OWNER_SETUP = "owner_setup"
OWNER_RECOVERY = "owner_recovery"
ADMIN_INVITE = "admin_invite"
PASSKEY_LOGIN = "passkey_login"   # a passkey sign-in challenge (visitors have no session to keep it in)
PURPOSES = {VERIFY_EMAIL, RESET_PASSWORD, CHANGE_EMAIL, OWNER_SETUP, OWNER_RECOVERY, ADMIN_INVITE, PASSKEY_LOGIN}

# How long each kind of link works, in minutes.
LIFETIME_MINUTES = {VERIFY_EMAIL: 24 * 60, RESET_PASSWORD: 30, CHANGE_EMAIL: 60, OWNER_SETUP: 60,
                    OWNER_RECOVERY: 30, ADMIN_INVITE: 3 * 24 * 60, PASSKEY_LOGIN: 5}


def _now():
    return datetime.now().isoformat(timespec="seconds")


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue(purpose, user_id=None, data=None, minutes=None, replace=True):
    """Create a token and return it (the only time it exists in readable form).

    With replace, earlier unused tokens of the same purpose for the same user
    stop working, so only the newest link is valid.
    """
    if purpose not in PURPOSES:
        raise ValueError(f"Unknown token purpose {purpose!r}")
    now = datetime.now()
    if replace:
        tokens_model.cancel_unused(purpose, user_id, now.isoformat(timespec="seconds"))
    token = secrets.token_urlsafe(32)
    expires = now + timedelta(minutes=minutes if minutes is not None else LIFETIME_MINUTES[purpose])
    tokens_model.insert(purpose, hash_token(token), user_id, json.dumps(data, sort_keys=True) if data else None,
                        now.isoformat(timespec="seconds"), expires.isoformat(timespec="seconds"))
    return token


def _decode(row):
    if row:
        row["data"] = json.loads(row["data"]) if row["data"] else {}
    return row


def check(purpose, token):
    """The token's record if it is valid now (without using it up), else None."""
    if not token or len(token) > 200:
        return None
    return _decode(tokens_model.find_usable(purpose, hash_token(token), _now()))


def consume(purpose, token):
    """Use a token: its record if it was valid and this call used it up, else None."""
    row = check(purpose, token)
    if row and tokens_model.mark_used(row["id"], _now()):
        return row
    return None


def cancel(purpose, user_id):
    """Make every unused token of this purpose for this user stop working."""
    tokens_model.cancel_unused(purpose, user_id, _now())


def delete_stale(days=7):
    """Forget tokens that expired or were used more than `days` ago."""
    return tokens_model.delete_stale((datetime.now() - timedelta(days=days)).isoformat(timespec="seconds"))
