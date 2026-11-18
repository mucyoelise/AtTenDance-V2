"""Per-device sign-in sessions.

Signing in records a row in user_sessions and keeps its random id in the
server-side session. Every request checks that the row still exists and is not
revoked, so signing a device out, changing or resetting a password, or
disabling an account ends those sessions on their next request.
"""
import re
import secrets
from datetime import datetime, timedelta

from flask import request, session

from app import config
from app.models import sessions as sessions_model

# "Last seen" is updated at most this often, to avoid a write on every request.
TOUCH_SECONDS = 60


def _now():
    return datetime.now()


def _iso(value):
    return value.isoformat(timespec="seconds")


def start(user_id):
    """Record a new signed-in session for this browser. Returns its id."""
    session_id = secrets.token_urlsafe(24)
    sessions_model.create(session_id, user_id, _iso(_now()), request.remote_addr,
                          (request.headers.get("User-Agent") or "")[:300])
    return session_id


def current_id():
    return session.get("sid")


def is_valid(user_id):
    """True if this browser's session row is active and belongs to user_id (and keeps it fresh)."""
    row = sessions_model.get(current_id()) if current_id() else None
    if not row or row["user_id"] != user_id or row["revoked_at"]:
        return False
    now = _now()
    last_seen = datetime.fromisoformat(row["last_seen_at"])
    if now - last_seen > timedelta(hours=config.SESSION_LIFETIME_HOURS):
        sessions_model.revoke(user_id, row["id"], _iso(now))
        return False
    if (now - last_seen).total_seconds() >= TOUCH_SECONDS:
        sessions_model.touch(row["id"], _iso(now), request.remote_addr)
    return True


def active(user_id):
    """This user's signed-in sessions that have not expired, newest first, with a readable device name."""
    cutoff = _now() - timedelta(hours=config.SESSION_LIFETIME_HOURS)
    rows = [r for r in sessions_model.active_for(user_id) if datetime.fromisoformat(r["last_seen_at"]) >= cutoff]
    for row in rows:
        row["device"] = describe(row["user_agent"])
        row["current"] = row["id"] == current_id()
    return rows


def revoke(user_id, session_id):
    return sessions_model.revoke(user_id, session_id, _iso(_now()))


def revoke_current():
    if current_id() and session.get("user_id"):
        sessions_model.revoke(session["user_id"], current_id(), _iso(_now()))


def revoke_all(user_id, keep_current=False):
    """Sign out every session of this user (but this one, with keep_current). Returns how many."""
    return sessions_model.revoke_all(user_id, _iso(_now()), keep=current_id() if keep_current else None)


def delete_stale(days=30):
    return sessions_model.delete_stale(_iso(_now() - timedelta(days=days)))


_BROWSERS = [("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"),
             ("Safari/", "Safari")]
_SYSTEMS = [("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"),
            ("Mac OS X", "macOS"), ("CrOS", "ChromeOS"), ("Linux", "Linux")]


def describe(user_agent):
    """A short, approximate name for a browser, e.g. "Firefox on Linux"."""
    agent = user_agent or ""
    browser = next((name for marker, name in _BROWSERS if marker in agent), None)
    system = next((name for marker, name in _SYSTEMS if re.search(re.escape(marker), agent)), None)
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or "Unknown device"
