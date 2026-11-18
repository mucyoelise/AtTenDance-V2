"""Slowing down password guessing (failed sign-ins per client address and per
email) and mass sign-ups (new accounts per client address).

Kept in memory, so the count resets when the app restarts (the app runs as a
single process; see deploy/gunicorn.conf.py).
"""
import threading
import time

LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60
# Most addresses and emails whose failures are remembered at once.
LOGIN_TRACKED_KEYS = 10_000
_login_failures = {}
_login_lock = threading.Lock()


def keys_for(client, email):
    """Failures are limited per address and per account, so guessing one
    account's password from many addresses is slowed down too."""
    return [client] + ([f"email:{email}"] if email else [])


def _recent_failures(key):
    cutoff = time.monotonic() - LOGIN_WINDOW_SECONDS
    attempts = [t for t in _login_failures.get(key, []) if t > cutoff]
    if attempts:
        _login_failures[key] = attempts
    else:
        _login_failures.pop(key, None)
    return attempts


def is_locked(keys):
    with _login_lock:
        return any(len(_recent_failures(key)) >= LOGIN_MAX_FAILURES for key in keys)


def record_failure(keys):
    """Count one failed attempt. Returns True if this attempt reached the limit."""
    with _login_lock:
        if len(_login_failures) >= LOGIN_TRACKED_KEYS:
            # Made-up emails must not grow this table without limit.
            for key in list(_login_failures):
                _recent_failures(key)
            while len(_login_failures) >= LOGIN_TRACKED_KEYS:
                _login_failures.pop(next(iter(_login_failures)))
        locked = False
        for key in keys:
            failures = _login_failures.setdefault(key, [])
            failures.append(time.monotonic())
            locked = locked or len(failures) == LOGIN_MAX_FAILURES
        return locked


def clear(keys):
    with _login_lock:
        for key in keys:
            _login_failures.pop(key, None)


def reset():
    with _login_lock:
        _login_failures.clear()
        _signups.clear()
        _buckets.clear()


# ---------------------------------------------------------------- sign-ups

# Accounts created per client address per hour, so one machine cannot flood
# the platform owner with organization requests.
SIGNUP_MAX_PER_WINDOW = 5
SIGNUP_WINDOW_SECONDS = 60 * 60
_signups = {}


def _recent(store, key, window):
    cutoff = time.monotonic() - window
    attempts = [t for t in store.get(key, []) if t > cutoff]
    if attempts:
        store[key] = attempts
    else:
        store.pop(key, None)
    return attempts


def signup_allowed(client):
    with _login_lock:
        return len(_recent(_signups, client, SIGNUP_WINDOW_SECONDS)) < SIGNUP_MAX_PER_WINDOW


def record_signup(client):
    with _login_lock:
        if len(_signups) >= LOGIN_TRACKED_KEYS:
            for key in list(_signups):
                _recent(_signups, key, SIGNUP_WINDOW_SECONDS)
            while len(_signups) >= LOGIN_TRACKED_KEYS:
                _signups.pop(next(iter(_signups)))
        _signups.setdefault(client, []).append(time.monotonic())


# ---------------------------------------------------------------- other limits

# Attempts per bucket ("forgot", "verify-resend", ...) and key (an address or email).
_buckets = {}


def allow(bucket, key, limit, window_seconds):
    """Count one attempt; True if it is within `limit` attempts per `window_seconds`."""
    with _login_lock:
        store = _buckets.setdefault(bucket, {})
        if len(store) >= LOGIN_TRACKED_KEYS:
            for old in list(store):
                _recent(store, old, window_seconds)
            while len(store) >= LOGIN_TRACKED_KEYS:
                store.pop(next(iter(store)))
        attempts = _recent(store, key, window_seconds)
        if len(attempts) >= limit:
            return False
        store.setdefault(key, []).append(time.monotonic())
        return True
