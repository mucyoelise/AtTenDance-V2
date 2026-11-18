"""Settings read from the environment (and .env) once, at startup.

Invalid values stop the app at startup with a clear message, rather than
failing later during a request.
"""
import logging
import os
import secrets
from datetime import timedelta

from cachelib.file import FileSystemCache

from app.services import privacy


def env_flag(name):
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


# Behind a reverse proxy (Caddy, nginx), trust this many proxies' X-Forwarded-*
# headers so the login lockout and audit log see real client addresses.
TRUSTED_PROXIES = int(os.environ.get("TRUSTED_PROXIES", "0") or 0)

# "browser": kiosks and registration use the camera of the device showing the
# page (needs HTTPS except on localhost). "server": the webcam of the computer
# running the app, streamed to the page (the original behaviour).
CAMERA_SOURCE = os.environ.get("CAMERA_SOURCE", "browser").strip().lower() or "browser"
if CAMERA_SOURCE not in {"browser", "server"}:
    raise RuntimeError("CAMERA_SOURCE must be 'browser' or 'server'")

# Frames analysed at the same time across all kiosks; extra frames are told to retry.
MAX_PARALLEL_ANALYSES = max(1, int(os.environ.get("MAX_PARALLEL_ANALYSES", "") or (os.cpu_count() or 2)))

# Liveness: "off", "blink" (default) or "challenge" (blink plus a random head turn).
LIVENESS_MODE = os.environ.get("LIVENESS_MODE", "blink").strip().lower() or "blink"
# Set if the camera already mirrors its image, so "turn left" is checked the right way round.
LIVENESS_CAMERA_MIRRORED = env_flag("LIVENESS_CAMERA_MIRRORED")

privacy.retention_policy()  # fail at startup on an invalid retention setting


# ---------------------------------------------------------------- email

# "file" writes each email as a .eml file to DATA_DIR/outbox (local development),
# "console" writes it to the log, "smtp" sends it (production).
MAIL_BACKEND = os.environ.get("MAIL_BACKEND", "file").strip().lower() or "file"
if MAIL_BACKEND not in {"file", "console", "smtp"}:
    raise RuntimeError("MAIL_BACKEND must be 'file', 'console' or 'smtp'")
MAIL_FROM = os.environ.get("MAIL_FROM", "").strip() or "AtTenDance <no-reply@localhost>"
MAIL_SERVER = os.environ.get("MAIL_SERVER", "").strip()
MAIL_PORT = int(os.environ.get("MAIL_PORT", "") or 587)
MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "").strip()
MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
# "starttls" (port 587), "ssl" (port 465) or "none" (only for a local relay).
MAIL_SECURITY = os.environ.get("MAIL_SECURITY", "starttls").strip().lower() or "starttls"
if MAIL_SECURITY not in {"starttls", "ssl", "none"}:
    raise RuntimeError("MAIL_SECURITY must be 'starttls', 'ssl' or 'none'")
MAIL_TIMEOUT = int(os.environ.get("MAIL_TIMEOUT", "") or 10)

# The address people use to reach the site. Links in emails are built from it,
# never from the request's Host header (which a client controls).
PUBLIC_BASE_URL = (os.environ.get("PUBLIC_BASE_URL", "").strip() or "").rstrip("/")
if PUBLIC_BASE_URL and not PUBLIC_BASE_URL.startswith(("https://", "http://")):
    raise RuntimeError("PUBLIC_BASE_URL must start with https:// (or http:// for local use)")
if MAIL_BACKEND == "smtp":
    if not MAIL_SERVER:
        raise RuntimeError("MAIL_BACKEND=smtp needs MAIL_SERVER")
    if not PUBLIC_BASE_URL:
        raise RuntimeError("MAIL_BACKEND=smtp needs PUBLIC_BASE_URL, e.g. https://attendance.example.org")
PUBLIC_BASE_URL = PUBLIC_BASE_URL or "http://127.0.0.1:5001"

# Sensitive actions (owner decisions, member changes, organization settings,
# signing other devices out) need a password check within this many minutes.
RECENT_AUTH_MINUTES = max(1, int(os.environ.get("RECENT_AUTH_MINUTES", "") or 10))


# Signed-in sessions end after this many hours without a request.
SESSION_LIFETIME_HOURS = max(1, int(os.environ.get("SESSION_LIFETIME_HOURS", "") or 12))
# Most server-side sessions kept at once. Only signed-in users have one.
SESSION_STORE_LIMIT = 10_000


def secret_key():
    key = os.environ.get("FLASK_SECRET_KEY")
    if not key:
        logging.getLogger("app").warning(
            "FLASK_SECRET_KEY is not set: using a random key, so everyone is signed out whenever the app "
            "restarts. Set it in .env (see README).")
        key = secrets.token_hex(32)
    return key


def flask_settings():
    """Flask and Flask-Session configuration for create_app()."""
    return {
        "TEMPLATES_AUTO_RELOAD": True,
        "SECRET_KEY": secret_key(),
        "SESSION_PERMANENT": False,
        # How long a server-side session lives without a request.
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=SESSION_LIFETIME_HOURS),
        # Server-side sessions as files: under DATA_DIR when set, else ./flask_session
        # (the same place the older "filesystem" session type used).
        "SESSION_TYPE": "cachelib",
        "SESSION_CACHELIB": FileSystemCache(
            os.path.join(os.environ["DATA_DIR"] if os.environ.get("DATA_DIR") else os.getcwd(), "flask_session"),
            threshold=SESSION_STORE_LIMIT, mode=0o600),
        # Its own cookie name: browsers share cookies across ports on one host, so V1 and
        # V2 running side by side on localhost would otherwise log each other out.
        "SESSION_COOKIE_NAME": "attendance_v2_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        # Enable when serving over HTTPS; browsers drop Secure cookies on plain http.
        "SESSION_COOKIE_SECURE": env_flag("SESSION_COOKIE_SECURE"),
        # Largest request accepted (camera frames are ~50-150 KB).
        "MAX_CONTENT_LENGTH": 4 * 1024 * 1024,
    }
