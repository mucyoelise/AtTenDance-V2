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
