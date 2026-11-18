import csv
import hmac
import io
import os
import secrets
import threading
import time as clock
from datetime import date, datetime, timedelta
from functools import wraps

import click
import numpy as np
from cachelib.file import FileSystemCache
from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from flask_session import Session
from werkzeug.middleware.proxy_fix import ProxyFix

import accounts
import analytics
import cv2
import privacy
from database import (SCHEMA_VERSION, data_dir, decode_face, encode_face,
                      encryption_enabled, get_db, init_db, is_encrypted, valid_timezone)
from liveness import challenge_factory
from myfunctions import VideoCamera, apology
from organizations import DEFAULT_ORG_ID, org_now, org_of_person, org_today
from privacy import audit
from recognition import (ENROLL_MIN_SAMPLES, Enrollment, GalleryRegistry, KioskState,
                         SessionRegistry, display_name, make_attendance_processor,
                         make_registration_processor)


APP_VERSION = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION")).read().strip()

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_PERMANENT"] = False
# Server-side sessions as files: under DATA_DIR when set, else ./flask_session
# (the same place the older "filesystem" session type used).
app.config["SESSION_TYPE"] = "cachelib"
app.config["SESSION_CACHELIB"] = FileSystemCache(
    os.path.join(os.environ["DATA_DIR"] if os.environ.get("DATA_DIR") else os.getcwd(), "flask_session"),
    threshold=500, mode=0o600)
# Its own cookie name: browsers share cookies across ports on one host, so V1 and
# V2 running side by side on localhost would otherwise log each other out.
app.config["SESSION_COOKIE_NAME"] = "attendance_v2_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Enable when serving over HTTPS; browsers drop Secure cookies on plain http.
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "").lower() in {"1", "true", "yes"}
# Largest request accepted (camera frames are ~50-150 KB).
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
Session(app)


def env_flag(name):
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


# Behind a reverse proxy (Caddy, nginx), trust this many proxies' X-Forwarded-*
# headers so the login lockout and audit log see real client addresses.
TRUSTED_PROXIES = int(os.environ.get("TRUSTED_PROXIES", "0") or 0)
if TRUSTED_PROXIES:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXIES, x_proto=TRUSTED_PROXIES, x_host=TRUSTED_PROXIES)

# "browser": kiosks and registration use the camera of the device showing the
# page (needs HTTPS except on localhost). "server": the webcam of the computer
# running the app, streamed to the page (the original behaviour).
CAMERA_SOURCE = os.environ.get("CAMERA_SOURCE", "browser").strip().lower() or "browser"
if CAMERA_SOURCE not in {"browser", "server"}:
    raise RuntimeError("CAMERA_SOURCE must be 'browser' or 'server'")
# Frames analysed at the same time across all kiosks; extra frames are told to retry.
MAX_PARALLEL_ANALYSES = max(1, int(os.environ.get("MAX_PARALLEL_ANALYSES", "") or (os.cpu_count() or 2)))
_analysis_slots = threading.BoundedSemaphore(MAX_PARALLEL_ANALYSES)
# Largest frame side analysed; bigger frames are scaled down first.
MAX_FRAME_SIDE = 1280

# Registered encodings, one cached gallery per organization, reloaded after
# that organization's people change.
galleries = GalleryRegistry()


def current_org_id():
    """The organization the signed-in user acts for, or None.

    Always derived on the server from the user's membership (loaded fresh on
    every request), never from a URL, form or request body. A membership in
    an organization that is not active gives no access.
    """
    if getattr(g, "legacy_admin", False):
        return DEFAULT_ORG_ID
    membership = getattr(g, "membership", None)
    if membership and membership["org_status"] == "active":
        return membership["org_id"]
    return None


def kiosk_org_id():
    """The organization whose people the check-in page recognizes.

    The signed-in user's organization; for visitors who are not signed in,
    the Default organization, until members sign in to check in (phase 5g).
    """
    return current_org_id() or DEFAULT_ORG_ID
# How long after a check-in the kiosk's Done button still confirms it.
DONE_CONFIRMATION_SECONDS = 120


def record_attendance(person_id):
    """Store today's check-in once. Returns (stored HH:MM:SS, already_checked_in).

    "Today" and the time are in the person's organization's time zone, and
    the row is filed under that organization.
    """
    db = get_db()
    org_id = org_of_person(person_id)
    if org_id is None:
        raise LookupError(f"Person {person_id} does not exist")
    now = org_now(org_id)
    today = now.date().isoformat()
    existing = db.execute("SELECT time FROM attendance WHERE person_id = ? AND date = ?", person_id, today)
    if existing:
        return existing[0]["time"], True
    # The UNIQUE(person_id, date) constraint keeps concurrent kiosks idempotent.
    db.execute("INSERT OR IGNORE INTO attendance (org_id, person_id, date, time) VALUES (?, ?, ?, ?)",
               org_id, person_id, today, now.strftime("%H:%M:%S"))
    stored = db.execute("SELECT time FROM attendance WHERE person_id = ? AND date = ?", person_id, today)
    return stored[0]["time"], False


# Liveness: "off", "blink" (default) or "challenge" (blink plus a random head turn).
LIVENESS_MODE = os.environ.get("LIVENESS_MODE", "blink").strip().lower() or "blink"
LIVENESS_CHALLENGES = challenge_factory(LIVENESS_MODE)
# Set if the camera already mirrors its image, so "turn left" is checked the right way round.
LIVENESS_CAMERA_MIRRORED = os.environ.get("LIVENESS_CAMERA_MIRRORED", "").lower() in {"1", "true", "yes"}
privacy.retention_policy()  # fail at startup on an invalid retention setting


def liveness_failed(person_id):
    audit("liveness_failed", "kiosk", person_id=person_id, details={"mode": LIVENESS_MODE},
          org_id=org_of_person(person_id))


def new_kiosk():
    return KioskState(record_attendance, challenges=LIVENESS_CHALLENGES,
                      on_liveness_failed=liveness_failed, mirrored=LIVENESS_CAMERA_MIRRORED)


# Per-browser state, keyed by a random token kept in the Flask session.
kiosks = SessionRegistry(new_kiosk)
enrollments = SessionRegistry(Enrollment)


def session_token(key):
    token = session.get(key)
    if not token:
        token = secrets.token_urlsafe(24)
        session[key] = token
    return token

# Failed admin logins per client address, to slow down password guessing.
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60
# Most addresses and emails whose failures are remembered at once.
LOGIN_TRACKED_KEYS = 10_000
_login_failures = {}
_login_lock = threading.Lock()


def actor_role():
    """How the current request is signed in, for the audit log."""
    user = getattr(g, "user", None)
    if user:
        if user["is_platform_owner"]:
            return "owner"
        membership = getattr(g, "membership", None)
        return membership["role"] if membership else "user"
    return "admin" if getattr(g, "legacy_admin", False) else "public"


def log_event(action, person_id=None, org_id=None, **details):
    """Audit an action taken in the current request."""
    user = getattr(g, "user", None)
    audit(action, actor_role(), person_id=person_id, details=details or None, ip=request.remote_addr,
          org_id=org_id if org_id is not None else current_org_id(), user_id=user["id"] if user else None)


# ---------------------------------------------------------------- command line

@app.cli.command("init-db")
def init_db_command():
    """Create the database, or upgrade an older one (a backup is made first)."""
    backup = init_db()
    if backup:
        click.echo(f"Database upgraded. The previous file was backed up to {backup}")
    else:
        click.echo("Database is ready.")


@app.cli.command("org-timezone")
@click.argument("zone", required=False)
def org_timezone_command(zone):
    """Show or set the Default organization's time zone, e.g. Africa/Kigali."""
    db = get_db()
    current = db.execute("SELECT timezone FROM organizations WHERE id = ?", DEFAULT_ORG_ID)[0]["timezone"]
    if not zone:
        click.echo(current)
        return
    if not valid_timezone(zone):
        raise click.ClickException(f"{zone!r} is not a known time zone. Use an IANA name such as Africa/Kigali.")
    db.execute("UPDATE organizations SET timezone = ? WHERE id = ?", zone, DEFAULT_ORG_ID)
    audit("org_timezone_changed", "cli", details={"from": current, "to": zone}, org_id=DEFAULT_ORG_ID)
    click.echo(f"Time zone changed from {current} to {zone}.")


def _echo_account_error(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except accounts.AccountError as error:
            raise click.ClickException(str(error)) from None
    return wrapped


_password_option = click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True,
                                help="Prompted for (hidden) if omitted.")


@app.cli.command("create-owner")
@click.option("--email", prompt=True)
@click.option("--name", prompt=True)
@_password_option
@_echo_account_error
def create_owner_command(email, name, password):
    """Create the platform owner account. This ends setup mode: ADMIN_PASSWORD
    no longer signs in, and sessions that used it are signed out."""
    user_id = accounts.create_user(email, name, password, owner=True)
    audit("owner_created", "cli", details={"email": accounts.normalize_email(email)}, user_id=user_id)
    click.echo(f"Platform owner {accounts.normalize_email(email)} created. ADMIN_PASSWORD sign-in is now disabled.")


@app.cli.command("create-admin")
@click.option("--email", prompt=True)
@click.option("--name", prompt=True)
@click.option("--org", "org_slug", default="default", show_default=True, help="The organization's slug.")
@_password_option
@_echo_account_error
def create_admin_command(email, name, org_slug, password):
    """Create an administrator account for an active organization."""
    org = get_db().execute("SELECT id, name, status FROM organizations WHERE slug = ?", org_slug)
    if not org:
        raise click.ClickException(f"No organization with the slug {org_slug!r}.")
    if org[0]["status"] != "active":
        raise click.ClickException(f"{org[0]['name']} is {org[0]['status']}, not active.")
    db = get_db()
    db.execute("BEGIN")
    try:
        user_id = accounts.create_user(email, name, password)
        accounts.add_membership(user_id, org[0]["id"], "admin")
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    audit("admin_created", "cli", details={"email": accounts.normalize_email(email)},
          org_id=org[0]["id"], user_id=user_id)
    click.echo(f"{accounts.normalize_email(email)} is now an administrator of {org[0]['name']}.")


@app.cli.command("reset-password")
@click.option("--email", prompt=True)
@_password_option
@_echo_account_error
def reset_password_command(email, password):
    """Set a new password for an account and sign out all its sessions."""
    user = accounts.find_user(email)
    if not user:
        raise click.ClickException("No account with that email.")
    accounts.set_password(user["id"], password)
    membership = accounts.membership_of(user["id"])
    audit("password_reset", "cli", org_id=membership["org_id"] if membership else None, user_id=user["id"])
    click.echo(f"Password changed for {user['email']}. Their sessions have been signed out.")


@app.cli.command("purge-expired")
def purge_expired_command():
    """Delete attendance and audit records older than the retention policy."""
    counts = privacy.purge_expired()
    click.echo(f"Deleted {counts['attendance']} attendance and {counts['audit']} audit records.")


@app.cli.command("make-cert")
@click.option("--host", "hosts", multiple=True,
              help="Extra host name or IP address the certificate must cover (repeatable).")
@click.option("--days", default=825, show_default=True, help="Validity in days.")
@click.option("--out", "out_dir", default=None, help="Directory for cert.pem and key.pem [DATA_DIR/certs].")
def make_cert_command(hosts, days, out_dir):
    """Create a self-signed HTTPS certificate for serving kiosks on the local network."""
    from tls import local_addresses, write_self_signed

    out_dir = out_dir or os.path.join(data_dir(), "certs")
    names = ["localhost", "127.0.0.1", *local_addresses(), *hosts]
    cert, key = write_self_signed(out_dir, names, days)
    click.echo(f"Certificate: {cert}\nPrivate key: {key}\nValid for: {', '.join(dict.fromkeys(names))}")
    click.echo("Browsers will warn that it is self-signed; accept it once on each kiosk device.")


faces_cli = click.Group("faces", help="Manage encryption of stored face encodings.")
app.cli.add_command(faces_cli)


@faces_cli.command("generate-key")
def faces_generate_key():
    """Print a new FACE_ENCRYPTION_KEY value."""
    from cryptography.fernet import Fernet

    click.echo(Fernet.generate_key().decode())


def _rewrite_faces(encrypt):
    db = get_db()
    changed = 0
    for row in db.execute("SELECT id, encoding FROM face_encodings"):
        if is_encrypted(row["encoding"]) == encrypt:
            continue
        db.execute("UPDATE face_encodings SET encoding = ? WHERE id = ?",
                   encode_face(decode_face(row["encoding"]), encrypt=encrypt), row["id"])
        changed += 1
    galleries.invalidate()
    return changed


@faces_cli.command("encrypt")
def faces_encrypt():
    """Encrypt every stored face encoding with FACE_ENCRYPTION_KEY."""
    if not encryption_enabled():
        raise click.ClickException("Set FACE_ENCRYPTION_KEY first (see `faces generate-key`).")
    changed = _rewrite_faces(encrypt=True)
    audit("faces_encrypted", "cli", details={"rows": changed})
    click.echo(f"Encrypted {changed} face encodings.")


@faces_cli.command("decrypt")
def faces_decrypt():
    """Store every face encoding unencrypted (needs the current key)."""
    changed = _rewrite_faces(encrypt=False)
    audit("faces_decrypted", "cli", details={"rows": changed})
    click.echo(f"Decrypted {changed} face encodings. You can now remove FACE_ENCRYPTION_KEY.")


@faces_cli.command("status")
def faces_status():
    """Show how many face encodings are encrypted."""
    rows = get_db().execute("SELECT encoding FROM face_encodings")
    encrypted = sum(is_encrypted(r["encoding"]) for r in rows)
    click.echo(f"{encrypted} of {len(rows)} face encodings are encrypted. "
               f"FACE_ENCRYPTION_KEY is {'set' if encryption_enabled() else 'not set'}.")


# ---------------------------------------------------------------- retention

_last_purge = None
_purge_lock = threading.Lock()


@app.before_request
def purge_daily():
    """Apply the retention policy once per day per process."""
    global _last_purge
    today = date.today()
    if _last_purge == today:
        return
    with _purge_lock:
        if _last_purge == today:
            return
        _last_purge = today
    try:
        privacy.purge_expired(today)
    except Exception:
        app.logger.exception("Retention purge failed")


# ---------------------------------------------------------------- CSRF

def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["camera_source"] = lambda: CAMERA_SOURCE


@app.before_request
def csrf_protect():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("_csrf_token")
        # Forms send a field; the camera script sends a header with raw image bodies.
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(supplied, expected):
            if request.path.startswith("/api/"):
                return jsonify(error="expired", message="Reload the page and try again."), 400
            return apology("This form has expired. Go back, reload the page, and try again.", 400)


@app.after_request
def security_headers(response):
    headers = response.headers
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "same-origin")
    headers.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
    headers.setdefault("Content-Security-Policy",
                       "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
                       "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                       "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                       "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    if request.is_secure:
        headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


@app.errorhandler(413)
def too_large(error):
    if request.path.startswith("/api/"):
        return jsonify(error="too_large", message="The camera image is too large."), 413
    return apology("That upload is too large.", 413)


@app.route("/healthz")
def healthz():
    """Liveness probe for Docker or a load balancer: checks the database answers."""
    try:
        get_db().execute("SELECT 1")
    except Exception:
        app.logger.exception("Health check failed")
        return jsonify(status="error"), 503
    return jsonify(status="ok", schema=SCHEMA_VERSION, version=APP_VERSION)


@app.template_filter("clock_time")
def clock_time(value):
    """Show a stored HH:MM:SS time as e.g. 04:13 PM."""
    try:
        return datetime.strptime(value, "%H:%M:%S").strftime("%I:%M %p")
    except (TypeError, ValueError):
        return value


# ---------------------------------------------------------------- auth

def legacy_login_enabled():
    """Setup mode: ADMIN_PASSWORD signs in as the Default organization's admin
    until a platform owner account exists (`flask create-owner`)."""
    return bool(os.environ.get("ADMIN_PASSWORD")) and not accounts.owner_exists()


@app.before_request
def load_identity():
    """Load the signed-in user and membership from the database on every request,
    so a removed account, role or password change takes effect immediately."""
    g.user = g.membership = None
    g.legacy_admin = False
    if request.endpoint in {"static", "healthz"}:
        return
    user_id = session.get("user_id")
    if user_id:
        user = accounts.get_user(user_id)
        if not user or user["session_epoch"] != session.get("epoch"):
            session.clear()
            return
        g.user = user
        g.membership = accounts.membership_of(user_id)
    elif session.get("admin"):
        if legacy_login_enabled():
            g.legacy_admin = True
        else:
            session.clear()


# These read g with defaults: error pages (e.g. a CSRF rejection) can render
# before load_identity has run.
def current_user():
    return getattr(g, "user", None)


def signed_in():
    return current_user() is not None or getattr(g, "legacy_admin", False)


def is_org_admin():
    if getattr(g, "legacy_admin", False):
        return True
    membership = getattr(g, "membership", None)
    return bool(membership and membership["role"] == "admin" and membership["org_status"] == "active")


def is_platform_owner():
    user = current_user()
    return bool(user and user["is_platform_owner"])


app.jinja_env.globals.update(is_org_admin=is_org_admin, is_platform_owner=is_platform_owner,
                             signed_in=signed_in, current_user=current_user)


def _require(check, message):
    """Decorator: sign-in needed (redirect to login), then check() (else 403)."""
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not signed_in():
                return redirect(url_for("login", next=request.path))
            if not check():
                return apology(message, 403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator


org_admin_required = _require(is_org_admin, "Only your organization's administrators can open this page.")
platform_owner_required = _require(is_platform_owner, "Only the platform owner can open this page.")
account_required = _require(lambda: current_user() is not None, "Sign in with your own account to open this page.")


def _recent_failures(key):
    cutoff = clock.monotonic() - LOGIN_WINDOW_SECONDS
    attempts = [t for t in _login_failures.get(key, []) if t > cutoff]
    if attempts:
        _login_failures[key] = attempts
    else:
        _login_failures.pop(key, None)
    return attempts


def home_for_current_user():
    if is_platform_owner():
        return url_for("platform_home")
    if is_org_admin():
        return url_for("admin_home")
    return url_for("account")


def sign_in(user):
    """Start a fresh session for user (a new session id stops session fixation)."""
    session.clear()
    session["user_id"] = user["id"]
    session["epoch"] = user["session_epoch"]
    app.session_interface.regenerate(session)
    accounts.record_login(user["id"])
    g.user, g.membership, g.legacy_admin = user, accounts.membership_of(user["id"]), False


def login_page(code=200, email=""):
    setup = not os.environ.get("ADMIN_PASSWORD") and not get_db().execute("SELECT 1 FROM users LIMIT 1")
    return render_template("login.html", setup_required=setup, legacy=legacy_login_enabled(), email=email), \
        503 if setup else code


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return login_page()
    client = request.remote_addr or "unknown"
    email = accounts.normalize_email(request.form.get("email"))[:accounts.EMAIL_MAX_LENGTH]
    password = request.form.get("password", "")
    # Failures are limited per address and per account, so guessing one
    # account's password from many addresses is slowed down too.
    keys = [client] + ([f"email:{email}"] if email else [])
    with _login_lock:
        if any(len(_recent_failures(key)) >= LOGIN_MAX_FAILURES for key in keys):
            flash("Too many failed attempts. Wait 15 minutes and try again.", "danger")
            return login_page(429, email)

    user = accounts.authenticate(email, password) if email else None
    legacy = not email and legacy_login_enabled() and \
        hmac.compare_digest(password.encode(), os.environ["ADMIN_PASSWORD"].encode())
    if user or legacy:
        with _login_lock:
            for key in keys:
                _login_failures.pop(key, None)
        if user:
            sign_in(user)
        else:
            session.clear()
            session["admin"] = True
            app.session_interface.regenerate(session)
            g.legacy_admin = True
        log_event("login")
        destination = request.args.get("next", "")
        if not destination.startswith("/") or destination.startswith("//"):
            destination = home_for_current_user()
        return redirect(destination)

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
            failures.append(clock.monotonic())
            locked = locked or len(failures) == LOGIN_MAX_FAILURES
    log_event("login_failed", **({"email": email} if email else {}))
    if locked:
        log_event("login_locked", minutes=LOGIN_WINDOW_SECONDS // 60)
    flash("That email or password was not correct." if email or not legacy_login_enabled()
          else "That password was not correct.", "danger")
    return login_page(200, email)


@app.route("/logout", methods=["POST"])
def logout():
    log_event("logout")
    session.clear()
    return redirect(url_for("login"))


@app.route("/account", methods=["GET", "POST"])
@account_required
def account():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        if not accounts.authenticate(g.user["email"], current):
            flash("Your current password was not correct.", "danger")
        elif new != request.form.get("confirm_password", ""):
            flash("The new passwords do not match.", "danger")
        else:
            try:
                session["epoch"] = accounts.set_password(g.user["id"], new)
            except accounts.AccountError as error:
                flash(str(error), "danger")
            else:
                log_event("password_changed")
                flash("Password changed. Your other sessions have been signed out.")
                return redirect(url_for("account"))
    return render_template("account.html", user=g.user, membership=g.membership,
                           min_length=accounts.PASSWORD_MIN_LENGTH)


@app.route("/platform")
@platform_owner_required
def platform_home():
    orgs = get_db().execute(
        "SELECT organizations.*, "
        "(SELECT COUNT(*) FROM memberships WHERE org_id = organizations.id AND role = 'admin') AS admins, "
        "(SELECT COUNT(*) FROM memberships WHERE org_id = organizations.id AND role = 'member') AS members, "
        "(SELECT COUNT(*) FROM people WHERE org_id = organizations.id) AS people "
        "FROM organizations ORDER BY organizations.id")
    return render_template("platform.html", orgs=orgs)


def valid_date(value):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- pages

@app.route("/")
def index():
    return render_template("landing.html")


def csv_cell(value):
    """Neutralize spreadsheet formulas in exported text (CSV injection)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def csv_response(header, rows, filename):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(header)
    for row in rows:
        writer.writerow([csv_cell(value) for value in row])
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


STATUS_LABELS = {"on_time": "On time", "late": "Late", "present": "Present", "absent": "Absent",
                 "pending": "Not yet", "at_risk": "At risk", "ok": "On track"}


@app.template_filter("status_label")
def status_label(status, minutes_late=0):
    if status == "late" and minutes_late:
        return f"Late by {minutes_late} min"
    return STATUS_LABELS.get(status, status)


@app.template_filter("percent")
def percent(value):
    return "—" if value is None else f"{value * 100:.0f}%"


@app.route("/admin")
@org_admin_required
def admin_home():
    org_id = current_org_id()
    today = org_today(org_id)
    selected = valid_date(request.args.get("date")) or today
    overview = analytics.day_overview(get_db(), org_id, selected, today)
    return render_template("index.html", attendees=overview["present"], missing=overview["missing"],
                           session_info=overview["session"], schedule_configured=overview["schedule_configured"],
                           date=selected.isoformat(), is_today=selected == today)


@app.route("/known")
@org_admin_required
def known():
    query = request.args.get("q", "").strip()[:80]
    sql = ("SELECT people.id, first_name, last_name, contact, "
           "(SELECT given_at FROM consents WHERE consents.person_id = people.id ORDER BY id DESC LIMIT 1) AS consent_at, "
           "(SELECT COUNT(*) FROM face_encodings WHERE face_encodings.person_id = people.id) AS samples, "
           "(SELECT MAX(date) FROM attendance WHERE attendance.person_id = people.id) AS last_seen "
           "FROM people WHERE org_id = ?")
    org_id = current_org_id()
    params = [org_id]
    if query:
        # "!" escapes LIKE wildcards (a backslash confuses cs50's SQL tokenizer).
        pattern = "%" + query.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        sql += (" AND (first_name LIKE ? ESCAPE '!' OR last_name LIKE ? ESCAPE '!' "
                "OR (first_name || ' ' || last_name) LIKE ? ESCAPE '!' OR contact LIKE ? ESCAPE '!')")
        params += [pattern] * 4
    sql += " ORDER BY last_name, first_name"
    total = get_db().execute("SELECT COUNT(*) AS n FROM people WHERE org_id = ?", org_id)[0]["n"]
    return render_template("list.html", people=get_db().execute(sql, *params), query=query, total=total,
                           date=org_today(org_id))


@app.route("/attendance.csv")
@org_admin_required
def export_attendance():
    org_id = current_org_id()
    selected = valid_date(request.args.get("date")) or org_today(org_id)
    overview = analytics.day_overview(get_db(), org_id, selected)
    rows = [[r["first_name"], r["last_name"], r["contact"], selected.isoformat(), clock_time(r["time"]),
             STATUS_LABELS[r["status"]], r["minutes_late"] or ""] for r in overview["present"]]
    log_event("attendance_exported", date=selected.isoformat(), rows=len(rows))
    return csv_response(["First name", "Last name", "Phone number", "Date", "Time", "Status", "Minutes late"],
                        rows, f"attendance-{selected.isoformat()}.csv")


# ---------------------------------------------------------------- analytics

PERIOD_PRESETS = {"7": "Last 7 days", "30": "Last 30 days", "90": "Last 90 days"}


def selected_period():
    """(start, end, preset) from ?days=7|30|90 or ?start=&end=; defaults to 30 days."""
    today = org_today(current_org_id())
    start, end = valid_date(request.args.get("start")), valid_date(request.args.get("end"))
    if start and end and start <= end:
        return start, min(end, today), None
    days = request.args.get("days", "30")
    if days not in PERIOD_PRESETS:
        days = "30"
    return today - timedelta(days=int(days) - 1), today, days


@app.route("/dashboard")
@org_admin_required
def dashboard():
    start, end, preset = selected_period()
    report = analytics.build_report(get_db(), current_org_id(), start, end)
    rate_chart = analytics.column_chart([d["rate"] for d in report.daily], top=1)
    arrival_chart = analytics.column_chart([b["count"] for b in report.arrivals], max_bar=24, min_band=40)
    return render_template("dashboard.html", report=report, start=start, end=end, preset=preset,
                           presets=PERIOD_PRESETS, rate_chart=rate_chart, arrival_chart=arrival_chart,
                           at_risk_rate=analytics.AT_RISK_RATE, at_risk_consecutive=analytics.AT_RISK_CONSECUTIVE)


@app.route("/dashboard.csv")
@org_admin_required
def export_dashboard():
    start, end, _ = selected_period()
    report = analytics.build_report(get_db(), current_org_id(), start, end)
    rows = [[p.first_name, p.last_name, p.expected, p.present, p.late, p.absences,
             "" if p.rate is None else f"{p.rate * 100:.0f}", f"{p.average_minutes_late:.0f}" if p.late else "",
             p.consecutive_absences, p.last_seen.isoformat() if p.last_seen else "", "yes" if p.at_risk else "no"]
            for p in report.people]
    log_event("attendance_exported", start=start.isoformat(), end=end.isoformat(), rows=len(rows), kind="summary")
    return csv_response(["First name", "Last name", "Expected days", "Present", "Late", "Absent", "Attendance %",
                         "Average minutes late", "Absences in a row", "Last seen", "At risk"],
                        rows, f"attendance-summary-{start.isoformat()}-to-{end.isoformat()}.csv")


@app.route("/person/<int:person_id>")
@org_admin_required
def person_detail(person_id):
    db = get_db()
    org_id = current_org_id()
    found = db.execute("SELECT id, first_name, last_name, contact, created_at FROM people WHERE id = ? AND org_id = ?",
                       person_id, org_id)
    if not found:
        return apology("We couldn't find that person.", 404)
    person = found[0]
    today = org_today(org_id)
    start = today - timedelta(days=89)
    schedule = analytics.load_schedule(db, org_id)
    rows = db.execute("SELECT date, time FROM attendance WHERE org_id = ? AND person_id = ? AND date >= ?",
                      org_id, person_id, start.isoformat())
    check_ins = {analytics.to_date(r["date"]): r["time"] for r in rows}
    all_days = db.execute("SELECT DISTINCT date FROM attendance WHERE org_id = ? AND date >= ?", org_id, start.isoformat())
    sessions = analytics.session_days(schedule, start, today, [analytics.to_date(r["date"]) for r in all_days])
    stats = analytics.person_stats(person, sessions, check_ins, today)
    history = analytics.person_day_statuses(person, sessions, check_ins, today)
    extra = [(d, check_ins[d]) for d in check_ins if d not in sessions]
    history = sorted(history + [(d, "present", 0, t) for d, t in extra], reverse=True)[:60]
    consent = db.execute("SELECT version, given_at FROM consents WHERE person_id = ? ORDER BY id DESC LIMIT 1", person_id)
    samples = db.execute("SELECT COUNT(*) AS n FROM face_encodings WHERE person_id = ?", person_id)[0]["n"]
    return render_template("person.html", person=person, stats=stats, history=history,
                           consent=consent[0] if consent else None, samples=samples,
                           schedule_configured=schedule.configured)


# ---------------------------------------------------------------- schedule

def _grace(value, default=None):
    if value in (None, ""):
        return default
    try:
        minutes = int(value)
    except ValueError:
        return None
    return minutes if 0 <= minutes <= 240 else None


@app.route("/schedule", methods=["GET", "POST"])
@org_admin_required
def schedule():
    db = get_db()
    org_id = current_org_id()
    if request.method == "POST":
        rows, errors = [], []
        for weekday, name in enumerate(analytics.WEEKDAYS):
            if request.form.get(f"day{weekday}") != "on":
                continue
            start = analytics.parse_time(request.form.get(f"start{weekday}"))
            grace = _grace(request.form.get(f"grace{weekday}"), analytics.DEFAULT_GRACE_MINUTES)
            if start is None:
                errors.append(f"Enter a start time for {name}.")
            elif grace is None:
                errors.append(f"Grace period for {name} must be 0 to 240 minutes.")
            else:
                rows.append((weekday, start.strftime("%H:%M"), grace))
        if errors:
            for error in errors:
                flash(error, "danger")
            return redirect(url_for("schedule"))
        db.execute("BEGIN")
        try:
            db.execute("DELETE FROM schedule WHERE org_id = ?", org_id)
            for weekday, start, grace in rows:
                db.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes) VALUES (?, ?, ?, ?)",
                           org_id, weekday, start, grace)
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        log_event("schedule_updated", days={analytics.WEEKDAYS[w]: f"{s} +{g} min" for w, s, g in rows})
        flash("Schedule saved.")
        return redirect(url_for("schedule"))
    today = org_today(org_id)
    weekly = {r["weekday"]: r for r in db.execute("SELECT * FROM schedule WHERE org_id = ?", org_id)}
    exceptions = db.execute("SELECT * FROM schedule_exceptions WHERE org_id = ? AND date >= ? ORDER BY date",
                            org_id, (today - timedelta(days=90)).isoformat())
    return render_template("schedule.html", weekdays=analytics.WEEKDAYS, weekly=weekly, exceptions=exceptions,
                           default_grace=analytics.DEFAULT_GRACE_MINUTES, today=today.isoformat())


@app.route("/schedule/exceptions", methods=["POST"])
@org_admin_required
def add_schedule_exception():
    day = valid_date(request.form.get("date"))
    kind = request.form.get("kind")
    note = request.form.get("note", "").strip()[:120] or None
    start = analytics.parse_time(request.form.get("start")) if kind == "session" else None
    grace = _grace(request.form.get("grace"))
    if not day:
        flash("Choose a date for the exception.", "danger")
    elif kind not in {"closed", "session"}:
        flash("Choose whether there is no session or a different start time.", "danger")
    elif kind == "session" and start is None:
        flash("Enter the start time for that day.", "danger")
    elif request.form.get("grace") and grace is None:
        flash("Grace period must be 0 to 240 minutes.", "danger")
    else:
        get_db().execute("INSERT OR REPLACE INTO schedule_exceptions (org_id, date, start_time, grace_minutes, note) "
                         "VALUES (?, ?, ?, ?, ?)", current_org_id(), day.isoformat(), start.strftime("%H:%M") if start else None,
                         grace if kind == "session" else None, note)
        log_event("schedule_exception_saved", date=day.isoformat(),
                  start=start.strftime("%H:%M") if start else "no session")
        flash("Exception saved.")
    return redirect(url_for("schedule"))


@app.route("/schedule/exceptions/<day>/delete", methods=["POST"])
@org_admin_required
def delete_schedule_exception(day):
    parsed = valid_date(day)
    if parsed:
        get_db().execute("DELETE FROM schedule_exceptions WHERE org_id = ? AND date = ?", current_org_id(), parsed.isoformat())
        log_event("schedule_exception_removed", date=parsed.isoformat())
        flash("Exception removed.")
    return redirect(url_for("schedule"))


@app.route("/person/<int:person_id>/edit", methods=["GET", "POST"])
@org_admin_required
def edit_person(person_id):
    org_id = current_org_id()
    person = get_db().execute("SELECT id, first_name, last_name, contact FROM people WHERE id = ? AND org_id = ?",
                              person_id, org_id)
    if not person:
        return apology("We couldn't find that person.", 404)
    if request.method == "POST":
        first = request.form.get("first_name", "").strip()
        last = request.form.get("last_name", "").strip()
        contact = request.form.get("contact", "").strip()
        if not first or not last:
            flash("First and last name are required.", "danger")
            return render_template("edit.html", person=person[0])
        if contact and not contact.isdigit():
            flash("Enter the phone number using digits only.", "danger")
            return render_template("edit.html", person=person[0])
        get_db().execute("UPDATE people SET first_name = ?, last_name = ?, contact = ? WHERE id = ? AND org_id = ?",
                         first, last, contact or None, person_id, org_id)
        galleries.invalidate(org_id)
        old = person[0]
        changed = [field for field, value in (("first_name", first), ("last_name", last), ("contact", contact or None))
                   if old[field] != value]
        if changed:
            log_event("person_updated", person_id, fields=changed)
        flash("Person details updated.")
        return redirect(url_for("known"))
    return render_template("edit.html", person=person[0])


@app.route("/remove", methods=["GET", "POST"])
@org_admin_required
def remove():
    db = get_db()
    org_id = current_org_id()
    if request.method == "POST":
        person_id = request.form.get("person_id", type=int)
        if not person_id:
            return apology("Choose a person to remove.")
        found = db.execute("SELECT first_name, last_name FROM people WHERE id = ? AND org_id = ?", person_id, org_id)
        if not found:
            return apology("We couldn't find that person.", 404)
        # The person is confirmed to be in this organization above.
        # ON DELETE CASCADE also covers these; deleting explicitly keeps intent obvious.
        db.execute("DELETE FROM attendance WHERE person_id = ?", person_id)
        db.execute("DELETE FROM face_encodings WHERE person_id = ?", person_id)
        db.execute("DELETE FROM people WHERE id = ? AND org_id = ?", person_id, org_id)
        galleries.invalidate(org_id)
        log_event("person_removed", person_id, name=display_name(found[0]["first_name"], found[0]["last_name"]))
        flash("Person and attendance history removed.")
        return redirect(url_for("known"))
    people = db.execute("SELECT id, first_name, last_name FROM people WHERE org_id = ? ORDER BY last_name, first_name", org_id)
    return render_template("remove.html", people=people,
                           selected=request.args.get("person_id", type=int))


@app.route("/privacy")
@org_admin_required
def privacy_page():
    action = request.args.get("action") or None
    if action not in privacy.AUDIT_ACTIONS:
        action = None
    db = get_db()
    org_id = current_org_id()
    encodings = db.execute("SELECT encoding FROM face_encodings JOIN people ON people.id = face_encodings.person_id "
                           "WHERE people.org_id = ?", org_id)
    summary = {
        "people": db.execute("SELECT COUNT(*) AS n FROM people WHERE org_id = ?", org_id)[0]["n"],
        "without_consent": db.execute(
            "SELECT COUNT(*) AS n FROM people WHERE org_id = ? AND id NOT IN (SELECT person_id FROM consents)",
            org_id)[0]["n"],
        "encodings": len(encodings),
        "encrypted": sum(is_encrypted(r["encoding"]) for r in encodings),
        "key_set": encryption_enabled(),
        "liveness": LIVENESS_MODE,
        "retention": privacy.retention_policy(),
        "consent_version": privacy.CONSENT_VERSION,
    }
    return render_template("privacy.html", entries=privacy.audit_entries(org_id, action), actions=privacy.AUDIT_ACTIONS,
                           selected_action=action, summary=summary)


@app.route("/register", methods=["GET", "POST"])
@org_admin_required
def register():
    if request.method == "GET":
        # A fresh visit starts a fresh capture; re-rendering after a form error keeps the samples.
        enrollments.get(session_token("enroll_token")).reset()
        return render_template("register.html", form={}, consent=privacy)

    form = {key: request.form.get(key, "").strip() for key in ("f_name", "l_name", "contact")}

    def retry(message):
        flash(message, "danger")
        return render_template("register.html", form=form, consent=privacy)

    if not form["f_name"] or not form["l_name"]:
        return retry("First and last name are required.")
    if not form["contact"] or not form["contact"].isdigit():
        return retry("Enter a phone number using digits only.")
    if request.form.get("consent") != "yes" or request.form.get("consent_version") != privacy.CONSENT_VERSION:
        return retry("Consent is required before registering face data.")
    token = session.get("enroll_token")
    enrollment = enrollments.get(token, create=False) if token else None
    status = enrollment.status() if enrollment else None
    if status and status["duplicate"]:
        return retry(f"This face is already registered as {status['duplicate']}.")
    if not status or status["samples"] < ENROLL_MIN_SAMPLES:
        return retry(f"Not enough face samples yet. Follow the prompts under the camera until at least {ENROLL_MIN_SAMPLES} are captured.")

    db = get_db()
    org_id = current_org_id()
    captured_at = org_now(org_id).isoformat(timespec="seconds")
    db.execute("BEGIN")
    try:
        person_id = db.execute("INSERT INTO people (org_id, first_name, last_name, contact, created_at) VALUES (?, ?, ?, ?, ?)",
                               org_id, form["f_name"], form["l_name"], form["contact"], captured_at)
        samples = enrollment.samples()
        for sample in samples:
            db.execute("INSERT INTO face_encodings (person_id, encoding, created_at) VALUES (?, ?, ?)",
                       person_id, encode_face(sample), captured_at)
        privacy.record_consent(db, person_id)
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    galleries.invalidate(org_id)
    log_event("person_registered", person_id, name=display_name(form["f_name"], form["l_name"]),
              samples=len(samples), consent_version=privacy.CONSENT_VERSION,
              encrypted=encryption_enabled())
    enrollments.discard(token)
    session.pop("enroll_token", None)
    flash("Registration completed.")
    return redirect(url_for("known"))


@app.route("/register/status")
@org_admin_required
def register_status():
    enrollment = enrollments.get(session_token("enroll_token"))
    return jsonify(enrollment.status())


@app.route("/attendance")
def attendance():
    session_token("attendance_token")
    return render_template("attendance.html")


def finishable_confirmation(kiosk):
    """The check-in that this kiosk's Done button may confirm, or None.

    Done is only allowed after a first-time check-in for today: the kiosk's
    latest confirmation must be recent, must not be an "already checked in"
    result, and today's attendance row must exist with the same time (so a
    check-in from before midnight cannot be confirmed the next day).
    """
    confirmation = kiosk.recent_confirmation(DONE_CONFIRMATION_SECONDS) if kiosk else None
    if not confirmation or confirmation.already:
        return None
    org_id = org_of_person(confirmation.person_id)
    if org_id is None:
        return None
    stored = get_db().execute("SELECT time FROM attendance WHERE org_id = ? AND person_id = ? AND date = ?",
                              org_id, confirmation.person_id, org_today(org_id).isoformat())
    if not stored or stored[0]["time"] != confirmation.time:
        return None
    return confirmation


def kiosk_status(kiosk):
    """The kiosk's status for the page, with whether Done is available."""
    status = kiosk.status()
    if "time" in status:
        status["time"] = clock_time(status["time"])
    status["done"] = finishable_confirmation(kiosk) is not None
    return status


@app.route("/attendance/status")
def attendance_status():
    return jsonify(kiosk_status(kiosks.get(session_token("attendance_token"))))


# ---------------------------------------------------------------- browser camera

# One frame at a time per browser, so a slow analysis never runs twice in parallel
# for the same kiosk state.
_frame_locks = SessionRegistry(threading.Lock)
FRAME_TYPES = {"image/jpeg", "image/png", "image/webp"}


class FrameError(Exception):
    def __init__(self, status, error, message):
        super().__init__(message)
        self.status, self.error, self.message = status, error, message


def decode_frame():
    """Decode the request body (one camera image) into a BGR array."""
    if request.mimetype not in FRAME_TYPES:
        raise FrameError(415, "unsupported", "Send a JPEG, PNG or WebP image.")
    data = request.get_data(cache=False)
    frame = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR) if data else None
    if frame is None:
        raise FrameError(400, "unreadable", "The camera image could not be read.")
    height, width = frame.shape[:2]
    scale = MAX_FRAME_SIDE / max(height, width)
    if scale < 1:
        frame = cv2.resize(frame, (int(width * scale), int(height * scale)), interpolation=cv2.INTER_AREA)
    return frame


def hex_color(bgr):
    blue, green, red = bgr
    return f"#{red:02x}{green:02x}{blue:02x}"


def analyse_frame(token, make_processor):
    """Run one uploaded frame through a processor. Returns (payload, status code)."""
    lock = _frame_locks.get(token)
    if not lock.acquire(blocking=False):
        return {"error": "busy", "message": "Still analysing the previous image."}, 429
    try:
        frame = decode_frame()
        if not _analysis_slots.acquire(timeout=2):
            return {"error": "busy", "message": "The server is busy. Retrying."}, 503
        try:
            annotations = make_processor()(frame)
        finally:
            _analysis_slots.release()
    except FrameError as error:
        return {"error": error.error, "message": error.message}, error.status
    finally:
        lock.release()
    height, width = frame.shape[:2]
    return {"width": width, "height": height,
            "faces": [{"box": list(a.location), "label": a.label, "color": hex_color(a.color)} for a in annotations]}, 200


@app.route("/api/frames/attendance", methods=["POST"])
def attendance_frame():
    token = session_token("attendance_token")
    kiosk = kiosks.get(token)
    payload, code = analyse_frame(token, lambda: make_attendance_processor(galleries.for_org(kiosk_org_id()), kiosk))
    payload["status"] = kiosk_status(kiosk)
    return jsonify(payload), code


@app.route("/api/frames/register", methods=["POST"])
def register_frame():
    if not is_org_admin():
        return jsonify(error="login", message="Log in again to continue registering."), 401
    token = session_token("enroll_token")
    enrollment = enrollments.get(token)
    payload, code = analyse_frame(token, lambda: make_registration_processor(galleries.for_org(current_org_id()), enrollment))
    payload["status"] = enrollment.status()
    return jsonify(payload), code


@app.route("/attendance/done", methods=["GET", "POST"])
def attendance_done():
    if request.method == "GET":
        # Done is a form button; an old link or bookmark just reopens the kiosk.
        return redirect(url_for("attendance"))
    token = session.get("attendance_token")
    kiosk = kiosks.get(token, create=False) if token else None
    confirmation = finishable_confirmation(kiosk)
    if not confirmation:
        # Keep the kiosk session so the person can still check in from the same page.
        latest = kiosk.recent_confirmation(DONE_CONFIRMATION_SECONDS) if kiosk else None
        if latest and latest.already:
            flash(f"{latest.name}, you were already checked in today, so there is nothing new to confirm.", "warning")
        else:
            flash("We couldn't confirm your attendance. Please try again and wait until your name appears.", "warning")
        return redirect(url_for("attendance"))
    session.pop("attendance_token", None)
    kiosks.discard(token)
    flash(f"Your attendance has been received, {confirmation.name}. Thank you!", "success")
    return redirect(url_for("index"))


@app.route("/video_feed/<mode>")
def video_feed(mode):
    if mode not in {"attendance", "register"}:
        return apology("Unknown camera mode.", 404)
    if mode == "register" and not is_org_admin():
        return redirect(url_for("login", next=request.path))
    if mode == "attendance":
        processor = make_attendance_processor(galleries.for_org(kiosk_org_id()),
                                              kiosks.get(session_token("attendance_token")))
    else:
        processor = make_registration_processor(galleries.for_org(current_org_id()),
                                                enrollments.get(session_token("enroll_token")))
    try:
        camera = VideoCamera(processor)
        if not camera.video.isOpened():
            camera.close()
            return Response("Camera could not be opened. Check that it is connected and available.", status=503, mimetype="text/plain")
    except (cv2.error, OSError):
        return Response("Camera could not be opened. Check that it is connected and available.", status=503, mimetype="text/plain")
    return Response(camera.frames(), mimetype="multipart/x-mixed-replace; boundary=frame", headers={"Cache-Control": "no-store"})
