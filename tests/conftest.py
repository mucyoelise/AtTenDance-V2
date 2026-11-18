import os
import re
import tempfile
import time

import numpy as np
import pyotp
import pytest

# Flask-Session picks its storage directory from the working directory when
# the app is created, so move into a throwaway directory first.
_session_dir = tempfile.mkdtemp(prefix="attendance-test-")
_original_cwd = os.getcwd()
os.chdir(_session_dir)
os.environ["ATTENDANCE_DB"] = os.path.join(_session_dir, "unused.db")
# A fixed test key for encrypting authenticator secrets.
os.environ["SECRETS_ENCRYPTION_KEY"] = "ZmFrZS10ZXN0LWtleS1mb3ItbWZhLXNlY3JldHMtMzI="
# Tests set these themselves; ignore any values from the developer's shell.
for _name in ("ADMIN_PASSWORD", "FACE_ENCRYPTION_KEY", "LIVENESS_MODE", "LIVENESS_CAMERA_MIRRORED",
              "ATTENDANCE_RETENTION_DAYS", "AUDIT_RETENTION_DAYS"):
    os.environ.pop(_name, None)

from app import create_app  # noqa: E402
from app.models import db as db_module  # noqa: E402
from app.routes import kiosk as kiosk_routes  # noqa: E402
from app.security import passwords, throttle  # noqa: E402
from app.security.face_encryption import encode_face  # noqa: E402
from app.services import attendance as attendance_service  # noqa: E402
from app.services import faces as faces_service  # noqa: E402
from app.services import people as people_service  # noqa: E402

flask_app = create_app()
os.chdir(_original_cwd)



@pytest.fixture(autouse=True)
def roomy_code_window(request, monkeypatch):
    """Tests sign the same account in several times within one 30-second step; a wider window
    gives each sign-in its own unused code. Tests marked real_mfa_window keep the real one."""
    if "real_mfa_window" not in request.keywords:
        from app.services import mfa
        monkeypatch.setattr(mfa, "VALID_WINDOW", 20)


@pytest.fixture(autouse=True)
def fast_password_hashing(request, monkeypatch):
    """scrypt is slow on purpose; tests use a cheap hash unless marked real_hashing."""
    if "real_hashing" in request.keywords:
        return
    from werkzeug.security import generate_password_hash
    monkeypatch.setattr(passwords, "generate_password_hash",
                        lambda password: generate_password_hash(password, "pbkdf2:sha256:1000"))


@pytest.fixture(autouse=True)
def fresh_state(tmp_path, monkeypatch):
    """Give every test its own empty database, outbox and clean in-memory state."""
    monkeypatch.setenv("ATTENDANCE_DB", str(tmp_path / "attendance.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))  # emails go to tmp_path/outbox
    monkeypatch.setattr(db_module, "_db", None)
    faces_service.galleries.clear()
    attendance_service.kiosks.clear()
    people_service.enrollments.clear()
    kiosk_routes._frame_locks.clear()
    throttle.reset()
    yield


@pytest.fixture
def db():
    return db_module.get_db()


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


def csrf_from(client, path="/join"):
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, f"No CSRF token on {path}"
    return match.group(1)


ACCOUNT_PASSWORD = "a long test password"


def make_user(email, name="Test User", role=None, org_id=db_module.DEFAULT_ORG_ID, owner=False,
              password=ACCOUNT_PASSWORD, verified=True, mfa=None):
    """Create an account (verified unless verified=False); with role, also a membership. Returns the user id.

    Owners and admins get two-step verification by default (it is required for them); mfa=False skips it.
    """
    from app.services import accounts
    user_id = accounts.create_user(email, name, password, owner=owner, verified=verified)
    if role:
        accounts.add_membership(user_id, org_id, role)
    if mfa if mfa is not None else (owner or role == "admin"):
        enable_mfa(user_id)
    return user_id


def sign_in(client, email, password=ACCOUNT_PASSWORD, **kwargs):
    """Sign in like a person: password, then (with two-step verification) the app's current code."""
    response = client.post("/login", data={"email": email, "password": password, "csrf_token": csrf_from(client)},
                           **kwargs)
    location = response.headers.get("Location", "")
    if response.status_code == 302 and "/login/mfa" in location:
        token = csrf_from(client, location)
        response = client.post(location, data={"code": mfa_code(email), "csrf_token": token}, **kwargs)
    return response


def mfa_code(email):
    """The next authenticator code for an account that has not been used yet (as its phone would show)."""
    from app.security import secrets_box
    from app.services import accounts, mfa

    user = accounts.find_user(email)
    secret = secrets_box.decrypt(user["mfa_secret"])
    current = int(time.time() // mfa.STEP_SECONDS)
    last = user["mfa_last_step"] if user["mfa_last_step"] is not None else current - 1000
    step = max(current - mfa.VALID_WINDOW, last + 1)
    assert step <= current + mfa.VALID_WINDOW, "no unused code left in the window"
    return pyotp.TOTP(secret).at(step * mfa.STEP_SECONDS)


def enable_mfa(user_id):
    """Turn on two-step verification for an account, as its owner would."""
    import pyotp as _pyotp
    from app.services import mfa

    secret = mfa.new_secret()
    return mfa.enable(user_id, secret, _pyotp.TOTP(secret).now())


@pytest.fixture
def admin(client):
    """Signed in as an administrator account of the Default organization."""
    make_user("admin@example.org", "Ada Admin", role="admin")
    response = sign_in(client, "admin@example.org")
    assert response.status_code == 302 and response.headers["Location"].endswith("/admin")
    return client


def fake_encoding(seed):
    return np.random.default_rng(seed).normal(0, 0.1, 128)


def add_person(db, first, last, contact, *encodings, org_id=db_module.DEFAULT_ORG_ID):
    person_id = db.execute("INSERT INTO people (org_id, first_name, last_name, contact) VALUES (?, ?, ?, ?)",
                           org_id, first, last, contact)
    for encoding in encodings:
        db.execute("INSERT INTO face_encodings (person_id, encoding, created_at) VALUES (?, ?, ?)",
                   person_id, encode_face(encoding), "2026-11-18T08:00:00")
    return person_id


def add_org(db, name, slug, timezone="UTC", status="active"):
    """A second organization, for isolation tests."""
    return db.execute("INSERT INTO organizations (name, slug, status, timezone, created_at) "
                      "VALUES (?, ?, ?, ?, '2026-11-18T08:00:00')", name, slug, status, timezone)


def default_gallery():
    return faces_service.galleries.for_org(db_module.DEFAULT_ORG_ID)


def add_member_person(client, db, first, last, contact, *encodings, org_id=db_module.DEFAULT_ORG_ID, email=None):
    """A member account with its own registered face, signed in on client. Returns the person id.

    Check-in needs a signed-in member whose face matches their own record (phase 5g).
    """
    email = email or f"{first.lower()}.{last.lower()}@example.org"
    user_id = make_user(email, f"{first} {last}", role="member", org_id=org_id)
    person_id = add_person(db, first, last, contact, *encodings, org_id=org_id)
    db.execute("UPDATE people SET user_id = ? WHERE id = ?", user_id, person_id)
    assert sign_in(client, email).status_code == 302
    return person_id


def emails(to=None):
    """Emails the app sent during this test (oldest first), as email.message.Message objects."""
    import email
    from email import policy

    folder = os.path.join(os.environ["DATA_DIR"], "outbox")
    if not os.path.isdir(folder):
        return []
    found = [email.message_from_bytes(open(os.path.join(folder, name), "rb").read(), policy=policy.default)
             for name in sorted(os.listdir(folder))]
    return [m for m in found if to is None or m["To"] == to]


def link_in(message, path):
    """The token of the first link to `path` in an email."""
    body = message.get_content()
    found = re.search(re.escape(path) + r"\?token=([A-Za-z0-9_-]+)", body)
    assert found, f"no {path} link in: {body}"
    return found.group(1)


def finish_signup(client, email, password=ACCOUNT_PASSWORD):
    """Do what a person does after signing up: open the emailed link, confirm, log in."""
    token = link_in(emails(to=email)[-1], "/verify-email")
    response = client.post("/verify-email", data={"token": token, "csrf_token": csrf_from(client)})
    assert response.status_code == 302, response.get_data(as_text=True)
    assert sign_in(client, email, password).status_code == 302
