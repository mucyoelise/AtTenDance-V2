"""Creating the database and upgrading older ones, one schema version at a time.

schema.sql always describes the latest version (PRAGMA user_version). Each
upgrade step runs in one transaction after a backup copy of the file is made.
Steps that need an older schema use a frozen copy of it below.
"""
import io
import os
import pickle
import shutil
import sqlite3
from datetime import datetime

from app.models.db import DEFAULT_ORG_ID, DEFAULT_ORG_NAME, DEFAULT_ORG_SLUG, database_path
from app.security.face_encryption import encode_face
from app.timezones import default_timezone

SCHEMA_VERSION = 11
SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")

def _insert_default_org(conn):
    now = datetime.now().isoformat(timespec="seconds")
    conn.execute(
        "INSERT OR IGNORE INTO organizations (id, name, slug, status, timezone, created_at, approved_at) "
        "VALUES (?, ?, ?, 'active', ?, ?, ?)",
        (DEFAULT_ORG_ID, DEFAULT_ORG_NAME, DEFAULT_ORG_SLUG, default_timezone(), now, now),
    )


# The legacy format was pickle. Only these numpy reconstructors are allowed,
# so a tampered database cannot run code during the one-time migration.
_ALLOWED_PICKLE_GLOBALS = {
    ("numpy.core.multiarray", "_reconstruct"),
    ("numpy._core.multiarray", "_reconstruct"),
    ("numpy.core.numeric", "_frombuffer"),
    ("numpy._core.numeric", "_frombuffer"),
    ("numpy", "ndarray"),
    ("numpy", "dtype"),
}


class _NumpyOnlyUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) not in _ALLOWED_PICKLE_GLOBALS:
            raise pickle.UnpicklingError(f"Refusing to load {module}.{name} from a face encoding")
        return super().find_class(module, name)


def decode_legacy_face(blob):
    """Read a pickled [ndarray] encoding from the pre-migration schema."""
    value = _NumpyOnlyUnpickler(io.BytesIO(blob)).load()
    if isinstance(value, (list, tuple)):
        if len(value) != 1:
            raise ValueError("Legacy face encoding should contain exactly one face")
        value = value[0]
    return encode_face(value)


def _legacy_time_to_iso(value):
    """Convert a stored check-in time ("04:13 PM" or already ISO) to HH:MM:SS."""
    text = str(value).strip()
    for fmt in ("%I:%M %p", "%I:%M:%S %p", "%H:%M:%S", "%H:%M"):
        try:
            return datetime.strptime(text, fmt).strftime("%H:%M:%S")
        except ValueError:
            continue
    raise ValueError(f"Unrecognized attendance time: {value!r}")


def _legacy_date_to_iso(value):
    text = str(value).strip()
    try:
        return datetime.fromisoformat(text).date().isoformat()
    except ValueError:
        raise ValueError(f"Unrecognized attendance date: {value!r}") from None


def _legacy_contact(value):
    if value is None or value == "":
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return str(value)


# Schema version 1, frozen so the legacy upgrade always produces the same
# starting point. schema.sql always describes the latest version.
_V1_SCHEMA = """
-- AtTenDance schema, version 1 (tracked in PRAGMA user_version).
-- Apply with `flask --app app init-db`. The app also applies it on startup.

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    face_encoding BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- ISO date, YYYY-MM-DD.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date)
);
"""


# Schema version 4, frozen so upgrades from versions 1-3 always produce the
# same tables before the v4 -> v5 step runs.
_V4_SCHEMA = """
-- AtTenDance schema, version 4 (tracked in PRAGMA user_version).

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- When the person was registered (ISO date or date-time); absences are
    -- only counted from this day on.
    created_at TEXT
);

-- Several encodings per person (captured from slightly different angles)
-- make recognition more reliable than a single sample.
CREATE TABLE IF NOT EXISTS face_encodings (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    encoding BLOB NOT NULL,
    -- ISO timestamp of capture.
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS face_encodings_person ON face_encodings(person_id);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- ISO date, YYYY-MM-DD.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date)
);

-- What each person agreed to, and when. Removed with the person.
CREATE TABLE IF NOT EXISTS consents (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- Version label and SHA-256 of the exact consent text shown at registration.
    version TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    given_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS consents_person ON consents(person_id);

-- Administrative and security events. person_id is deliberately not a
-- foreign key so the record of a removal outlives the person.
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    person_id INTEGER,
    -- JSON object, never biometric data.
    details TEXT,
    ip TEXT
);

CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);

-- Weekly schedule: the expected start time for each weekday that has a
-- session. Check-ins later than start_time + grace_minutes count as late.
CREATE TABLE IF NOT EXISTS schedule (
    -- 0 = Monday ... 6 = Sunday (Python's date.weekday()).
    weekday INTEGER PRIMARY KEY CHECK (weekday BETWEEN 0 AND 6),
    -- HH:MM, 24-hour.
    start_time TEXT NOT NULL,
    grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (grace_minutes >= 0)
);

-- One-off changes to the weekly schedule: a holiday (start_time NULL) or a
-- different start time, including a session on a normally free day.
CREATE TABLE IF NOT EXISTS schedule_exceptions (
    date TEXT PRIMARY KEY,
    start_time TEXT,
    grace_minutes INTEGER CHECK (grace_minutes IS NULL OR grace_minutes >= 0),
    note TEXT
);
"""


# Schema version 5, frozen so the v4 -> v5 step always produces the same
# tables before the v5 -> v6 step runs.
_V5_SCHEMA = """
-- AtTenDance schema, version 5 (tracked in PRAGMA user_version).

-- Each organization keeps its own people, schedule and attendance. Until
-- organization sign-up exists, everything belongs to organization 1, the
-- "Default organization".
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    -- Short public identifier, lowercase letters, digits and hyphens.
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'rejected', 'suspended')),
    -- IANA time zone (e.g. Africa/Kigali). Check-in dates and times, and
    -- "today" on admin pages, use the organization's local time.
    timezone TEXT NOT NULL DEFAULT 'UTC',
    created_at TEXT NOT NULL,
    approved_at TEXT
);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- When the person was registered (ISO date or date-time); absences are
    -- only counted from this day on.
    created_at TEXT,
    -- Lets attendance refer to (person, organization) together, so a
    -- check-in can never be filed under another organization.
    UNIQUE (id, org_id)
);

CREATE INDEX IF NOT EXISTS people_org ON people(org_id);

-- Several encodings per person (captured from slightly different angles)
-- make recognition more reliable than a single sample.
CREATE TABLE IF NOT EXISTS face_encodings (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    encoding BLOB NOT NULL,
    -- ISO timestamp of capture.
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS face_encodings_person ON face_encodings(person_id);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    person_id INTEGER NOT NULL,
    -- ISO date, YYYY-MM-DD, in the organization's time zone.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date),
    -- The database itself refuses a check-in whose organization differs
    -- from the person's.
    FOREIGN KEY (person_id, org_id) REFERENCES people(id, org_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS attendance_org_date ON attendance(org_id, date);

-- What each person agreed to, and when. Removed with the person.
CREATE TABLE IF NOT EXISTS consents (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- Version label and SHA-256 of the exact consent text shown at registration.
    version TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    given_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS consents_person ON consents(person_id);

-- Administrative and security events. person_id and org_id are deliberately
-- not foreign keys so the record of a removal outlives what was removed.
-- org_id is NULL for platform-wide events (e.g. encrypting all face data).
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    person_id INTEGER,
    -- JSON object, never biometric data.
    details TEXT,
    ip TEXT,
    org_id INTEGER
);

CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS audit_log_org ON audit_log(org_id, id);

-- Weekly schedule per organization: the expected start time for each
-- weekday that has a session. Check-ins later than start_time +
-- grace_minutes count as late.
CREATE TABLE IF NOT EXISTS schedule (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    -- 0 = Monday ... 6 = Sunday (Python's date.weekday()).
    weekday INTEGER NOT NULL CHECK (weekday BETWEEN 0 AND 6),
    -- HH:MM, 24-hour.
    start_time TEXT NOT NULL,
    grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (grace_minutes >= 0),
    PRIMARY KEY (org_id, weekday)
);

-- One-off changes to an organization's weekly schedule: a holiday
-- (start_time NULL) or a different start time, including a session on a
-- normally free day.
CREATE TABLE IF NOT EXISTS schedule_exceptions (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    date TEXT NOT NULL,
    start_time TEXT,
    grace_minutes INTEGER CHECK (grace_minutes IS NULL OR grace_minutes >= 0),
    note TEXT,
    PRIMARY KEY (org_id, date)
);
"""


# Schema version 6, frozen so the v5 -> v6 step always produces the same
# tables before the v6 -> v7 step runs.
_V6_SCHEMA = """
-- AtTenDance schema, version 6 (tracked in PRAGMA user_version).

-- Each organization keeps its own people, schedule and attendance. Until
-- organization sign-up exists, everything belongs to organization 1, the
-- "Default organization".
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    -- Short public identifier, lowercase letters, digits and hyphens.
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'rejected', 'suspended')),
    -- IANA time zone (e.g. Africa/Kigali). Check-in dates and times, and
    -- "today" on admin pages, use the organization's local time.
    timezone TEXT NOT NULL DEFAULT 'UTC',
    created_at TEXT NOT NULL,
    approved_at TEXT
);

-- Sign-in accounts. A platform owner approves organizations; everyone else
-- reaches an organization through exactly one membership.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    -- Stored lowercased; compared without regard to case.
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    -- Werkzeug scrypt hash; never the password itself.
    password_hash TEXT NOT NULL,
    is_platform_owner INTEGER NOT NULL DEFAULT 0 CHECK (is_platform_owner IN (0, 1)),
    -- Incremented when the password changes, which signs out every other
    -- session of this user.
    session_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

-- A user's role in their organization. user_id is the key: one organization
-- per user. The role is only ever set by the server (the platform owner
-- assigns admins; invite codes will only create members).
CREATE TABLE IF NOT EXISTS memberships (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS memberships_org ON memberships(org_id, role);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- When the person was registered (ISO date or date-time); absences are
    -- only counted from this day on.
    created_at TEXT,
    -- Lets attendance refer to (person, organization) together, so a
    -- check-in can never be filed under another organization.
    UNIQUE (id, org_id)
);

CREATE INDEX IF NOT EXISTS people_org ON people(org_id);

-- Several encodings per person (captured from slightly different angles)
-- make recognition more reliable than a single sample.
CREATE TABLE IF NOT EXISTS face_encodings (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    encoding BLOB NOT NULL,
    -- ISO timestamp of capture.
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS face_encodings_person ON face_encodings(person_id);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    person_id INTEGER NOT NULL,
    -- ISO date, YYYY-MM-DD, in the organization's time zone.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date),
    -- The database itself refuses a check-in whose organization differs
    -- from the person's.
    FOREIGN KEY (person_id, org_id) REFERENCES people(id, org_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS attendance_org_date ON attendance(org_id, date);

-- What each person agreed to, and when. Removed with the person.
CREATE TABLE IF NOT EXISTS consents (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- Version label and SHA-256 of the exact consent text shown at registration.
    version TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    given_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS consents_person ON consents(person_id);

-- Administrative and security events. person_id, org_id and user_id are
-- deliberately not foreign keys so the record of a removal outlives what was
-- removed.
-- org_id is NULL for platform-wide events (e.g. encrypting all face data).
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    person_id INTEGER,
    -- JSON object, never biometric data.
    details TEXT,
    ip TEXT,
    org_id INTEGER,
    -- The signed-in user who caused the event, if any.
    user_id INTEGER
);

CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS audit_log_org ON audit_log(org_id, id);
CREATE INDEX IF NOT EXISTS audit_log_user ON audit_log(user_id);

-- Weekly schedule per organization: the expected start time for each
-- weekday that has a session. Check-ins later than start_time +
-- grace_minutes count as late.
CREATE TABLE IF NOT EXISTS schedule (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    -- 0 = Monday ... 6 = Sunday (Python's date.weekday()).
    weekday INTEGER NOT NULL CHECK (weekday BETWEEN 0 AND 6),
    -- HH:MM, 24-hour.
    start_time TEXT NOT NULL,
    grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (grace_minutes >= 0),
    PRIMARY KEY (org_id, weekday)
);

-- One-off changes to an organization's weekly schedule: a holiday
-- (start_time NULL) or a different start time, including a session on a
-- normally free day.
CREATE TABLE IF NOT EXISTS schedule_exceptions (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    date TEXT NOT NULL,
    start_time TEXT,
    grace_minutes INTEGER CHECK (grace_minutes IS NULL OR grace_minutes >= 0),
    note TEXT,
    PRIMARY KEY (org_id, date)
);
"""


# Schema version 7, frozen so the v6 -> v7 step always produces the same
# tables before the v7 -> v8 step runs.
_V7_SCHEMA = """
-- AtTenDance schema, version 7 (tracked in PRAGMA user_version).

-- Each organization keeps its own people, schedule and attendance. Anyone
-- can request an organization (status 'pending'); only the platform owner
-- approves it. Records from before organizations existed belong to
-- organization 1, the "Default organization".
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    -- Short public identifier (the "Organization ID"): lowercase letters,
    -- digits and hyphens.
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'rejected', 'suspended')),
    -- IANA time zone (e.g. Africa/Kigali). Check-in dates and times, and
    -- "today" on admin pages, use the organization's local time.
    timezone TEXT NOT NULL DEFAULT 'UTC',
    created_at TEXT NOT NULL,
    approved_at TEXT,
    -- The account that asked for the organization; it becomes the first
    -- admin when the platform owner approves the request.
    requested_by INTEGER REFERENCES users(id),
    -- The platform owner's last decision (approve, reject, suspend,
    -- reactivate), and an optional note shown to the requester.
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    review_note TEXT,
    -- Lets people join as members (never as admins). 12 characters from an
    -- alphabet without look-alike letters; NULL when joining is disabled.
    invite_code TEXT,
    invite_code_created_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS organizations_invite_code ON organizations(invite_code);
-- At most one open request per account.
CREATE UNIQUE INDEX IF NOT EXISTS organizations_one_pending_request
    ON organizations(requested_by) WHERE status = 'pending';

-- Sign-in accounts. A platform owner approves organizations; everyone else
-- reaches an organization through exactly one membership.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    -- Stored lowercased; compared without regard to case.
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    -- Werkzeug scrypt hash; never the password itself.
    password_hash TEXT NOT NULL,
    is_platform_owner INTEGER NOT NULL DEFAULT 0 CHECK (is_platform_owner IN (0, 1)),
    -- Incremented when the password changes, which signs out every other
    -- session of this user.
    session_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

-- A user's role in their organization. user_id is the key: one organization
-- per user. The role is only ever set by the server (the platform owner
-- assigns admins; invite codes will only create members).
CREATE TABLE IF NOT EXISTS memberships (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS memberships_org ON memberships(org_id, role);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- When the person was registered (ISO date or date-time); absences are
    -- only counted from this day on.
    created_at TEXT,
    -- Lets attendance refer to (person, organization) together, so a
    -- check-in can never be filed under another organization.
    UNIQUE (id, org_id)
);

CREATE INDEX IF NOT EXISTS people_org ON people(org_id);

-- Several encodings per person (captured from slightly different angles)
-- make recognition more reliable than a single sample.
CREATE TABLE IF NOT EXISTS face_encodings (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    encoding BLOB NOT NULL,
    -- ISO timestamp of capture.
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS face_encodings_person ON face_encodings(person_id);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    person_id INTEGER NOT NULL,
    -- ISO date, YYYY-MM-DD, in the organization's time zone.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date),
    -- The database itself refuses a check-in whose organization differs
    -- from the person's.
    FOREIGN KEY (person_id, org_id) REFERENCES people(id, org_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS attendance_org_date ON attendance(org_id, date);

-- What each person agreed to, and when. Removed with the person.
CREATE TABLE IF NOT EXISTS consents (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- Version label and SHA-256 of the exact consent text shown at registration.
    version TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    given_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS consents_person ON consents(person_id);

-- Administrative and security events. person_id, org_id and user_id are
-- deliberately not foreign keys so the record of a removal outlives what was
-- removed.
-- org_id is NULL for platform-wide events (e.g. encrypting all face data).
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    person_id INTEGER,
    -- JSON object, never biometric data.
    details TEXT,
    ip TEXT,
    org_id INTEGER,
    -- The signed-in user who caused the event, if any.
    user_id INTEGER
);

CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS audit_log_org ON audit_log(org_id, id);
CREATE INDEX IF NOT EXISTS audit_log_user ON audit_log(user_id);

-- Weekly schedule per organization: the expected start time for each
-- weekday that has a session. Check-ins later than start_time +
-- grace_minutes count as late.
CREATE TABLE IF NOT EXISTS schedule (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    -- 0 = Monday ... 6 = Sunday (Python's date.weekday()).
    weekday INTEGER NOT NULL CHECK (weekday BETWEEN 0 AND 6),
    -- HH:MM, 24-hour.
    start_time TEXT NOT NULL,
    grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (grace_minutes >= 0),
    PRIMARY KEY (org_id, weekday)
);

-- One-off changes to an organization's weekly schedule: a holiday
-- (start_time NULL) or a different start time, including a session on a
-- normally free day.
CREATE TABLE IF NOT EXISTS schedule_exceptions (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    date TEXT NOT NULL,
    start_time TEXT,
    grace_minutes INTEGER CHECK (grace_minutes IS NULL OR grace_minutes >= 0),
    note TEXT,
    PRIMARY KEY (org_id, date)
);
"""


# Schema version 8, frozen so the v7 -> v8 step always produces the same
# tables before the v8 -> v9 step runs.
_V8_SCHEMA = """
-- AtTenDance schema, version 8 (tracked in PRAGMA user_version).

-- Each organization keeps its own people, schedule and attendance. Anyone
-- can request an organization (status 'pending'); only the platform owner
-- approves it. Records from before organizations existed belong to
-- organization 1, the "Default organization".
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    -- Short public identifier (the "Organization ID"): lowercase letters,
    -- digits and hyphens.
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'rejected', 'suspended')),
    -- IANA time zone (e.g. Africa/Kigali). Check-in dates and times, and
    -- "today" on admin pages, use the organization's local time.
    timezone TEXT NOT NULL DEFAULT 'UTC',
    created_at TEXT NOT NULL,
    approved_at TEXT,
    -- The account that asked for the organization; it becomes the first
    -- admin when the platform owner approves the request.
    requested_by INTEGER REFERENCES users(id),
    -- The platform owner's last decision (approve, reject, suspend,
    -- reactivate), and an optional note shown to the requester.
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    review_note TEXT,
    -- Lets people join as members (never as admins). 12 characters from an
    -- alphabet without look-alike letters; NULL when joining is disabled.
    invite_code TEXT,
    invite_code_created_at TEXT,
    -- 1: people who join with the invite code wait for an admin's approval.
    join_requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (join_requires_approval IN (0, 1))
);

CREATE UNIQUE INDEX IF NOT EXISTS organizations_invite_code ON organizations(invite_code);
-- At most one open request per account.
CREATE UNIQUE INDEX IF NOT EXISTS organizations_one_pending_request
    ON organizations(requested_by) WHERE status = 'pending';

-- Sign-in accounts. A platform owner approves organizations; everyone else
-- reaches an organization through exactly one membership.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    -- Stored lowercased; compared without regard to case.
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    -- Werkzeug scrypt hash; never the password itself.
    password_hash TEXT NOT NULL,
    is_platform_owner INTEGER NOT NULL DEFAULT 0 CHECK (is_platform_owner IN (0, 1)),
    -- Incremented when the password changes, which signs out every other
    -- session of this user.
    session_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

-- A user's role in their organization. user_id is the key: one organization
-- per user. The role is only ever set by the server (the platform owner
-- assigns admins; invite codes only create members).
CREATE TABLE IF NOT EXISTS memberships (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    created_at TEXT NOT NULL,
    -- 'pending': joined with the invite code, waiting for an admin's
    -- approval; gives no access to the organization yet.
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending'))
);

CREATE INDEX IF NOT EXISTS memberships_org ON memberships(org_id, role);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- When the person was registered (ISO date or date-time); absences are
    -- only counted from this day on.
    created_at TEXT,
    -- The member account that registered this face itself; NULL for people
    -- an admin registered. Unlinked (not deleted) when the account goes.
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    -- Lets attendance refer to (person, organization) together, so a
    -- check-in can never be filed under another organization.
    UNIQUE (id, org_id)
);

CREATE INDEX IF NOT EXISTS people_org ON people(org_id);
-- At most one person per account.
CREATE UNIQUE INDEX IF NOT EXISTS people_user ON people(user_id);

-- Several encodings per person (captured from slightly different angles)
-- make recognition more reliable than a single sample.
CREATE TABLE IF NOT EXISTS face_encodings (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    encoding BLOB NOT NULL,
    -- ISO timestamp of capture.
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS face_encodings_person ON face_encodings(person_id);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    person_id INTEGER NOT NULL,
    -- ISO date, YYYY-MM-DD, in the organization's time zone.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date),
    -- The database itself refuses a check-in whose organization differs
    -- from the person's.
    FOREIGN KEY (person_id, org_id) REFERENCES people(id, org_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS attendance_org_date ON attendance(org_id, date);

-- What each person agreed to, and when. Removed with the person.
CREATE TABLE IF NOT EXISTS consents (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- Version label and SHA-256 of the exact consent text shown at registration.
    version TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    given_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS consents_person ON consents(person_id);

-- Administrative and security events. person_id, org_id and user_id are
-- deliberately not foreign keys so the record of a removal outlives what was
-- removed.
-- org_id is NULL for platform-wide events (e.g. encrypting all face data).
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    person_id INTEGER,
    -- JSON object, never biometric data.
    details TEXT,
    ip TEXT,
    org_id INTEGER,
    -- The signed-in user who caused the event, if any.
    user_id INTEGER
);

CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS audit_log_org ON audit_log(org_id, id);
CREATE INDEX IF NOT EXISTS audit_log_user ON audit_log(user_id);

-- Weekly schedule per organization: the expected start time for each
-- weekday that has a session. Check-ins later than start_time +
-- grace_minutes count as late.
CREATE TABLE IF NOT EXISTS schedule (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    -- 0 = Monday ... 6 = Sunday (Python's date.weekday()).
    weekday INTEGER NOT NULL CHECK (weekday BETWEEN 0 AND 6),
    -- HH:MM, 24-hour.
    start_time TEXT NOT NULL,
    grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (grace_minutes >= 0),
    PRIMARY KEY (org_id, weekday)
);

-- One-off changes to an organization's weekly schedule: a holiday
-- (start_time NULL) or a different start time, including a session on a
-- normally free day.
CREATE TABLE IF NOT EXISTS schedule_exceptions (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    date TEXT NOT NULL,
    start_time TEXT,
    grace_minutes INTEGER CHECK (grace_minutes IS NULL OR grace_minutes >= 0),
    note TEXT,
    PRIMARY KEY (org_id, date)
);
"""


# Schema version 9, frozen so the v8 -> v9 step always produces the same
# tables before the v9 -> v10 step runs.
_V9_SCHEMA = """
-- AtTenDance schema, version 9 (tracked in PRAGMA user_version).

-- Each organization keeps its own people, schedule and attendance. Anyone
-- can request an organization (status 'pending'); only the platform owner
-- approves it. Records from before organizations existed belong to
-- organization 1, the "Default organization".
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    -- Short public identifier (the "Organization ID"): lowercase letters,
    -- digits and hyphens.
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'rejected', 'suspended')),
    -- IANA time zone (e.g. Africa/Kigali). Check-in dates and times, and
    -- "today" on admin pages, use the organization's local time.
    timezone TEXT NOT NULL DEFAULT 'UTC',
    created_at TEXT NOT NULL,
    approved_at TEXT,
    -- The account that asked for the organization; it becomes the first
    -- admin when the platform owner approves the request.
    requested_by INTEGER REFERENCES users(id),
    -- The platform owner's last decision (approve, reject, suspend,
    -- reactivate), and an optional note shown to the requester.
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    review_note TEXT,
    -- Lets people join as members (never as admins). 12 characters from an
    -- alphabet without look-alike letters; NULL when joining is disabled.
    invite_code TEXT,
    invite_code_created_at TEXT,
    -- 1: people who join with the invite code wait for an admin's approval.
    join_requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (join_requires_approval IN (0, 1))
);

CREATE UNIQUE INDEX IF NOT EXISTS organizations_invite_code ON organizations(invite_code);
-- At most one open request per account.
CREATE UNIQUE INDEX IF NOT EXISTS organizations_one_pending_request
    ON organizations(requested_by) WHERE status = 'pending';

-- Sign-in accounts. A platform owner approves organizations; everyone else
-- reaches an organization through exactly one membership.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    -- Stored lowercased; compared without regard to case.
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    -- Werkzeug scrypt hash; never the password itself.
    password_hash TEXT NOT NULL,
    is_platform_owner INTEGER NOT NULL DEFAULT 0 CHECK (is_platform_owner IN (0, 1)),
    -- Incremented when the password changes, which signs out every other
    -- session of this user.
    session_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

-- A user's role in their organization. user_id is the key: one organization
-- per user. The role is only ever set by the server (the platform owner
-- assigns admins; invite codes only create members).
CREATE TABLE IF NOT EXISTS memberships (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    created_at TEXT NOT NULL,
    -- 'pending': joined with the invite code, waiting for an admin's
    -- approval; gives no access to the organization yet.
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending'))
);

CREATE INDEX IF NOT EXISTS memberships_org ON memberships(org_id, role);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- When the person was registered (ISO date or date-time); absences are
    -- only counted from this day on.
    created_at TEXT,
    -- The member account that registered this face itself; NULL for people
    -- an admin registered. Unlinked (not deleted) when the account goes.
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    -- Lets attendance refer to (person, organization) together, so a
    -- check-in can never be filed under another organization.
    UNIQUE (id, org_id)
);

CREATE INDEX IF NOT EXISTS people_org ON people(org_id);
-- At most one person per account.
CREATE UNIQUE INDEX IF NOT EXISTS people_user ON people(user_id);

-- Several encodings per person (captured from slightly different angles)
-- make recognition more reliable than a single sample.
CREATE TABLE IF NOT EXISTS face_encodings (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    encoding BLOB NOT NULL,
    -- ISO timestamp of capture.
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS face_encodings_person ON face_encodings(person_id);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    person_id INTEGER NOT NULL,
    -- ISO date, YYYY-MM-DD, in the organization's time zone.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date),
    -- The database itself refuses a check-in whose organization differs
    -- from the person's.
    FOREIGN KEY (person_id, org_id) REFERENCES people(id, org_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS attendance_org_date ON attendance(org_id, date);

-- What each person agreed to, and when. Removed with the person.
CREATE TABLE IF NOT EXISTS consents (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- Version label and SHA-256 of the exact consent text shown at registration.
    version TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    given_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS consents_person ON consents(person_id);

-- Administrative and security events. person_id, org_id and user_id are
-- deliberately not foreign keys so the record of a removal outlives what was
-- removed.
-- org_id is NULL for platform-wide events (e.g. encrypting all face data).
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    person_id INTEGER,
    -- JSON object, never biometric data.
    details TEXT,
    ip TEXT,
    org_id INTEGER,
    -- The signed-in user who caused the event, if any.
    user_id INTEGER
);

CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS audit_log_org ON audit_log(org_id, id);
CREATE INDEX IF NOT EXISTS audit_log_user ON audit_log(user_id);

-- Weekly schedule per organization: the expected start time for each
-- weekday that has a session. Check-ins later than start_time +
-- grace_minutes count as late.
CREATE TABLE IF NOT EXISTS schedule (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    -- 0 = Monday ... 6 = Sunday (Python's date.weekday()).
    weekday INTEGER NOT NULL CHECK (weekday BETWEEN 0 AND 6),
    -- HH:MM, 24-hour.
    start_time TEXT NOT NULL,
    grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (grace_minutes >= 0),
    -- The check-in window, HH:MM: check-in opens at opens_time and its
    -- deadline is closes_time. NULL means no limit on that side.
    opens_time TEXT,
    closes_time TEXT,
    PRIMARY KEY (org_id, weekday)
);

-- One-off changes to an organization's weekly schedule: a holiday
-- (start_time NULL) or a different start time, including a session on a
-- normally free day.
CREATE TABLE IF NOT EXISTS schedule_exceptions (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    date TEXT NOT NULL,
    start_time TEXT,
    grace_minutes INTEGER CHECK (grace_minutes IS NULL OR grace_minutes >= 0),
    note TEXT,
    -- The check-in window for that day, as in schedule.
    opens_time TEXT,
    closes_time TEXT,
    PRIMARY KEY (org_id, date)
);
"""


# Schema version 10 (before passkeys), for the v9 -> v10 step.
_V10_SCHEMA = """
-- AtTenDance schema, version 10 (tracked in PRAGMA user_version).
-- Apply with `flask --app app init-db`. The app also applies it on startup.

-- Each organization keeps its own people, schedule and attendance. Anyone
-- can request an organization (status 'pending'); only the platform owner
-- approves it. Records from before organizations existed belong to
-- organization 1, the "Default organization".
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    -- Short public identifier (the "Organization ID"): lowercase letters,
    -- digits and hyphens.
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'rejected', 'suspended')),
    -- IANA time zone (e.g. Africa/Kigali). Check-in dates and times, and
    -- "today" on admin pages, use the organization's local time.
    timezone TEXT NOT NULL DEFAULT 'UTC',
    created_at TEXT NOT NULL,
    approved_at TEXT,
    -- The account that asked for the organization; it becomes the first
    -- admin when the platform owner approves the request.
    requested_by INTEGER REFERENCES users(id),
    -- The platform owner's last decision (approve, reject, suspend,
    -- reactivate), and an optional note shown to the requester.
    reviewed_by INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    review_note TEXT,
    -- Lets people join as members (never as admins). 12 characters from an
    -- alphabet without look-alike letters; NULL when joining is disabled.
    invite_code TEXT,
    invite_code_created_at TEXT,
    -- 1: people who join with the invite code wait for an admin's approval.
    join_requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (join_requires_approval IN (0, 1))
);

CREATE UNIQUE INDEX IF NOT EXISTS organizations_invite_code ON organizations(invite_code);
-- At most one open request per account.
CREATE UNIQUE INDEX IF NOT EXISTS organizations_one_pending_request
    ON organizations(requested_by) WHERE status = 'pending';

-- Sign-in accounts. A platform owner approves organizations; everyone else
-- reaches an organization through exactly one membership.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    -- Stored lowercased; compared without regard to case.
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    -- Werkzeug scrypt hash; never the password itself.
    password_hash TEXT NOT NULL,
    is_platform_owner INTEGER NOT NULL DEFAULT 0 CHECK (is_platform_owner IN (0, 1)),
    -- Incremented when the password changes, which signs out every other
    -- session of this user.
    session_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT,
    -- When the owner of the address confirmed it. Unverified accounts can only
    -- reach the verification page.
    email_verified_at TEXT,
    -- Set when the account is disabled: it cannot sign in and its sessions end.
    disabled_at TEXT,
    -- Authenticator-app (TOTP) secret, encrypted with SECRETS_ENCRYPTION_KEY;
    -- never stored in plaintext. mfa_last_step stops a code being used twice.
    mfa_secret TEXT,
    mfa_enabled_at TEXT,
    mfa_last_step INTEGER
);

-- One-time links and codes: email verification, password reset, email change,
-- owner setup and recovery, admin invitations. Only a SHA-256 hash of the token
-- is stored; a token works once (used_at) and only until expires_at.
CREATE TABLE IF NOT EXISTS auth_tokens (
    id INTEGER PRIMARY KEY,
    purpose TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    -- NULL only for owner setup, which happens before any account exists.
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    -- JSON with what the link is for (e.g. the new email address); never secrets.
    data TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS auth_tokens_user ON auth_tokens(user_id, purpose);

-- MFA recovery codes: hashes only, each usable once.
CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS recovery_codes_user ON recovery_codes(user_id);

-- One row per signed-in browser or device, so people can see where they are
-- signed in and sign other devices out. id is a random value kept only in the
-- server-side session.
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS user_sessions_user ON user_sessions(user_id, revoked_at);

-- A user's role in their organization. user_id is the key: one organization
-- per user. The role is only ever set by the server (the platform owner
-- assigns admins; invite codes only create members).
CREATE TABLE IF NOT EXISTS memberships (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    created_at TEXT NOT NULL,
    -- 'pending': joined with the invite code, waiting for an admin's
    -- approval; gives no access to the organization yet.
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending'))
);

CREATE INDEX IF NOT EXISTS memberships_org ON memberships(org_id, role);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT,
    -- When the person was registered (ISO date or date-time); absences are
    -- only counted from this day on.
    created_at TEXT,
    -- The member account that registered this face itself; NULL for people
    -- an admin registered. Unlinked (not deleted) when the account goes.
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    -- Lets attendance refer to (person, organization) together, so a
    -- check-in can never be filed under another organization.
    UNIQUE (id, org_id)
);

CREATE INDEX IF NOT EXISTS people_org ON people(org_id);
-- At most one person per account.
CREATE UNIQUE INDEX IF NOT EXISTS people_user ON people(user_id);

-- Several encodings per person (captured from slightly different angles)
-- make recognition more reliable than a single sample.
CREATE TABLE IF NOT EXISTS face_encodings (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- 128 little-endian float64 values (1024 bytes), never pickle.
    encoding BLOB NOT NULL,
    -- ISO timestamp of capture.
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS face_encodings_person ON face_encodings(person_id);

CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    person_id INTEGER NOT NULL,
    -- ISO date, YYYY-MM-DD, in the organization's time zone.
    date TEXT NOT NULL,
    -- 24-hour ISO time, HH:MM:SS, so ORDER BY sorts chronologically.
    time TEXT NOT NULL,
    UNIQUE (person_id, date),
    -- The database itself refuses a check-in whose organization differs
    -- from the person's.
    FOREIGN KEY (person_id, org_id) REFERENCES people(id, org_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS attendance_org_date ON attendance(org_id, date);

-- What each person agreed to, and when. Removed with the person.
CREATE TABLE IF NOT EXISTS consents (
    id INTEGER PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    -- Version label and SHA-256 of the exact consent text shown at registration.
    version TEXT NOT NULL,
    text_sha256 TEXT NOT NULL,
    given_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS consents_person ON consents(person_id);

-- Administrative and security events. person_id, org_id and user_id are
-- deliberately not foreign keys so the record of a removal outlives what was
-- removed.
-- org_id is NULL for platform-wide events (e.g. encrypting all face data).
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    person_id INTEGER,
    -- JSON object, never biometric data.
    details TEXT,
    ip TEXT,
    org_id INTEGER,
    -- The signed-in user who caused the event, if any.
    user_id INTEGER
);

CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS audit_log_org ON audit_log(org_id, id);
CREATE INDEX IF NOT EXISTS audit_log_user ON audit_log(user_id);

-- Weekly schedule per organization: the expected start time for each
-- weekday that has a session. Check-ins later than start_time +
-- grace_minutes count as late.
CREATE TABLE IF NOT EXISTS schedule (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    -- 0 = Monday ... 6 = Sunday (Python's date.weekday()).
    weekday INTEGER NOT NULL CHECK (weekday BETWEEN 0 AND 6),
    -- HH:MM, 24-hour.
    start_time TEXT NOT NULL,
    grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (grace_minutes >= 0),
    -- The check-in window, HH:MM: check-in opens at opens_time and its
    -- deadline is closes_time. NULL means no limit on that side.
    opens_time TEXT,
    closes_time TEXT,
    PRIMARY KEY (org_id, weekday)
);

-- One-off changes to an organization's weekly schedule: a holiday
-- (start_time NULL) or a different start time, including a session on a
-- normally free day.
CREATE TABLE IF NOT EXISTS schedule_exceptions (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    date TEXT NOT NULL,
    start_time TEXT,
    grace_minutes INTEGER CHECK (grace_minutes IS NULL OR grace_minutes >= 0),
    note TEXT,
    -- The check-in window for that day, as in schedule.
    opens_time TEXT,
    closes_time TEXT,
    PRIMARY KEY (org_id, date)
);
"""


def _run_statements(conn, sql_text):
    """Run SQL statements one at a time inside the caller's transaction.

    (executescript would COMMIT the open transaction first.)
    """
    pending = ""
    for line in sql_text.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            conn.execute(pending)
            pending = ""
    leftover = [line for line in pending.splitlines() if line.strip() and not line.strip().startswith("--")]
    if leftover:
        raise ValueError("SQL ends with an incomplete statement")


def _create_schema(conn):
    with open(SCHEMA_PATH, encoding="utf-8") as schema:
        _run_statements(conn, schema.read())


def _tables(conn):
    return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _migrate_legacy_to_v1(conn):
    """Rebuild the original Codex-era tables into schema version 1."""
    people = conn.execute("SELECT id, first_name, last_name, contact, face_id FROM people").fetchall()
    # Keep the earliest record per person/day, as the old runtime index did.
    attendance = conn.execute(
        "SELECT id, person_id, date, time FROM attendance "
        "WHERE id IN (SELECT MIN(id) FROM attendance GROUP BY person_id, date) ORDER BY id"
    ).fetchall()
    known_ids = {row[0] for row in people}

    conn.execute("ALTER TABLE people RENAME TO legacy_people")
    conn.execute("ALTER TABLE attendance RENAME TO legacy_attendance")
    conn.execute("DROP INDEX IF EXISTS one_attendance_per_day")
    _run_statements(conn, _V1_SCHEMA)

    conn.executemany(
        "INSERT INTO people (id, first_name, last_name, contact, face_encoding) VALUES (?, ?, ?, ?, ?)",
        [(pid, first, last, _legacy_contact(contact), decode_legacy_face(face))
         for pid, first, last, contact, face in people],
    )
    conn.executemany(
        "INSERT INTO attendance (id, person_id, date, time) VALUES (?, ?, ?, ?)",
        [(aid, pid, _legacy_date_to_iso(day), _legacy_time_to_iso(when))
         for aid, pid, day, when in attendance if pid in known_ids],
    )
    conn.execute("DROP TABLE legacy_attendance")
    conn.execute("DROP TABLE legacy_people")


def _migrate_v1_to_v2(conn):
    """Move each person's single encoding into face_encodings (several per person).

    people is rebuilt rather than using DROP COLUMN, which fails on table
    definitions containing comments (as the v1 schema does).
    """
    conn.execute("""
        CREATE TABLE people_v2 (
            id INTEGER PRIMARY KEY,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            contact TEXT
        )""")
    conn.execute("INSERT INTO people_v2 (id, first_name, last_name, contact) "
                 "SELECT id, first_name, last_name, contact FROM people")
    _run_statements(conn, _V4_SCHEMA)  # IF NOT EXISTS: only adds face_encodings and its index
    conn.execute(
        "INSERT INTO face_encodings (person_id, encoding, created_at) "
        "SELECT id, face_encoding, ? FROM people",
        (datetime.now().isoformat(timespec="seconds"),),
    )
    # Foreign keys are off during migrations, so dropping people leaves the
    # attendance and face_encodings rows (and their REFERENCES people) intact.
    conn.execute("DROP TABLE people")
    conn.execute("ALTER TABLE people_v2 RENAME TO people")
    problems = conn.execute("PRAGMA foreign_key_check").fetchall()
    if problems:
        raise RuntimeError(f"Foreign key problems after upgrade: {problems[:5]}")


def _migrate_v2_to_v3(conn):
    """Add the consents and audit_log tables."""
    _run_statements(conn, _V4_SCHEMA)


def _migrate_v3_to_v4(conn):
    """Add people.created_at (back-filled) and the schedule tables."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(people)")}
    if "created_at" not in columns:
        conn.execute("ALTER TABLE people ADD COLUMN created_at TEXT")
    # Earliest evidence of each person: a check-in, a face sample or a consent.
    conn.execute("""
        UPDATE people SET created_at = NULLIF(min(
            coalesce((SELECT min(date) FROM attendance WHERE person_id = people.id), '9999'),
            coalesce((SELECT min(substr(created_at, 1, 10)) FROM face_encodings WHERE person_id = people.id), '9999'),
            coalesce((SELECT min(substr(given_at, 1, 10)) FROM consents WHERE person_id = people.id), '9999')
        ), '9999')
        WHERE created_at IS NULL""")
    conn.execute("UPDATE people SET created_at = ? WHERE created_at IS NULL", (datetime.now().date().isoformat(),))
    _run_statements(conn, _V4_SCHEMA)


def _migrate_v4_to_v5(conn):
    """Add organizations and put every existing record into the Default organization.

    people, attendance, schedule and schedule_exceptions are rebuilt to add
    org_id (and the keys that use it); audit_log gains a nullable org_id.
    """
    # Keep the old tables under new names, then create the v5 tables.
    # legacy_alter_table stops SQLite rewriting other tables' REFERENCES people
    # to point at the renamed copy.
    conn.execute("PRAGMA legacy_alter_table = ON")
    for table in ("people", "attendance", "schedule", "schedule_exceptions"):
        conn.execute(f"ALTER TABLE {table} RENAME TO {table}_v4")
    conn.execute("PRAGMA legacy_alter_table = OFF")
    columns = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)")}
    if "org_id" not in columns:
        conn.execute("ALTER TABLE audit_log ADD COLUMN org_id INTEGER")
    _run_statements(conn, _V5_SCHEMA)
    _insert_default_org(conn)
    org = DEFAULT_ORG_ID
    conn.execute("INSERT INTO people (id, org_id, first_name, last_name, contact, created_at) "
                 "SELECT id, ?, first_name, last_name, contact, created_at FROM people_v4", (org,))
    conn.execute("INSERT INTO attendance (id, org_id, person_id, date, time) "
                 "SELECT id, ?, person_id, date, time FROM attendance_v4 "
                 "WHERE person_id IN (SELECT id FROM people_v4)", (org,))
    conn.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes) "
                 "SELECT ?, weekday, start_time, grace_minutes FROM schedule_v4", (org,))
    conn.execute("INSERT INTO schedule_exceptions (org_id, date, start_time, grace_minutes, note) "
                 "SELECT ?, date, start_time, grace_minutes, note FROM schedule_exceptions_v4", (org,))
    # AUTOINCREMENT never reuses an id, even of a deleted check-in: keep the
    # highest id ever issued, not just the highest one still present.
    used = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'attendance_v4'").fetchone()
    if used:
        conn.execute("UPDATE sqlite_sequence SET seq = max(seq, ?) WHERE name = 'attendance'", (used[0],))
        conn.execute("INSERT INTO sqlite_sequence (name, seq) SELECT 'attendance', ? "
                     "WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'attendance')", (used[0],))
    # Every earlier event concerned the one organization the app served.
    conn.execute("UPDATE audit_log SET org_id = ? WHERE org_id IS NULL", (org,))
    for table in ("attendance", "schedule", "schedule_exceptions", "people"):
        conn.execute(f"DROP TABLE {table}_v4")
    problems = conn.execute("PRAGMA foreign_key_check").fetchall()
    if problems:
        raise RuntimeError(f"Foreign key problems after upgrade: {problems[:5]}")


def _migrate_v5_to_v6(conn):
    """Add user accounts and memberships, and record which user caused each audit event."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)")}
    if "user_id" not in columns:
        conn.execute("ALTER TABLE audit_log ADD COLUMN user_id INTEGER")
    _run_statements(conn, _V6_SCHEMA)


# Columns added to organizations in v7 (ALTER TABLE cannot add UNIQUE
# columns; schema.sql's indexes provide the uniqueness).
_V7_ORGANIZATION_COLUMNS = [
    ("requested_by", "INTEGER REFERENCES users(id)"),
    ("reviewed_by", "INTEGER REFERENCES users(id)"),
    ("reviewed_at", "TEXT"),
    ("review_note", "TEXT"),
    ("invite_code", "TEXT"),
    ("invite_code_created_at", "TEXT"),
]


def _migrate_v6_to_v7(conn):
    """Organization requests (who asked, who reviewed) and invite codes."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(organizations)")}
    for name, definition in _V7_ORGANIZATION_COLUMNS:
        if name not in columns:
            conn.execute(f"ALTER TABLE organizations ADD COLUMN {name} {definition}")
    _run_statements(conn, _V7_SCHEMA)


_V8_COLUMNS = [
    ("memberships", "status", "TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending'))"),
    ("organizations", "join_requires_approval", "INTEGER NOT NULL DEFAULT 1 CHECK (join_requires_approval IN (0, 1))"),
    ("people", "user_id", "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
]


def _migrate_v7_to_v8(conn):
    """Members joining with invite codes (optionally approved by an admin), and
    people linked to the account that registered their own face."""
    for table, name, definition in _V8_COLUMNS:
        if name not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
    _run_statements(conn, _V8_SCHEMA)


def _migrate_v8_to_v9(conn):
    """Check-in windows: when check-in opens and its deadline, per weekday and per exception."""
    for table in ("schedule", "schedule_exceptions"):
        columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        for name in ("opens_time", "closes_time"):
            if name not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} TEXT")
    _run_statements(conn, _V9_SCHEMA)


_V10_USER_COLUMNS = [
    ("email_verified_at", "TEXT"),
    ("disabled_at", "TEXT"),
    ("mfa_secret", "TEXT"),
    ("mfa_enabled_at", "TEXT"),
    ("mfa_last_step", "INTEGER"),
]


def _migrate_v9_to_v10(conn):
    """Account security: email verification, disabled accounts, MFA, one-time tokens,
    recovery codes and per-device sessions.

    Accounts that exist before this upgrade are marked as verified, as of their
    creation (a documented exception: they were created before verification
    existed, by the command line or by sign-up). Privileged accounts must still
    set up MFA at their next sign-in.
    """
    columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    for name, definition in _V10_USER_COLUMNS:
        if name not in columns:
            conn.execute(f"ALTER TABLE users ADD COLUMN {name} {definition}")
    conn.execute("UPDATE users SET email_verified_at = created_at WHERE email_verified_at IS NULL")
    _run_statements(conn, _V10_SCHEMA)


def _migrate_v10_to_v11(conn):
    """Passkeys (WebAuthn): a passkeys table, and a random WebAuthn user handle per account."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    if "passkey_handle" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN passkey_handle BLOB")
    _create_schema(conn)


_MIGRATIONS = {0: _migrate_legacy_to_v1, 1: _migrate_v1_to_v2, 2: _migrate_v2_to_v3, 3: _migrate_v3_to_v4,
               4: _migrate_v4_to_v5, 5: _migrate_v5_to_v6, 6: _migrate_v6_to_v7,
               7: _migrate_v7_to_v8, 8: _migrate_v8_to_v9, 9: _migrate_v9_to_v10,
               10: _migrate_v10_to_v11}


def init_db(path=None):
    """Create or upgrade the database. Returns the backup path if an upgrade ran."""
    path = path or database_path()
    backup = None
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == SCHEMA_VERSION:
            return None
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"{path} uses schema version {version}; this app supports {SCHEMA_VERSION}")

        existing = "people" in _tables(conn)
        if existing:
            conn.close()
            backup = f"{path}.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
            shutil.copy2(path, backup)
            conn = sqlite3.connect(path, isolation_level=None)

        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("BEGIN IMMEDIATE")
        try:
            if existing:
                for step in range(version, SCHEMA_VERSION):
                    _MIGRATIONS[step](conn)
            else:
                _create_schema(conn)
                _insert_default_org(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return backup
    finally:
        conn.close()
