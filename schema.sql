-- AtTenDance schema, version 5 (tracked in PRAGMA user_version).
-- Apply with `flask --app app init-db`. The app also applies it on startup.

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
