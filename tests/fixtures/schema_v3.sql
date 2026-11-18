-- AtTenDance schema, version 3 (tracked in PRAGMA user_version).
-- Apply with `flask --app app init-db`. The app also applies it on startup.

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    -- Stored as text so leading zeros (e.g. 078...) are preserved.
    contact TEXT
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
