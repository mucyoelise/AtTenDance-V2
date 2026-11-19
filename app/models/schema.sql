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
    mfa_last_step INTEGER,
    -- Random WebAuthn user handle (32 bytes), made when the first passkey is
    -- added. Not the account id or email, so authenticators learn nothing.
    passkey_handle BLOB
);
CREATE UNIQUE INDEX IF NOT EXISTS users_passkey_handle ON users(passkey_handle);

-- Passkeys (WebAuthn credentials). Only public keys are stored: a copy of the
-- database cannot be used to sign in. sign_count helps spot cloned keys.
CREATE TABLE IF NOT EXISTS passkeys (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BLOB NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    -- A name the person chose, e.g. "Phone".
    name TEXT NOT NULL,
    -- Synced passkey (iCloud Keychain, Google Password Manager...) or one device.
    backed_up INTEGER NOT NULL DEFAULT 0,
    transports TEXT,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);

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
