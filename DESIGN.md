# Design notes

These notes describe AtTenDance V2, the multi-organization version. Everything below the first section is inherited from V1 (commit `2249e14`) and still applies. Sections on organizations, roles, sessions and data separation will be added as each part is built.

## V2 and V1 side by side

V2 is a separate repository and installation. It shares no database, secrets, session cookie, ports or Docker volumes with V1, so both can run on one computer without affecting each other:

| | V1 | V2 |
|---|---|---|
| `flask run` | port 5000 | port 5001 (`.flaskenv`) |
| Gunicorn | port 8000 | port 8001 |
| Docker | project `attendance`, ports 80/443 | project `attendance-v2`, ports 8080/8443 |
| Session cookie | `session` | `attendance_v2_session` |
| Data | V1 folder or its volume | V2 folder or `attendance-v2-data` |

## Code layout

The code is one package, `app/`, built by `create_app()` in `app/__init__.py`. Flask finds the factory, so `python -m flask --app app <command>` works, and Gunicorn serves `wsgi:app` through `deploy/gunicorn.conf.py`.

| Package | Holds | May use |
|---|---|---|
| `app/routes/` | Eight blueprints (`public`, `auth`, `reports`, `people`, `schedule`, `privacy`, `kiosk`, `platform`): request parsing, templates, redirects, JSON. | services, security, recognition (camera input) |
| `app/services/` | Business rules: check-ins and the Done rule (`attendance`), people, accounts, organizations and their time zones, analytics, privacy and retention, schedules, face galleries. | models, recognition, security (hashing, encryption) |
| `app/models/` | Every SQL statement, the connection (`db.py`), `schema.sql` and `migrations.py`. | the database |
| `app/security/` | Who is signed in, `current_org_id()` and role decorators (`auth.py`), sign-in throttling, CSRF, security headers, password hashing, face-encoding storage and encryption, TLS certificates. | services (accounts, audit) |
| `app/recognition/` | Face detection and the frame processors (`pipeline`), matching (`gallery`), liveness, enrolment, kiosk state, camera input. | nothing from Flask or the database |

Rules that keep the layers apart:

- Only routes and `app.security` read the request, the session or `g`. Routes read `current_org_id()` and pass it to services as an argument, so isolation between organizations is visible at every call.
- Model functions for per-organization data take `org_id` first and always filter by it.
- `app.recognition` receives what it needs (a gallery loader, a function that records a check-in), so it can be tested with synthetic encodings.
- In-memory state is per process, as before: kiosk and enrolment state, face galleries, the sign-in throttle and frame locks. The app therefore runs as one Gunicorn worker.

Templates refer to routes as `blueprint.function`, for example `url_for('people.known')`. URLs are unchanged.

## Face encodings and SQLite

The app stores face encodings rather than retaining registration photos. `face_recognition.face_encodings()` produces 128 numeric measurements for a detected face. Each person has 3 to 5 encodings in the `face_encodings` table; `app.security.face_encryption.encode_face()` stores each one in the `encoding` BLOB as 1024 bytes of raw little-endian float64 values, and `decode_face()` reads them back with `numpy.frombuffer`. Unlike the pickle format used by earlier versions, loading this data cannot execute code.

Face encodings are biometric data and still need careful handling. Keep the database file private and back it up only where access is controlled.

## Database connections

`app/models/db.py` talks to SQLite through Python's `sqlite3` with short-lived connections. `Database.execute()` opens a connection, runs one statement and closes the connection in a `finally` block, whether it succeeded or raised. `transaction()` holds one connection for the length of a `with` block, only on the thread that opened it (kept in a `threading.local`). It starts with `BEGIN IMMEDIATE`, so concurrent writers queue for up to the 10-second busy timeout instead of failing half-way. It always commits or rolls back, then closes. A transaction inside another joins the outer one. Every connection turns on `PRAGMA foreign_keys`, and parameters are bound by SQLite. `execute()` returns what the app relied on before: a list of dicts for queries, the new id (or `None`) for `INSERT`, and the row count for `UPDATE` and `DELETE`. Constraint violations raise `ValueError`, other SQLite errors `RuntimeError`. Dates and times passed as parameters are stored as text in the same format as before.

**Why not a pool.** V1 and earlier V2 used the `cs50` library's `SQL` wrapper over a SQLAlchemy pool of 5 connections plus 10 overflow. That wrapper kept one connection per thread and returned it to the pool only after a successful statement in autocommit mode. Its end-of-request clean-up is registered lazily, and Flask 3 refuses that once the app has served a request; the wrapper silently ignored the refusal. Its transaction flag was shared by all threads: while one request ran `BEGIN`, statements on every other thread kept their connections and could be left in an unfinished transaction. Request threads, server-camera threads and statements that hit a constraint therefore kept connections until the pool was empty. Every later request then waited 30 seconds and failed with `QueuePool limit of size 5 overflow 10 reached`, so the homepage returned HTTP 500. With one SQLite file and one process, opening a connection costs microseconds, so short-lived connections are simpler and cannot leak. `tests/test_db_connections.py` checks that the number of open connections returns to zero after requests, camera frames, failed statements, failed requests, transactions on other threads and many background threads.

## Schema and migrations

`app/models/schema.sql` defines the tables, and `PRAGMA user_version` records the schema version. `app.models.migrations.init_db()` creates a new database or upgrades an older one; it runs automatically the first time the app uses the database, and `flask --app app init-db` runs it on demand. An upgrade copies the file to `attendance.db.bak-<timestamp>`, then rebuilds the tables in one transaction, so a record that cannot be converted leaves the database unchanged.

The version 2 upgrade moves each person's single encoding from `people.face_encoding` into `face_encodings`. It rebuilds `people` instead of using `DROP COLUMN`, which SQLite rejects for table definitions containing comments. The version 1 upgrade converts pickled encodings to raw floats (through an unpickler that only accepts numpy array reconstruction), stores phone numbers as text, converts check-in times from `04:13 PM` to `16:13:00`, keeps the earliest check-in per person and day, and adds `ON DELETE CASCADE` from `attendance` to `people`. Times are stored in 24-hour form so `ORDER BY time` is chronological; the `clock_time` template filter and the CSV export show them as `04:13 PM`.

## Organizations (schema v5)

V2 is becoming multi-organization. Schema v5 lays the groundwork without changing what users see: everything belongs to organization 1, the **Default organization**, and the app still runs as one organization.

- **`organizations`** holds a name, a unique slug, a status (`pending`, `active`, `rejected`, `suspended`) and an IANA time zone.
- **`people`, `attendance`, `schedule` and `schedule_exceptions`** carry `org_id`. The schedule keys become `(org_id, weekday)` and `(org_id, date)`. `face_encodings` and `consents` belong to a person, and through them to that person's organization.
- **`attendance` references `people(id, org_id)`** with a foreign key on both columns, which `people`'s `UNIQUE (id, org_id)` makes possible. SQLite therefore refuses a check-in filed under a different organization from the person's, even if application code got it wrong.
- **`audit_log.org_id`** is the organization an event concerns. It is `NULL` for platform-wide events: face encryption, the retention purge, the owner's account, and sign-in attempts or invalid invite codes that match no organization's account. An organization's Privacy page shows only its own events (`audit_entries(org_id)`); platform-wide events are on the owner's `/platform/audit` (`platform_audit_entries()`). A failed sign-in for an email that belongs to an organization's account is recorded under that organization.

**Where the organization comes from.** `current_org_id()` in `app/security/auth.py` is the only source of the organization for a request. It is derived on the server, never from a URL, form or request body; for now it always returns the Default organization. Every query for people, attendance, schedules, faces and audit events filters by it. A record from another organization is reported as not found (404), so its existence is not revealed. `record_attendance()` takes the organization from the person being checked in.

**One face gallery per organization.** `GalleryRegistry` keeps one `FaceGallery` per organization and loads only that organization's encodings, so a face can only match someone in the same organization. Changes invalidate only the affected organization's gallery.

**Time zones.** `organizations.org_now()` and `org_today()` give the organization's local time. Check-in dates and times, `people.created_at` and "today" on admin pages use it. Dates and times are still stored as local ISO strings. The Default organization's zone is `DEFAULT_TIMEZONE`, else the server's zone (`TZ` or `/etc/localtime`), else UTC. `flask --app app org-timezone [ZONE]` shows or changes it. This matters in Docker, where the server clock is UTC. The retention purge still runs by the server's date.

**Upgrade.** The v4 → v5 step renames the four tables, creates the v5 tables and copies every row into the Default organization with its ids unchanged. It then checks foreign keys, all in one transaction after the usual backup. Steps 1–4 use a frozen copy of the v4 schema (`_V4_SCHEMA`), because `schema.sql` always describes the latest version.

## Camera flow

`/video_feed/attendance` and `/video_feed/register` each create a `VideoCamera` with a processor from `app/recognition/pipeline.py`. `VideoCamera.frames()` streams every camera frame as JPEG. A `FrameAnalyzer` thread runs the processor on the newest frame whenever it is free; frames that arrive while it is busy are streamed without analysis, so slow recognition never stalls the video. The processor returns labelled boxes, which the stream draws on each frame until they are 1.5 seconds old.

Detection runs on a half-size copy of the frame. Encodings are computed from the full-size frame at the detected location, which gives the encoder more detail than the quarter-size frames used before.

`FaceGallery` keeps one organization's registered encodings in memory as one numpy matrix (see [Organizations](#organizations-schema-v5)). It reloads after registration, editing or removal, and at least every 60 seconds to pick up changes made by another process. A face is matched to the person with the closest encoding:

- distance at most `MATCH_TOLERANCE` (0.45), and at least `AMBIGUITY_MARGIN` (0.04) closer than any other person: **known**;
- distance at most `UNCERTAIN_TOLERANCE` (0.55), or two people too close to call: **uncertain** (never recorded);
- otherwise **unknown**.

All tunables are constants at the top of the modules in `app/recognition/`.

Each browser gets a random token in its session. `SessionRegistry` maps it to a `KioskState` (attendance) or an `Enrollment` (registration), and discards entries idle for an hour. These replace the earlier process-wide `new_face_id`/`is_known` globals, so two admins registering at once no longer overwrite each other.

**Attendance.** `KioskState` counts consecutive analysed frames in which each person is known. At `CONFIRM_FRAMES` (3) it calls `record_attendance()`, which writes one check-in per person per date, enforced by a `UNIQUE (person_id, date)` constraint, and reports whether they had already checked in. The streak resets when the person leaves the frame, so staying in view records nothing new. The kiosk page polls `/attendance/status` and shows the result. Done is a form button that starts disabled; each status carries a `done` flag, and the page enables Done only while it is true: this browser recorded a first-time check-in for today (not an "already checked in" result) within the last 2 minutes, and that attendance row still exists for today with the same time. `POST /attendance/done` (CSRF-protected) repeats the same check: on success it reports the check-in by name and clears the kiosk session; otherwise it returns to the kiosk page with a warning and keeps the session. A `GET` just reopens the kiosk.

**Registration.** `Enrollment` accepts a sample only when exactly one face is visible and `quality_issue()` finds it large (at least 90 px tall), evenly lit and sharp (variance of the Laplacian). Samples are encoded with 3 jitter passes. A sample is kept only if it is at least 0.05 from every earlier sample and at least 0.5 seconds after the last one, so the person has to move a little between samples. If a sample is more than 0.5 from the first one, a different person has stepped in, and the capture starts over. Any sample that matches a registered person marks the capture as a duplicate. The register page polls `/register/status` for progress and prompts. Submitting needs at least 3 samples; the person and all samples are inserted in one transaction.

## Routes and access

`/` is the public landing page. Checking in (`/attendance`, its status, camera frames, Done and the server-camera stream) needs a signed-in, approved member (`@member_required`; see Member check-in). `/admin` and the people, attendance-history, schedule, privacy, edit, delete, registration and export routes are wrapped in `@org_admin_required`. `/platform` is wrapped in `@platform_owner_required` and `/account` in `@account_required`. Not being signed in redirects to `/login`; being signed in without the role gives 403. The session signing key comes from `FLASK_SECRET_KEY`. Registration requires an explicit consent checkbox, and removal deletes the person's attendance history along with their profile.

## Accounts and roles (schema v6)

- **`users`**: email (unique, stored lowercased), name, Werkzeug scrypt `password_hash`, `is_platform_owner`, `session_epoch`, created and last-login times.
- **`memberships`**: `user_id` is the primary key, so a user belongs to at most one organization. It holds `org_id` and a `role` of `admin` or `member` (a `CHECK` constraint). The platform owner has no membership, so the owner is not an organization admin; `accounts.add_membership()` refuses one.
- **Roles are only set by server code**: the one-time owner setup link, the owner's approval of an organization request, and the owner's admin invitations. Invite codes only ever create members. No request field chooses a role.
- **`audit_log.user_id`** records who caused each event. The privacy page shows the role and the account's email.

`load_identity()` runs before every request (except static files and `/healthz`). It loads the user and membership from the database by the `user_id` in the session, so deleting an account, changing a role or suspending an organization applies on the next request. It also compares `session_epoch` with the value saved at sign-in; changing a password increments it, which signs out every other session of that user. `current_org_id()` is the membership's organization if that organization is `active`, else `None`, so a suspended organization's admins can sign in but open nothing.

**Sign-in.** `/login` takes an email and password. An unknown email is checked against a dummy hash so both failures take similar time and show the same message. A successful sign-in clears the session and gives it a new id (`session_interface.regenerate`), which prevents session fixation. Failures are counted per client address and per email, so one account cannot be attacked from many addresses either. At most `LOGIN_TRACKED_KEYS` (10,000) addresses and emails are remembered at once. The owner lands on `/platform`, admins on `/admin`, members on `/account`.

## Organization requests and invite codes (schema v7)

`organizations` gains `requested_by`, `reviewed_by`, `reviewed_at`, `review_note`, `invite_code` and `invite_code_created_at`. A unique index on `invite_code` keeps codes distinct, and a partial unique index on `requested_by WHERE status = 'pending'` allows one open request per account, even if two arrive at once.

- **Requesting.** `/organizations/new` creates the account and the `pending` organization in one transaction, so an invalid organization leaves no account behind. A signed-in account may ask if it has no membership and no pending request (`organizations.can_request()`); the owner never can. The Organization ID (`slug`) is made from the name and given a `-2`, `-3` suffix if taken. `throttle.signup_allowed()` limits new accounts to 5 per client address per hour.
- **Reviewing.** Only the platform owner (`@platform_owner_required`) can `approve`, `reject`, `suspend` or `reactivate`, through `POST /platform/organizations/<id>/<decision>`. Each decision is one conditional `UPDATE … WHERE status = <expected>`, so a decision on an organization that has already changed does nothing and says so. Approval runs in one transaction: `pending` → `active`, an `admin` membership for the requester (refused if that account has since gone or joined elsewhere), and a new invite code. A declined requester sees the note on their account page and may ask again.
- **Invite codes** are 12 characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (no I, L, O, 0 or 1), drawn with `secrets.choice`: about 59 bits, shown as `XXXX-XXXX-XXXX`. They are stored as typed by the server, because administrators need to read them back, and they are never written to the audit log. An admin's `/organization` page shows the code and can replace it (the old one stops working at once) or turn joining off (`NULL`). The code is always that of `current_org_id()`; no route takes an organization id from the request. Joining with a code only ever creates `member` memberships (see Members).

## Access matrix

`tests/test_org_admin.py` declares, for every endpoint, who may use it: `public`, `account` (any signed-in account), `member` (an approved member or admin), `admin` or `owner`. One test fails if an endpoint is missing from the table, so every new route needs a conscious access decision. Another opens every protected route as a visitor, member, admin and owner and checks that exactly the allowed roles get through. A sweep then signs in as the admin of a second organization and opens every admin page and action with the first organization's ids, checking that nothing from it is shown or changed.

## Member check-in

Members sign in to check in; there is no anonymous kiosk any more.

- **Who:** `@member_required` (an approved membership in an active organization; organization admins qualify too) and a registered face of their own (`people.user_id`). Without one, the page links to face registration and frames answer 403 `no_face`.
- **Only your own face:** frames are matched with `faces.own_face_gallery(org_id, person_id)`. It compares the face with the whole organization's gallery and accepts it only when the best match (with the usual tolerance and ambiguity margin) is the member's own person. A face closer to anyone else, or to nobody, is `unknown`, without saying whose it was. This is stricter than comparing with the member's samples alone: a registered colleague's face is never accepted, even if it is fairly close to the member's.
- **Only inside the window:** `attendance.check_in_window(org_id)` gives `open`, `upcoming`, `closed` or `none` (no session today) from the organization's schedule, in its time zone. An organization with no schedule at all is always open, as before schedules existed. The page shows the camera only while the window is open, frames are refused with 403 `closed` otherwise (the camera script then checks every 5 s), and `record_attendance()` checks the window again when it records. If the window closes during the seconds of a check-in, `KioskState` gets `CheckInRefused`, records nothing, shows `refused` with the reason and starts over. A person already checked in today is still told so after the window closes.
- **Sessions:** the page lists today's and the coming week's sessions with their check-in windows. Done (phase 5a) now returns to the check-in page, which shows the time of today's check-in.

## Passkeys

`app/services/passkeys.py`, `app/models/passkeys.py`, `app/routes/passkeys.py` and `app/static/passkeys.js`. The library is `webauthn` (py_webauthn) 3.0.1 with `cbor2` 6.1.5, `pyasn1` 0.6.5, `pyasn1-modules` 0.4.2 and `pyOpenSSL` 26.4.0, pinned and checked with `pip-audit` (no known vulnerabilities). `cbor2` was held below the 6.2–6.3 releases, which all came out within three weeks. Schema v11 adds the `passkeys` table and `users.passkey_handle` (`_migrate_v10_to_v11`; v10 is frozen as `_V10_SCHEMA`).

- **Relying party:** the RP ID and origin come from `PUBLIC_BASE_URL`. `relying_party()` returns None for an IP address or plain `http` other than `localhost`, where browsers refuse WebAuthn. The UI then hides passkeys and the endpoints answer 404 or an error.
- **Registration** (signed in, recent password + code check, at most 10 per account): discoverable credential, user verification required, no attestation, and existing credentials excluded. The 32-byte challenge is kept in the session and popped on the first attempt. The user handle is a random 32 bytes per account, never the id or email. Only the credential id, COSE public key, sign count, backup state and transports are stored. Owners and admins must have their authenticator app before they can add one (the 6c gate).
- **Sign-in** (visitors have no server-side session): the challenge is a one-time `passkey_login` token (5 minutes, SHA-256 stored), sent as the WebAuthn challenge bytes. `authenticate()` reads it from clientDataJSON and **consumes it before anything else**, so an answer cannot be replayed whether or not it is valid. It then looks up the credential, checks the user handle against the account's, and calls `verify_authentication_response` (origin, RP ID hash, signature, user verification required, sign count must increase when the authenticator counts). Failures count against a per-address lockout (`passkey:<ip>`). Challenges are limited to 30 per address per 10 minutes, the answer to 16 KB, and disabled accounts are refused after verification. Success calls `sign_in()`. With user verification, a passkey is two factors (possession and biometric or PIN), so there is no TOTP step.
- **Removal:** POST, `@recent_auth_required`, own passkeys only (the `DELETE` includes `user_id`). `owner.reset_mfa` and `owner.recover_owner` also delete all of the person's passkeys. A password reset keeps them.
- **Browser:** `passkeys.js` (same-origin file, so it satisfies the CSP) converts between base64url and ArrayBuffers and posts JSON with the `X-CSRF-Token` header. The visitor token is the signed double-submit one, so signing in creates no session before success.
- **Tests:** `tests/soft_authenticator.py` is a software authenticator (P-256 key, `none` attestation, real CBOR and ECDSA signatures). The tests therefore run the library's full verification, including phishing origins, missing user verification, keys for another RP ID, foreign user handles, forged signatures, cloned counters, replays and expired challenges.

## The platform owner

`app/services/owner.py`, `app/routes/setup.py` (public one-time links), and the owner's routes in `app/routes/platform.py`. The command line only issues links: it never takes a password and creates no account itself.

- **First setup.** `flask setup-token` refuses when an owner exists. Otherwise it issues an `owner_setup` token (60 minutes, no user, a new one cancels the previous one) and prints `/setup?token=…`. The page checks the link (and that no owner exists) before showing the form. It validates the details before using the link, so a typo does not waste it. Then, in one `BEGIN IMMEDIATE` transaction, it checks again that no owner exists, consumes the token and creates the owner as verified. Two requests with one link, or two links, can therefore never create two owners. The new owner is signed in and the MFA gate sends them to set it up.
- **Emergency recovery.** `flask recover-owner --email` issues an `owner_recovery` token (30 minutes) for an owner account only. Running a command on the server is the proof of identity. `/recover-owner` sets a new password, removes MFA, recovery codes and passkeys, clears `disabled_at`, ends every session, cancels reset links and emails the owner, all in one transaction with consuming the token. The owner enrolls in MFA again at the next sign-in.
- **Accounts** (`/platform/accounts`). Searching uses `LIKE` with escaped wildcards and shows at most 200 rows. Disable, enable and reset-MFA are POST-only, `@recent_auth_required` (password plus code), never apply to an owner account, and email the person. Disabling bumps the session epoch and revokes every session. Resetting MFA does the same, so a session opened with the old factor does not survive. The page warns when a disabled account was its organization's last admin who could sign in.
- **Admin invitations.** Offered only for an active organization with no admin who can sign in (`users.active_admin_count`: active admin membership, account not disabled; the Organizations table counts admins the same way). The `admin_invite` token (3 days) carries the organization and address. Several may be open at once. Inviting refuses an owner's address, an account in another organization and a disabled account. `/accept-invite` creates a verified account (the link proves the address) or, for an existing account, requires its password. In one transaction it checks again that the organization still has no admin, consumes the token and adds or upgrades the membership, so only the first accepted invitation makes an admin. A wrong password or invalid details do not use up the link.
- **Audit:** `owner_setup_link_issued`, `owner_created`, `owner_recovery_link_issued`, `owner_recovered`, `account_disabled`, `account_enabled`, `mfa_reset_by_owner`, `admin_invited`, `admin_invite_accepted`. Entries name the target's address, never a token or password.
- `create-owner`, `create-admin` and `reset-password` were removed, as agreed for Phase 6: forgotten passwords use the emailed reset link, and a lost second factor uses the owner's reset (or `recover-owner` for the owner).

## Two-step verification

`app/services/mfa.py`, `app/security/secrets_box.py`, and the `/login/mfa` and `/account/mfa/*` routes. Dependencies: `pyotp` 2.10.0 (TOTP, RFC 6238) and `segno` 1.6.6 (QR code as inline SVG; nothing is sent to an external service). Both were checked with `pip-audit` (no known vulnerabilities). `pyotp` 2.10.0 was chosen over the newest 2.11–2.12, which were all released within the same week. `cryptography` was raised to 50.0.2 at the same time; 48.0.1 had advisories in certificate-chain verification and PKCS#7 decryption, which AtTenDance does not use. `setuptools` stays below 81 because `face_recognition_models` imports `pkg_resources`; its current advisories concern building source distributions and a Windows-only wheel installer, not running the app.

- **Who:** `mfa.required_for()` is true for the platform owner and for an active admin membership. `auth.require_mfa_enrollment()` (after the verification gate) sends such a user to `/account/mfa/setup` from every other page; API calls get 403 `mfa_required`. A member promoted to admin is caught the same way.
- **Secrets:** 160-bit TOTP secrets, stored as `ATS1:` plus a Fernet token under `SECRETS_ENCRYPTION_KEY` (separate from the face-data key). `get_db()` checks at startup that stored secrets can be decrypted. During setup the not-yet-confirmed secret is kept only in the server-side session, and the setup and recovery-code pages are sent with `Cache-Control: no-store`.
- **Codes:** 6 digits, one 30-second step of clock drift either side. `users.mfa_last_step` records the step of the last accepted code, and a conditional `UPDATE` accepts only a later step, so a seen code (or an earlier one) is refused even when two requests race. Turning MFA on uses up the step of the confirming code.
- **Recovery codes:** 10 per account, 16 characters from a 31-letter alphabet (about 79 bits), stored as SHA-256 hashes (enough for random secrets this long), each used once by a conditional `UPDATE`. Input is case- and dash-insensitive. Making new ones deletes the old ones.
- **Sign-in:** a correct password for an account with MFA does not sign in. `start_mfa_challenge()` starts a new session holding only `mfa_pending` (user id, session epoch, time), valid for 5 minutes. `/login/mfa` accepts a code or recovery code; failures count against the sign-in lockout keys. The challenge is dropped if it expires, the account is disabled, or its password changes. Only success calls `sign_in()`.
- **Recent authentication** (`/account/confirm`) asks for the password and, with MFA on, a code. Setting up or replacing the authenticator, making new recovery codes and turning MFA off are behind `@recent_auth_required`. Owners and admins cannot turn MFA off. A password reset leaves MFA on. Someone who has lost both their phone and their recovery codes asks the platform owner to reset it, and the owner uses `flask recover-owner`.

## Sign-up, verification and recovery

`app/services/registration.py` and `app/services/notifications.py` (email texts), with the pages in the `auth`, `members` and `organizations` blueprints.

- **No account enumeration.** Sign-up (`register_member`, `register_organization`), "forgot password" and "change email" give the same answer whether or not an address has an account. A taken address gets a notice by email instead of a link, and nothing about the existing account changes. Sign-up hashes the password in both cases, so the answers take about as long. Sign-up therefore never signs the visitor in: they confirm their address, then log in. Input mistakes (a weak password, an invalid invite code or time zone) are still explained, since they reveal nothing about other accounts.
- **Verification gate.** `auth.require_verified_email()` runs after `load_identity()`. A signed-in account whose `email_verified_at` is empty is redirected to `/account/verify` from every page except verification, resending, logout and password reset; API calls get 403 `unverified`. Pending memberships and organization requests of unverified accounts are left out of the admin's Members page and the owner's review list, and `activate_member()` and `organizations.approve()` refuse them, so the gate holds on the server too.
- **Links need a button press.** `/verify-email` and `/confirm-email-change` only check the token on GET and show a button; the POST uses it up. Mail-system link scanners that open links therefore cannot use them up.
- **Password reset.** `/forgot-password` silently limits requests (10 an hour per address, 3 per email) and only emails enabled accounts. `/reset-password` checks the new password before using up the link, so a typo does not waste it; then it sets the password, ends every session (epoch and device rows), cancels other reset links, counts the address as verified (the link proves it works) and emails a notice. The command-line reset keeps its own audit event (`password_reset`); the emailed link is `password_reset_link`.
- **Email change** needs the current password (counted against the lockout; 3 requests an hour). The link goes to the new address, a notice to the old one. Confirming re-checks that the new address is still free (and the UNIQUE index catches a race), marks it verified, cancels verification and reset links sent to the old address, and tells the old address.
- Command-line and test accounts are created verified (`create_user(verified=True)`); accounts from sign-up start unverified.

## Account security foundations (schema v10)

Phase 6 adds web-based account management in steps; 6a lays the foundations.

- **`users`** gains `email_verified_at`, `disabled_at`, and for MFA (6c) `mfa_secret` (to be stored encrypted), `mfa_enabled_at` and `mfa_last_step`. **Exception, documented:** the upgrade marks every existing account as verified as of its creation, because those accounts were created before verification existed; new accounts start unverified. Privileged accounts will still have to set up MFA (6c).
- **`auth_tokens`** (`app/services/tokens.py`) holds every one-time link: verification, password reset, email change, owner setup and recovery, admin invitations. A token is 32 random bytes shown to the user once; only its SHA-256 hash is stored. It works for one purpose, until `expires_at`, and once: `consume()` marks it used in a single conditional `UPDATE`, so racing requests cannot both use it. Issuing a new token cancels earlier unused ones for the same user and purpose. Old tokens are deleted daily.
- **`recovery_codes`** will hold hashed MFA recovery codes (6c).
- **`user_sessions`** (`app/security/sessions.py`): signing in records a row (device, address, times) and keeps its random id only in the server-side session. `load_identity()` requires that row to be active and not idle longer than `SESSION_LIFETIME_HOURS`, so signing a device out, a password change, a reset or disabling the account ends those sessions on their next request. "Last seen" is written at most once a minute. Sessions from before 6a have no row and are signed out once.
- **Disabled accounts** (`accounts.disable()`): `disabled_at` is set, the session epoch is bumped and every session row revoked. Sign-in says the account is disabled only after the correct password.
- **Recent authentication**: signing in or confirming the password records `auth_at`. `@recent_auth_required` makes a POST to a sensitive route redirect to `/account/confirm` (password, counted against the account's lockout) when the last check is older than `RECENT_AUTH_MINUTES`, then back to the page the form was on. Applied to the owner's organization decisions, member actions, organization settings and removing a person. MFA will be added to this check in 6c.
- **Email** (`app/services/mailer.py`): `file` (`.eml` files, directory 0700, files 0600), `console` or `smtp` (STARTTLS or TLS, certificates verified). Links come from `PUBLIC_BASE_URL`, never the Host header. Header values are built with `email.message.EmailMessage`, which rejects line breaks (no header injection). Send failures are logged by error type only, never with credentials. Invalid settings stop the app at startup.

## Members (schema v8)

- **`memberships.status`** is `active` or `pending`. A pending membership gives no access: `current_org_id()` and `is_org_admin()` use `active_membership()`, which needs an active membership in an active organization. `@member_required` guards pages for approved members.
- **`organizations.join_requires_approval`** (default 1) decides whether people who join with the code start as `pending`.
- **`people.user_id`** links a person to the member account that registered their own face (unique; `ON DELETE SET NULL`). People registered by an admin have none.

**Joining** (`/join`, `members.join()`): the code is normalized (case, spaces and dashes) and must be the current code of an `active` organization. The membership is always created with role `member` by the service; the route never reads a role. Visitors create their account and membership in one transaction. Signed-in accounts can join if they have no membership and no pending organization request; the owner never can. Invalid codes count against the sign-in throttle under `join:<address>` (5 per 15 minutes), and new accounts against the sign-up limit.

**Registering your own face** (`/account/face`) reuses the registration page and camera with its own enrolment token, through `POST /api/frames/self`, which needs an active membership. A face matching someone already registered is refused without saying whose it is (`masked_enrollment_status`). Consent is recorded with `recorded_by = 'self'`. A member with face samples cannot register again until an admin resets them; the reset deletes the encodings but keeps the person and their attendance, so the next registration adds samples to the same person.

**Members page** (`/members`, admins only): approve pending members, reset a member's face, or remove a member. Removal deletes the membership and the member's face encodings, and unlinks (keeps) their person record and attendance. Approve and remove apply only to role `member` in the admin's own organization; reset face applies to anyone in it.

**Roles (6e).** `members.promote()` makes an approved member admin with a conditional `UPDATE` (role `member`, status `active`, verified and not disabled), so a change after the page's checks is still refused. The enrollment gate then requires two-step verification on their next request, and they get an email. `members.demote()` uses a single `UPDATE … WHERE (SELECT COUNT(*) of other active, enabled admins) >= 1`, so the last admin who can sign in is never demoted, even when two admins demote each other at the same moment. Removal still applies only to members, so an admin must be demoted first. Both actions are POST-only, `@recent_auth_required` (password plus code), audited as `member_promoted` and `admin_demoted`, and limited to the admin's own organization (anything else is a 404). An admin who steps down is sent to their account page.

**Own attendance (6e).** `/account/attendance` (`@member_required`) takes the person record from the signed-in account (`people.of_user`), never from the URL. It reuses `people.history()` (90 days, 60 rows), without links to admin pages. Without a linked record it explains how to register a face. A removed member's record is unlinked, so it is no longer shown to them.

**First accounts.** Until any account exists, `/login` returns the setup instructions (`flask setup-token`) with HTTP 503. The `ADMIN_PASSWORD` setup mode of phases 5c–5g was removed in 5h: the variable is ignored, and a session it created (`session["admin"]`) is cleared on its next request.

## Local configuration

The local `.env` file holds `FLASK_SECRET_KEY`, `DEFAULT_TIMEZONE` and optional settings. With `python-dotenv` installed, the Flask CLI loads these values before creating the app. Activating `.venv` and running `python -m flask --app app run` therefore reuses the saved configuration across terminal sessions. Existing environment variables take precedence over `.env` values. The file is ignored by Git and must be configured separately for each checkout; do not commit credentials or copy them into documentation.

After 5 failed sign-ins from one address, or for one email, within 15 minutes, further attempts are refused with HTTP 429 until the window passes; the count is kept in memory and resets when the app restarts. Every POST form and camera upload carries a CSRF token that `csrf_protect()` checks before the request is handled. Signed-in users' token lives in their server-side session. Visitors who are not signed in have **no** server-side session: their token is signed with the secret key (itsdangerous, valid 12 hours) and must match a random value in their own `attendance_v2_csrf` cookie (HttpOnly, SameSite=Lax), and messages on visitor pages are rendered directly (`notify()`) instead of being flashed into a session. Before 5h every visit to `/login` stored a session, and about 500 visits filled the store, which then evicted signed-in sessions; now only signing in creates one. Sessions live on the filesystem through Flask-Session, expire after `SESSION_LIFETIME_HOURS` (12) without a request, and up to 10,000 are kept. The session cookie is `HttpOnly` and `SameSite=Lax`, and is marked `Secure` when `SESSION_COOKIE_SECURE` is set. If no session secret is supplied, the app logs a warning and generates a random one at startup. After sign-in, `next` is followed only if it is a plain local path (no scheme, host, `//`, backslash or control characters). Passwords longer than 256 characters are refused without being hashed, and wrong current passwords on the Account page count against the account's sign-in lockout.

## Attendance records and contacts

The `/admin` page filters attendance by date, defaulting to today. Its query joins `attendance.person_id` to `people.id` and selects each attendee's first name, last name, current contact number, and check-in time. `app/templates/index.html` renders the phone number alongside the names and time, using a dash when no contact is available.

The protected `/attendance.csv` route uses the same date filter and includes the columns `First name`, `Last name`, `Phone number`, `Date`, and `Time`. Both views read `people.contact` directly; attendance rows do not store a historical copy of the phone number. Editing a person's contact therefore changes the number displayed for their previous check-ins and in subsequent exports. Adding phone numbers to these views requires no database schema change.

## Liveness

`app/recognition/liveness.py` holds the checks; `KioskState` in `app/recognition/kiosk.py` runs them. With `LIVENESS_MODE` set to `blink` or `challenge`, a kiosk handles one face at a time (two faces show "One person at a time"). Once a person has been recognized in `CONFIRM_FRAMES` consecutive frames, the kiosk follows that face by its position: the next frames continue the same check as long as the face box overlaps the previous one by at least 30% and is not recognized as somebody else. A blink or head turn can briefly make the match uncertain, so the identity is not re-checked frame by frame. The check restarts if the face is missing for more than 1.5 seconds.

The processor computes the 68 face landmarks (about 1.5 ms) only when exactly one face is visible:

- **Blink.** The eye aspect ratio of the six points of each eye is about 0.3 when open and near 0 when shut. Since only a few frames per second are analysed, a blink is detected relative to the median of the person's own recent open-eye ratios: closed below 75% of that baseline, reopened above 90%. At least two open frames are needed first.
- **Head turn** (`challenge` mode, side chosen at random with `SystemRandom`). Yaw is the horizontal offset of the nose tip from the midpoint between the eyes, divided by the eye distance. A turn counts at 0.25 in the requested direction. In an unmirrored image, turning to one's own left moves the nose towards the image's right; set `LIVENESS_CAMERA_MIRRORED` for cameras that mirror.

A challenge not finished within 10 seconds is logged as `liveness_failed` and restarts with a new random challenge. These are active checks: they stop photos and replayed recordings. A passive anti-spoofing model (detecting screens, paper and masks in a single frame) is not included.

## Privacy records

`app/services/privacy.py` holds the consent text and its version. The register form sends the version it showed; a mismatch (the text changed while the form was open) is refused. Each registration stores the version, a SHA-256 of the exact text, and the time in `consents`, in the same transaction as the person and their encodings.

`audit()` appends to `audit_log`: time, actor (`owner`, `admin`, `member`, `public`, `kiosk`, `system` or `cli`), action, person id, organization, user id, JSON details and client address. Details are kept minimal: a short name such as "Elise M.", which fields changed but not their values, never phone numbers or encodings. `person_id` is not a foreign key, so the record of a removal outlives the person. A failure to write an audit event is logged but never fails the request. Repeated failed logins are bounded by the lockout: at most 5 `login_failed` events and one `login_locked` per address or email per 15 minutes.

`purge_expired()` applies `ATTENDANCE_RETENTION_DAYS` and `AUDIT_RETENTION_DAYS`. A `before_request` hook runs it on the first request of each day in each process; `flask purge-expired` runs it on demand. A purge that deletes anything is itself audited.

## Encryption at rest

When `FACE_ENCRYPTION_KEY` is set, `encode_face()` stores `ATE1:` followed by a Fernet token (AES-128-CBC with HMAC-SHA256, from the `cryptography` package). `decode_face()` reads both forms, so `flask faces encrypt` and `faces decrypt` can convert rows one at a time. `get_db()` decrypts one encrypted row at startup and stops with a clear message if the key is missing or wrong; otherwise the kiosk would silently recognize nobody. The key protects encodings in database files and backups; it does not protect names, phone numbers or attendance, and anyone who can read `.env` on the server can read the encodings.

## Schedule and analytics

`schedule` holds one row per weekday with a session (0 = Monday, matching `date.weekday()`): start time (`HH:MM`), grace minutes and the optional check-in window `opens_time` and `closes_time` (the deadline; schema v9). A window must satisfy opens ≤ start < deadline; NULL on either side means no limit. An exception's window is its own: an exception without one has no limit that day, whatever the weekday's window. `Session.window_state(time)` gives `upcoming`, `open` or `closed`, for enforcement at check-in in the next phase. `schedule_exceptions` overrides single dates: `start_time` NULL means no session (a holiday); otherwise it sets the start time, which also adds a session on a normally free day. An exception without its own grace uses that weekday's grace, or 5 minutes. The data model still allows one check-in per person per day, so a schedule describes one session per day.

`app/services/analytics.py` is plain Python over rows from the database, so its rules are unit-tested without a camera or web request:

- **Session days** come from the schedule. With no schedule at all, days on which anyone checked in count, without start times.
- A person is **expected** on session days from their `people.created_at` date (schema v4; existing people were back-filled with their earliest check-in, face sample or consent).
- Past expected days without a check-in are **absences**. Today without a check-in is *pending*, never absent.
- A check-in more than `grace` minutes after the start is **late**; minutes late are counted from the start time. Check-ins on days without a session are kept and shown but not counted in rates.
- A person is **at risk** with at least 3 expected days and a rate below 75% or at least 3 absences in a row. The thresholds are constants at the top of the module.

`build_report()` computes the dashboard for a period: totals, per-day rates, arrival-time bins and per-person statistics, sorted at-risk first. `day_overview()` gives one day's present and absent lists for the attendance page and its CSV export. `/person/<id>` shows the last 90 days for one person.

The dashboard charts are server-rendered SVG (`app/templates/_macros.html`, geometry from `analytics.column_chart()`), so they need no chart library and work offline. Each bar has a hover and keyboard-focus tooltip (`app/static/charts.js`, text set with `textContent`), and every chart has a "Show as table" view with the same numbers. Status always pairs a colour with an icon and a label.

CSV exports pass every cell through `csv_cell()`, which prefixes values starting with `=`, `+`, `-`, `@`, tab or carriage return with an apostrophe so spreadsheets do not run them as formulas.

## Browser camera and deployment

With `CAMERA_SOURCE=browser` (the default), `app/templates/_macros.html` renders a `<video>` with a canvas overlay instead of the MJPEG `<img>`. `app/static/camera.js` opens the device camera with `getUserMedia`, scales each frame to at most 640 px wide, and posts it as `image/jpeg` to `/api/frames/attendance` or `/api/frames/register` with the CSRF token in an `X-CSRF-Token` header. It sends the next frame only after the previous answer arrives (plus 120 ms), so each kiosk paces itself to the server. The preview is mirrored with CSS; frames are sent unmirrored, so the head-turn challenge sees the same orientation as with the server camera, and the overlay mirrors the returned boxes to match. The camera is released when the page is hidden.

The frame endpoints run the same processors as the server stream (`make_attendance_processor`, `make_registration_processor`) on the decoded frame and return the boxes, labels and colours as JSON together with the kiosk or enrolment status, so the page no longer polls a status endpoint. Frames larger than 1280 px are scaled down; bodies over `MAX_CONTENT_LENGTH` (4 MB) get 413. A per-browser lock answers 429 if a second frame arrives while one is being analysed, and a server-wide semaphore (`MAX_PARALLEL_ANALYSES`) answers 503 rather than queueing indefinitely; `camera.js` retries after 0.5 s in both cases. The registration endpoint answers 401 when the admin session has ended.

`CAMERA_SOURCE=server` keeps the original MJPEG stream and status polling unchanged.

**Server webcam.** `/video_feed/<mode>` streams the server's own webcam only when `CAMERA_SOURCE=server`; with the default browser cameras it answers 404 for everyone, so nobody can open the camera of the computer running AtTenDance.

**Serving.** `deploy/gunicorn.conf.py` runs one `gthread` worker: kiosk and enrolment state, the face cache, the login lockout and the daily purge marker are per process, so several worker processes would split them. It loads `.env`, and with `TLS_CERT`/`TLS_KEY` serves HTTPS directly and enables secure cookies. `flask make-cert` (`app/security/tls.py`) writes a self-signed ECDSA certificate covering localhost, the machine's LAN address and any `--host` names. Behind a reverse proxy, `TRUSTED_PROXIES` enables Werkzeug's `ProxyFix` so `request.remote_addr`, the login lockout, the audit log and `request.is_secure` reflect the real client. Every response carries `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, a `Permissions-Policy` limiting the camera to this origin, a Content-Security-Policy (self plus the Bootstrap CDN; inline scripts run only with the response's random nonce, `csp_nonce()`, and templates have no inline event handlers), and HSTS over HTTPS. `/healthz` checks the database for container health checks.

Sessions use Flask-Session's `cachelib` backend with a `FileSystemCache` in `DATA_DIR/flask_session` (or `./flask_session`), replacing the deprecated `filesystem` type.

**Docker.** A two-stage `Dockerfile` compiles the wheels (including dlib) in a build image and installs them into a slim runtime image that runs as an unprivileged user with data in `/data`. `docker-compose.yml` puts Caddy in front for automatic HTTPS (Let's Encrypt for a domain, Caddy's local CA for localhost or a LAN address) with `TRUSTED_PROXIES=1`. The container's clock is UTC, so `DEFAULT_TIMEZONE` in `.env` sets the Default organization's zone.

**Database choice.** SQLite remains the database. Matching runs on an in-memory numpy matrix, which stays fast well into tens of thousands of people, and a single server process with a few kiosks is well within SQLite's limits. Postgres (with pgvector for matching) becomes worthwhile with several app servers or sites sharing one database; that would replace `app/models/`'s SQLite migrations and the few SQLite-specific statements (`INSERT OR IGNORE`, `INSERT OR REPLACE`, `PRAGMA`).
