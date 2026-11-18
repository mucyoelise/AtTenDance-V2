# AtTenDance V2

> **AtTenDance V2 is the multi-organization version of AtTenDance**, now in development (`2.0.0-dev`). It is planned to add organization accounts approved by a platform owner, member sign-up with invite codes, roles, attendance sessions with time windows, and full separation of each organization's data.
>
> V2 is a separate project. It started as an exact copy of [AtTenDance V1](https://github.com/mucyoelise/AtTenDance) at commit [`2249e14`](https://github.com/mucyoelise/AtTenDance/commit/2249e1436738ec36b9a33ab0d2a3f78fe8471f6f), without V1's history or data, and keeps every V1 feature. V1 is maintained separately and unchanged. The two can run on one computer: V2 has its own database, secrets, ports (5001 for `flask run`, 8001 for Gunicorn, 8080/8443 for Docker), session cookie and Docker volumes.

AtTenDance is a Flask attendance app that uses face recognition to record check-ins. Kiosks use the camera of whatever device shows the check-in page (a laptop, tablet or phone), so one server can serve several kiosks. It stores face encodings in SQLite rather than camera images.

## Run locally

Use Python 3.14. Dependencies are pinned in `requirements.txt` (`requirements-dev.txt` adds the test tools). `dlib` builds from source on most systems and needs CMake and a C++ compiler.

By default the check-in and registration pages use the **browser's camera**: the device showing the page sends camera frames to the server, which recognizes faces and answers with boxes and status. Browsers only allow the camera on `https://` pages or on `http://localhost`, so on the computer running AtTenDance plain `flask run` works; other devices need HTTPS (see [Kiosks on other devices](#kiosks-on-other-devices)). Set `CAMERA_SOURCE=server` to use the webcam plugged into the server instead, as earlier versions did.

### One-time configuration

From the project folder, activate the virtual environment and install the dependencies:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Create a `.env` file in the project folder (copy `.env.example`). Use new values, not those of a V1 installation. Set a stable, random session secret and your organization's time zone:

```dotenv
FLASK_SECRET_KEY=replace-with-a-generated-secret
DEFAULT_TIMEZONE=Africa/Kigali
```

Generate the secret once and paste the output as the `FLASK_SECRET_KEY` value:

```bash
python -c 'import secrets; print(secrets.token_hex(32))'
```

Without `FLASK_SECRET_KEY` the app warns at startup and signs everyone out whenever it restarts. Set `SESSION_COOKIE_SECURE=1` as well if the app is served over HTTPS. Keep `.env` private. It is excluded from Git by `.gitignore`, so a new checkout needs its own configuration. Flask loads it automatically when started through the Flask CLI with `python-dotenv` installed. Restart Flask after changing these values.

### Optional settings

Add any of these to `.env`:

| Setting | Default | Meaning |
|---|---|---|
| `CAMERA_SOURCE` | `browser` | `browser` uses the camera of the device showing the page; `server` uses the server's own webcam. |
| `LIVENESS_MODE` | `blink` | `blink` asks each person to blink before a check-in is recorded, so a photo cannot check in. `challenge` also asks for a randomly chosen head turn, which a pre-recorded video cannot anticipate. `off` disables the check. |
| `LIVENESS_CAMERA_MIRRORED` | off | Set to `1` if your camera already mirrors its image and "turn left" is being detected as right. |
| `FACE_ENCRYPTION_KEY` | none | Encrypts stored face encodings. See below. |
| `ATTENDANCE_RETENTION_DAYS` | keep forever | Delete check-ins older than this many days. |
| `AUDIT_RETENTION_DAYS` | `365` | Delete audit-log events older than this many days; `never` keeps them. |
| `SESSION_LIFETIME_HOURS` | `12` | A signed-in session ends after this many hours without a request. |
| `DEFAULT_TIMEZONE` | the server's zone | The organization's time zone (an IANA name such as `Africa/Kigali`). Check-in dates and times use it. It is read when the database is created or upgraded to schema v5; afterwards use `python -m flask --app app org-timezone Africa/Kigali`. **Set it for Docker**, where the server clock is UTC. |

Expired records are deleted once a day while the app runs, or on demand with `python -m flask --app app purge-expired`.

### Two-step verification

The platform owner and every organization administrator must use **two-step verification** with an authenticator app (Google Authenticator, Microsoft Authenticator, 2FAS, Aegis and similar). It is optional for members. Until an owner or administrator sets it up, every page leads to the setup page.

- **Setting up:** **Account → Security → Set up two-step verification** shows a QR code to scan (or a key to type in) and asks for one code from the app. It then shows **10 recovery codes**, once: save them somewhere safe. Each one signs you in once if you lose your phone.
- **Signing in:** after the password, the app's 6-digit code (or a recovery code). Wrong codes count towards the same 15-minute lockout as wrong passwords. Each code works once.
- **Sensitive actions** ask for the password **and** a code again when the last check was more than 10 minutes ago.
- On the **Security** page you can replace the authenticator app, make new recovery codes (the old ones stop working) or, as a member, turn two-step verification off. A password reset does not turn it off.

The server needs `SECRETS_ENCRYPTION_KEY` in `.env` to store authenticator secrets encrypted (see `.env.example`). **Keep a copy of this key**: without it, nobody with two-step verification can sign in, and the app refuses to start if the key cannot read the stored secrets.

### Passkeys

Anyone can add a **passkey** under **Account → Security → Add a passkey**. It signs in with a fingerprint, face or the device's PIN instead of the password and code, through the device itself (Windows Hello, Touch ID, Android) or a password manager that syncs passkeys (iCloud Keychain, Google Password Manager and others). On the login page choose **Sign in with a passkey**: no email or code is needed.

- A passkey always asks the device to check that it is really you, so it counts as **both factors**. Owners and administrators skip the code step with it, but must still keep their authenticator app, which is how they get back in if they lose the device.
- A passkey only works on this site's address, so a copy of the login page on another site cannot use it. Only its public key is stored here.
- Adding one asks for the password (and code) again if the last check is more than 10 minutes old. The Security page lists each passkey (name, when it was added and last used, synced or one device only) and can remove it; also delete it from the device or password manager.
- A password reset keeps passkeys. The platform owner's **Reset two-step** and `recover-owner` remove them, because a lost device may hold one.

Passkeys work only where browsers allow them: on **HTTPS with a domain name** (`PUBLIC_BASE_URL=https://attendance.example.org`), or on `http://localhost` while testing. They do not work on an IP address such as `https://192.168.1.20:8443`. There the passkey buttons are hidden and everything else works as before. `PUBLIC_BASE_URL` must be exactly the address people open, including any port, because a passkey is tied to it.

### Email

AtTenDance sends email for account verification and password resets (set up in the following updates). Configure it in `.env` (see `.env.example`):

- **Local development:** `MAIL_BACKEND=file` (the default) saves each email as a `.eml` file in `DATA_DIR/outbox` (the project folder's `outbox/` with `flask run`), readable only by your user. Open it with any mail program, or read it as text. `MAIL_BACKEND=console` writes emails to the log instead.
- **Production:** `MAIL_BACKEND=smtp` with `MAIL_SERVER`, `MAIL_PORT`, `MAIL_SECURITY` (`starttls` or `ssl`), `MAIL_USERNAME`, `MAIL_PASSWORD` and `MAIL_FROM` from your email provider. Certificates are verified. Keep these only in `.env`, which Git ignores.
- `PUBLIC_BASE_URL` is the address people use to reach the site (for example `https://attendance.example.org`). Links in emails are always built from it, never from the request, so nobody can make the app send links to another site. It is required with SMTP.

### Encrypting face data

```bash
python -m flask --app app faces generate-key     # paste the output into .env as FACE_ENCRYPTION_KEY=...
python -m flask --app app faces encrypt          # encrypt the encodings already stored
python -m flask --app app faces status
```

New registrations are encrypted automatically while the key is set. **Keep a copy of the key somewhere safe and separate from the database: without it, nobody can be recognized and everyone must register again.** The app refuses to start if the database holds encrypted encodings that the configured key cannot read. To stop encrypting, run `faces decrypt` with the current key, then remove it. To change keys, decrypt with the old key, set the new one, and encrypt again.

### Database

The app creates `attendance.db` automatically on first use. To create it ahead of time, or to upgrade a database from an older version of the app, run:

```bash
python -m flask --app app init-db
```

Upgrading copies the old file to `attendance.db.bak-<timestamp>` first. The schema v5 upgrade puts every existing person, check-in and schedule into a **Default organization**, ready for multiple organizations; nothing changes in the app's pages. The upgrade keeps every person and check-in; if any record cannot be converted, nothing is changed. Phone numbers stored by older versions may already have lost a leading zero, so check the Known People list and edit any that look short.

### Start the app

Each time you open a new terminal, run these commands from the project folder:

```bash
source .venv/bin/activate
python -m flask --app app run
```

`.flaskenv` makes `flask run` use port 5001, so V1 can keep port 5000. You do not need to export the session secret each time. Open <http://127.0.0.1:5001/>. From the landing page people log in, join their organization with an invite code, or register a new organization; members check in on **Mark attendance** after signing in. Stop the server with `Ctrl+C`.

### Accounts

People sign in with an email and password. There are three roles:

- the **platform owner** manages the platform, its organizations and accounts. This account is created once, with a one-time link printed on the server (see **First start** below).
- an organization's **administrators** manage its people, members, schedule and check-in windows, time zone, attendance and privacy settings. Their Privacy page shows only their organization's events.
- **members** belong to an organization. They join with its invite code and register their own face; signed-in check-in during the organization's time window arrives in a later update.

**Signing up.** **Sign up** (`/signup`) offers two ways: joining an organization with its invite code, or registering a new organization. Either way the person then gets an email with a link to confirm their address. Until they confirm it, they can sign in but only see the "Confirm your email" page (with a button to send a new link, at most 3 an hour), and their request to join or their organization request is not shown to anyone for approval. The sign-up page answers the same whether or not the address already has an account; an existing account's owner gets an email explaining how to sign in instead.

**Forgot password.** **Forgot password?** on the login page sends a link to choose a new password. The page answers the same for any address. The link works once, for 30 minutes; asking again replaces it. Choosing the new password signs the account out on every device and sends a notice. On the **Account** page people can change their name, their password (a notice is emailed) and their email address (with their password; the change happens once they open the link sent to the new address, and the old address is told).

**New organizations.** Anyone can open **Register your organization** (`/organizations/new`) on the landing or login page, create an account and ask for an organization. The request waits for the platform owner, who approves or declines it on the **Organizations** page (`/platform`), and can later suspend or reactivate an organization. On approval the person who asked becomes the organization's administrator, and the organization gets:

- an **Organization ID**, a short readable name such as `kigali-high-school`;
- an **invite code** such as `K7QM-4XT2-9HPD`, shown to its administrators on the **Organization** page. Administrators can replace it with a new code or turn joining off.

**Members.** Employees or students open **Join with an invite code** (`/join`), enter the code and create their account. They always join as members: an invite code never gives administrator access. By default an administrator approves each new member on the **Members** page; the Organization page can let members in without approval. Once approved, a member registers their own face from their account page (with consent). On the Members page administrators can also reset a member's face so they can register again, or remove a member: their face data is deleted and their attendance history stays in Known People.

**Administrators and members.** On the Members page an administrator can **make an approved member an administrator**. The person gets an email and must set up two-step verification before they can open anything else. An administrator can also **make another administrator a member** again, or **step down** themselves. An organization always keeps at least one administrator who can sign in: the last one cannot be made a member, and a disabled administrator does not count. To remove an administrator, make them a member first. These changes ask for the password and a code again if the last check is more than 10 minutes old.

**My attendance.** Members (and administrators with a registered face) see their own check-ins and absences of the last 90 days, with their attendance rate and late arrivals, under **My attendance** (`/account/attendance`). The page only ever shows the signed-in person's own record. After 5 invalid invite codes from one address, joining is locked for 15 minutes.

Sign-ups are limited to 5 new accounts per address per hour. The platform owner's **Audit log** page (`/platform/audit`) shows events that belong to no single organization: sign-in attempts that matched no organization's account, the owner's own account, face-data encryption and retention clean-ups.

**First start: the platform owner.** On the server, from the project folder, run:

```bash
python -m flask --app app setup-token
```

It prints a one-time link (valid 60 minutes; running it again replaces it). Open it in a browser, enter the owner's name, email and password, then set up two-step verification. The command and the link stop working once a platform owner exists. Until any account exists, the login page shows these instructions. `PUBLIC_BASE_URL` sets the start of the link; if it is not the address you open the app with, replace that part. `ADMIN_PASSWORD` from earlier versions is no longer used; you can delete it from `.env`.

**Administrators.** On the **Organizations** page the owner can invite an administrator by email to any active organization that has no administrator who can sign in, including the Default organization after a new install. The invitation works once, for 3 days. Someone without an account chooses a name and password; someone who already has an account in that organization (or none) confirms with their password. If the owner sends several invitations, the first one accepted makes the administrator and the others stop working. The new administrator sets up two-step verification first.

**Accounts page** (`/platform/accounts`, owner only): every account with its organization, role, two-step status and last sign-in, searchable by email or name. The owner can **disable** an account (signed out everywhere at once, with an email; if it was an organization's last administrator, the page says so), **enable** it again, or **reset two-step verification** for someone who lost their phone and their recovery codes (they are signed out, and an administrator sets it up again at the next sign-in). Only reset it after confirming who is asking, for example in person or by phone. The owner cannot change their own account there. Each action asks for the password and a code again if the last check is more than 10 minutes old.

**Emergency: the owner is locked out** (forgotten password, or lost phone and recovery codes). Whoever runs the server can run:

```bash
python -m flask --app app recover-owner --email owner@example.org
```

It prints a one-time link (valid 30 minutes) to choose a new password. Using it removes the owner's two-step verification, re-enables the account, signs out every device and sends an email. The owner sets up two-step verification again at the next sign-in.

In Docker, run these commands with `docker compose exec app python -m flask --app app ...`. The commands `create-owner`, `create-admin` and `reset-password` of earlier versions were removed; people reset forgotten passwords themselves with **Forgot password?**.

Passwords must be at least 12 characters and are stored as scrypt hashes. Changing a password on the **Account** page signs out that account's other devices. **Account → Devices where you're signed in** lists every browser signed in to the account and can sign any of them out. Sensitive actions (the owner's decisions on organizations, approving or removing members, changing organization settings, removing a person) ask for the password again if it was last checked more than 10 minutes ago (`RECENT_AUTH_MINUTES`). A disabled account cannot sign in, and its open sessions end at once.

If the camera cannot be opened, the page says why: access blocked (allow the camera for the site in the browser settings), no camera found, the camera in use by another app, or a page that is not on HTTPS. With `CAMERA_SOURCE=server`, check that the webcam is connected to the computer running Flask. You can still explore the interface without a working camera.

## Kiosks on other devices

Use a production server and HTTPS so tablets, phones or other computers on the network can open the check-in page with their own camera.

### Without Docker

```bash
source .venv/bin/activate
python -m flask --app app make-cert            # self-signed certificate for localhost and this computer's LAN address
TLS_CERT=certs/cert.pem TLS_KEY=certs/key.pem gunicorn -c deploy/gunicorn.conf.py
```

Then open `https://<this computer's address>:8001/attendance` on each device and accept the certificate warning once. Members sign in there with their own account to check in. `make-cert` prints the addresses it covers; add others with `--host name-or-ip`. Gunicorn loads `.env` itself, and turns on secure cookies when serving HTTPS.

AtTenDance keeps kiosk state and the face cache in memory, so it runs as **one** Gunicorn worker process with several threads (`THREADS`, default 8). Face analysis is CPU-bound: `MAX_PARALLEL_ANALYSES` (default: the number of CPU cores) caps how many frames are analysed at once, and kiosks back off briefly when the server is busy. Expect each analysis to take 0.1–0.3 s per frame on a typical laptop CPU.

### Docker

`docker-compose.yml` runs the app behind [Caddy](https://caddyserver.com/), which provides HTTPS automatically. Before the first start, put `DEFAULT_TIMEZONE` (e.g. `Africa/Kigali`) in `.env`: the container's clock runs on UTC, and the Default organization takes its time zone from this setting when the database is created or upgraded. Administrators can change it later on the Organization page.

```bash
SITE_ADDRESS=attendance.example.org docker compose up -d --build   # a domain name: trusted certificate
SITE_ADDRESS=192.168.1.20 docker compose up -d --build             # a LAN address: Caddy's local CA
```

Then get the one-time link that creates the platform owner, and open it in a browser:

```bash
docker compose exec app python -m flask --app app setup-token
```

The owner then invites the Default organization's administrator from the **Organizations** page.

Rebuild after pulling new code with the same `up -d --build` command; the database in the `attendance-v2-data` volume is upgraded on first start, after a backup copy is made.

The compose project is named `attendance-v2` and Caddy publishes host ports 8080 (HTTP) and 8443 (HTTPS), so it never takes over V1's containers, volumes or ports 80/443. Open `https://<address>:8443/`. Change the ports with `HTTP_PORT` and `HTTPS_PORT`; use 80 and 443 only on a machine where V1 is not deployed. A public domain with a Let's Encrypt certificate needs ports 80 and 443. Caddy's automatic redirect from HTTP points to port 443, so with the default ports open the `https://` address directly.

The first build compiles `dlib` and takes several minutes. Configuration comes from `.env` as usual. The database, sessions and certificates live in the `attendance-v2-data` volume (`DATA_DIR=/data`). To bring an existing database, copy `attendance.db` into the volume before the first start, for example `docker compose create app && docker compose cp attendance.db app:/data/attendance.db`, then make it writable by the container user (uid 10001). `GET /healthz` reports whether the app and its database respond.

### Server settings

| Setting | Default | Meaning |
|---|---|---|
| `DATA_DIR` | project folder | Where `attendance.db`, `flask_session/` and `certs/` live. |
| `BIND` | `0.0.0.0:8001` | Gunicorn listen address (V1 uses 8000). |
| `THREADS` | `8` | Gunicorn threads (requests served at once). |
| `TLS_CERT`, `TLS_KEY` | none | Serve HTTPS directly from Gunicorn. |
| `TRUSTED_PROXIES` | `0` | Number of reverse proxies in front of the app whose `X-Forwarded-*` headers to trust (1 behind Caddy or nginx). Without it, every request seems to come from the proxy, so one person's failed logins would lock everyone out. |
| `MAX_PARALLEL_ANALYSES` | CPU count | Frames analysed at the same time across all kiosks. |

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

The tests use a temporary database and do not need a camera.

## Project structure

```
app/                 the application package; create_app() is in app/__init__.py
  routes/            Flask blueprints: read the request, call services, render pages (no SQL)
  services/          business rules: check-ins, people, accounts, reports, privacy, schedules
  models/            all SQL, the database connection, schema.sql and migrations
  security/          sign-in and roles, CSRF, security headers, password hashing, face-data encryption, TLS
  recognition/       face detection, matching, liveness, enrolment and kiosk state (no Flask, no SQL)
  templates/ static/ pages, styles and browser scripts
  cli.py config.py   flask commands; settings read from the environment
tests/               pytest suite
deploy/              gunicorn.conf.py and the Caddyfile used by docker-compose.yml
wsgi.py              Gunicorn entry point (wsgi:app)
```

See DESIGN.md, "Code layout", for the rules between these layers.

## Features

- Only signed-in members can check in, with their own face and during their organization's check-in window. Only an organization's administrators can open its attendance history, contact details, registration, editing, deletion and CSV export, and only for their own organization. Roles are checked against the database on every request, so a removed account or role stops working immediately.
- **Schedule.** On the Schedule page, set a start time and grace period for each weekday with a session, and add exceptions for holidays or one-off start times. Each day and exception can also have a **check-in window**: when check-in opens and its deadline (check-in opens ≤ start time < deadline; empty means no limit). The window is shown on the attendance page; member check-in will only be possible inside it (next update). Times use the organization's time zone, which administrators change on the Organization page. Check-ins later than the start time plus the grace period are late; registered people without a check-in on a session day are absent from the day they were registered. Until a schedule is set, days on which anyone checked in count as session days and nobody is marked late.
- **Dashboard.** Attendance rate, late arrivals, average lateness and people at risk (attendance below 75%, or 3 or more absences in a row) for the last 7, 30 or 90 days or a custom range; a daily attendance-rate chart and an arrival-time chart, each with a table view; and a per-person summary, exportable as CSV.
- Attendance can be filtered by day. The attendance list shows each attendee's last name, first name, phone number, check-in time and status (on time, or late by how many minutes), followed by everyone absent that day.
- CSV exports include first name, last name, phone number, date, time, status and minutes late for the selected day. Values that a spreadsheet would treat as a formula are prefixed with an apostrophe.
- Known People can be searched by name or phone number. Each person has a page with their attendance rate, lateness and history for the last 90 days.
- Phone numbers come from the person's current profile, so editing a contact updates what is shown in attendance records and future exports.
- A person can be edited, or removed together with their attendance history.
- Registration requires explicit consent and a single face in view. The camera captures 3 to 5 face samples from slightly different angles, guided by prompts under the preview, and rejects samples that are too small, dark, bright or blurry. A face that is already registered cannot be registered again.
- Members **sign in to check in**. The **Mark attendance** page shows today's session and the coming week's, and opens the camera only during the organization's check-in window (also enforced on the server). A check-in only counts if the face matches the signed-in member's own registered face; another person's face never checks anyone in.
- The check-in camera confirms a check-in automatically once the member is recognized in 3 consecutive analyzed frames, then shows "Welcome, Elise M.! You are checked in at 08:15 AM." Faces that are only a near match are asked to hold still instead of being recorded.
- Before recording a check-in, the kiosk asks the recognized person to blink (and, in `challenge` mode, to turn their head to a randomly chosen side), so a printed photo or a still image on a phone cannot check in. Only one person is checked at a time. Failed attempts are recorded in the audit log.
- Registration records which version of the consent text the person agreed to and when. Known People shows the consent date and the number of stored face samples.
- The **Privacy** page shows the encryption, liveness and retention settings, and an audit log of logins, changes to people, exports, failed liveness checks and retention clean-ups.
- A unique database constraint prevents multiple attendance records for one person on one day.
- Forms are protected against cross-site request forgery. Sign-in is locked for 15 minutes after 5 failed attempts from the same address, or for the same email from any address. Signing in starts a new session id.

Face encodings are sensitive biometric data. Register people only with their informed consent, restrict access to the machine and database file, and remove a person's profile when they withdraw consent. Face encodings can be encrypted (see above); names, phone numbers and attendance are not, so still restrict access to the database file. This local app does not provide a multi-user camera service. Liveness checks stop photos and replayed videos, not every attack: a determined attacker with a realistic mask or a live video feed responding to the prompts could still pass, so keep the kiosk supervised where attendance matters.
