import os
import sqlite3
from datetime import date, timedelta

import numpy as np
import pytest
from cryptography.fernet import Fernet

from app.models import audit as audit_model
from app.services import privacy
from app.models import db as db_module
from app.models import migrations
from app.security import face_encryption
from app.security import throttle
from app.services import attendance as attendance_service
from app.services import people as people_service
from conftest import flask_app
import app as app_package
from conftest import PASSWORD, add_person, csrf_from, default_gallery, fake_encoding


@pytest.fixture
def key(monkeypatch):
    value = Fernet.generate_key().decode()
    monkeypatch.setenv("FACE_ENCRYPTION_KEY", value)
    return value


def actions(db):
    return [r["action"] for r in db.execute("SELECT action FROM audit_log ORDER BY id")]


# ---------------------------------------------------------------- encryption

def test_encrypted_round_trip(key):
    enc = fake_encoding(1)
    blob = face_encryption.encode_face(enc)
    assert face_encryption.is_encrypted(blob) and enc.tobytes() not in blob
    np.testing.assert_array_equal(face_encryption.decode_face(blob), enc)
    assert not face_encryption.is_encrypted(face_encryption.encode_face(enc, encrypt=False))


def test_plain_encodings_still_readable_with_a_key(key):
    enc = fake_encoding(2)
    np.testing.assert_array_equal(face_encryption.decode_face(enc.tobytes()), enc)


def test_missing_or_wrong_key_is_reported(key, monkeypatch):
    blob = face_encryption.encode_face(fake_encoding(3))
    monkeypatch.delenv("FACE_ENCRYPTION_KEY")
    with pytest.raises(face_encryption.EncryptionKeyError, match="not set"):
        face_encryption.decode_face(blob)
    monkeypatch.setenv("FACE_ENCRYPTION_KEY", Fernet.generate_key().decode())
    with pytest.raises(face_encryption.EncryptionKeyError, match="cannot be decrypted"):
        face_encryption.decode_face(blob)
    monkeypatch.setenv("FACE_ENCRYPTION_KEY", "not-a-key")
    with pytest.raises(face_encryption.EncryptionKeyError, match="not a valid key"):
        face_encryption.encode_face(fake_encoding(3))


def test_startup_refuses_encrypted_data_without_key(key, monkeypatch):
    add_person(db_module.get_db(), "A", "B", None, fake_encoding(4))  # encrypted, key set
    monkeypatch.delenv("FACE_ENCRYPTION_KEY")
    monkeypatch.setattr(db_module, "_db", None)
    with pytest.raises(face_encryption.EncryptionKeyError):
        db_module.get_db()


def test_faces_cli_encrypts_and_decrypts(db, monkeypatch):
    enc = fake_encoding(5)
    add_person(db, "A", "B", None, enc)
    runner = flask_app.test_cli_runner()
    assert "Set FACE_ENCRYPTION_KEY first" in runner.invoke(args=["faces", "encrypt"]).output

    key = runner.invoke(args=["faces", "generate-key"]).output.strip()
    monkeypatch.setenv("FACE_ENCRYPTION_KEY", key)
    assert "Encrypted 1 face" in runner.invoke(args=["faces", "encrypt"]).output
    blob = db.execute("SELECT encoding FROM face_encodings")[0]["encoding"]
    assert face_encryption.is_encrypted(blob)
    assert "1 of 1 face encodings are encrypted" in runner.invoke(args=["faces", "status"]).output
    assert default_gallery().match(enc).status == "known"

    assert "Decrypted 1 face" in runner.invoke(args=["faces", "decrypt"]).output
    assert db.execute("SELECT encoding FROM face_encodings")[0]["encoding"] == enc.tobytes()
    assert actions(db)[-2:] == ["faces_encrypted", "faces_decrypted"]


# ---------------------------------------------------------------- consent and audit

def test_registration_records_consent_and_audit(admin, db):
    admin.get("/register")
    with admin.session_transaction() as sess:
        enrollment = people_service.enrollments.get(sess["enroll_token"])
    base = fake_encoding(6)
    for i in range(3):
        enrollment.offer(1, encoding=base + np.eye(128)[i] * 0.1, now=i)
    html = admin.get("/register").get_data(as_text=True)
    assert privacy.CONSENT_TEXT in html and privacy.CONSENT_VERSION in html
    for i in range(3):
        enrollment.offer(1, encoding=base + np.eye(128)[i] * 0.1, now=i)

    response = admin.post("/register", data={
        "f_name": "Elise", "l_name": "Mucyo", "contact": "0781234567", "consent": "yes",
        "consent_version": privacy.CONSENT_VERSION, "csrf_token": csrf_from(admin, "/known")})
    assert response.status_code == 302
    consent = db.execute("SELECT * FROM consents")[0]
    assert consent["version"] == privacy.CONSENT_VERSION
    assert consent["text_sha256"] == privacy.consent_sha256()
    entry = privacy.audit_entries(1, "person_registered")[0]
    assert entry["details"]["name"] == "Elise M." and entry["details"]["samples"] == 3
    assert "Elise M." in str(entry) and "0781234567" not in str(entry), "audit keeps minimal personal data"
    assert consent["given_at"][:10] in admin.get("/known").get_data(as_text=True)


def test_outdated_consent_version_is_rejected(admin):
    admin.get("/register")
    response = admin.post("/register", data={
        "f_name": "A", "l_name": "B", "contact": "1", "consent": "yes",
        "consent_version": "1999-01-01", "csrf_token": csrf_from(admin, "/known")})
    assert "Consent is required" in response.get_data(as_text=True)


def test_admin_actions_are_audited(client, db):
    client.post("/login", data={"password": "nope", "csrf_token": csrf_from(client)})
    client.post("/login", data={"password": PASSWORD, "csrf_token": csrf_from(client)})
    pid = add_person(db, "Ana", "Uwase", "1", fake_encoding(7))
    token = csrf_from(client, f"/person/{pid}/edit")
    client.post(f"/person/{pid}/edit", data={"first_name": "Ana", "last_name": "Uwase", "contact": "2", "csrf_token": token})
    client.get("/attendance.csv?date=2026-11-18")
    client.post("/remove", data={"person_id": pid, "csrf_token": csrf_from(client, "/remove")})
    client.post("/logout", data={"csrf_token": csrf_from(client, "/admin")})

    assert actions(db) == ["login_failed", "login", "person_updated", "attendance_exported", "person_removed", "logout"]
    updated = privacy.audit_entries(1, "person_updated")[0]
    assert updated["details"] == {"fields": ["contact"]} and updated["ip"] == "127.0.0.1"
    assert privacy.audit_entries(1, "person_removed")[0]["details"] == {"name": "Ana U."}
    assert privacy.platform_audit_entries("login_failed")[0]["actor"] == "public"


def test_lockout_is_audited_once(client, db):
    for _ in range(throttle.LOGIN_MAX_FAILURES + 2):
        client.post("/login", data={"password": "nope", "csrf_token": csrf_from(client)})
    assert actions(db).count("login_locked") == 1
    assert actions(db).count("login_failed") == throttle.LOGIN_MAX_FAILURES


def test_failed_liveness_is_audited(db):
    pid = add_person(db, "A", "B", None)
    attendance_service.liveness_failed(pid)
    entry = privacy.audit_entries(1, "liveness_failed")[0]
    assert entry["person_id"] == pid and entry["actor"] == "kiosk"
    attendance_service.liveness_failed(424242)  # no such person: platform-wide
    assert privacy.platform_audit_entries("liveness_failed")[0]["person_id"] == 424242


def test_privacy_page(admin, db, key):
    add_person(db, "A", "B", None, fake_encoding(8))
    db.execute("INSERT INTO people (org_id, first_name, last_name) VALUES (1, 'No', 'Consent')")
    html = admin.get("/privacy").get_data(as_text=True)
    assert "1 of 1 encodings encrypted" in html
    assert "2 <span" in html and "registered before consent was recorded" in html
    assert "Blink" in html and "Forever" in html and "365 days" in html
    assert "Signed in" in html
    filtered = admin.get("/privacy?action=logout").get_data(as_text=True)
    assert "Signed in" not in filtered.split("Audit log", 1)[1].split("</select>", 1)[1]


def test_privacy_page_requires_admin(client):
    assert client.get("/privacy").status_code == 302


def test_audit_failure_never_breaks_the_request(monkeypatch, db):
    def broken():
        raise RuntimeError("database is locked")

    monkeypatch.setattr(audit_model, "get_db", broken)
    privacy.audit("login", "admin")  # logs, does not raise


# ---------------------------------------------------------------- retention

def test_retention_settings(monkeypatch):
    monkeypatch.delenv("ATTENDANCE_RETENTION_DAYS", raising=False)
    monkeypatch.delenv("AUDIT_RETENTION_DAYS", raising=False)
    assert privacy.retention_policy() == {"attendance": None, "audit": 365}
    monkeypatch.setenv("ATTENDANCE_RETENTION_DAYS", "90")
    monkeypatch.setenv("AUDIT_RETENTION_DAYS", "never")
    assert privacy.retention_policy() == {"attendance": 90, "audit": None}
    for bad in ("-3", "soon"):
        monkeypatch.setenv("ATTENDANCE_RETENTION_DAYS", bad)
        with pytest.raises(RuntimeError):
            privacy.retention_policy()


def test_purge_expired(db, monkeypatch):
    monkeypatch.setenv("ATTENDANCE_RETENTION_DAYS", "30")
    monkeypatch.setenv("AUDIT_RETENTION_DAYS", "10")
    pid = add_person(db, "A", "B", None, fake_encoding(9))
    today = date(2026, 11, 18)
    for days_ago in (31, 30, 1):
        db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, ?, ?, '08:00:00')",
                   pid, (today - timedelta(days=days_ago)).isoformat())
    db.execute("INSERT INTO audit_log (at, actor, action) VALUES ('2026-11-01T09:00:00', 'admin', 'login')")
    db.execute("INSERT INTO audit_log (at, actor, action) VALUES ('2026-11-17T09:00:00', 'admin', 'login')")

    assert privacy.purge_expired(today) == {"attendance": 1, "audit": 1}
    assert [r["date"] for r in db.execute("SELECT date FROM attendance ORDER BY date")] == ["2026-10-19", "2026-11-17"]
    purge = privacy.platform_audit_entries("retention_purge")[0]
    assert purge["details"]["attendance_deleted"] == 1
    assert privacy.purge_expired(today) == {"attendance": 0, "audit": 0}
    assert len(privacy.platform_audit_entries("retention_purge")) == 1, "nothing deleted, nothing logged"


def test_default_policy_keeps_attendance(db, monkeypatch):
    monkeypatch.delenv("ATTENDANCE_RETENTION_DAYS", raising=False)
    pid = add_person(db, "A", "B", None, fake_encoding(10))
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, ?, '2001-01-01', '08:00:00')", pid)
    privacy.purge_expired(date(2026, 11, 18))
    assert len(db.execute("SELECT id FROM attendance")) == 1


def test_purge_cli(db):
    output = flask_app.test_cli_runner().invoke(args=["purge-expired"]).output
    assert "Deleted 0 attendance and 0 audit records" in output


def test_purge_runs_once_a_day_on_requests(client, monkeypatch):
    calls = []
    monkeypatch.setattr(app_package, "_last_purge", None)
    monkeypatch.setattr(privacy, "purge_expired", lambda today=None: calls.append(today) or {})
    client.get("/")
    client.get("/")
    assert len(calls) == 1


# ---------------------------------------------------------------- migration

def test_v2_database_gains_privacy_tables(tmp_path):
    path = str(tmp_path / "v2.db")
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE people (id INTEGER PRIMARY KEY, first_name TEXT NOT NULL, last_name TEXT NOT NULL, contact TEXT);
        CREATE TABLE face_encodings (id INTEGER PRIMARY KEY, person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
            encoding BLOB NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE attendance (id INTEGER PRIMARY KEY AUTOINCREMENT, person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
            date TEXT NOT NULL, time TEXT NOT NULL, UNIQUE (person_id, date));
        INSERT INTO people VALUES (1, 'A', 'B', NULL);
        PRAGMA user_version = 2;
    """)
    conn.close()
    assert migrations.init_db(path)
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == migrations.SCHEMA_VERSION
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"consents", "audit_log"} <= tables
    assert conn.execute("SELECT COUNT(*) FROM people").fetchone()[0] == 1
