"""Regression tests: database connections are always released.

The app used to run on the cs50 SQL wrapper, which kept one connection per
thread and shared its transaction flag between threads. Connections held by
request threads, camera threads and failed statements filled SQLAlchemy's
pool (5 + 10 overflow), and every later request waited 30 s and failed with
"QueuePool limit of size 5 overflow 10 reached" (HTTP 500 on the homepage).
"""
import datetime
import os
import subprocess
import sys
import threading
import time

import pytest

from app.models import db as db_module
from app.models.db import transaction
from app.recognition import kiosk as kiosk_mod
from app.recognition import pipeline as pipeline_mod
from app.services import attendance as attendance_service
from conftest import add_member_person, add_person, fake_encoding, flask_app, make_user, sign_in
from test_deployment import camera_token, post_frame


def open_now(db):
    return db.open_connections


def run_threads(target, count, *args):
    threads = [threading.Thread(target=target, args=args) for _ in range(count)]
    for t in threads:
        t.start()
    return threads


# ---------------------------------------------------------------- requests

def test_repeated_requests_release_every_connection(client, db):
    make_user("admin@example.org", role="admin")
    admin = flask_app.test_client()
    sign_in(admin, "admin@example.org")
    member = flask_app.test_client()
    add_member_person(member, db, "Ana", "Uwase", None, fake_encoding(1))
    pages = [(client, "/"), (client, "/login"), (client, "/healthz"), (member, "/attendance"),
             (member, "/attendance/status"), (member, "/account"), (admin, "/admin"), (admin, "/known"),
             (admin, "/dashboard"), (admin, "/privacy")]
    for _ in range(40):
        for who, path in pages:
            assert who.get(path).status_code == 200, path
            assert open_now(db) == 0, f"{path} left a connection open"


def test_camera_frames_that_record_check_ins_release_connections(client, db, monkeypatch):
    monkeypatch.setattr(attendance_service, "LIVENESS_CHALLENGES", None)
    add_member_person(client, db, "Ana", "Uwase", None, fake_encoding(1))
    monkeypatch.setattr(pipeline_mod, "detect_faces", lambda frame: (frame, [(20, 120, 120, 20)]))
    monkeypatch.setattr(pipeline_mod, "encode_faces", lambda rgb, locs, jitters=1: [fake_encoding(1)])
    token = camera_token(client)
    for _ in range(kiosk_mod.CONFIRM_FRAMES * 10):
        assert post_frame(client, token).status_code == 200
        assert open_now(db) == 0
    assert len(db.execute("SELECT id FROM attendance")) == 1


def test_a_failing_request_releases_its_connection(client, db, monkeypatch):
    def broken(org_id, query=""):
        db.execute("SELECT 1")
        raise RuntimeError("boom")

    make_user("admin@example.org", role="admin")
    sign_in(client, "admin@example.org")
    monkeypatch.setattr("app.services.people.search", broken)
    flask_app.config["PROPAGATE_EXCEPTIONS"] = False
    try:
        for _ in range(20):
            assert client.get("/known").status_code == 500
    finally:
        flask_app.config["PROPAGATE_EXCEPTIONS"] = None
    assert open_now(db) == 0
    assert client.get("/").status_code == 200


# ---------------------------------------------------------------- failed statements

def test_failed_statements_release_their_connection(db):
    pid = add_person(db, "A", "B", None)
    for _ in range(50):
        with pytest.raises(ValueError, match="UNIQUE"):
            db.execute("INSERT INTO organizations (id, name, slug, created_at) VALUES (1, 'x', 'dup', 'x')")
        with pytest.raises(ValueError, match="FOREIGN KEY"):
            db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (99, ?, 'd', 't')", pid)
        with pytest.raises(RuntimeError, match="no such table"):
            db.execute("SELECT * FROM no_such_table")
    assert open_now(db) == 0


def test_transaction_rolls_back_and_releases_after_an_exception(db):
    with pytest.raises(KeyError):
        with transaction():
            add_person(db, "Rolled", "Back", None)
            assert open_now(db) == 1
            raise KeyError("stop")
    assert open_now(db) == 0
    assert db.execute("SELECT id FROM people WHERE first_name = 'Rolled'") == []
    with transaction():
        add_person(db, "Kept", "Here", None)
    assert open_now(db) == 0 and len(db.execute("SELECT id FROM people WHERE first_name = 'Kept'")) == 1


def test_nested_transactions_join_the_outer_one(db):
    with pytest.raises(ValueError):
        with transaction():
            add_person(db, "Outer", "One", None)
            with transaction():
                add_person(db, "Inner", "One", None)
                assert open_now(db) == 1, "the inner block reuses the outer connection"
            raise ValueError("undo both")
    assert db.execute("SELECT id FROM people") == [] and open_now(db) == 0


def test_transaction_statements_cannot_be_run_directly(db):
    for statement in ("BEGIN", "COMMIT", "ROLLBACK", "  begin immediate"):
        with pytest.raises(RuntimeError, match="transaction"):
            db.execute(statement)
    assert open_now(db) == 0


# ---------------------------------------------------------------- threads

def test_other_threads_are_not_drawn_into_a_transaction(db):
    """The old wrapper's shared flag made other threads' statements skip their own
    commit and keep their connection while any transaction was open."""
    other_done = threading.Event()
    seen_by_other = []

    def other_thread():
        seen_by_other.append(len(db.execute("SELECT id FROM people")))  # reads are not blocked
        add_person(db, "Committed", "Elsewhere", None)                  # waits for the write lock
        other_done.set()

    with pytest.raises(RuntimeError):
        with transaction():
            add_person(db, "Rolled", "Back", None)
            other = run_threads(other_thread, 1)[0]
            time.sleep(0.3)
            assert seen_by_other == [0], "the other thread does not see uncommitted work"
            assert not other_done.is_set(), "its write waits for this transaction"
            assert open_now(db) == 2, "this transaction's connection and the waiting writer's"
            raise RuntimeError("roll back this thread's work only")
    other.join(timeout=20)
    assert other_done.is_set()
    names = [r["first_name"] for r in db.execute("SELECT first_name FROM people")]
    assert names == ["Committed"], "the other thread's write is its own, not part of the rolled-back transaction"
    assert open_now(db) == 0


def test_background_threads_during_a_transaction_never_exhaust_connections(db):
    """16+ camera or worker threads used to take every pooled connection and time out after 30 s."""
    results = []

    def camera_thread():
        results.append(db.execute("SELECT COUNT(*) AS n FROM people")[0]["n"])
        time.sleep(0.2)  # the thread stays alive, holding nothing

    start = time.monotonic()
    with transaction():
        threads = run_threads(camera_thread, 40)
        for t in threads:
            t.join(timeout=20)
    assert len(results) == 40 and time.monotonic() - start < 10
    assert open_now(db) == 0


def test_concurrent_transactions_queue_and_both_commit(db):
    errors = []

    def writer(name):
        try:
            with transaction():
                add_person(db, name, "Writer", None)
                time.sleep(0.2)
        except Exception as error:  # pragma: no cover - shown in the assertion
            errors.append(error)

    threads = [threading.Thread(target=writer, args=(f"W{i}",)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert errors == []
    assert sorted(r["first_name"] for r in db.execute("SELECT first_name FROM people")) == ["W0", "W1", "W2", "W3"]
    assert open_now(db) == 0


def test_homepage_answers_while_another_thread_holds_a_transaction(client, db):
    member = flask_app.test_client()
    add_member_person(member, db, "Ana", "Uwase", None, fake_encoding(1))
    holding = threading.Event()
    release = threading.Event()

    def long_transaction():
        with transaction():
            add_person(db, "Slow", "Writer", None)
            holding.set()
            release.wait(10)

    worker = run_threads(long_transaction, 1)[0]
    assert holding.wait(10)
    started = time.monotonic()
    for _ in range(30):
        assert client.get("/").status_code == 200
        assert member.get("/attendance/status").status_code == 200
    assert time.monotonic() - started < 10, "reads are not blocked by another thread's transaction"
    release.set()
    worker.join(timeout=20)
    assert open_now(db) == 0


# ---------------------------------------------------------------- behaviour kept from cs50.SQL

def test_execute_results_match_what_the_app_relies_on(db):
    org = db.execute("INSERT INTO organizations (name, slug, created_at) VALUES (?, ?, ?)",
                     "X", "x", datetime.datetime(2026, 11, 18, 8, 30))
    assert isinstance(org, int)
    row = db.execute("SELECT name, created_at FROM organizations WHERE id = ?", org)
    assert row == [{"name": "X", "created_at": "2026-11-18 08:30:00"}], "datetimes stored as before"
    assert db.execute("INSERT OR IGNORE INTO organizations (id, name, slug, created_at) VALUES (?, 'Y', 'y', 'z')",
                      org) is None, "an ignored insert returns None"
    assert db.execute("UPDATE organizations SET name = 'Z' WHERE id = ?", org) == 1
    assert db.execute("DELETE FROM organizations WHERE id = ?", 99999) == 0
    pid = add_person(db, "Date", "Person", None)
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, ?, ?, ?)",
               pid, datetime.date(2026, 11, 18), datetime.time(8, 5))
    assert db.execute("SELECT date, time FROM attendance") == [{"date": "2026-11-18", "time": "08:05:00"}]
    assert db.execute("SELECT ? AS blob", b"\x00\x01") == [{"blob": b"\x00\x01"}]


def test_parameters_are_bound_not_pasted(db):
    tricky = "x'); DROP TABLE people; --"
    pid = add_person(db, tricky, "Quote", None)
    assert db.execute("SELECT first_name FROM people WHERE id = ?", pid) == [{"first_name": tricky}]


def test_foreign_keys_are_enforced_on_every_connection(db):
    for _ in range(3):
        with pytest.raises(ValueError, match="FOREIGN KEY"):
            db.execute("INSERT INTO face_encodings (person_id, encoding, created_at) VALUES (424242, x'00', 'x')")


def test_the_app_no_longer_loads_cs50_or_sqlalchemy(tmp_path):
    code = ("import sys, app; app.create_app(); "
            "from app.models.db import get_db; get_db().execute('SELECT 1'); "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in {'cs50', 'sqlalchemy'}))")
    env = {**os.environ, "ATTENDANCE_DB": str(tmp_path / "a.db"), "DATA_DIR": str(tmp_path)}
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), check=True)
    assert out.stdout.strip().splitlines()[-1] == "[]"
    assert db_module.Database.__module__ == "app.models.db"
