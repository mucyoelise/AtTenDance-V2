import os
import pickle
import sqlite3

import numpy as np
import pytest

from app.models import migrations
from app.security import face_encryption
from conftest import add_person, fake_encoding

LEGACY_SCHEMA = """
CREATE TABLE 'people' (
 'id' INTEGER NOT NULL, 'first_name' TEXT NOT NULL, 'last_name' TEXT NOT NULL,
 'contact' NUMERIC, 'face_id' BLOB NOT NULL, PRIMARY KEY(id));
CREATE TABLE 'attendance' (
 'id' INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, 'person_id' INTEGER NOT NULL,
 'date' DATETIME NOT NULL, 'time' DATETIME NOT NULL,
 FOREIGN KEY (person_id) REFERENCES people(id));
"""


def make_legacy_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_SCHEMA)
    enc = fake_encoding(1)
    conn.execute("INSERT INTO people VALUES (1, 'Elise', 'Mucyo', '0781234567', ?)", (pickle.dumps([enc]),))
    conn.execute("INSERT INTO people VALUES (2, 'Ana', 'Uwase', NULL, ?)", (pickle.dumps([fake_encoding(2)]),))
    conn.executemany(
        "INSERT INTO attendance (person_id, date, time) VALUES (?, ?, ?)",
        [(1, "2021-12-07", "04:13 PM"), (1, "2021-12-07", "08:32 PM"),  # duplicate day
         (2, "2021-12-07", "09:05 AM"), (1, "2021-12-08", "12:30 PM"),
         (99, "2021-12-08", "10:00 AM")],  # orphan row
    )
    conn.commit()
    conn.close()
    return enc


def test_fresh_database_is_created(tmp_path):
    path = tmp_path / "new.db"
    assert migrations.init_db(str(path)) is None
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == migrations.SCHEMA_VERSION
    columns = {row[1]: row[2] for row in conn.execute("PRAGMA table_info(people)")}
    assert columns["contact"] == "TEXT"
    assert "face_encoding" not in columns
    assert {row[1] for row in conn.execute("PRAGMA table_info(face_encodings)")} >= {"person_id", "encoding"}


def test_init_is_idempotent(tmp_path):
    path = str(tmp_path / "new.db")
    migrations.init_db(path)
    assert migrations.init_db(path) is None


def test_legacy_database_is_migrated_with_backup(tmp_path):
    path = str(tmp_path / "legacy.db")
    original = make_legacy_db(path)

    backup = migrations.init_db(path)

    assert backup and os.path.exists(backup)
    assert "face_id" in {r[1] for r in sqlite3.connect(backup).execute("PRAGMA table_info(people)")}

    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == migrations.SCHEMA_VERSION
    contact = conn.execute("SELECT contact FROM people WHERE id = 1").fetchone()[0]
    blob = conn.execute("SELECT encoding FROM face_encodings WHERE person_id = 1").fetchone()[0]
    # The legacy NUMERIC column had already dropped the zero; the migration keeps
    # what is left as text so it can be corrected by editing the person.
    assert contact == "781234567"
    np.testing.assert_array_equal(face_encryption.decode_face(blob), original)
    assert conn.execute("SELECT contact FROM people WHERE id = 2").fetchone()[0] is None

    rows = conn.execute("SELECT person_id, date, time FROM attendance ORDER BY date, time").fetchall()
    assert rows == [
        (2, "2021-12-07", "09:05:00"),
        (1, "2021-12-07", "16:13:00"),  # earliest duplicate kept
        (1, "2021-12-08", "12:30:00"),
    ]
    assert {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")} >= {"people", "attendance"}
    assert not {"legacy_people", "legacy_attendance"} & {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}


def test_integer_contacts_become_text(tmp_path):
    path = str(tmp_path / "legacy.db")
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_SCHEMA)
    conn.execute("INSERT INTO people VALUES (1, 'A', 'B', 781541060, ?)", (pickle.dumps([fake_encoding(3)]),))
    conn.commit()
    conn.close()
    migrations.init_db(path)
    value = sqlite3.connect(path).execute("SELECT contact, typeof(contact) FROM people").fetchone()
    assert value == ("781541060", "text")


def test_failed_migration_leaves_database_untouched(tmp_path):
    path = str(tmp_path / "legacy.db")
    make_legacy_db(path)
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO attendance (person_id, date, time) VALUES (2, '2021-12-09', 'not a time')")
    conn.commit()
    conn.close()

    with pytest.raises(ValueError):
        migrations.init_db(path)

    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert "face_id" in {r[1] for r in conn.execute("PRAGMA table_info(people)")}


def test_legacy_pickle_cannot_run_code():
    class Exploit:
        def __reduce__(self):
            return (os.system, ("echo pwned",))

    with pytest.raises(pickle.UnpicklingError):
        migrations.decode_legacy_face(pickle.dumps([Exploit()]))


def test_encoding_round_trip_and_validation():
    enc = fake_encoding(4)
    blob = face_encryption.encode_face(enc)
    assert len(blob) == 1024
    np.testing.assert_array_equal(face_encryption.decode_face(blob), enc)
    with pytest.raises(ValueError):
        face_encryption.decode_face(b"short")
    with pytest.raises(ValueError):
        face_encryption.encode_face([0.0] * 5)


def test_deleting_person_cascades(db):
    pid = add_person(db, "A", "B", None, fake_encoding(5), fake_encoding(6))
    db.execute("INSERT INTO attendance (org_id, person_id, date, time) VALUES (1, ?, '2026-01-01', '08:00:00')", pid)
    db.execute("DELETE FROM people WHERE id = ?", pid)
    assert db.execute("SELECT COUNT(*) AS n FROM attendance")[0]["n"] == 0
    assert db.execute("SELECT COUNT(*) AS n FROM face_encodings")[0]["n"] == 0


V1_DB = migrations._V1_SCHEMA


def test_v1_database_moves_encodings_to_their_own_table(tmp_path):
    path = str(tmp_path / "v1.db")
    conn = sqlite3.connect(path)
    conn.executescript(V1_DB)
    enc = fake_encoding(9)
    conn.execute("INSERT INTO people VALUES (7, 'Elise', 'Mucyo', '0781234567', ?)", (face_encryption.encode_face(enc),))
    conn.execute("INSERT INTO attendance (person_id, date, time) VALUES (7, '2026-11-17', '08:01:00')")
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    backup = migrations.init_db(path)

    assert backup and os.path.exists(backup)
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == migrations.SCHEMA_VERSION
    assert "face_encoding" not in {r[1] for r in conn.execute("PRAGMA table_info(people)")}
    rows = conn.execute("SELECT person_id, encoding FROM face_encodings").fetchall()
    assert len(rows) == 1 and rows[0][0] == 7
    np.testing.assert_array_equal(face_encryption.decode_face(rows[0][1]), enc)
    assert conn.execute("SELECT contact FROM people").fetchone()[0] == "0781234567"
    assert conn.execute("SELECT COUNT(*) FROM attendance").fetchone()[0] == 1
    conn.execute("PRAGMA foreign_keys = ON")
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.execute("DELETE FROM people WHERE id = 7")
    assert conn.execute("SELECT COUNT(*) FROM attendance").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM face_encodings").fetchone()[0] == 0
