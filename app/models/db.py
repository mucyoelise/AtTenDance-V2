"""The database connection and where the database file lives.

Other modules in app.models hold the SQL for each group of tables; nothing
outside app.models writes SQL.
"""
import os
import threading
from contextlib import contextmanager

from app.security.face_encryption import ENCRYPTED_PREFIX, decode_face

# The project folder: the default home of attendance.db, as in earlier versions.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_db = None
_db_lock = threading.Lock()


def data_dir():
    """Where runtime data lives: DATA_DIR if set (e.g. a Docker volume), else the project folder."""
    return os.environ.get("DATA_DIR") or BASE_DIR


def database_path():
    return os.environ.get("ATTENDANCE_DB") or os.path.join(data_dir(), "attendance.db")


# Every V1-era record belongs to this organization after the v5 upgrade, and a
# new database starts with it, so the app keeps working as one organization.
DEFAULT_ORG_ID = 1
DEFAULT_ORG_NAME = "Default organization"
DEFAULT_ORG_SLUG = "default"


def get_db():
    """Return the shared CS50 SQL handle, creating or upgrading the database first."""
    global _db
    with _db_lock:
        if _db is None:
            from cs50 import SQL

            from app.models.migrations import init_db  # migrations imports this module

            init_db()
            db = SQL(f"sqlite:///{database_path()}")
            check_face_encryption(db)
            _db = db
        return _db


def check_face_encryption(db):
    """Fail loudly at startup rather than silently recognizing nobody."""
    rows = db.execute("SELECT encoding FROM face_encodings WHERE substr(encoding, 1, ?) = ? LIMIT 1",
                      len(ENCRYPTED_PREFIX), ENCRYPTED_PREFIX)
    if rows:
        decode_face(rows[0]["encoding"])  # raises EncryptionKeyError with a clear message


@contextmanager
def transaction():
    """Run several statements as one unit: all are kept, or none if one fails."""
    db = get_db()
    db.execute("BEGIN")
    try:
        yield db
    except BaseException:
        db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")
