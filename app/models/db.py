"""The database connection and where the database file lives.

Other modules in app.models hold the SQL for each group of tables; nothing
outside app.models writes SQL.

Connections are short-lived on purpose. Each statement opens a SQLite
connection and closes it before returning, whether it succeeds or fails;
`transaction()` keeps one connection for the length of a `with` block, on
the thread that opened it, and always commits or rolls back and closes it.
Nothing is pooled or kept per thread, so a request that fails, a camera
thread that keeps running, or a transaction on another thread can never
leave a connection checked out. (The cs50 SQL wrapper used before kept one
connection per thread, relied on a Flask teardown it cannot register in
Flask 3, and shared its transaction flag between threads; see DESIGN.md.)
"""
import datetime
import os
import sqlite3
import threading
from contextlib import contextmanager

from app.security.face_encryption import ENCRYPTED_PREFIX, decode_face

# The project folder: the default home of attendance.db, as in earlier versions.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# How long a statement waits for another connection's write lock before failing.
BUSY_TIMEOUT_SECONDS = 10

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


def _adapt(value):
    """Store dates and times as text exactly as before (cs50 wrote them this way)."""
    if isinstance(value, datetime.datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, datetime.date):
        return value.strftime("%Y-%m-%d")
    if isinstance(value, datetime.time):
        return value.strftime("%H:%M:%S")
    return value


class Database:
    """SQLite access with the same execute() results the app relied on from cs50.SQL:

    - a query returning rows (SELECT) gives a list of dicts;
    - INSERT gives the new row's id, or None if no row was inserted;
    - UPDATE and DELETE give the number of rows changed;
    - a constraint violation raises ValueError, any other SQLite error RuntimeError.

    Parameters use "?" placeholders and are bound by SQLite, never pasted into the SQL.
    """

    def __init__(self, path, timeout=BUSY_TIMEOUT_SECONDS):
        self.path = path
        self.timeout = timeout
        self._local = threading.local()      # this thread's open transaction, if any
        self._count_lock = threading.Lock()
        self._open = 0                       # connections open right now, all threads

    @property
    def open_connections(self):
        with self._count_lock:
            return self._open

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
        except BaseException:
            conn.close()
            raise
        with self._count_lock:
            self._open += 1
        return conn

    def _close(self, conn):
        try:
            conn.close()
        finally:
            with self._count_lock:
                self._open -= 1

    def _transaction_connection(self):
        return getattr(self._local, "connection", None)

    @contextmanager
    def _connection(self):
        """This thread's transaction connection, or a new one closed when the block ends."""
        conn = self._transaction_connection()
        if conn is not None:
            yield conn
            return
        conn = self._connect()
        try:
            yield conn
        finally:
            self._close(conn)

    def execute(self, sql, *args):
        command = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else ""
        if command in {"BEGIN", "COMMIT", "ROLLBACK", "END", "SAVEPOINT", "RELEASE"}:
            raise RuntimeError("Use app.models.db.transaction() instead of running transaction statements.")
        params = [_adapt(value) for value in args]
        with self._connection() as conn:
            try:
                cursor = conn.execute(sql, params)
                if cursor.description is not None:
                    return [dict(row) for row in cursor.fetchall()]
                if command == "INSERT":
                    return cursor.lastrowid if cursor.rowcount == 1 else None
                if command in {"UPDATE", "DELETE", "REPLACE"}:
                    return cursor.rowcount
                return True
            except sqlite3.IntegrityError as error:
                raise ValueError(str(error)) from None
            except sqlite3.Error as error:
                raise RuntimeError(str(error)) from None

    @contextmanager
    def transaction(self):
        """All statements in the block on this thread commit together, or none do.

        BEGIN IMMEDIATE takes SQLite's write lock at the start, so two
        transactions queue up (up to the busy timeout) instead of failing
        half-way. A transaction inside another joins the outer one.
        """
        if self._transaction_connection() is not None:
            yield self
            return
        conn = self._connect()
        self._local.connection = conn
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as error:
                raise RuntimeError(str(error)) from None
            try:
                yield self
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            self._local.connection = None
            self._close(conn)


def get_db():
    """Return the shared Database, creating or upgrading the database file first."""
    global _db
    with _db_lock:
        if _db is None:
            from app.models.migrations import init_db  # migrations imports this module

            init_db()
            db = Database(database_path())
            check_face_encryption(db)
            from app.security.secrets_box import check as check_secrets  # imports nothing from models

            check_secrets(db)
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
    with get_db().transaction() as db:
        yield db
