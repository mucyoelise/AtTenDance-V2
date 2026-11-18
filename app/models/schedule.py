"""An organization's weekly schedule and its one-off exceptions."""
from app.models.db import get_db, transaction


def weekly(org_id):
    return get_db().execute("SELECT weekday, start_time, grace_minutes, opens_time, closes_time FROM schedule "
                            "WHERE org_id = ?", org_id)


_EXCEPTION_COLUMNS = "date, start_time, grace_minutes, note, opens_time, closes_time"


def exceptions(org_id, since=None):
    if since is None:
        return get_db().execute(f"SELECT {_EXCEPTION_COLUMNS} FROM schedule_exceptions WHERE org_id = ?", org_id)
    return get_db().execute(f"SELECT {_EXCEPTION_COLUMNS} FROM schedule_exceptions "
                            "WHERE org_id = ? AND date >= ? ORDER BY date", org_id, since)


def replace_weekly(org_id, rows):
    """Replace the weekly schedule with rows of (weekday, start "HH:MM", grace minutes,
    opens "HH:MM" or None, deadline "HH:MM" or None)."""
    with transaction() as db:
        db.execute("DELETE FROM schedule WHERE org_id = ?", org_id)
        for weekday, start, grace, opens, closes in rows:
            db.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes, opens_time, closes_time) "
                       "VALUES (?, ?, ?, ?, ?, ?)", org_id, weekday, start, grace, opens, closes)


def save_exception(org_id, day, start_time, grace_minutes, note, opens_time=None, closes_time=None):
    get_db().execute("INSERT OR REPLACE INTO schedule_exceptions "
                     "(org_id, date, start_time, grace_minutes, note, opens_time, closes_time) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)", org_id, day, start_time, grace_minutes, note, opens_time, closes_time)


def delete_exception(org_id, day):
    get_db().execute("DELETE FROM schedule_exceptions WHERE org_id = ? AND date = ?", org_id, day)
