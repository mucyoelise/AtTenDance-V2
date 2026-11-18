"""An organization's weekly schedule and its one-off exceptions."""
from app.models.db import get_db, transaction


def weekly(org_id):
    return get_db().execute("SELECT weekday, start_time, grace_minutes FROM schedule WHERE org_id = ?", org_id)


def exceptions(org_id, since=None):
    if since is None:
        return get_db().execute("SELECT date, start_time, grace_minutes, note FROM schedule_exceptions "
                                "WHERE org_id = ?", org_id)
    return get_db().execute("SELECT date, start_time, grace_minutes, note FROM schedule_exceptions "
                            "WHERE org_id = ? AND date >= ? ORDER BY date", org_id, since)


def replace_weekly(org_id, rows):
    """Replace the weekly schedule with rows of (weekday, "HH:MM", grace minutes)."""
    with transaction() as db:
        db.execute("DELETE FROM schedule WHERE org_id = ?", org_id)
        for weekday, start, grace in rows:
            db.execute("INSERT INTO schedule (org_id, weekday, start_time, grace_minutes) VALUES (?, ?, ?, ?)",
                       org_id, weekday, start, grace)


def save_exception(org_id, day, start_time, grace_minutes, note):
    get_db().execute("INSERT OR REPLACE INTO schedule_exceptions (org_id, date, start_time, grace_minutes, note) "
                     "VALUES (?, ?, ?, ?, ?)", org_id, day, start_time, grace_minutes, note)


def delete_exception(org_id, day):
    get_db().execute("DELETE FROM schedule_exceptions WHERE org_id = ? AND date = ?", org_id, day)
