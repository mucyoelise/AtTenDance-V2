"""Check-ins: one row per person per day, filed under the person's organization."""
from app.models.db import get_db


def time_on(person_id, day):
    """The stored HH:MM:SS check-in of a person on an ISO date, or None."""
    rows = get_db().execute("SELECT time FROM attendance WHERE person_id = ? AND date = ?", person_id, day)
    return rows[0]["time"] if rows else None


def org_time_on(org_id, person_id, day):
    rows = get_db().execute("SELECT time FROM attendance WHERE org_id = ? AND person_id = ? AND date = ?",
                            org_id, person_id, day)
    return rows[0]["time"] if rows else None


def insert_once(org_id, person_id, day, time):
    """Record a check-in unless one exists; UNIQUE(person_id, date) keeps concurrent kiosks idempotent."""
    get_db().execute("INSERT OR IGNORE INTO attendance (org_id, person_id, date, time) VALUES (?, ?, ?, ?)",
                     org_id, person_id, day, time)


def between(org_id, start, end):
    return get_db().execute("SELECT person_id, date, time FROM attendance WHERE org_id = ? AND date BETWEEN ? AND ?",
                            org_id, start, end)


def for_person_since(org_id, person_id, start):
    return get_db().execute("SELECT date, time FROM attendance WHERE org_id = ? AND person_id = ? AND date >= ?",
                            org_id, person_id, start)


def days_since(org_id, start):
    return [row["date"] for row in get_db().execute(
        "SELECT DISTINCT date FROM attendance WHERE org_id = ? AND date >= ?", org_id, start)]


def any_on(org_id, day):
    return bool(get_db().execute("SELECT 1 FROM attendance WHERE org_id = ? AND date = ? LIMIT 1", org_id, day))


def roster(org_id, day):
    """Every person of the organization with their check-in time on day (None if absent)."""
    return get_db().execute(
        "SELECT people.id, first_name, last_name, contact, created_at, attendance.time FROM people "
        "LEFT JOIN attendance ON attendance.person_id = people.id AND attendance.date = ? "
        "WHERE people.org_id = ? "
        "ORDER BY attendance.time IS NULL, attendance.time, last_name, first_name", day, org_id)


def delete_before(cutoff):
    """Delete check-ins dated before cutoff in every organization. Returns the count."""
    return get_db().execute("DELETE FROM attendance WHERE date < ?", cutoff)
