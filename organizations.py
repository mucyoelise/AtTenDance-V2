"""Organizations: lookup and each organization's local time.

Every query for people, attendance or schedules is filtered by an
organization id. Callers take that id from the signed-in context (see
current_org_id in app.py), never from a URL, form field or request body.
"""
from datetime import datetime
from zoneinfo import ZoneInfo

from database import DEFAULT_ORG_ID, get_db, valid_timezone

__all__ = ["DEFAULT_ORG_ID", "get_org", "org_of_person", "org_timezone", "org_now", "org_today"]


def get_org(org_id):
    """The organization row as a dict, or None."""
    rows = get_db().execute("SELECT * FROM organizations WHERE id = ?", org_id)
    return rows[0] if rows else None


def org_of_person(person_id):
    """The organization a person belongs to, or None if they do not exist."""
    rows = get_db().execute("SELECT org_id FROM people WHERE id = ?", person_id)
    return rows[0]["org_id"] if rows else None


def org_timezone(org_id):
    """The organization's ZoneInfo; UTC if it is missing or has an unknown zone."""
    org = get_org(org_id)
    name = org["timezone"] if org else None
    return ZoneInfo(name if valid_timezone(name) else "UTC")


def org_now(org_id):
    """The current wall-clock time in the organization's zone, without tzinfo.

    Dates and times are stored as local ISO strings (YYYY-MM-DD, HH:MM:SS),
    as before organizations existed.
    """
    return datetime.now(org_timezone(org_id)).replace(tzinfo=None)


def org_today(org_id):
    return org_now(org_id).date()
