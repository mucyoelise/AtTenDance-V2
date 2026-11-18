"""Organizations: lookup and each organization's local time.

Every query for people, attendance or schedules is filtered by an
organization id. Callers take that id from the signed-in context (see
app.security.auth.current_org_id), never from a URL, form field or request body.
"""
from datetime import datetime
from zoneinfo import ZoneInfo

from app.models import organizations as org_model
from app.models import people as people_model
from app.models.db import DEFAULT_ORG_ID
from app.timezones import valid_timezone

__all__ = ["DEFAULT_ORG_ID", "get_org", "org_of_person", "org_timezone", "org_now", "org_today",
           "set_timezone"]


def get_org(org_id):
    """The organization row as a dict, or None."""
    return org_model.get(org_id)


def get_org_by_slug(slug):
    return org_model.get_by_slug(slug)


def org_of_person(person_id):
    """The organization a person belongs to, or None if they do not exist."""
    return people_model.org_of(person_id)


def organizations_overview():
    """Every organization with its numbers of admins, members and people (platform owner's view)."""
    return org_model.with_counts()


def set_timezone(org_id, zone):
    """Change an organization's time zone. Returns the previous one."""
    if not valid_timezone(zone):
        raise ValueError(f"{zone!r} is not a known time zone. Use an IANA name such as Africa/Kigali.")
    previous = org_model.get(org_id)["timezone"]
    org_model.set_timezone(org_id, zone)
    return previous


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
