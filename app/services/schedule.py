"""Checking and saving an organization's weekly schedule and exceptions."""
from datetime import timedelta

from app.models import schedule as schedule_model
from app.services import analytics

MAX_GRACE_MINUTES = 240


def parse_grace(value, default=None):
    """Minutes from a form field; default if empty; None if not 0-240."""
    if value in (None, ""):
        return default
    try:
        minutes = int(value)
    except ValueError:
        return None
    return minutes if 0 <= minutes <= MAX_GRACE_MINUTES else None


def window_error(label, start, opens_text, closes_text):
    """Check an optional check-in window around start. Returns (opens, closes, error).

    Empty fields mean no limit. Otherwise opens <= start < closes.
    """
    opens = analytics.parse_time(opens_text) if opens_text else None
    closes = analytics.parse_time(closes_text) if closes_text else None
    if opens_text and opens is None:
        return None, None, f"Enter a valid time when check-in opens for {label}."
    if closes_text and closes is None:
        return None, None, f"Enter a valid check-in deadline for {label}."
    if opens and opens > start:
        return None, None, f"Check-in for {label} must open at or before the start time."
    if closes and closes <= start:
        return None, None, f"The check-in deadline for {label} must be after the start time."
    return opens, closes, None


def _hhmm(value):
    return value.strftime("%H:%M") if value else None


def parse_weekly(form):
    """Rows of (weekday, start, grace, opens, deadline) from the schedule form, and error messages."""
    rows, errors = [], []
    for weekday, name in enumerate(analytics.WEEKDAYS):
        if form.get(f"day{weekday}") != "on":
            continue
        start = analytics.parse_time(form.get(f"start{weekday}"))
        grace = parse_grace(form.get(f"grace{weekday}"), analytics.DEFAULT_GRACE_MINUTES)
        if start is None:
            errors.append(f"Enter a start time for {name}.")
            continue
        if grace is None:
            errors.append(f"Grace period for {name} must be 0 to {MAX_GRACE_MINUTES} minutes.")
            continue
        opens, closes, error = window_error(name, start, form.get(f"opens{weekday}", "").strip(),
                                            form.get(f"closes{weekday}", "").strip())
        if error:
            errors.append(error)
            continue
        rows.append((weekday, _hhmm(start), grace, _hhmm(opens), _hhmm(closes)))
    return rows, errors


def save_weekly(org_id, rows):
    schedule_model.replace_weekly(org_id, rows)


def overview(org_id, today, days_back=90):
    """The weekly schedule by weekday, and exceptions from days_back ago on."""
    weekly = {row["weekday"]: row for row in schedule_model.weekly(org_id)}
    exceptions = schedule_model.exceptions(org_id, since=(today - timedelta(days=days_back)).isoformat())
    return weekly, exceptions


def save_exception(org_id, day, start, grace, note, opens=None, closes=None):
    schedule_model.save_exception(org_id, day.isoformat(), _hhmm(start), grace, note, _hhmm(opens), _hhmm(closes))


def delete_exception(org_id, day):
    schedule_model.delete_exception(org_id, day.isoformat())
