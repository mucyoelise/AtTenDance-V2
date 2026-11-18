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


def parse_weekly(form):
    """Rows of (weekday, "HH:MM", grace) from the schedule form, and error messages."""
    rows, errors = [], []
    for weekday, name in enumerate(analytics.WEEKDAYS):
        if form.get(f"day{weekday}") != "on":
            continue
        start = analytics.parse_time(form.get(f"start{weekday}"))
        grace = parse_grace(form.get(f"grace{weekday}"), analytics.DEFAULT_GRACE_MINUTES)
        if start is None:
            errors.append(f"Enter a start time for {name}.")
        elif grace is None:
            errors.append(f"Grace period for {name} must be 0 to {MAX_GRACE_MINUTES} minutes.")
        else:
            rows.append((weekday, start.strftime("%H:%M"), grace))
    return rows, errors


def save_weekly(org_id, rows):
    schedule_model.replace_weekly(org_id, rows)


def overview(org_id, today, days_back=90):
    """The weekly schedule by weekday, and exceptions from days_back ago on."""
    weekly = {row["weekday"]: row for row in schedule_model.weekly(org_id)}
    exceptions = schedule_model.exceptions(org_id, since=(today - timedelta(days=days_back)).isoformat())
    return weekly, exceptions


def save_exception(org_id, day, start, grace, note):
    schedule_model.save_exception(org_id, day.isoformat(), start.strftime("%H:%M") if start else None, grace, note)


def delete_exception(org_id, day):
    schedule_model.delete_exception(org_id, day.isoformat())
