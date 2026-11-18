"""Small helpers shared by the routes: dates, session tokens, CSV and template filters."""
import csv
import io
import secrets
from datetime import date, datetime

from flask import Response, flash, g, session


def valid_date(value):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def session_token(key):
    """A random token stored in the session under key, created on first use."""
    token = session.get(key)
    if not token:
        token = secrets.token_urlsafe(24)
        session[key] = token
    return token


def notify(message, category="info"):
    """Show a message on the next page: flashed for signed-in users; for visitors,
    on the page being rendered now, so a visitor never gets a server-side session."""
    if "user_id" in session:
        flash(message, category)
    else:
        g.setdefault("page_messages", []).append((category, message))


def page_messages():
    """Messages for visitors set by notify() during this request."""
    return g.get("page_messages", [])


def csv_cell(value):
    """Neutralize spreadsheet formulas in exported text (CSV injection)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def csv_response(header, rows, filename):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(header)
    for row in rows:
        writer.writerow([csv_cell(value) for value in row])
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


# ---------------------------------------------------------------- template filters

def clock_time(value):
    """Show a stored HH:MM:SS time as e.g. 04:13 PM."""
    try:
        return datetime.strptime(value, "%H:%M:%S").strftime("%I:%M %p")
    except (TypeError, ValueError):
        return value


STATUS_LABELS = {"on_time": "On time", "late": "Late", "present": "Present", "absent": "Absent",
                 "pending": "Not yet", "at_risk": "At risk", "ok": "On track"}


def status_label(status, minutes_late=0):
    if status == "late" and minutes_late:
        return f"Late by {minutes_late} min"
    return STATUS_LABELS.get(status, status)


def percent(value):
    return "—" if value is None else f"{value * 100:.0f}%"


TEMPLATE_FILTERS = {"clock_time": clock_time, "status_label": status_label, "percent": percent}
