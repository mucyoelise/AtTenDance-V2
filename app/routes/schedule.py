"""An organization's weekly schedule and its exceptions."""
from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.routes.helpers import valid_date
from app.security.auth import current_org_id, log_event, org_admin_required
from app.services import analytics
from app.services import schedule as schedule_service
from app.services.organizations import get_org, org_today

bp = Blueprint("schedule", __name__)


def describe(start, grace, opens, closes):
    """e.g. "08:00 +5 min, check-in 07:30-09:00" for the audit log."""
    window = f", check-in {opens or 'any time'}-{closes or 'end of day'}" if opens or closes else ""
    return f"{start} +{grace} min{window}"


@bp.route("/schedule", methods=["GET", "POST"])
@org_admin_required
def schedule():
    org_id = current_org_id()
    if request.method == "POST":
        rows, errors = schedule_service.parse_weekly(request.form)
        if errors:
            for error in errors:
                flash(error, "danger")
            return redirect(url_for("schedule.schedule"))
        schedule_service.save_weekly(org_id, rows)
        log_event("schedule_updated", days={analytics.WEEKDAYS[w]: describe(s, g, o, c) for w, s, g, o, c in rows})
        flash("Schedule saved.")
        return redirect(url_for("schedule.schedule"))
    today = org_today(org_id)
    weekly, exceptions = schedule_service.overview(org_id, today)
    return render_template("schedule.html", weekdays=analytics.WEEKDAYS, weekly=weekly, exceptions=exceptions,
                           default_grace=analytics.DEFAULT_GRACE_MINUTES, today=today.isoformat(),
                           timezone=get_org(org_id)["timezone"])


@bp.route("/schedule/exceptions", methods=["POST"])
@org_admin_required
def add_schedule_exception():
    day = valid_date(request.form.get("date"))
    kind = request.form.get("kind")
    note = request.form.get("note", "").strip()[:120] or None
    start = analytics.parse_time(request.form.get("start")) if kind == "session" else None
    grace = schedule_service.parse_grace(request.form.get("grace"))
    if not day:
        flash("Choose a date for the exception.", "danger")
    elif kind not in {"closed", "session"}:
        flash("Choose whether there is no session or a different start time.", "danger")
    elif kind == "session" and start is None:
        flash("Enter the start time for that day.", "danger")
    elif request.form.get("grace") and grace is None:
        flash(f"Grace period must be 0 to {schedule_service.MAX_GRACE_MINUTES} minutes.", "danger")
    else:
        opens = closes = None
        if kind == "session":
            opens, closes, error = schedule_service.window_error(
                day.isoformat(), start, request.form.get("opens", "").strip(), request.form.get("closes", "").strip())
            if error:
                flash(error, "danger")
                return redirect(url_for("schedule.schedule"))
        schedule_service.save_exception(current_org_id(), day, start, grace if kind == "session" else None, note,
                                        opens, closes)
        log_event("schedule_exception_saved", date=day.isoformat(),
                  start=describe(start.strftime("%H:%M"), grace if grace is not None else "default",
                                 opens and opens.strftime("%H:%M"), closes and closes.strftime("%H:%M"))
                  if start else "no session")
        flash("Exception saved.")
    return redirect(url_for("schedule.schedule"))


@bp.route("/schedule/exceptions/<day>/delete", methods=["POST"])
@org_admin_required
def delete_schedule_exception(day):
    parsed = valid_date(day)
    if parsed:
        schedule_service.delete_exception(current_org_id(), parsed)
        log_event("schedule_exception_removed", date=parsed.isoformat())
        flash("Exception removed.")
    return redirect(url_for("schedule.schedule"))
