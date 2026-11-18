"""Attendance by day, the dashboard, and their CSV exports."""
from datetime import timedelta

from flask import Blueprint, render_template, request

from app.routes.helpers import STATUS_LABELS, clock_time, csv_response, valid_date
from app.security.auth import current_org_id, log_event, org_admin_required
from app.services import analytics
from app.services.organizations import org_today

bp = Blueprint("reports", __name__)

PERIOD_PRESETS = {"7": "Last 7 days", "30": "Last 30 days", "90": "Last 90 days"}


@bp.route("/admin")
@org_admin_required
def admin_home():
    org_id = current_org_id()
    today = org_today(org_id)
    selected = valid_date(request.args.get("date")) or today
    overview = analytics.day_overview(org_id, selected, today)
    return render_template("index.html", attendees=overview["present"], missing=overview["missing"],
                           session_info=overview["session"], schedule_configured=overview["schedule_configured"],
                           date=selected.isoformat(), is_today=selected == today)


@bp.route("/attendance.csv")
@org_admin_required
def export_attendance():
    org_id = current_org_id()
    selected = valid_date(request.args.get("date")) or org_today(org_id)
    overview = analytics.day_overview(org_id, selected)
    rows = [[r["first_name"], r["last_name"], r["contact"], selected.isoformat(), clock_time(r["time"]),
             STATUS_LABELS[r["status"]], r["minutes_late"] or ""] for r in overview["present"]]
    log_event("attendance_exported", date=selected.isoformat(), rows=len(rows))
    return csv_response(["First name", "Last name", "Phone number", "Date", "Time", "Status", "Minutes late"],
                        rows, f"attendance-{selected.isoformat()}.csv")


def selected_period():
    """(start, end, preset) from ?days=7|30|90 or ?start=&end=; defaults to 30 days."""
    today = org_today(current_org_id())
    start, end = valid_date(request.args.get("start")), valid_date(request.args.get("end"))
    if start and end and start <= end:
        return start, min(end, today), None
    days = request.args.get("days", "30")
    if days not in PERIOD_PRESETS:
        days = "30"
    return today - timedelta(days=int(days) - 1), today, days


@bp.route("/dashboard")
@org_admin_required
def dashboard():
    start, end, preset = selected_period()
    report = analytics.build_report(current_org_id(), start, end)
    rate_chart = analytics.column_chart([d["rate"] for d in report.daily], top=1)
    arrival_chart = analytics.column_chart([b["count"] for b in report.arrivals], max_bar=24, min_band=40)
    return render_template("dashboard.html", report=report, start=start, end=end, preset=preset,
                           presets=PERIOD_PRESETS, rate_chart=rate_chart, arrival_chart=arrival_chart,
                           at_risk_rate=analytics.AT_RISK_RATE, at_risk_consecutive=analytics.AT_RISK_CONSECUTIVE)


@bp.route("/dashboard.csv")
@org_admin_required
def export_dashboard():
    start, end, _ = selected_period()
    report = analytics.build_report(current_org_id(), start, end)
    rows = [[p.first_name, p.last_name, p.expected, p.present, p.late, p.absences,
             "" if p.rate is None else f"{p.rate * 100:.0f}", f"{p.average_minutes_late:.0f}" if p.late else "",
             p.consecutive_absences, p.last_seen.isoformat() if p.last_seen else "", "yes" if p.at_risk else "no"]
            for p in report.people]
    log_event("attendance_exported", start=start.isoformat(), end=end.isoformat(), rows=len(rows), kind="summary")
    return csv_response(["First name", "Last name", "Expected days", "Present", "Late", "Absent", "Attendance %",
                         "Average minutes late", "Absences in a row", "Last seen", "At risk"],
                        rows, f"attendance-summary-{start.isoformat()}-to-{end.isoformat()}.csv")
