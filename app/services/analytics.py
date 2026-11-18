"""Schedules, lateness, absences and attendance statistics.

Definitions
-----------
* A **session day** is a date with an expected start time: a weekday in the
  weekly schedule, unless an exception cancels it, or any date an exception
  adds. With no schedule configured at all, days on which anyone checked in
  count as session days (without start times, so nobody is late).
* A person is **expected** on a session day on or after the day they were
  registered. Past expected days without a check-in are **absences**; today
  is never an absence (the day isn't over), but a check-in today counts.
* A check-in is **late** when it is more than ``grace`` minutes after the
  start time; minutes late are measured from the start time.
* A person is **at risk** with at least ``AT_RISK_MIN_DAYS`` expected days and
  an attendance rate below ``AT_RISK_RATE`` or ``AT_RISK_CONSECUTIVE`` or more
  absences in a row (ending on the latest past session day).
"""
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta

from app.models import attendance as attendance_model
from app.models import people as people_model
from app.models import schedule as schedule_model
from app.services.organizations import org_today

DEFAULT_GRACE_MINUTES = 5
AT_RISK_RATE = 0.75
AT_RISK_CONSECUTIVE = 3
AT_RISK_MIN_DAYS = 3
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

# Arrival-time bins, in minutes relative to the start time: (label, low, high).
ARRIVAL_BINS = [
    ("15+ min early", None, -15),
    ("5–15 min early", -15, -5),
    ("0–5 min early", -5, 0),
    ("0–5 min late", 0, 5),
    ("5–15 min late", 5, 15),
    ("15–30 min late", 15, 30),
    ("30+ min late", 30, None),
]


@dataclass(frozen=True)
class Session:
    day: date
    start: time | None      # None: counted day without a start time
    grace: int = DEFAULT_GRACE_MINUTES
    note: str | None = None
    opens: time | None = None    # check-in opens; None: no limit
    closes: time | None = None   # check-in deadline; None: no limit

    @property
    def has_window(self):
        return self.opens is not None or self.closes is not None

    def window_state(self, now):
        """'upcoming', 'open' or 'closed' for a time of day on this session's day."""
        if self.opens and now < self.opens:
            return "upcoming"
        if self.closes and now >= self.closes:
            return "closed"
        return "open"


@dataclass(frozen=True)
class Schedule:
    # weekday -> (start, grace[, opens, closes])
    weekly: dict = field(default_factory=dict)
    # date -> (start | None, grace | None, note[, opens, closes])
    exceptions: dict = field(default_factory=dict)

    @property
    def configured(self):
        return bool(self.weekly or self.exceptions)


def parse_time(value):
    """'08:30' or '08:30:15' -> time; None for empty or invalid input."""
    if not value:
        return None
    try:
        return time.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def to_date(value):
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value)[:10])


def load_schedule(org_id):
    weekly = {row["weekday"]: (parse_time(row["start_time"]), row["grace_minutes"],
                               parse_time(row["opens_time"]), parse_time(row["closes_time"]))
              for row in schedule_model.weekly(org_id)}
    exceptions = {to_date(row["date"]): (parse_time(row["start_time"]), row["grace_minutes"], row["note"],
                                         parse_time(row["opens_time"]), parse_time(row["closes_time"]))
                  for row in schedule_model.exceptions(org_id)}
    return Schedule(weekly, exceptions)


def session_days(schedule, start, end, attendance_days=()):
    """Return {date: Session} for every session day from start to end inclusive."""
    if not schedule.configured:
        return {d: Session(d, None, 0) for d in sorted(set(attendance_days)) if start <= d <= end}
    sessions = {}
    day = start
    while day <= end:
        weekly = schedule.weekly.get(day.weekday())
        if day in schedule.exceptions:
            exc_start, exc_grace, note, *window = schedule.exceptions[day]
            if exc_start is not None:
                grace = exc_grace if exc_grace is not None else (weekly[1] if weekly else DEFAULT_GRACE_MINUTES)
                # An exception's window is its own: none set means no limit that day.
                opens, closes = (window + [None, None])[:2]
                sessions[day] = Session(day, exc_start, grace, note, opens, closes)
        elif weekly:
            start, grace, *window = weekly
            opens, closes = (window + [None, None])[:2]
            sessions[day] = Session(day, start, grace, None, opens, closes)
        day += timedelta(days=1)
    return sessions


def minutes_after_start(session, check_in_time):
    """Signed minutes between the session start and a check-in (negative = early)."""
    if session is None or session.start is None:
        return None
    checked = parse_time(check_in_time) if isinstance(check_in_time, str) else check_in_time
    if checked is None:
        return None
    delta = datetime.combine(session.day, checked) - datetime.combine(session.day, session.start)
    return delta.total_seconds() / 60


def check_in_status(session, check_in_time):
    """Return ("on_time" | "late" | "present", whole minutes late)."""
    minutes = minutes_after_start(session, check_in_time)
    if minutes is None:
        return "present", 0
    if minutes > session.grace:
        return "late", int(minutes)
    return "on_time", 0


# ---------------------------------------------------------------- per person

@dataclass
class PersonStats:
    person_id: int
    first_name: str
    last_name: str
    expected: int = 0
    present: int = 0
    late: int = 0
    absences: int = 0
    minutes_late_total: int = 0
    consecutive_absences: int = 0
    extra: int = 0                    # check-ins on days without a session
    last_seen: date | None = None

    @property
    def rate(self):
        return self.present / self.expected if self.expected else None

    @property
    def average_minutes_late(self):
        return self.minutes_late_total / self.late if self.late else 0

    @property
    def at_risk(self):
        if self.expected < AT_RISK_MIN_DAYS:
            return False
        return self.rate < AT_RISK_RATE or self.consecutive_absences >= AT_RISK_CONSECUTIVE


def registered_on(person, fallback):
    try:
        return to_date(person["created_at"]) if person.get("created_at") else fallback
    except ValueError:
        return fallback


def person_day_statuses(person, sessions, check_ins, today):
    """[(date, status, minutes_late, check-in time)] for each session day the person was expected.

    status is "on_time", "late", "present", "absent" or "pending" (today, not yet checked in).
    """
    joined = registered_on(person, date.min)
    rows = []
    for day in sorted(sessions):
        if day < joined or day > today:
            continue
        when = check_ins.get(day)
        if when:
            status, late = check_in_status(sessions[day], when)
        else:
            status, late = ("pending" if day == today else "absent"), 0
        rows.append((day, status, late, when))
    return rows


def person_stats(person, sessions, check_ins, today):
    """Statistics for one person. check_ins: {date: 'HH:MM:SS'} within the period."""
    stats = PersonStats(person["id"], person["first_name"], person["last_name"])
    days = person_day_statuses(person, sessions, check_ins, today)
    for day, status, late, _ in days:
        if status == "pending":
            continue
        stats.expected += 1
        if status == "absent":
            stats.absences += 1
        else:
            stats.present += 1
            if status == "late":
                stats.late += 1
                stats.minutes_late_total += late
    for day, status, _, _ in reversed(days):
        if status == "pending":
            continue
        if status != "absent":
            break
        stats.consecutive_absences += 1
    stats.extra = sum(1 for day in check_ins if day not in sessions)
    if check_ins:
        stats.last_seen = max(check_ins)
    return stats


# ---------------------------------------------------------------- whole group

@dataclass
class Report:
    start: date
    end: date
    schedule_configured: bool
    sessions: dict
    people: list            # PersonStats, at-risk first then by rate
    daily: list             # dicts: day, expected, present, late, rate, pending
    arrivals: list          # dicts: label, count
    expected: int = 0
    present: int = 0
    late: int = 0
    minutes_late_total: int = 0

    @property
    def rate(self):
        return self.present / self.expected if self.expected else None

    @property
    def average_minutes_late(self):
        return self.minutes_late_total / self.late if self.late else 0

    @property
    def at_risk(self):
        return [p for p in self.people if p.at_risk]


def build_report(org_id, start, end, today=None):
    today = today or org_today(org_id)
    end = min(end, today)
    schedule = load_schedule(org_id)
    people = people_model.for_report(org_id)
    rows = attendance_model.between(org_id, start.isoformat(), end.isoformat())
    by_person = {}
    for row in rows:
        by_person.setdefault(row["person_id"], {})[to_date(row["date"])] = row["time"]
    sessions = session_days(schedule, start, end, attendance_days=[to_date(r["date"]) for r in rows])

    stats = [person_stats(p, sessions, by_person.get(p["id"], {}), today) for p in people]
    stats.sort(key=lambda s: (not s.at_risk, s.rate if s.rate is not None else 2, s.last_name, s.first_name))

    daily = []
    arrivals = {label: 0 for label, _, _ in ARRIVAL_BINS}
    for day in sorted(sessions):
        expected = present = late = 0
        for person in people:
            if registered_on(person, date.min) > day:
                continue
            when = by_person.get(person["id"], {}).get(day)
            if day < today or when:
                expected += 1
            if when:
                present += 1
                status, _ = check_in_status(sessions[day], when)
                late += status == "late"
                minutes = minutes_after_start(sessions[day], when)
                if minutes is not None:
                    arrivals[arrival_bin(minutes)] += 1
        daily.append({"day": day, "expected": expected, "present": present, "late": late,
                      "rate": present / expected if expected else None, "pending": day == today})

    report = Report(start, end, schedule.configured, sessions, stats, daily,
                    [{"label": label, "count": arrivals[label]} for label, _, _ in ARRIVAL_BINS])
    for s in stats:
        report.expected += s.expected
        report.present += s.present
        report.late += s.late
        report.minutes_late_total += s.minutes_late_total
    return report


def arrival_bin(minutes):
    for label, low, high in ARRIVAL_BINS:
        if (low is None or minutes >= low) and (high is None or minutes < high):
            return label
    return ARRIVAL_BINS[-1][0]


def day_overview(org_id, day, today=None):
    """Everyone in the organization expected on one day, with status, for the attendance page."""
    today = today or org_today(org_id)
    schedule = load_schedule(org_id)
    any_check_in = attendance_model.any_on(org_id, day.isoformat())
    sessions = session_days(schedule, day, day, attendance_days=[day] if any_check_in else [])
    session = sessions.get(day)
    rows = attendance_model.roster(org_id, day.isoformat())
    present, missing = [], []
    for row in rows:
        if row["time"]:
            status, late = check_in_status(session, row["time"])
            present.append({**row, "status": status, "minutes_late": late})
        elif session and registered_on(row, date.min) <= day and day <= today:
            missing.append({**row, "status": "pending" if day == today else "absent"})
    return {"session": session, "present": present, "missing": missing, "schedule_configured": schedule.configured}


# ---------------------------------------------------------------- chart geometry

def column_chart(values, height=160, max_bar=24, gap=2, min_band=6, top=None):
    """Geometry for a single-series column chart (values may contain None)."""
    count = len(values)
    if count == 0:
        return {"bars": [], "width": 0, "height": height}
    band = max(min_band, min(48, 480 / count))  # ~480px fits a half-width chart card
    bar = max(2, min(max_bar, band - gap))
    top = top or max((v for v in values if v is not None), default=0) or 1
    bars = []
    for i, value in enumerate(values):
        h = 0 if value is None else max(1.0, height * value / top) if value > 0 else 0
        bars.append({"x": i * band + (band - bar) / 2, "y": height - h, "w": bar, "h": h, "value": value})
    return {"bars": bars, "width": count * band, "height": height, "band": band, "top": top}
