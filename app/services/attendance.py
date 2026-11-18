"""Recording check-ins, the per-browser kiosk state, and the Done button rule."""
from datetime import timedelta

from app import config
from app.models import attendance as attendance_model
from app.recognition.kiosk import CheckInRefused, KioskState, SessionRegistry
from app.recognition.liveness import challenge_factory
from app.services import analytics
from app.services.organizations import org_now, org_of_person, org_today
from app.services.privacy import audit

LIVENESS_CHALLENGES = challenge_factory(config.LIVENESS_MODE)
# How long after a check-in the kiosk's Done button still confirms it.
DONE_CONFIRMATION_SECONDS = 120


def _clock(value):
    return value.strftime("%H:%M") if value else ""


def check_in_window(org_id, now=None):
    """Whether members of the organization can check in now, by its schedule.

    Returns {"state", "session", "message"} where state is
    - "open": check-in is possible now;
    - "upcoming": today's check-in has not opened yet;
    - "closed": today's deadline has passed;
    - "none": the schedule has no session today.
    Without any schedule, check-in is open every day (as before schedules).
    """
    now = now or org_now(org_id)
    schedule = analytics.load_schedule(org_id)
    if not schedule.configured:
        return {"state": "open", "session": None, "message": "Your organization has no schedule, so check-in is open."}
    session = analytics.session_days(schedule, now.date(), now.date()).get(now.date())
    if session is None:
        return {"state": "none", "session": None, "message": "There is no attendance session today."}
    state = session.window_state(now.time())
    messages = {"upcoming": f"Check-in opens at {_clock(session.opens)}.",
                "closed": f"Check-in closed at {_clock(session.closes)}.",
                "open": "Check-in is open."}
    return {"state": state, "session": session, "message": messages[state]}


def upcoming_sessions(org_id, days=7):
    """Sessions from today for the next few days, for the member's check-in page."""
    today = org_today(org_id)
    schedule = analytics.load_schedule(org_id)
    if not schedule.configured:
        return []
    return list(analytics.session_days(schedule, today, today + timedelta(days=days - 1)).values())


def record_attendance(person_id):
    """Store today's check-in once. Returns (stored HH:MM:SS, already_checked_in).

    "Today" and the time are in the person's organization's time zone, and
    the row is filed under that organization. A new check-in outside the
    organization's check-in window raises CheckInRefused (checked here, at the
    moment of recording, not only when the camera page opens).
    """
    org_id = org_of_person(person_id)
    if org_id is None:
        raise LookupError(f"Person {person_id} does not exist")
    now = org_now(org_id)
    today = now.date().isoformat()
    existing = attendance_model.time_on(person_id, today)
    if existing:
        return existing, True
    window = check_in_window(org_id, now)
    if window["state"] != "open":
        raise CheckInRefused(window["message"])
    attendance_model.insert_once(org_id, person_id, today, now.strftime("%H:%M:%S"))
    return attendance_model.time_on(person_id, today), False


def time_checked_in(person_id, day):
    """The stored HH:MM:SS check-in of a person on a date, or None."""
    return attendance_model.time_on(person_id, day.isoformat())


def liveness_failed(person_id):
    audit("liveness_failed", "kiosk", person_id=person_id, details={"mode": config.LIVENESS_MODE},
          org_id=org_of_person(person_id))


def new_kiosk():
    return KioskState(record_attendance, challenges=LIVENESS_CHALLENGES,
                      on_liveness_failed=liveness_failed, mirrored=config.LIVENESS_CAMERA_MIRRORED)


# Per-browser state, keyed by a random token kept in the Flask session.
kiosks = SessionRegistry(new_kiosk)


def latest_confirmation(kiosk):
    """The kiosk's check-in from the last DONE_CONFIRMATION_SECONDS, or None."""
    return kiosk.recent_confirmation(DONE_CONFIRMATION_SECONDS) if kiosk else None


def finishable_confirmation(kiosk):
    """The check-in that this kiosk's Done button may confirm, or None.

    Done is only allowed after a first-time check-in for today: the kiosk's
    latest confirmation must be recent, must not be an "already checked in"
    result, and today's attendance row must exist with the same time (so a
    check-in from before midnight cannot be confirmed the next day).
    """
    confirmation = latest_confirmation(kiosk)
    if not confirmation or confirmation.already:
        return None
    org_id = org_of_person(confirmation.person_id)
    if org_id is None:
        return None
    stored = attendance_model.org_time_on(org_id, confirmation.person_id, org_today(org_id).isoformat())
    if stored != confirmation.time:
        return None
    return confirmation
