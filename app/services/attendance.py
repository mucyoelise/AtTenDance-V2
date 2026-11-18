"""Recording check-ins, the per-browser kiosk state, and the Done button rule."""
from app import config
from app.models import attendance as attendance_model
from app.recognition.kiosk import KioskState, SessionRegistry
from app.recognition.liveness import challenge_factory
from app.services.organizations import org_now, org_of_person, org_today
from app.services.privacy import audit

LIVENESS_CHALLENGES = challenge_factory(config.LIVENESS_MODE)
# How long after a check-in the kiosk's Done button still confirms it.
DONE_CONFIRMATION_SECONDS = 120


def record_attendance(person_id):
    """Store today's check-in once. Returns (stored HH:MM:SS, already_checked_in).

    "Today" and the time are in the person's organization's time zone, and
    the row is filed under that organization.
    """
    org_id = org_of_person(person_id)
    if org_id is None:
        raise LookupError(f"Person {person_id} does not exist")
    now = org_now(org_id)
    today = now.date().isoformat()
    existing = attendance_model.time_on(person_id, today)
    if existing:
        return existing, True
    attendance_model.insert_once(org_id, person_id, today, now.strftime("%H:%M:%S"))
    return attendance_model.time_on(person_id, today), False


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
