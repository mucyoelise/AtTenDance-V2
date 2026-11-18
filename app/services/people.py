"""Registering, changing and removing an organization's people, and their history."""
from datetime import timedelta

from app.models import attendance as attendance_model
from app.models import people as people_model
from app.models.db import transaction
from app.recognition.enrollment import Enrollment
from app.recognition.gallery import display_name
from app.recognition.kiosk import SessionRegistry
from app.security.face_encryption import encode_face
from app.services import analytics, privacy
from app.services.faces import galleries
from app.services.organizations import org_now, org_today

# Per-browser face capture for registration, keyed by a token in the Flask session.
enrollments = SessionRegistry(Enrollment)


def get(org_id, person_id):
    return people_model.get(org_id, person_id)


def search(org_id, query=""):
    return people_model.search(org_id, query)


def count(org_id):
    return people_model.count(org_id)


def names(org_id):
    return people_model.names(org_id)


class PeopleError(ValueError):
    """A user-facing reason a registration was refused."""


def register_self(org_id, user_id, first_name, last_name, contact, samples):
    """A member registers their own face (with consent). Returns the person id.

    The person is linked to the account. If an admin reset the member's face,
    the same person (and their attendance history) gets the new samples.
    """
    captured_at = org_now(org_id).isoformat(timespec="seconds")
    with transaction():
        person = people_model.of_user(org_id, user_id)
        if person and people_model.face_count(person["id"]):
            raise PeopleError("Your face is already registered. Ask an administrator to reset it first.")
        if person:
            person_id = person["id"]
            people_model.update(org_id, person_id, first_name, last_name, contact)
        else:
            person_id = people_model.create(org_id, first_name, last_name, contact, captured_at, user_id=user_id)
        for sample in samples:
            people_model.add_face(person_id, encode_face(sample), captured_at)
        privacy.record_consent(person_id, recorded_by="self")
    galleries.invalidate(org_id)
    return person_id


def of_user(org_id, user_id):
    """The member's own person record (with face sample count), or None."""
    person = people_model.of_user(org_id, user_id)
    if person:
        person["samples"] = people_model.face_count(person["id"])
    return person


def register(org_id, first_name, last_name, contact, samples):
    """Store a new person with their face samples and consent, in one transaction. Returns the id."""
    captured_at = org_now(org_id).isoformat(timespec="seconds")
    with transaction():
        person_id = people_model.create(org_id, first_name, last_name, contact, captured_at)
        for sample in samples:
            people_model.add_face(person_id, encode_face(sample), captured_at)
        privacy.record_consent(person_id)
    galleries.invalidate(org_id)
    return person_id


def update(org_id, person, first_name, last_name, contact):
    """Change a person's details. Returns the names of the fields that changed."""
    people_model.update(org_id, person["id"], first_name, last_name, contact)
    galleries.invalidate(org_id)
    return [field for field, value in (("first_name", first_name), ("last_name", last_name), ("contact", contact))
            if person[field] != value]


def remove(org_id, person_id):
    """Delete a person of this organization with their history. Returns their short name, or None."""
    person = people_model.get(org_id, person_id)
    if not person or not people_model.delete(org_id, person_id):
        return None
    galleries.invalidate(org_id)
    return display_name(person["first_name"], person["last_name"])


def history(org_id, person, days=90, rows=60):
    """A person's attendance summary and their last check-ins and absences."""
    today = org_today(org_id)
    start = today - timedelta(days=days - 1)
    schedule = analytics.load_schedule(org_id)
    check_ins = {analytics.to_date(r["date"]): r["time"]
                 for r in attendance_model.for_person_since(org_id, person["id"], start.isoformat())}
    all_days = attendance_model.days_since(org_id, start.isoformat())
    sessions = analytics.session_days(schedule, start, today, [analytics.to_date(d) for d in all_days])
    stats = analytics.person_stats(person, sessions, check_ins, today)
    entries = analytics.person_day_statuses(person, sessions, check_ins, today)
    extra = [(d, check_ins[d]) for d in check_ins if d not in sessions]
    entries = sorted(entries + [(d, "present", 0, t) for d, t in extra], reverse=True)[:rows]
    return {"stats": stats, "history": entries, "consent": people_model.latest_consent(person["id"]),
            "samples": people_model.face_count(person["id"]), "schedule_configured": schedule.configured}
