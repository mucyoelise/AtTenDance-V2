"""Organizations: lookup and each organization's local time.

Every query for people, attendance or schedules is filtered by an
organization id. Callers take that id from the signed-in context (see
app.security.auth.current_org_id), never from a URL, form field or request body.
"""
import re
import secrets
from datetime import datetime
from zoneinfo import ZoneInfo

from app.models import organizations as org_model
from app.models import people as people_model
from app.models.db import DEFAULT_ORG_ID, transaction
from app.services import accounts
from app.timezones import valid_timezone

__all__ = ["DEFAULT_ORG_ID", "get_org", "org_of_person", "org_timezone", "org_now", "org_today",
           "set_timezone", "OrganizationError", "request_organization", "approve", "reject", "suspend",
           "reactivate", "new_invite_code", "disable_invite_code", "format_invite_code", "normalize_invite_code"]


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


# ---------------------------------------------------------------- requests and review

NAME_MAX_LENGTH = 100
SLUG_MAX_LENGTH = 40


class OrganizationError(ValueError):
    """A user-facing reason an organization request or decision was refused."""


def _now():
    return datetime.now().isoformat(timespec="seconds")


def slugify(name):
    """A readable Organization ID from a name, e.g. "Kigali High School" -> "kigali-high-school"."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:SLUG_MAX_LENGTH].strip("-")
    return slug or "organization"


def unique_slug(name):
    base = slugify(name)
    slug, n = base, 2
    while org_model.slug_taken(slug):
        suffix = f"-{n}"
        slug = base[:SLUG_MAX_LENGTH - len(suffix)] + suffix
        n += 1
    return slug


def check_org_name(name):
    name = " ".join((name or "").split())
    if not name or len(name) > NAME_MAX_LENGTH:
        raise OrganizationError(f"Enter an organization name of 1 to {NAME_MAX_LENGTH} characters.")
    return name


def latest_request_by(user_id):
    return org_model.latest_request_by(user_id)


def pending_requests():
    return org_model.pending_requests()


def can_request(user):
    """Whether this account may ask for a new organization: not the owner, not
    already in an organization, and no request already waiting."""
    if not user or user["is_platform_owner"] or accounts.membership_of(user["id"]):
        return False
    latest = org_model.latest_request_by(user["id"])
    return not (latest and latest["status"] == "pending")


def request_organization(user_id, name, timezone):
    """Ask for a new organization, pending the platform owner's approval. Returns its id."""
    user = accounts.get_user(user_id)
    if not can_request(user):
        raise OrganizationError("This account already belongs to an organization or has a request waiting.")
    name = check_org_name(name)
    if not valid_timezone(timezone):
        raise OrganizationError("Choose your organization's time zone from the list.")
    try:
        return org_model.create_request(name, unique_slug(name), timezone, user_id, _now())
    except ValueError:  # the one-pending-request index, if two requests raced
        raise OrganizationError("This account already has a request waiting.") from None


def approve(org_id, owner_id):
    """Activate a pending organization: its requester becomes its first admin,
    and it gets an invite code. Returns the requester's account."""
    with transaction():
        org = org_model.get(org_id)
        if not org or org["status"] != "pending":
            raise OrganizationError("That request is no longer waiting for a decision.")
        requester = accounts.get_user(org["requested_by"]) if org["requested_by"] else None
        if not requester:
            raise OrganizationError("The account that asked for this organization no longer exists.")
        if not requester["email_verified_at"]:
            raise OrganizationError("The person who asked for this organization has not verified their email yet.")
        if not org_model.change_status(org_id, "pending", "active", owner_id, _now()):
            raise OrganizationError("That request is no longer waiting for a decision.")
        try:
            accounts.add_membership(requester["id"], org_id, "admin")
        except accounts.AccountError as error:
            raise OrganizationError(f"Cannot make {requester['email']} its admin: {error}") from None
        new_invite_code(org_id)
    return requester


def reject(org_id, owner_id, note=None):
    """Turn down a pending request. The requester sees the note and may ask again."""
    note = (note or "").strip()[:300] or None
    if not org_model.change_status(org_id, "pending", "rejected", owner_id, _now(), note):
        raise OrganizationError("That request is no longer waiting for a decision.")


def suspend(org_id, owner_id, note=None):
    """Stop an active organization: its admins and members can sign in but open nothing."""
    note = (note or "").strip()[:300] or None
    if not org_model.change_status(org_id, "active", "suspended", owner_id, _now(), note):
        raise OrganizationError("Only an active organization can be suspended.")


def reactivate(org_id, owner_id):
    if not org_model.change_status(org_id, "suspended", "active", owner_id, _now()):
        raise OrganizationError("Only a suspended organization can be reactivated.")


# ---------------------------------------------------------------- invite codes

# No I, L, O, 0 or 1, which are easy to misread. 31 symbols ** 12 = about 59 bits.
INVITE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
INVITE_LENGTH = 12


def generate_invite_code():
    return "".join(secrets.choice(INVITE_ALPHABET) for _ in range(INVITE_LENGTH))


def new_invite_code(org_id):
    """Give the organization a fresh invite code (the old one stops working). Returns it."""
    code = generate_invite_code()
    while org_model.invite_code_taken(code):
        code = generate_invite_code()
    org_model.set_invite_code(org_id, code, _now())
    return code


def disable_invite_code(org_id):
    """Stop anyone joining with a code until a new one is made."""
    org_model.set_invite_code(org_id, None, None)


def format_invite_code(code):
    """ "ABCD2345EFGH" -> "ABCD-2345-EFGH" for display."""
    return "-".join(code[i:i + 4] for i in range(0, len(code), 4)) if code else ""


def normalize_invite_code(text):
    """What a person typed (any case, spaces or dashes) in stored form."""
    return re.sub(r"[^A-Za-z0-9]", "", text or "").upper()
