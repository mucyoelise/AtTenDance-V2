"""Members: joining an organization with its invite code, and an admin's
approvals, removals, face resets, promotions and demotions.

An invite code only ever creates a 'member' membership: the role is fixed
here and never taken from the request.
"""
from app.models import organizations as org_model
from app.models import people as people_model
from app.models import users as users_model
from app.models.db import transaction
from app.services import accounts, notifications
from app.services.faces import galleries
from app.services.organizations import INVITE_LENGTH, normalize_invite_code


class MemberError(ValueError):
    """A user-facing reason a join or member change was refused."""


class InvalidInviteCode(MemberError):
    """The code matches no active organization (counted against the sign-in throttle)."""


def can_join(user):
    """Whether this account may join an organization with a code: not the owner, no
    organization yet, and no organization request of its own waiting."""
    if not user or user["is_platform_owner"] or accounts.membership_of(user["id"]):
        return False
    latest = org_model.latest_request_by(user["id"])
    return not (latest and latest["status"] == "pending")


def organization_for_code(text):
    """The active organization whose current invite code this is, or None."""
    code = normalize_invite_code(text)
    org = org_model.find_by_invite_code(code) if len(code) == INVITE_LENGTH else None
    return org if org and org["status"] == "active" else None


def join(user_id, code_text):
    """Join the organization of an invite code as a member. Returns (organization, status)
    where status is 'pending' if its admins approve new members, else 'active'."""
    user = accounts.get_user(user_id)
    if not can_join(user):
        raise MemberError("This account already belongs to an organization or has an organization request waiting.")
    org = organization_for_code(code_text)
    if not org:
        raise InvalidInviteCode("That invite code is not valid. Check it with your organization's administrator.")
    status = "pending" if org["join_requires_approval"] else "active"
    accounts.add_membership(user_id, org["id"], "member", status=status)
    return org, status


def members_of(org_id):
    return users_model.members_of(org_id)


def get_member(org_id, user_id):
    member = users_model.member(org_id, user_id)
    return {**member, **accounts.get_user(user_id)} if member else None


def approve(org_id, user_id):
    if not users_model.activate_member(org_id, user_id):
        raise MemberError("That person is not waiting for approval in your organization, "
                          "or has not verified their email yet.")


def remove(org_id, user_id):
    """Take a member out of the organization. Their attendance history stays (in Known
    People), but their face data is deleted and their record is unlinked from the account."""
    with transaction():
        person = people_model.of_user(org_id, user_id)
        if not users_model.remove_member(org_id, user_id):
            raise MemberError("Only members of your organization can be removed here.")
        if person:
            people_model.delete_faces(org_id, person["id"])
            people_model.unlink_user(org_id, user_id)
    galleries.invalidate(org_id)


def reset_face(org_id, user_id):
    """Delete a member's face samples so they can register again. Returns how many were deleted."""
    if not users_model.member(org_id, user_id):
        raise MemberError("That account is not in your organization.")
    person = people_model.of_user(org_id, user_id)
    deleted = people_model.delete_faces(org_id, person["id"]) if person else 0
    if not deleted:
        raise MemberError("That member has no registered face to reset.")
    galleries.invalidate(org_id)
    return deleted


def admin_count(org_id):
    """Administrators who can sign in."""
    return users_model.active_admin_count(org_id)


def promote(org_id, user_id):
    """Make an approved member an administrator. They must set up two-step verification
    before they can open anything else (the enrollment gate)."""
    member = users_model.member(org_id, user_id)
    user = accounts.get_user(user_id)
    if not member or member["role"] != "member":
        raise MemberError("Only members of your organization can be made administrators.")
    if member["status"] != "active":
        raise MemberError("Approve this person as a member first.")
    if not user["email_verified_at"] or user["disabled_at"]:
        raise MemberError("This account cannot be made an administrator (email not verified, or disabled).")
    if not users_model.promote_member(org_id, user_id):
        raise MemberError("That member could not be made an administrator. Reload the page and try again.")
    notifications.promoted(user, accounts.membership_of(user_id)["org_name"])


def demote(org_id, user_id):
    """Make an administrator a member again. Never the organization's last administrator
    who can sign in (there would be nobody left to manage it)."""
    member = users_model.member(org_id, user_id)
    if not member or member["role"] != "admin":
        raise MemberError("That person is not an administrator of your organization.")
    if not users_model.demote_admin(org_id, user_id):
        raise MemberError("This is your organization's last administrator. Make someone else an "
                          "administrator first.")
    user = accounts.get_user(user_id)
    notifications.demoted(user, accounts.membership_of(user_id)["org_name"])


def set_join_approval(org_id, required):
    org_model.set_join_approval(org_id, required)
