"""Joining with an invite code, members registering their own face, and the
admin's Members page."""
from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, session, url_for

from app.errors import apology
from app.recognition.enrollment import ENROLL_MIN_SAMPLES
from app.messages import notify
from app.routes.helpers import session_token
from app.security import throttle
from app.security.auth import (current_org_id, current_user, log_event, member_required, org_admin_required,
                               recent_auth_required)
from app.security.face_encryption import encryption_enabled
from app.services import accounts, members, people, privacy, registration

bp = Blueprint("members", __name__)

SELF_ENROLL_TOKEN = "self_enroll_token"


def _join_form(form=None, code=200):
    return render_template("join.html", form=form or {}, user=current_user(),
                           min_length=accounts.PASSWORD_MIN_LENGTH), code


@bp.route("/join", methods=["GET", "POST"])
def join():
    """Create a member account with an organization's invite code (never an admin)."""
    user = current_user()
    if (user and not members.can_join(user)):
        notify("This account already belongs to an organization or has an organization request waiting.", "warning")
        return redirect(url_for("auth.account") if user else url_for("public.index"))
    if request.method == "GET":
        return _join_form({"code": request.args.get("code", "")[:20]})

    form = {key: request.form.get(key, "").strip() for key in ("code", "name", "email")}
    client = request.remote_addr or "unknown"
    keys = [f"join:{client}"]
    if throttle.is_locked(keys):
        notify("Too many attempts with invalid invite codes. Wait 15 minutes and try again.", "danger")
        return _join_form(form, 429)
    try:
        if user:
            org, status = members.join(user["id"], form["code"])
        else:
            if not throttle.signup_allowed(client):
                notify("Too many new accounts from this address. Try again in an hour.", "danger")
                return _join_form(form, 429)
            password = request.form.get("password", "")
            if password != request.form.get("confirm_password", ""):
                raise accounts.AccountError("The passwords do not match.")
            # The account and its membership are created together, or neither is. The
            # answer is the same whether or not the address already has an account.
            created = registration.register_member(form["name"], form["email"], password, form["code"])
            throttle.record_signup(client)
            throttle.clear(keys)
            if created:
                log_event("member_joined", org_id=created["org"]["id"], status=created["status"],
                          user=accounts.get_user(created["user_id"]))
            return render_template("check_email.html", email=accounts.normalize_email(form["email"]))
    except members.InvalidInviteCode as error:
        if throttle.record_failure(keys):
            log_event("join_locked", minutes=throttle.LOGIN_WINDOW_SECONDS // 60)
        notify(str(error), "danger")
        return _join_form(form)
    except (accounts.AccountError, members.MemberError) as error:
        notify(str(error), "danger")
        return _join_form(form)
    throttle.clear(keys)
    log_event("member_joined", org_id=org["id"], status=status)
    if status == "pending":
        notify("Your request to join has been sent.")
    else:
        notify(f"Welcome to {org['name']}! Register your face so you can check in.")
    return redirect(url_for("auth.account"))


# ---------------------------------------------------------------- your own face

def masked_enrollment_status(status):
    """Enrolment status for a member: never reveal whose face a duplicate matches."""
    if status.get("duplicate"):
        return {**status, "duplicate": "someone else",
                "message": "This face is already registered to someone else. Ask an administrator for help."}
    return status


@bp.route("/account/face", methods=["GET", "POST"])
@member_required
def own_face():
    org_id = current_org_id()
    person = people.of_user(org_id, g.user["id"])
    if person and person["samples"]:
        return render_template("own_face.html", person=person)
    first, _, last = g.user["name"].partition(" ")
    defaults = {"f_name": person["first_name"] if person else first,
                "l_name": person["last_name"] if person else last,
                "contact": (person or {}).get("contact") or ""}
    page = dict(page_title="Register your face", camera_mode="self", require_contact=False,
                action_url=url_for("members.own_face"), status_url=url_for("members.own_face_status"),
                submit_label="Register my face", consent=privacy)
    if request.method == "GET":
        people.enrollments.get(session_token(SELF_ENROLL_TOKEN)).reset()
        return render_template("register.html", form=defaults, **page)

    form = {key: request.form.get(key, "").strip() for key in ("f_name", "l_name", "contact")}

    def retry(message):
        flash(message, "danger")
        return render_template("register.html", form=form, **page)

    if not form["f_name"] or not form["l_name"]:
        return retry("First and last name are required.")
    if form["contact"] and not form["contact"].isdigit():
        return retry("Enter the phone number using digits only.")
    if request.form.get("consent") != "yes" or request.form.get("consent_version") != privacy.CONSENT_VERSION:
        return retry("Consent is required before registering face data.")
    token = session.get(SELF_ENROLL_TOKEN)
    enrollment = people.enrollments.get(token, create=False) if token else None
    status = enrollment.status() if enrollment else None
    if status and status["duplicate"]:
        return retry("This face is already registered to someone else. Ask an administrator for help.")
    if not status or status["samples"] < ENROLL_MIN_SAMPLES:
        return retry(f"Not enough face samples yet. Follow the prompts under the camera until at least {ENROLL_MIN_SAMPLES} are captured.")
    samples = enrollment.samples()
    try:
        person_id = people.register_self(org_id, g.user["id"], form["f_name"], form["l_name"],
                                         form["contact"] or None, samples)
    except people.PeopleError as error:
        return retry(str(error))
    log_event("face_self_registered", person_id, samples=len(samples), consent_version=privacy.CONSENT_VERSION,
              encrypted=encryption_enabled())
    people.enrollments.discard(token)
    session.pop(SELF_ENROLL_TOKEN, None)
    flash("Your face is registered. You can now check in.")
    return redirect(url_for("auth.account"))


@bp.route("/account/face/status")
@member_required
def own_face_status():
    return jsonify(masked_enrollment_status(people.enrollments.get(session_token(SELF_ENROLL_TOKEN)).status()))


# ---------------------------------------------------------------- admin: members

MEMBER_ACTIONS = {"approve": "member_approved", "remove": "member_removed", "reset-face": "member_face_reset",
                  "promote": "member_promoted", "demote": "admin_demoted"}


@bp.route("/members")
@org_admin_required
def member_list():
    org_id = current_org_id()
    return render_template("members.html", members=members.members_of(org_id), me=current_user(),
                           admin_count=members.admin_count(org_id))


@bp.route("/members/<int:user_id>/<action>", methods=["POST"])
@org_admin_required
@recent_auth_required
def member_action(user_id, action):
    org_id = current_org_id()
    member = members.get_member(org_id, user_id)
    if action not in MEMBER_ACTIONS or not member:
        return apology("We couldn't find that member.", 404)
    try:
        if action == "approve":
            members.approve(org_id, user_id)
            message = f"{member['name']} is now an approved member."
        elif action == "remove":
            members.remove(org_id, user_id)
            message = f"{member['name']} was removed. Their attendance history is kept in Known People."
        elif action == "reset-face":
            members.reset_face(org_id, user_id)
            message = f"{member['name']}'s face samples were deleted. They can register again from their account."
        elif action == "promote":
            members.promote(org_id, user_id)
            message = (f"{member['name']} is now an administrator. They set up two-step verification "
                       "the next time they open AtTenDance.")
        else:
            members.demote(org_id, user_id)
            message = f"{member['name']} is now a member."
    except members.MemberError as error:
        flash(str(error), "danger")
        return redirect(url_for("members.member_list"))
    log_event(MEMBER_ACTIONS[action], member_user_id=user_id, email=member["email"])
    flash(message)
    if action == "demote" and user_id == g.user["id"]:
        return redirect(url_for("auth.account"))   # no longer an admin: the Members page is closed
    return redirect(url_for("members.member_list"))


# ---------------------------------------------------------------- your own attendance

@bp.route("/account/attendance")
@member_required
def own_attendance():
    """The signed-in person's own check-ins and absences (never anyone else's: the record
    comes from their account, not from the URL)."""
    org_id = current_org_id()
    person = people.of_user(org_id, g.user["id"])
    history = people.history(org_id, person) if person else None
    return render_template("my_attendance.html", person=person, **(history or {}))
