"""An organization's people: the list, details, registration, editing and removal."""
from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for

from app.recognition.enrollment import ENROLL_MIN_SAMPLES
from app.recognition.gallery import display_name
from app.errors import apology
from app.routes.helpers import session_token
from app.security.auth import current_org_id, log_event, org_admin_required, recent_auth_required
from app.security.face_encryption import encryption_enabled
from app.services import people, privacy
from app.services.organizations import org_today

bp = Blueprint("people", __name__)


@bp.route("/known")
@org_admin_required
def known():
    org_id = current_org_id()
    query = request.args.get("q", "").strip()[:80]
    return render_template("list.html", people=people.search(org_id, query), query=query,
                           total=people.count(org_id), date=org_today(org_id))


@bp.route("/person/<int:person_id>")
@org_admin_required
def person_detail(person_id):
    org_id = current_org_id()
    person = people.get(org_id, person_id)
    if not person:
        return apology("We couldn't find that person.", 404)
    return render_template("person.html", person=person, **people.history(org_id, person))


@bp.route("/person/<int:person_id>/edit", methods=["GET", "POST"])
@org_admin_required
def edit_person(person_id):
    org_id = current_org_id()
    person = people.get(org_id, person_id)
    if not person:
        return apology("We couldn't find that person.", 404)
    if request.method == "POST":
        first = request.form.get("first_name", "").strip()
        last = request.form.get("last_name", "").strip()
        contact = request.form.get("contact", "").strip()
        if not first or not last:
            flash("First and last name are required.", "danger")
            return render_template("edit.html", person=person)
        if contact and not contact.isdigit():
            flash("Enter the phone number using digits only.", "danger")
            return render_template("edit.html", person=person)
        changed = people.update(org_id, person, first, last, contact or None)
        if changed:
            log_event("person_updated", person_id, fields=changed)
        flash("Person details updated.")
        return redirect(url_for("people.known"))
    return render_template("edit.html", person=person)


@bp.route("/remove", methods=["GET", "POST"])
@org_admin_required
@recent_auth_required
def remove():
    org_id = current_org_id()
    if request.method == "POST":
        person_id = request.form.get("person_id", type=int)
        if not person_id:
            return apology("Choose a person to remove.")
        name = people.remove(org_id, person_id)
        if not name:
            return apology("We couldn't find that person.", 404)
        log_event("person_removed", person_id, name=name)
        flash("Person and attendance history removed.")
        return redirect(url_for("people.known"))
    return render_template("remove.html", people=people.names(org_id),
                           selected=request.args.get("person_id", type=int))


@bp.route("/register", methods=["GET", "POST"])
@org_admin_required
def register():
    if request.method == "GET":
        # A fresh visit starts a fresh capture; re-rendering after a form error keeps the samples.
        people.enrollments.get(session_token("enroll_token")).reset()
        return render_template("register.html", form={}, consent=privacy)

    form = {key: request.form.get(key, "").strip() for key in ("f_name", "l_name", "contact")}

    def retry(message):
        flash(message, "danger")
        return render_template("register.html", form=form, consent=privacy)

    if not form["f_name"] or not form["l_name"]:
        return retry("First and last name are required.")
    if not form["contact"] or not form["contact"].isdigit():
        return retry("Enter a phone number using digits only.")
    if request.form.get("consent") != "yes" or request.form.get("consent_version") != privacy.CONSENT_VERSION:
        return retry("Consent is required before registering face data.")
    token = session.get("enroll_token")
    enrollment = people.enrollments.get(token, create=False) if token else None
    status = enrollment.status() if enrollment else None
    if status and status["duplicate"]:
        return retry(f"This face is already registered as {status['duplicate']}.")
    if not status or status["samples"] < ENROLL_MIN_SAMPLES:
        return retry(f"Not enough face samples yet. Follow the prompts under the camera until at least {ENROLL_MIN_SAMPLES} are captured.")

    samples = enrollment.samples()
    person_id = people.register(current_org_id(), form["f_name"], form["l_name"], form["contact"], samples)
    log_event("person_registered", person_id, name=display_name(form["f_name"], form["l_name"]),
              samples=len(samples), consent_version=privacy.CONSENT_VERSION,
              encrypted=encryption_enabled())
    people.enrollments.discard(token)
    session.pop("enroll_token", None)
    flash("Registration completed.")
    return redirect(url_for("people.known"))


@bp.route("/register/status")
@org_admin_required
def register_status():
    enrollment = people.enrollments.get(session_token("enroll_token"))
    return jsonify(enrollment.status())
