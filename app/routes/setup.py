"""One-time links that need nobody signed in: creating the platform owner, recovering
the owner from the command line, and accepting an invitation to administer an organization."""
from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.messages import notify
from app.security.auth import current_user, log_event, sign_in, sign_out
from app.services import accounts, owner

bp = Blueprint("setup", __name__)


def _token():
    return ((request.form.get("token") if request.method == "POST" else request.args.get("token")) or "")[:200]


def _passwords_match():
    if request.form.get("password", "") != request.form.get("confirm_password", ""):
        flash("The passwords do not match.", "danger")
        return False
    return True


@bp.route("/setup", methods=["GET", "POST"])
def owner_setup():
    """Create the platform owner with the link printed by `flask setup-token`."""
    token = _token()
    if not owner.setup_link_valid(token):
        return render_template("owner_setup.html", valid=False), 400
    if request.method == "POST" and _passwords_match():
        try:
            user_id = owner.create_owner(token, request.form.get("email", ""), request.form.get("name", ""),
                                         request.form.get("password", "")[:accounts.PASSWORD_MAX_LENGTH + 1])
        except accounts.AccountError as error:
            flash(str(error), "danger")
        else:
            if not user_id:
                return render_template("owner_setup.html", valid=False), 400
            if current_user():
                sign_out()
            user = accounts.get_user(user_id)
            sign_in(user)
            log_event("owner_created", email=user["email"])
            return redirect(url_for("auth.mfa_setup"))
    return render_template("owner_setup.html", valid=True, token=token, email=request.form.get("email", ""),
                           name=request.form.get("name", ""), min_length=accounts.PASSWORD_MIN_LENGTH)


@bp.route("/recover-owner", methods=["GET", "POST"])
def recover_owner():
    """Set a new owner password with the link printed by `flask recover-owner`."""
    token = _token()
    user = owner.recovery_user(token)
    if not user:
        return render_template("recover_owner.html", valid=False), 400
    if request.method == "POST" and _passwords_match():
        try:
            recovered = owner.recover_owner(token, request.form.get("password", "")[:accounts.PASSWORD_MAX_LENGTH + 1])
        except accounts.AccountError as error:
            flash(str(error), "danger")
        else:
            if not recovered:
                return render_template("recover_owner.html", valid=False), 400
            if current_user():
                sign_out()
            log_event("owner_recovered", user=recovered)
            notify("The owner account has a new password and every device was signed out. Log in, then set up "
                   "two-step verification again.", "success")
            return redirect(url_for("auth.login"))
    return render_template("recover_owner.html", valid=True, token=token, email=user["email"],
                           min_length=accounts.PASSWORD_MIN_LENGTH)


@bp.route("/accept-invite", methods=["GET", "POST"])
def accept_invite():
    """Become an organization's administrator with an emailed invitation."""
    token = _token()
    offer = owner.invitation(token)
    if not offer:
        return render_template("accept_invite.html", valid=False), 400
    if request.method == "POST" and (offer["user"] or _passwords_match()):
        try:
            user_id = owner.accept_invitation(token, request.form.get("name", ""),
                                              request.form.get("password", "")[:accounts.PASSWORD_MAX_LENGTH + 1])
        except (accounts.AccountError, owner.OwnerError) as error:
            flash(str(error), "danger")
        else:
            if not user_id:
                return render_template("accept_invite.html", valid=False), 400
            if current_user():
                sign_out()
            sign_in(accounts.get_user(user_id))
            log_event("admin_invite_accepted", org_id=offer["org"]["id"], existing_account=bool(offer["user"]))
            flash(f"You are now the administrator of {offer['org']['name']}.", "success")
            return redirect(url_for("auth.mfa_setup"))
    return render_template("accept_invite.html", valid=True, token=token, org=offer["org"], email=offer["email"],
                           existing=bool(offer["user"]), name=request.form.get("name", ""),
                           min_length=accounts.PASSWORD_MIN_LENGTH)
