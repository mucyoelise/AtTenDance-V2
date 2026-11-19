"""The emails AtTenDance sends about accounts. Plain text; links come from
mailer.link() (PUBLIC_BASE_URL). Never put a password or secret in an email,
only one-time links."""
from app.services import mailer, tokens

SIGNATURE = "\n\n- AtTenDance\n(If you did not expect this email, you can ignore it.)\n"


def _hours(purpose):
    minutes = tokens.LIFETIME_MINUTES[purpose]
    return f"{minutes // 60} hours" if minutes >= 120 else f"{minutes} minutes"


def verification(user, token):
    url = mailer.link("/verify-email", token=token)
    return mailer.send(user["email"], "Confirm your email address for AtTenDance",
                       f"Hello {user['name']},\n\nConfirm your email address to finish setting up your AtTenDance "
                       f"account:\n\n{url}\n\nThis link works once, for {_hours(tokens.VERIFY_EMAIL)}." + SIGNATURE)


def account_exists(email):
    """Sent instead of a verification link when someone signs up with an address that has an account."""
    return mailer.send(email, "Someone tried to sign up with your email",
                       "Someone tried to create an AtTenDance account with this email address, but you already "
                       f"have one.\n\nTo sign in: {mailer.link('/login')}\nForgot your password? "
                       f"{mailer.link('/forgot-password')}\n\nIf it was not you, no action is needed." + SIGNATURE)


def password_reset(user, token):
    url = mailer.link("/reset-password", token=token)
    return mailer.send(user["email"], "Reset your AtTenDance password",
                       f"Hello {user['name']},\n\nUse this link to choose a new password:\n\n{url}\n\nIt works once, "
                       f"for {_hours(tokens.RESET_PASSWORD)}. Your current password keeps working until you do."
                       + SIGNATURE)


def password_changed(user):
    return mailer.send(user["email"], "Your AtTenDance password was changed",
                       f"Hello {user['name']},\n\nThe password of your AtTenDance account was just changed, and "
                       "your other devices were signed out.\n\nIf you did not do this, reset your password now: "
                       f"{mailer.link('/forgot-password')} and tell your organization's administrator." + SIGNATURE)


def email_change_link(user, new_email, token):
    url = mailer.link("/confirm-email-change", token=token)
    return mailer.send(new_email, "Confirm your new email address for AtTenDance",
                       f"Hello {user['name']},\n\nConfirm that you want to use this address for your AtTenDance "
                       f"account:\n\n{url}\n\nThis link works once, for {_hours(tokens.CHANGE_EMAIL)}." + SIGNATURE)


def email_change_requested(user, new_email):
    """Sent to the old address, so a change made by someone else does not go unnoticed."""
    return mailer.send(user["email"], "Your AtTenDance email address is being changed",
                       f"Hello {user['name']},\n\nSomeone signed in to your account asked to change its email "
                       f"address to {new_email}. It changes only once that address is confirmed.\n\nIf this was not "
                       f"you, change your password now: {mailer.link('/login')}" + SIGNATURE)


def email_in_use(email):
    """Sent to an address another account already uses, instead of a change link."""
    return mailer.send(email, "Someone tried to use your email address",
                       "Someone asked to move another AtTenDance account to this email address, but it already "
                       "belongs to an account, so nothing was changed." + SIGNATURE)


def email_changed(old_email, user):
    return mailer.send(old_email, "Your AtTenDance email address was changed",
                       f"Hello {user['name']},\n\nYour AtTenDance account now uses {user['email']}. This address "
                       "no longer signs in.\n\nIf you did not do this, contact your organization's administrator."
                       + SIGNATURE)


def owner_recovered(user):
    return mailer.send(user["email"], "Your AtTenDance owner account was recovered",
                       f"Hello {user['name']},\n\nThe platform owner account was recovered from the server's command "
                       "line: it has a new password, its two-step verification and passkeys were removed, and every "
                       "device was "
                       "signed out. Set up two-step verification again when you sign in.\n\nIf you did not do this, "
                       "someone has access to the server: check it now." + SIGNATURE)


def account_disabled(user):
    return mailer.send(user["email"], "Your AtTenDance account was disabled",
                       f"Hello {user['name']},\n\nThe platform owner disabled your AtTenDance account, and every "
                       "device was signed out. Contact your organization if you think this is a mistake." + SIGNATURE)


def account_enabled(user):
    return mailer.send(user["email"], "Your AtTenDance account was enabled again",
                       f"Hello {user['name']},\n\nYour AtTenDance account works again. Sign in: "
                       f"{mailer.link('/login')}" + SIGNATURE)


def mfa_reset(user):
    return mailer.send(user["email"], "Your AtTenDance two-step verification was reset",
                       f"Hello {user['name']},\n\nAt your request, the platform owner removed the two-step "
                       "verification and passkeys of your AtTenDance account and signed out every device. Set it up again from "
                       f"the Security page after you sign in: {mailer.link('/login')}\n\nIf you did not ask for this, "
                       "change your password now and tell the platform owner." + SIGNATURE)


def admin_invitation(email, org, token):
    url = mailer.link("/accept-invite", token=token)
    return mailer.send(email, f"You are invited to administer {org['name']} on AtTenDance",
                       f"Hello,\n\nThe platform owner invited you to be the administrator of {org['name']} on "
                       f"AtTenDance. To accept, open this link:\n\n{url}\n\nIt works once, for "
                       f"{_hours(tokens.ADMIN_INVITE)}. Administrators must use two-step verification with an "
                       "authenticator app on their phone." + SIGNATURE)


def promoted(user, org_name):
    return mailer.send(user["email"], f"You are now an administrator of {org_name}",
                       f"Hello {user['name']},\n\nAn administrator of {org_name} made you an administrator on "
                       "AtTenDance. The next time you open it, you will be asked to set up two-step verification "
                       f"with an authenticator app on your phone.\n\n{mailer.link('/login')}" + SIGNATURE)


def demoted(user, org_name):
    return mailer.send(user["email"], f"You are no longer an administrator of {org_name}",
                       f"Hello {user['name']},\n\nYou are now a member of {org_name} on AtTenDance, no longer an "
                       "administrator. Your attendance history and registered face are unchanged." + SIGNATURE)
