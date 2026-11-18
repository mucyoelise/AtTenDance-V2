"""Password hashing (Werkzeug scrypt). The password policy is in app.services.accounts."""
from werkzeug.security import check_password_hash, generate_password_hash

# Checked when an email is unknown, so a failed sign-in takes the same time
# whether or not the account exists.
_DUMMY_HASH = generate_password_hash("not-a-real-password-just-for-timing")


def hash_password(password):
    return generate_password_hash(password)


def verify_password(password_hash, password):
    """True if password matches; with password_hash None, spends the same time and returns False."""
    valid = check_password_hash(password_hash or _DUMMY_HASH, password)
    return bool(password_hash) and valid
