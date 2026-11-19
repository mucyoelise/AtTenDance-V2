"""Passkeys (WebAuthn): signing in with a fingerprint, face or device PIN instead of a
password and code.

- A passkey is a key pair made by the person's device or password manager. Only
  the public key is stored here, so a copy of the database cannot sign anyone in.
  A passkey only works on this site's address, which makes it phishing-resistant.
- Sign-in requires user verification (fingerprint, face or PIN on the device), so
  a passkey counts as two factors: it replaces the password and the
  authenticator-app code. Owners and admins still keep their authenticator app
  set up, as their way back in if they lose the device.
- Challenges are random and single-use. For sign-in, where the visitor has no
  server-side session, the challenge is a one-time token (tokens.PASSKEY_LOGIN,
  5 minutes; only its hash is stored). For adding a passkey, the route keeps the
  challenge in the signed-in session.
- The site's address comes from PUBLIC_BASE_URL. Browsers allow passkeys only on
  HTTPS or on http://localhost, and only on a domain name (not an IP address).
"""
import base64
import ipaddress
import json
import secrets
from datetime import datetime
from urllib.parse import urlsplit

import webauthn
from webauthn.helpers import parse_authentication_credential_json, parse_registration_credential_json
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidJSONStructure, InvalidRegistrationResponse
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from app import config
from app.models import passkeys as passkeys_model
from app.models.db import transaction
from app.services import accounts, tokens

RP_NAME = "AtTenDance"
MAX_PER_ACCOUNT = 10
NAME_MAX_LENGTH = 50
TIMEOUT_MS = 120_000
CHALLENGE_SECONDS = 5 * 60
CREDENTIAL_MAX_BYTES = 16_384


class PasskeyError(ValueError):
    """A user-facing reason a passkey could not be added or used."""


def _now():
    return datetime.now().isoformat(timespec="seconds")


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---------------------------------------------------------------- this site

def relying_party():
    """(rp_id, origin) from PUBLIC_BASE_URL, or None if browsers would refuse passkeys there."""
    parts = urlsplit(config.PUBLIC_BASE_URL)
    host = (parts.hostname or "").lower()
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None              # WebAuthn needs a domain name, not an IP address
    except ValueError:
        pass
    if parts.scheme != "https" and host != "localhost":
        return None              # a secure context: HTTPS, or localhost for development
    origin = f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")
    return host, origin


def available():
    return relying_party() is not None


def _rp():
    rp = relying_party()
    if not rp:
        raise PasskeyError("Passkeys need this site on HTTPS with a domain name (PUBLIC_BASE_URL).")
    return rp


# ---------------------------------------------------------------- adding a passkey

def of_user(user_id):
    return passkeys_model.of_user(user_id)


def registration_options(user):
    """Options for navigator.credentials.create(), and the challenge the route keeps
    in the session. Returns (options_json, challenge)."""
    rp_id, _ = _rp()
    existing = passkeys_model.of_user(user["id"])
    if len(existing) >= MAX_PER_ACCOUNT:
        raise PasskeyError(f"You already have {MAX_PER_ACCOUNT} passkeys. Remove one first.")
    handle = user["passkey_handle"]
    if not handle:
        handle = secrets.token_bytes(32)
        passkeys_model.set_handle(user["id"], handle)
    challenge = secrets.token_bytes(32)
    options = webauthn.generate_registration_options(
        rp_id=rp_id, rp_name=RP_NAME, user_id=handle, user_name=user["email"], user_display_name=user["name"],
        challenge=challenge, timeout=TIMEOUT_MS,
        # Discoverable ("resident") keys, so signing in needs no email; and the device
        # must check that it is really the person (fingerprint, face or PIN).
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=bytes(p["credential_id"])) for p in existing])
    return webauthn.options_to_json(options), _b64(challenge)


def check_name(name):
    name = " ".join((name or "").split())
    if not name:
        raise PasskeyError("Give the passkey a name, such as the device it is on.")
    if len(name) > NAME_MAX_LENGTH:
        raise PasskeyError(f"Use at most {NAME_MAX_LENGTH} characters for the name.")
    return name


def register(user, credential_json, challenge, name):
    """Check the browser's answer to registration_options() and store the passkey."""
    rp_id, origin = _rp()
    name = check_name(name)
    if not challenge or not credential_json or len(credential_json) > CREDENTIAL_MAX_BYTES:
        raise PasskeyError("Adding the passkey took too long or was interrupted. Try again.")
    try:
        credential = parse_registration_credential_json(credential_json)
        verified = webauthn.verify_registration_response(
            credential=credential, expected_challenge=_unb64(challenge), expected_rp_id=rp_id,
            expected_origin=origin, require_user_verification=True)
    except (InvalidRegistrationResponse, InvalidJSONStructure, ValueError) as error:
        raise PasskeyError("The passkey could not be checked. Try again.") from error
    if passkeys_model.find(verified.credential_id):
        raise PasskeyError("This passkey is already registered.")
    transports = [t.value if hasattr(t, "value") else str(t) for t in (credential.response.transports or [])]
    with transaction():
        if len(passkeys_model.of_user(user["id"])) >= MAX_PER_ACCOUNT:
            raise PasskeyError(f"You already have {MAX_PER_ACCOUNT} passkeys. Remove one first.")
        try:
            return passkeys_model.add(user["id"], verified.credential_id, verified.credential_public_key,
                                      verified.sign_count, name, bool(verified.credential_backed_up),
                                      json.dumps(transports), _now())
        except ValueError:   # registered at the same moment (UNIQUE)
            raise PasskeyError("This passkey is already registered.") from None


def remove(user_id, passkey_id):
    """Delete one of the account's own passkeys. Returns its name."""
    passkey = passkeys_model.get(user_id, passkey_id)
    if not passkey or not passkeys_model.delete(user_id, passkey_id):
        raise PasskeyError("That passkey does not exist.")
    return passkey["name"]


def remove_all(user_id):
    return passkeys_model.delete_all(user_id)


# ---------------------------------------------------------------- signing in

def authentication_options():
    """Options for navigator.credentials.get(), with a single-use challenge (no session)."""
    rp_id, _ = _rp()
    challenge = tokens.issue(tokens.PASSKEY_LOGIN, minutes=CHALLENGE_SECONDS // 60, replace=False)
    options = webauthn.generate_authentication_options(
        rp_id=rp_id, challenge=challenge.encode("ascii"), timeout=TIMEOUT_MS,
        user_verification=UserVerificationRequirement.REQUIRED)
    return webauthn.options_to_json(options)


def authenticate(credential_json):
    """Check a sign-in answer. Returns the account it belongs to; raises PasskeyError.

    The challenge in the answer is used up first, so an answer cannot be replayed
    whether or not the rest of it is valid.
    """
    rp_id, origin = _rp()
    failure = PasskeyError("That passkey did not work. Try again, or sign in with your password.")
    if not credential_json or len(credential_json) > CREDENTIAL_MAX_BYTES:
        raise failure
    try:
        credential = parse_authentication_credential_json(credential_json)
        client_data = json.loads(credential.response.client_data_json)
        challenge = _unb64(client_data["challenge"]).decode("ascii")
    except (InvalidJSONStructure, ValueError, KeyError, TypeError, UnicodeDecodeError):
        raise failure from None
    if not tokens.consume(tokens.PASSKEY_LOGIN, challenge):
        raise PasskeyError("The sign-in took too long. Try again.")
    passkey = passkeys_model.find(credential.raw_id)
    if not passkey:
        raise PasskeyError("This passkey is not registered here (it may have been removed).")
    user = accounts.get_user(passkey["user_id"])
    handle = credential.response.user_handle
    if not user or (handle and bytes(handle) != bytes(user["passkey_handle"] or b"")):
        raise failure
    try:
        verified = webauthn.verify_authentication_response(
            credential=credential, expected_challenge=challenge.encode("ascii"), expected_rp_id=rp_id,
            expected_origin=origin, credential_public_key=bytes(passkey["public_key"]),
            credential_current_sign_count=passkey["sign_count"], require_user_verification=True)
    except InvalidAuthenticationResponse:
        raise failure from None
    passkeys_model.record_use(passkey["id"], verified.new_sign_count, bool(verified.credential_backed_up), _now())
    return user, passkey
