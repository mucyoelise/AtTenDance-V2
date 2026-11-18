"""Command-line tools: python -m flask --app app <command>."""
import os
from functools import wraps

import click

from app.models.db import DEFAULT_ORG_ID, data_dir
from app.models.migrations import init_db
from app.security.face_encryption import encryption_enabled
from app.services import accounts, faces, privacy
from app.services.organizations import get_org, get_org_by_slug, set_timezone
from app.services.privacy import audit


def _echo_account_error(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except accounts.AccountError as error:
            raise click.ClickException(str(error)) from None
    return wrapped


_password_option = click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True,
                                help="Prompted for (hidden) if omitted.")


@click.command("init-db")
def init_db_command():
    """Create the database, or upgrade an older one (a backup is made first)."""
    backup = init_db()
    if backup:
        click.echo(f"Database upgraded. The previous file was backed up to {backup}")
    else:
        click.echo("Database is ready.")


@click.command("org-timezone")
@click.argument("zone", required=False)
def org_timezone_command(zone):
    """Show or set the Default organization's time zone, e.g. Africa/Kigali."""
    if not zone:
        click.echo(get_org(DEFAULT_ORG_ID)["timezone"])
        return
    try:
        previous = set_timezone(DEFAULT_ORG_ID, zone)
    except ValueError as error:
        raise click.ClickException(str(error)) from None
    audit("org_timezone_changed", "cli", details={"from": previous, "to": zone}, org_id=DEFAULT_ORG_ID)
    click.echo(f"Time zone changed from {previous} to {zone}.")


@click.command("create-owner")
@click.option("--email", prompt=True)
@click.option("--name", prompt=True)
@_password_option
@_echo_account_error
def create_owner_command(email, name, password):
    """Create the platform owner account. This ends setup mode: ADMIN_PASSWORD
    no longer signs in, and sessions that used it are signed out."""
    user_id = accounts.create_user(email, name, password, owner=True)
    audit("owner_created", "cli", details={"email": accounts.normalize_email(email)}, user_id=user_id)
    click.echo(f"Platform owner {accounts.normalize_email(email)} created. ADMIN_PASSWORD sign-in is now disabled.")


@click.command("create-admin")
@click.option("--email", prompt=True)
@click.option("--name", prompt=True)
@click.option("--org", "org_slug", default="default", show_default=True, help="The organization's slug.")
@_password_option
@_echo_account_error
def create_admin_command(email, name, org_slug, password):
    """Create an administrator account for an active organization."""
    org = get_org_by_slug(org_slug)
    if not org:
        raise click.ClickException(f"No organization with the slug {org_slug!r}.")
    if org["status"] != "active":
        raise click.ClickException(f"{org['name']} is {org['status']}, not active.")
    user_id = accounts.create_org_admin(email, name, password, org["id"])
    audit("admin_created", "cli", details={"email": accounts.normalize_email(email)},
          org_id=org["id"], user_id=user_id)
    click.echo(f"{accounts.normalize_email(email)} is now an administrator of {org['name']}.")


@click.command("reset-password")
@click.option("--email", prompt=True)
@_password_option
@_echo_account_error
def reset_password_command(email, password):
    """Set a new password for an account and sign out all its sessions."""
    user = accounts.find_user(email)
    if not user:
        raise click.ClickException("No account with that email.")
    accounts.set_password(user["id"], password)
    membership = accounts.membership_of(user["id"])
    audit("password_reset", "cli", org_id=membership["org_id"] if membership else None, user_id=user["id"])
    click.echo(f"Password changed for {user['email']}. Their sessions have been signed out.")


@click.command("purge-expired")
def purge_expired_command():
    """Delete attendance and audit records older than the retention policy."""
    counts = privacy.purge_expired()
    click.echo(f"Deleted {counts['attendance']} attendance and {counts['audit']} audit records.")


@click.command("make-cert")
@click.option("--host", "hosts", multiple=True,
              help="Extra host name or IP address the certificate must cover (repeatable).")
@click.option("--days", default=825, show_default=True, help="Validity in days.")
@click.option("--out", "out_dir", default=None, help="Directory for cert.pem and key.pem [DATA_DIR/certs].")
def make_cert_command(hosts, days, out_dir):
    """Create a self-signed HTTPS certificate for serving kiosks on the local network."""
    from app.security.tls import local_addresses, write_self_signed

    out_dir = out_dir or os.path.join(data_dir(), "certs")
    names = ["localhost", "127.0.0.1", *local_addresses(), *hosts]
    cert, key = write_self_signed(out_dir, names, days)
    click.echo(f"Certificate: {cert}\nPrivate key: {key}\nValid for: {', '.join(dict.fromkeys(names))}")
    click.echo("Browsers will warn that it is self-signed; accept it once on each kiosk device.")


faces_cli = click.Group("faces", help="Manage encryption of stored face encodings.")


@faces_cli.command("generate-key")
def faces_generate_key():
    """Print a new FACE_ENCRYPTION_KEY value."""
    from cryptography.fernet import Fernet

    click.echo(Fernet.generate_key().decode())


@faces_cli.command("encrypt")
def faces_encrypt():
    """Encrypt every stored face encoding with FACE_ENCRYPTION_KEY."""
    if not encryption_enabled():
        raise click.ClickException("Set FACE_ENCRYPTION_KEY first (see `faces generate-key`).")
    changed = faces.rewrite_all(encrypt=True)
    audit("faces_encrypted", "cli", details={"rows": changed})
    click.echo(f"Encrypted {changed} face encodings.")


@faces_cli.command("decrypt")
def faces_decrypt():
    """Store every face encoding unencrypted (needs the current key)."""
    changed = faces.rewrite_all(encrypt=False)
    audit("faces_decrypted", "cli", details={"rows": changed})
    click.echo(f"Decrypted {changed} face encodings. You can now remove FACE_ENCRYPTION_KEY.")


@faces_cli.command("status")
def faces_status():
    """Show how many face encodings are encrypted."""
    encrypted, total = faces.encryption_counts()
    click.echo(f"{encrypted} of {total} face encodings are encrypted. "
               f"FACE_ENCRYPTION_KEY is {'set' if encryption_enabled() else 'not set'}.")


COMMANDS = [init_db_command, org_timezone_command, create_owner_command, create_admin_command,
            reset_password_command, purge_expired_command, make_cert_command, faces_cli]
