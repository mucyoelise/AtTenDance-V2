"""Command-line tools: python -m flask --app app <command>."""
import os

import click

from app.models.db import DEFAULT_ORG_ID, data_dir
from app.models.migrations import init_db
from app.security.face_encryption import encryption_enabled
from app.services import faces, owner, privacy
from app.services.organizations import get_org, set_timezone
from app.services.privacy import audit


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


def _link_for(path, token):
    from app.services import mailer
    return mailer.link(path, token=token)


@click.command("setup-token")
def setup_token_command():
    """Print a one-time link (valid 60 minutes) to create the platform owner on the web.
    Works only while no platform owner exists."""
    try:
        token = owner.issue_setup_token()
    except owner.OwnerError as error:
        raise click.ClickException(str(error)) from None
    audit("owner_setup_link_issued", "cli")
    click.echo("Open this link in a browser within 60 minutes to create the platform owner (it works once):")
    click.echo(_link_for("/setup", token))
    click.echo("If PUBLIC_BASE_URL is not this server's address, replace the beginning of the link.")


@click.command("recover-owner")
@click.option("--email", prompt=True, help="The platform owner's email address.")
def recover_owner_command(email):
    """Emergency: print a one-time link (valid 30 minutes) that sets a new owner password
    and removes their two-step verification."""
    try:
        user, token = owner.issue_recovery_token(email)
    except owner.OwnerError as error:
        raise click.ClickException(str(error)) from None
    audit("owner_recovery_link_issued", "cli", user_id=user["id"])
    click.echo(f"Open this link within 30 minutes to recover {user['email']} (it works once):")
    click.echo(_link_for("/recover-owner", token))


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


COMMANDS = [init_db_command, org_timezone_command, setup_token_command, recover_owner_command,
            purge_expired_command, make_cert_command, faces_cli]
