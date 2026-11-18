"""Sending email: account verification, password resets and other notices.

Settings come from app.config (MAIL_* and PUBLIC_BASE_URL in .env). Messages
are plain text. Header values are checked by the standard library, which
refuses line breaks, so a name or address cannot add headers. Credentials are
never logged.
"""
import itertools
import logging
import os
import secrets
import smtplib
import ssl
from datetime import datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from urllib.parse import urlencode

from app import config
from app.models.db import data_dir

log = logging.getLogger(__name__)
_sequence = itertools.count()


def link(path, **params):
    """An absolute link to a page of this site, for an email."""
    query = f"?{urlencode(params)}" if params else ""
    return f"{config.PUBLIC_BASE_URL}{path}{query}"


def outbox_dir():
    return os.path.join(data_dir(), "outbox")


def build(to, subject, body):
    message = EmailMessage()
    message["From"] = config.MAIL_FROM
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = format_datetime(datetime.now().astimezone())
    message["Message-ID"] = make_msgid(domain="attendance.local")
    # Plain-ASCII text is sent as-is ("7bit"), so links stay readable even in the raw
    # .eml file; anything else (e.g. an accented name) uses quoted-printable.
    plain = body.isascii() and all(len(line) <= 998 for line in body.splitlines())
    message.set_content(body, cte="7bit" if plain else "quoted-printable")
    return message


def _write_file(message):
    folder = outbox_dir()
    os.makedirs(folder, mode=0o700, exist_ok=True)
    # Sorted by name = sorted by sending time (microseconds, then a sequence number).
    name = f"{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}-{next(_sequence):06d}-{secrets.token_hex(4)}.eml"
    path = os.path.join(folder, name)
    # The message may hold a sign-in or reset link: readable by this user only.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(bytes(message))
    log.info("Email to %s saved as %s", message["To"], path)


def _send_smtp(message):
    context = ssl.create_default_context()
    if config.MAIL_SECURITY == "ssl":
        server = smtplib.SMTP_SSL(config.MAIL_SERVER, config.MAIL_PORT, timeout=config.MAIL_TIMEOUT, context=context)
    else:
        server = smtplib.SMTP(config.MAIL_SERVER, config.MAIL_PORT, timeout=config.MAIL_TIMEOUT)
    with server:
        if config.MAIL_SECURITY == "starttls":
            server.starttls(context=context)
        if config.MAIL_USERNAME:
            server.login(config.MAIL_USERNAME, config.MAIL_PASSWORD)
        server.send_message(message)


def send(to, subject, body):
    """Send one email. Returns True if it was handed over, False if sending failed
    (the failure is logged; callers show the same message either way)."""
    try:
        message = build(to, subject, body)
    except ValueError:
        log.error("Refused to build an email with an invalid header (to %r)", to)
        return False
    try:
        if config.MAIL_BACKEND == "file":
            _write_file(message)
        elif config.MAIL_BACKEND == "console":
            log.warning("Email (MAIL_BACKEND=console, development only):\n%s", message.as_string())
        else:
            _send_smtp(message)
    except (OSError, smtplib.SMTPException) as error:
        log.error("Could not send email to %s via %s: %s", to, config.MAIL_BACKEND, type(error).__name__)
        return False
    return True
