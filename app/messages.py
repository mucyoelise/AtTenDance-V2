"""Messages shown at the top of the next page, for signed-in users and visitors alike."""
from flask import flash, g, session


def notify(message, category="info"):
    """Show a message on the next page: flashed for signed-in users; for visitors,
    on the page being rendered now, so a visitor never gets a server-side session."""
    if "user_id" in session:
        flash(message, category)
    else:
        g.setdefault("page_messages", []).append((category, message))


def page_messages():
    """Messages for visitors set by notify() during this request."""
    return g.get("page_messages", [])
