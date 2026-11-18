"""Error pages, shared by routes, security checks and the app's error handlers."""
from flask import render_template


def apology(message, code=400):
    """Render message as an apology to user."""
    return render_template("apology.html", top=code, bottom=message), code
