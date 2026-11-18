"""Production server settings: `gunicorn -c deploy/gunicorn.conf.py` (serves wsgi:app).

AtTenDance keeps per-kiosk state, the face cache and the login lockout in
memory, so it must run as ONE worker process; threads serve several kiosks at
once. Face analysis is CPU-bound, so more threads than CPU cores mostly adds
queueing; MAX_PARALLEL_ANALYSES (default: CPU count) caps it in the app.
"""
import os

# Serve wsgi:app from the project folder, whatever folder Gunicorn starts in,
# so .env, attendance.db and flask_session are found as with `flask run`.
chdir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
wsgi_app = "wsgi:app"

try:  # Load .env like `flask run` does (existing environment variables win).
    from dotenv import load_dotenv

    load_dotenv(os.path.join(chdir, ".env"))
except ImportError:
    pass

# V2 default port 8001, next to V1 on 8000. The Docker image sets BIND itself.
bind = os.environ.get("BIND", "0.0.0.0:8001")
workers = 1                      # do not raise: state is per process
worker_class = "gthread"
threads = int(os.environ.get("THREADS", "8"))
timeout = 120
graceful_timeout = 30
accesslog = "-"
errorlog = "-"
# Client address as seen through a reverse proxy, then the direct peer.
access_log_format = '%({x-forwarded-for}i)s %(h)s "%(r)s" %(s)s %(b)s %(L)ss'

certfile = os.environ.get("TLS_CERT") or None
keyfile = os.environ.get("TLS_KEY") or None
if bool(certfile) != bool(keyfile):
    raise SystemExit("Set both TLS_CERT and TLS_KEY, or neither.")
if certfile:
    # Secure cookies only make sense when the browser talks HTTPS to us.
    os.environ.setdefault("SESSION_COOKIE_SECURE", "1")
