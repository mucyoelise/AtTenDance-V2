"""Gunicorn entry point: gunicorn -c deploy/gunicorn.conf.py (which serves wsgi:app)."""
from app import create_app

app = create_app()
