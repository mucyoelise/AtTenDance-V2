import os
import re
import threading

import cv2
import numpy as np
import pytest
from cryptography import x509

from app.security import tls
from app import config as app_config
from app.models import db as db_module
from app.recognition import kiosk as kiosk_mod
from app.recognition import pipeline as pipeline_mod
from app.routes import kiosk as kiosk_routes
from app.security import throttle
from app.services import attendance as attendance_service
from conftest import flask_app
import app as app_package
from conftest import add_member_person, add_person, csrf_from, fake_encoding, make_user, sign_in


def jpeg(width=320, height=240, seed=0):
    image = np.random.default_rng(seed).integers(0, 255, (height, width, 3), dtype=np.uint8)
    return cv2.imencode(".jpg", image)[1].tobytes()


def smooth_jpeg(width, height):
    """A gradient compresses well, so even large frames stay under the upload limit."""
    row = np.linspace(0, 255, width, dtype=np.uint8)
    image = np.dstack([np.tile(row, (height, 1))] * 3)
    return cv2.imencode(".jpg", image)[1].tobytes()


def camera_token(client, page="/attendance"):
    """The CSRF token the camera script sends (or, on pages without a camera, the form token)."""
    html = client.get(page).get_data(as_text=True)
    return re.search(r'(?:data-csrf|name="csrf_token" value)="([^"]+)"', html).group(1)


@pytest.fixture
def member(client, db):
    """A signed-in member whose face (fake encoding 1) is registered: who may check in."""
    client.person_id = add_member_person(client, db, "Ana", "Uwase", None, fake_encoding(1))
    return client


OPEN_WINDOW = {"state": "open", "message": "Your organization has no schedule, so check-in is open."}


def post_frame(client, token, body=None, kind="attendance", content_type="image/jpeg"):
    return client.post(f"/api/frames/{kind}", data=jpeg() if body is None else body,
                       headers={"Content-Type": content_type, "X-CSRF-Token": token})


# ---------------------------------------------------------------- camera source

def test_browser_camera_is_the_default(member):
    html = member.get("/attendance").get_data(as_text=True)
    assert "data-browser-camera" in html and "camera.js" in html
    assert "/video_feed/" not in html


def test_server_camera_mode_keeps_the_stream(member, monkeypatch):
    monkeypatch.setattr(app_config, "CAMERA_SOURCE", "server")
    html = member.get("/attendance").get_data(as_text=True)
    assert "/video_feed/attendance" in html and 'class="camera-live"' not in html


def test_register_page_uses_browser_camera(admin):
    html = admin.get("/register").get_data(as_text=True)
    assert 'data-endpoint="/api/frames/register"' in html


# ---------------------------------------------------------------- frame API

def test_attendance_frame_without_faces(member):
    response = post_frame(member, camera_token(member))
    assert response.status_code == 200
    assert response.get_json() == {"faces": [], "width": 320, "height": 240,
                                   "status": {"state": "idle", "done": False, "window": OPEN_WINDOW}}


def test_attendance_frames_check_a_person_in(member, db, monkeypatch):
    client, pid = member, member.person_id
    monkeypatch.setattr(attendance_service, "LIVENESS_CHALLENGES", None)
    monkeypatch.setattr(pipeline_mod, "detect_faces", lambda frame: (frame, [(20, 120, 120, 20)]))
    monkeypatch.setattr(pipeline_mod, "encode_faces", lambda rgb, locs, jitters=1: [fake_encoding(1)])
    token = camera_token(client)
    for _ in range(kiosk_mod.CONFIRM_FRAMES):
        data = post_frame(client, token).get_json()
    assert data["faces"] == [{"box": [20, 120, 120, 20], "label": "Ana U. - checked in", "color": "#2e944b"}]
    assert data["status"]["state"] == "confirmed" and data["status"]["name"] == "Ana U."
    assert data["status"]["done"] is True, "a first-time check-in enables Done"
    assert db.execute("SELECT person_id FROM attendance")[0]["person_id"] == pid


def test_large_frames_are_scaled_down(member):
    client = member
    data = post_frame(client, camera_token(client), body=smooth_jpeg(2560, 1440)).get_json()
    assert (data["width"], data["height"]) == (1280, 720)


def test_frame_rejections(member):
    client = member
    token = camera_token(client)
    assert post_frame(client, "wrong").status_code == 400
    assert post_frame(client, "wrong").get_json()["error"] == "expired"
    assert post_frame(client, token, body=b"hello", content_type="text/plain").status_code == 415
    assert post_frame(client, token, body=b"not an image").status_code == 400
    assert post_frame(client, token, body=b"").status_code == 400
    too_big = post_frame(client, token, body=b"\0" * (flask_app.config["MAX_CONTENT_LENGTH"] + 1))
    assert too_big.status_code == 413 and too_big.get_json()["error"] == "too_large"


def test_one_frame_at_a_time_per_browser(member):
    client = member
    token = camera_token(client)
    with client.session_transaction() as sess:
        lock = kiosk_routes._frame_locks.get(sess["attendance_token"])
    with lock:
        response = post_frame(client, token)
    assert response.status_code == 429 and response.get_json()["error"] == "busy"
    assert post_frame(client, token).status_code == 200


def test_busy_server_asks_to_retry(member, monkeypatch):
    client = member
    token = camera_token(client)
    monkeypatch.setattr(kiosk_routes, "_analysis_slots", threading.BoundedSemaphore(1))
    kiosk_routes._analysis_slots.acquire()
    monkeypatch.setattr(kiosk_routes._analysis_slots, "acquire", lambda timeout=None: False)
    assert post_frame(client, token).status_code == 503


def test_register_frames_need_admin_and_report_progress(admin, monkeypatch):
    anonymous = flask_app.test_client()
    assert post_frame(anonymous, camera_token(anonymous, "/login"), kind="register").status_code == 401

    token = camera_token(admin, "/register")
    textured = np.random.default_rng(0).integers(60, 200, (300, 300, 3), dtype=np.uint8)
    monkeypatch.setattr(pipeline_mod, "detect_faces", lambda frame: (frame, [(50, 250, 250, 50)]))
    monkeypatch.setattr(pipeline_mod, "encode_faces", lambda rgb, locs, jitters=1: [fake_encoding(9)])
    body = cv2.imencode(".png", textured)[1].tobytes()
    data = post_frame(admin, token, body=body, kind="register", content_type="image/png").get_json()
    assert data["faces"][0]["label"] == "Captured 1/5"
    assert data["status"]["samples"] == 1 and data["status"]["ready"] is False


# ---------------------------------------------------------------- serving

def test_health_check(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"
    assert response.get_json()["version"] == app_package.APP_VERSION


# ---------------------------------------------------------------- V2 separation

ROOT = app_package.PROJECT_DIR


def test_version_is_v2():
    assert app_package.APP_VERSION.startswith("2.")


def test_session_cookie_is_separate_from_v1(client, db):
    make_user("ana@example.org", role="admin")
    sign_in(client, "ana@example.org")
    assert client.get_cookie("attendance_v2_session") is not None
    assert client.get_cookie("session") is None


def test_v2_ports_differ_from_v1():
    import runpy

    flaskenv = open(os.path.join(ROOT, ".flaskenv")).read()
    assert "FLASK_RUN_PORT=5001" in flaskenv
    os.environ.pop("BIND", None)
    assert runpy.run_path(os.path.join(ROOT, "deploy", "gunicorn.conf.py"))["bind"].endswith(":8001")
    compose = open(os.path.join(ROOT, "docker-compose.yml")).read()
    assert "name: attendance-v2" in compose
    assert '"80:80"' not in compose and '"443:443"' not in compose
    assert "attendance-v2-data:/data" in compose


def test_security_headers(client):
    headers = client.get("/").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "camera=(self)" in headers["Permissions-Policy"]
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert "Strict-Transport-Security" not in headers, "HSTS only over HTTPS"
    assert "Strict-Transport-Security" in client.get("/", base_url="https://localhost").headers


def test_proxy_headers_ignored_unless_trusted(client):
    client.post("/login", data={"password": "nope", "csrf_token": csrf_from(client)},
                headers={"X-Forwarded-For": "203.0.113.9"})
    assert "127.0.0.1" in throttle._login_failures and "203.0.113.9" not in throttle._login_failures


def test_trusted_proxy_passes_client_address():
    from flask import Flask, request
    from werkzeug.middleware.proxy_fix import ProxyFix

    probe = Flask("probe")
    probe.wsgi_app = ProxyFix(probe.wsgi_app, x_for=1, x_proto=1, x_host=1)
    probe.add_url_rule("/", view_func=lambda: request.remote_addr)
    assert probe.test_client().get("/", headers={"X-Forwarded-For": "203.0.113.9"}).text == "203.0.113.9"


def test_make_cert(tmp_path):
    out = tmp_path / "certs"
    result = flask_app.test_cli_runner().invoke(
        args=["make-cert", "--out", str(out), "--host", "kiosk.local", "--host", "10.0.0.5", "--days", "30"])
    assert result.exit_code == 0, result.output
    cert = x509.load_pem_x509_certificate((out / "cert.pem").read_bytes())
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "kiosk.local" in names.get_values_for_type(x509.DNSName)
    assert {str(ip) for ip in names.get_values_for_type(x509.IPAddress)} >= {"127.0.0.1", "10.0.0.5"}
    assert oct(os.stat(out / "key.pem").st_mode & 0o777) == "0o600"


def test_local_addresses_exclude_loopback():
    assert all(not a.startswith("127.") for a in tls.local_addresses())


def test_data_dir_controls_database_location(monkeypatch, tmp_path):
    monkeypatch.delenv("ATTENDANCE_DB", raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    assert db_module.database_path() == str(tmp_path / "attendance.db")


def test_gunicorn_config_is_single_worker():
    import runpy

    config = runpy.run_path(os.path.join(app_package.PROJECT_DIR, "deploy", "gunicorn.conf.py"))
    assert config["workers"] == 1 and config["worker_class"] == "gthread"
