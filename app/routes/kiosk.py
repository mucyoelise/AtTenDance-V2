"""The check-in page, camera uploads from browsers, and the server-camera stream."""
import threading

import cv2
from flask import Blueprint, Response, flash, jsonify, redirect, render_template, request, session, url_for

from app import config
from app.recognition.camera import FrameError, VideoCamera, decode_image
from app.recognition.kiosk import SessionRegistry
from app.recognition.pipeline import hex_color, make_attendance_processor, make_registration_processor
from app.errors import apology
from app.routes.helpers import clock_time, session_token
from app.routes.members import SELF_ENROLL_TOKEN, masked_enrollment_status
from app.security.auth import active_membership, current_org_id, current_user, is_org_admin, kiosk_org_id
from app.services import attendance
from app.services.faces import galleries
from app.services.people import enrollments

bp = Blueprint("kiosk", __name__)

# One frame at a time per browser, so a slow analysis never runs twice in parallel
# for the same kiosk state.
_frame_locks = SessionRegistry(threading.Lock)
# Frames analysed at the same time across all kiosks; extra frames are told to retry.
_analysis_slots = threading.BoundedSemaphore(config.MAX_PARALLEL_ANALYSES)


def kiosk_status(kiosk):
    """The kiosk's status for the page, with whether Done is available."""
    status = kiosk.status()
    if "time" in status:
        status["time"] = clock_time(status["time"])
    status["done"] = attendance.finishable_confirmation(kiosk) is not None
    return status


def analyse_frame(token, make_processor):
    """Run one uploaded frame through a processor. Returns (payload, status code)."""
    lock = _frame_locks.get(token)
    if not lock.acquire(blocking=False):
        return {"error": "busy", "message": "Still analysing the previous image."}, 429
    try:
        frame = decode_image(request.get_data(cache=False), request.mimetype)
        if not _analysis_slots.acquire(timeout=2):
            return {"error": "busy", "message": "The server is busy. Retrying."}, 503
        try:
            annotations = make_processor()(frame)
        finally:
            _analysis_slots.release()
    except FrameError as error:
        return {"error": error.error, "message": error.message}, error.status
    finally:
        lock.release()
    height, width = frame.shape[:2]
    return {"width": width, "height": height,
            "faces": [{"box": list(a.location), "label": a.label, "color": hex_color(a.color)} for a in annotations]}, 200


@bp.route("/attendance")
def attendance_page():
    session_token("attendance_token")
    return render_template("attendance.html")


@bp.route("/attendance/status")
def attendance_status():
    return jsonify(kiosk_status(attendance.kiosks.get(session_token("attendance_token"))))


@bp.route("/api/frames/attendance", methods=["POST"])
def attendance_frame():
    token = session_token("attendance_token")
    kiosk = attendance.kiosks.get(token)
    payload, code = analyse_frame(token, lambda: make_attendance_processor(galleries.for_org(kiosk_org_id()), kiosk))
    payload["status"] = kiosk_status(kiosk)
    return jsonify(payload), code


@bp.route("/api/frames/register", methods=["POST"])
def register_frame():
    if not is_org_admin():
        return jsonify(error="login", message="Log in again to continue registering."), 401
    token = session_token("enroll_token")
    enrollment = enrollments.get(token)
    payload, code = analyse_frame(token, lambda: make_registration_processor(galleries.for_org(current_org_id()),
                                                                             enrollment))
    payload["status"] = enrollment.status()
    return jsonify(payload), code


@bp.route("/api/frames/self", methods=["POST"])
def self_enroll_frame():
    """Camera frames for a member registering their own face."""
    if current_user() is None or active_membership() is None:
        return jsonify(error="login", message="Log in again to continue registering."), 401
    token = session_token(SELF_ENROLL_TOKEN)
    enrollment = enrollments.get(token)
    payload, code = analyse_frame(token, lambda: make_registration_processor(galleries.for_org(current_org_id()),
                                                                             enrollment))
    payload["status"] = masked_enrollment_status(enrollment.status())
    return jsonify(payload), code


@bp.route("/attendance/done", methods=["GET", "POST"])
def attendance_done():
    if request.method == "GET":
        # Done is a form button; an old link or bookmark just reopens the kiosk.
        return redirect(url_for("kiosk.attendance_page"))
    token = session.get("attendance_token")
    kiosk = attendance.kiosks.get(token, create=False) if token else None
    confirmation = attendance.finishable_confirmation(kiosk)
    if not confirmation:
        # Keep the kiosk session so the person can still check in from the same page.
        latest = attendance.latest_confirmation(kiosk)
        if latest and latest.already:
            flash(f"{latest.name}, you were already checked in today, so there is nothing new to confirm.", "warning")
        else:
            flash("We couldn't confirm your attendance. Please try again and wait until your name appears.", "warning")
        return redirect(url_for("kiosk.attendance_page"))
    session.pop("attendance_token", None)
    attendance.kiosks.discard(token)
    flash(f"Your attendance has been received, {confirmation.name}. Thank you!", "success")
    return redirect(url_for("public.index"))


@bp.route("/video_feed/<mode>")
def video_feed(mode):
    if mode not in {"attendance", "register", "self"}:
        return apology("Unknown camera mode.", 404)
    if mode == "register" and not is_org_admin():
        return redirect(url_for("auth.login", next=request.path))
    if mode == "self" and (current_user() is None or active_membership() is None):
        return redirect(url_for("auth.login", next=request.path))
    if mode == "attendance":
        processor = make_attendance_processor(galleries.for_org(kiosk_org_id()),
                                              attendance.kiosks.get(session_token("attendance_token")))
    elif mode == "self":
        processor = make_registration_processor(galleries.for_org(current_org_id()),
                                                enrollments.get(session_token(SELF_ENROLL_TOKEN)))
    else:
        processor = make_registration_processor(galleries.for_org(current_org_id()),
                                                enrollments.get(session_token("enroll_token")))
    try:
        camera = VideoCamera(processor)
        if not camera.video.isOpened():
            camera.close()
            return Response("Camera could not be opened. Check that it is connected and available.", status=503, mimetype="text/plain")
    except (cv2.error, OSError):
        return Response("Camera could not be opened. Check that it is connected and available.", status=503, mimetype="text/plain")
    return Response(camera.frames(), mimetype="multipart/x-mixed-replace; boundary=frame", headers={"Cache-Control": "no-store"})
