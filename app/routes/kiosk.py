"""Member check-in, camera uploads from browsers, and the server-camera stream.

Checking in needs a signed-in, approved member with a registered face. A
frame only counts if it matches that member's own face, and only while the
organization's check-in window is open (checked for every frame and again
when the check-in is recorded).
"""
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
from app.security.auth import active_membership, current_org_id, current_user, is_org_admin, member_required
from app.services import attendance, people
from app.services.faces import galleries, own_face_gallery
from app.services.people import enrollments
from app.services.organizations import org_today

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


def member_person():
    """The signed-in member's own registered person record, or None."""
    user = current_user()
    if user is None or active_membership() is None:
        return None
    return people.of_user(current_org_id(), user["id"])


def window_status(window):
    return {"state": window["state"], "message": window["message"]}


@bp.route("/attendance")
@member_required
def attendance_page():
    org_id = current_org_id()
    person = member_person()
    today = org_today(org_id)
    checked_in = attendance.time_checked_in(person["id"], today) if person else None
    window = attendance.check_in_window(org_id)
    if person and person["samples"] and not checked_in and window["state"] == "open":
        session_token("attendance_token")
    return render_template("attendance.html", person=person, checked_in=checked_in, window=window,
                           upcoming=attendance.upcoming_sessions(org_id), today=today)


@bp.route("/attendance/status")
@member_required
def attendance_status():
    status = kiosk_status(attendance.kiosks.get(session_token("attendance_token")))
    status["window"] = window_status(attendance.check_in_window(current_org_id()))
    return jsonify(status)


@bp.route("/api/frames/attendance", methods=["POST"])
def attendance_frame():
    if current_user() is None or active_membership() is None:
        return jsonify(error="login", message="Sign in again to check in."), 401
    person = member_person()
    if not person or not person["samples"]:
        return jsonify(error="no_face", message="Register your face before checking in."), 403
    token = session_token("attendance_token")
    kiosk = attendance.kiosks.get(token)
    window = attendance.check_in_window(current_org_id())
    if window["state"] != "open":
        status = kiosk_status(kiosk)
        status["window"] = window_status(window)
        return jsonify(error="closed", message=window["message"], status=status), 403
    gallery = own_face_gallery(current_org_id(), person["id"])
    payload, code = analyse_frame(token, lambda: make_attendance_processor(gallery, kiosk))
    payload["status"] = kiosk_status(kiosk)
    payload["status"]["window"] = window_status(window)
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
@member_required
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
    return redirect(url_for("kiosk.attendance_page"))


@bp.route("/video_feed/<mode>")
def video_feed(mode):
    # Only stream the server's own webcam when the app is set up to use it;
    # otherwise nobody may open it (the default is each browser's camera).
    if config.CAMERA_SOURCE != "server" or mode not in {"attendance", "register", "self"}:
        return apology("Unknown camera mode.", 404)
    if mode == "register" and not is_org_admin():
        return redirect(url_for("auth.login", next=request.path))
    if mode in {"self", "attendance"} and (current_user() is None or active_membership() is None):
        return redirect(url_for("auth.login", next=request.path))
    if mode == "attendance":
        person = member_person()
        if not person or not person["samples"]:
            return apology("Register your face before checking in.", 403)
        window = attendance.check_in_window(current_org_id())
        if window["state"] != "open":
            return apology(window["message"], 403)
        processor = make_attendance_processor(own_face_gallery(current_org_id(), person["id"]),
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
