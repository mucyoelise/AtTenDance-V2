"""Camera input: the server's own webcam stream, and images uploaded by browsers."""
import logging
import threading
import time

import cv2
import numpy as np

log = logging.getLogger(__name__)

JPEG_QUALITY = 80


# Boxes from an analysis older than this are not drawn (the face may have left).
ANNOTATION_MAX_AGE = 1.5


def draw_annotations(frame, annotations):
    for annotation in annotations:
        top, right, bottom, left = annotation.location
        cv2.rectangle(frame, (left, top), (right, bottom), annotation.color, 2)
        cv2.rectangle(frame, (left, bottom - 30), (right, bottom), annotation.color, cv2.FILLED)
        cv2.putText(frame, annotation.label, (left + 6, bottom - 8),
                    cv2.FONT_HERSHEY_DUPLEX, 0.7, (255, 255, 255), 1, cv2.LINE_AA)


class FrameAnalyzer:
    """Runs a slow processor on the newest frame in a background thread.

    The stream never waits for analysis: while the processor is busy, frames
    are streamed without being analysed, and the most recent annotations are
    drawn on every frame.
    """

    def __init__(self, processor):
        self._processor = processor
        self._condition = threading.Condition()
        self._pending = None
        self._busy = False
        self._stopped = False
        self._annotations = []
        self._annotated_at = 0.0
        self._thread = threading.Thread(target=self._run, name="frame-analyzer", daemon=True)
        self._thread.start()

    def submit(self, frame):
        """Offer a frame; it is copied only if the analyser is free to take it."""
        with self._condition:
            if self._busy or self._pending is not None or self._stopped:
                return False
            self._pending = frame.copy()
            self._condition.notify()
            return True

    def annotations(self):
        with self._condition:
            if time.monotonic() - self._annotated_at > ANNOTATION_MAX_AGE:
                return []
            return list(self._annotations)

    def wait_idle(self, timeout=5.0):
        """Block until the analyser has no work (used by tests)."""
        deadline = time.monotonic() + timeout
        with self._condition:
            while (self._busy or self._pending is not None) and time.monotonic() < deadline:
                self._condition.wait(0.01)
            return not (self._busy or self._pending is not None)

    def stop(self):
        with self._condition:
            self._stopped = True
            self._condition.notify_all()
        if self._thread is not threading.current_thread():
            self._thread.join(timeout=5)

    def _run(self):
        while True:
            with self._condition:
                while self._pending is None and not self._stopped:
                    self._condition.wait()
                if self._stopped:
                    return
                frame, self._pending = self._pending, None
                self._busy = True
            try:
                annotations = self._processor(frame) or []
            except Exception:
                log.exception("Frame analysis failed")
                annotations = []
            with self._condition:
                self._annotations = annotations
                self._annotated_at = time.monotonic()
                self._busy = False
                self._condition.notify_all()


class VideoCamera(object):
    def __init__(self, processor=None, source=0):
        self.video = cv2.VideoCapture(source)
        self.analyzer = FrameAnalyzer(processor) if processor else None
        self.closed = False

    def close(self):
        if not self.closed:
            self.closed = True
            if self.analyzer:
                self.analyzer.stop()
            self.video.release()

    def frames(self):
        try:
            while True:
                frame = self.get_frame()
                if frame is None:
                    break
                yield (b'--frame\r\nContent-Type: image/jpeg\r\n\r\n' + frame + b'\r\n')
        finally:
            self.close()

    def get_frame(self):
        success, frame = self.video.read()
        if not success:
            return None
        if self.analyzer:
            self.analyzer.submit(frame)
            draw_annotations(frame, self.analyzer.annotations())

        ret, jpeg = cv2.imencode('.jpg', frame, [cv2.IMWRITE_JPEG_QUALITY, JPEG_QUALITY])
        return jpeg.tobytes() if ret else None


# Largest frame side analysed; bigger frames are scaled down first.
MAX_FRAME_SIDE = 1280
FRAME_TYPES = {"image/jpeg", "image/png", "image/webp"}


class FrameError(Exception):
    def __init__(self, status, error, message):
        super().__init__(message)
        self.status, self.error, self.message = status, error, message


def decode_image(data, mimetype):
    """Decode one uploaded camera image into a BGR array, scaled down if very large."""
    if mimetype not in FRAME_TYPES:
        raise FrameError(415, "unsupported", "Send a JPEG, PNG or WebP image.")
    frame = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR) if data else None
    if frame is None:
        raise FrameError(400, "unreadable", "The camera image could not be read.")
    height, width = frame.shape[:2]
    scale = MAX_FRAME_SIDE / max(height, width)
    if scale < 1:
        frame = cv2.resize(frame, (int(width * scale), int(height * scale)), interpolation=cv2.INTER_AREA)
    return frame
