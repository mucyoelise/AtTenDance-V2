// Browser camera for the kiosk and registration pages (CAMERA_SOURCE=browser).
//
// Opens the camera of the device showing the page, sends one JPEG frame at a
// time to the server for analysis, draws the returned face boxes over the
// mirrored preview, and passes the returned status to the page as a
// "camera-status" event. The next frame is only sent after the previous answer
// arrives, so a slow server is never flooded.
(() => {
  const root = document.querySelector("[data-browser-camera]");
  if (!root) return;

  const video = root.querySelector("video");
  const overlay = root.querySelector("canvas");
  const errorBox = document.getElementById("camera-error");
  const endpoint = root.dataset.endpoint;
  const csrf = root.dataset.csrf;
  const capture = document.createElement("canvas");
  const MAX_WIDTH = 640;        // frames are scaled down to this width before upload
  const MIN_INTERVAL = 120;     // ms pause after each answer before the next frame
  let stream = null;
  let running = false;
  let timer = null;

  function fail(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function cameraMessage(error) {
    switch (error && error.name) {
      case "NotAllowedError":
      case "SecurityError":
        return "Camera access was blocked. Allow the camera for this site in the browser settings, then reload the page.";
      case "NotFoundError":
      case "OverconstrainedError":
        return "No camera was found on this device.";
      case "NotReadableError":
        return "The camera is being used by another app. Close it and reload the page.";
      default:
        return "The camera could not start. Reload the page to try again.";
    }
  }

  async function start() {
    if (running) return;
    if (!window.isSecureContext || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      fail("The camera needs a secure connection. Open this page with https://, or at http://localhost on the computer running AtTenDance.");
      return;
    }
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: {width: {ideal: 640}, height: {ideal: 480}, facingMode: "user"},
        audio: false,
      });
    } catch (error) {
      fail(cameraMessage(error));
      return;
    }
    video.srcObject = stream;
    try {
      await video.play();
    } catch (_) { /* autoplay of a muted video is allowed; ignore odd browsers */ }
    errorBox.hidden = true;
    running = true;
    loop();
  }

  function stop() {
    running = false;
    clearTimeout(timer);
    if (stream) stream.getTracks().forEach((track) => track.stop());
    stream = null;
  }

  function grab() {
    const width = video.videoWidth;
    const height = video.videoHeight;
    if (!width || !height) return Promise.resolve(null);
    const scale = Math.min(1, MAX_WIDTH / width);
    capture.width = Math.round(width * scale);
    capture.height = Math.round(height * scale);
    // Unmirrored, as the camera sees it; only the preview is mirrored.
    capture.getContext("2d").drawImage(video, 0, 0, capture.width, capture.height);
    return new Promise((resolve) => capture.toBlob(resolve, "image/jpeg", 0.85));
  }

  async function loop() {
    if (!running) return;
    let delay = MIN_INTERVAL;
    try {
      const blob = await grab();
      if (blob) {
        const response = await fetch(endpoint, {
          method: "POST",
          body: blob,
          headers: {"Content-Type": "image/jpeg", "X-CSRF-Token": csrf},
          credentials: "same-origin",
          cache: "no-store",
        });
        const data = await response.json().catch(() => ({}));
        if (response.ok) {
          draw(data);
        } else if (response.status === 429 || response.status === 503) {
          delay = 500;
        } else if (data.error === "closed") {
          delay = 5000;  // check-in window not open: check again now and then
        } else if (response.status === 401 || data.error === "expired") {
          fail(data.message || "Your session has expired. Reload the page.");
          stop();
          return;
        } else {
          delay = 1000;
        }
        if (data.status) root.dispatchEvent(new CustomEvent("camera-status", {detail: data.status}));
      }
    } catch (_) {
      delay = 1500;  // network hiccup: keep the preview running and retry
    }
    if (running) timer = setTimeout(loop, delay);
  }

  function textColor(hex) {
    const value = parseInt(hex.slice(1), 16);
    const [r, g, b] = [(value >> 16) & 255, (value >> 8) & 255, value & 255];
    return 0.299 * r + 0.587 * g + 0.114 * b > 160 ? "#0b0b0b" : "#ffffff";
  }

  function draw(data) {
    const box = video.getBoundingClientRect();
    const ratio = window.devicePixelRatio || 1;
    overlay.width = Math.round(box.width * ratio);
    overlay.height = Math.round(box.height * ratio);
    const ctx = overlay.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, box.width, box.height);
    if (!data.faces || !data.width) return;
    const sx = box.width / data.width;
    const sy = box.height / data.height;
    ctx.font = "600 14px system-ui, -apple-system, 'Segoe UI', sans-serif";
    ctx.textBaseline = "middle";
    for (const face of data.faces) {
      const [top, right, bottom, left] = face.box;
      // The preview is mirrored, so mirror the boxes too.
      const x = box.width - right * sx;
      const y = top * sy;
      const w = (right - left) * sx;
      const h = (bottom - top) * sy;
      ctx.lineWidth = 3;
      ctx.strokeStyle = face.color;
      ctx.strokeRect(x, y, w, h);
      if (face.label) {
        const labelWidth = Math.max(w, ctx.measureText(face.label).width + 12);
        ctx.fillStyle = face.color;
        ctx.fillRect(x, y + h, labelWidth, 24);
        ctx.fillStyle = textColor(face.color);
        ctx.fillText(face.label, x + 6, y + h + 12);
      }
    }
  }

  // Release the camera when the page is hidden or left; resume when shown again.
  document.addEventListener("visibilitychange", () => (document.hidden ? stop() : start()));
  window.addEventListener("pagehide", stop);
  start();
})();
