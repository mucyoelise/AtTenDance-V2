// Passkeys (WebAuthn) in the browser: adding one (account page) and signing in (login page).
// Elements opt in with data-passkey="register" or data-passkey="login"; the server sends
// the options as JSON and checks every answer. No inline handlers (the CSP forbids them).
(function () {
  "use strict";

  const supported = window.PublicKeyCredential && navigator.credentials && window.fetch;

  function toBytes(b64url) {
    const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
    const raw = atob(b64);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes.buffer;
  }

  function toB64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let raw = "";
    for (let i = 0; i < bytes.length; i++) raw += String.fromCharCode(bytes[i]);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function post(url, csrf, body) {
    const response = await fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf},
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try { data = await response.json(); } catch (e) { /* not JSON */ }
    if (!response.ok) throw new Error(data.message || "Something went wrong. Reload the page and try again.");
    return data;
  }

  function cancelled(error) {
    return error && (error.name === "NotAllowedError" || error.name === "AbortError");
  }

  function show(root, message, kind) {
    const box = root.querySelector("[data-passkey-message]");
    if (!box) return;
    box.textContent = message;
    box.className = "alert alert-" + (kind || "danger") + " mt-3";
    box.hidden = !message;
  }

  async function register(root) {
    const name = root.querySelector("[name=passkey_name]").value.trim();
    if (!name) { show(root, "Give the passkey a name, such as the device it is on."); return; }
    const csrf = root.dataset.csrf;
    const options = await post(root.dataset.optionsUrl, csrf);
    options.challenge = toBytes(options.challenge);
    options.user.id = toBytes(options.user.id);
    (options.excludeCredentials || []).forEach(function (c) { c.id = toBytes(c.id); });
    const credential = await navigator.credentials.create({publicKey: options});
    const response = credential.response;
    const json = {
      id: credential.id, rawId: toB64url(credential.rawId), type: credential.type,
      response: {
        clientDataJSON: toB64url(response.clientDataJSON),
        attestationObject: toB64url(response.attestationObject),
        transports: response.getTransports ? response.getTransports() : [],
      },
      clientExtensionResults: credential.getClientExtensionResults(),
      authenticatorAttachment: credential.authenticatorAttachment || undefined,
    };
    const result = await post(root.dataset.registerUrl, csrf, {name: name, credential: JSON.stringify(json)});
    window.location.assign(result.redirect);
  }

  async function signIn(root) {
    const csrf = root.dataset.csrf;
    const options = await post(root.dataset.optionsUrl, csrf);
    options.challenge = toBytes(options.challenge);
    (options.allowCredentials || []).forEach(function (c) { c.id = toBytes(c.id); });
    const credential = await navigator.credentials.get({publicKey: options});
    const response = credential.response;
    const json = {
      id: credential.id, rawId: toB64url(credential.rawId), type: credential.type,
      response: {
        clientDataJSON: toB64url(response.clientDataJSON),
        authenticatorData: toB64url(response.authenticatorData),
        signature: toB64url(response.signature),
        userHandle: response.userHandle ? toB64url(response.userHandle) : null,
      },
      clientExtensionResults: credential.getClientExtensionResults(),
      authenticatorAttachment: credential.authenticatorAttachment || undefined,
    };
    const result = await post(root.dataset.loginUrl, csrf, {credential: JSON.stringify(json), next: root.dataset.next});
    window.location.assign(result.redirect);
  }

  document.querySelectorAll("[data-passkey]").forEach(function (root) {
    const button = root.querySelector("[data-passkey-start]");
    if (!button) return;
    if (!supported) {
      if (root.dataset.passkey === "login") root.hidden = true;
      else show(root, "This browser cannot use passkeys. Try an up-to-date browser on HTTPS.", "warning");
      button.disabled = true;
      return;
    }
    root.hidden = false;
    button.addEventListener("click", async function (event) {
      event.preventDefault();
      button.disabled = true;
      show(root, "");
      try {
        await (root.dataset.passkey === "register" ? register(root) : signIn(root));
      } catch (error) {
        show(root, cancelled(error) ? "The passkey request was cancelled or timed out." : error.message);
        button.disabled = false;
      }
    });
  });
})();
