// Members page: ask before sensitive actions (make administrator/member, reset face,
// remove). Each form carries its own wording in data-confirm-* attributes. Without
// JavaScript, or if Bootstrap did not load, the forms submit directly as before.
(() => {
  const dialog = document.getElementById("confirm-action");
  if (!dialog || !window.bootstrap) return;
  const modal = bootstrap.Modal.getOrCreateInstance(dialog);
  const title = document.getElementById("confirm-action-title");
  const text = document.getElementById("confirm-action-text");
  const go = document.getElementById("confirm-action-go");
  let pending = null;

  document.querySelectorAll("form[data-confirm-title]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (form.dataset.confirmed === "yes") return;
      event.preventDefault();
      pending = form;
      title.textContent = form.dataset.confirmTitle;
      text.textContent = form.dataset.confirmText || "";
      go.textContent = form.dataset.confirmButton || "Confirm";
      go.classList.toggle("member-btn--danger", form.hasAttribute("data-confirm-danger"));
      go.classList.toggle("member-btn--primary", !form.hasAttribute("data-confirm-danger"));
      modal.show();
    });
  });

  // Focus Cancel first, so pressing Enter by habit does not confirm a destructive action.
  dialog.addEventListener("shown.bs.modal", () => dialog.querySelector("[data-bs-dismiss].member-btn").focus());

  go.addEventListener("click", () => {
    if (!pending) return;
    const form = pending;
    form.dataset.confirmed = "yes";
    go.disabled = true;                 // no double submit
    form.querySelectorAll("button").forEach((b) => { b.disabled = true; });
    form.submit();
  });

  dialog.addEventListener("hidden.bs.modal", () => {
    // Focus returns to the menu button of the row, not the top of the page.
    if (pending && pending.dataset.confirmed !== "yes") {
      const toggle = pending.closest(".dropdown")?.querySelector("[data-bs-toggle]");
      (toggle || pending.querySelector("button"))?.focus();
    }
    if (!pending || pending.dataset.confirmed !== "yes") pending = null;
  });
})();
