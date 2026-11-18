// Tooltips for the dashboard's column charts. Each bar group carries its text in
// data-tip; the same text is shown on hover and keyboard focus, and every value
// is also available in the "Show as table" view under each chart.
(() => {
  const tip = document.getElementById("chart-tooltip");
  if (!tip) return;

  function show(target, clientX, clientY) {
    tip.textContent = target.dataset.tip;  // untrusted text: never innerHTML
    tip.hidden = false;
    const box = target.getBoundingClientRect();
    const x = clientX ?? box.left + box.width / 2;
    const y = clientY ?? box.top;
    const width = tip.offsetWidth;
    const left = Math.min(Math.max(8, x - width / 2), window.innerWidth - width - 8);
    tip.style.left = `${left + window.scrollX}px`;
    tip.style.top = `${y + window.scrollY - tip.offsetHeight - 12}px`;
    target.classList.add("is-active");
  }

  function hide(target) {
    tip.hidden = true;
    target.classList.remove("is-active");
  }

  document.querySelectorAll(".chart__hit[data-tip]").forEach((bar) => {
    bar.addEventListener("pointermove", (event) => show(bar, event.clientX, event.clientY));
    bar.addEventListener("pointerleave", () => hide(bar));
    bar.addEventListener("focus", () => show(bar));
    bar.addEventListener("blur", () => hide(bar));
  });
})();
