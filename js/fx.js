/* =========================================================
   CloudFuse Minimal Interaction Layer
   Spotlight, ripples, tilt, scroll reveals, number tweens,
   and trip shockwave removed on purpose.
   Kept: single brief highlight on the status band when the
   fuse state changes, and the keyboard command palette.
   ========================================================= */

const CloudFuseFX = (function () {
  const prefersReduced = (function () {
    try {
      return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    } catch (e) {
      return false;
    }
  })();

  function highlightStatusBand() {
    if (prefersReduced) return;
    const band = document.getElementById("fuseStatusBand");
    if (!band) return;
    band.classList.remove("is-changed");
    void band.offsetWidth;
    band.classList.add("is-changed");
  }

  function initCommandPalette(actions) {
    const backdrop = document.getElementById("cmdBackdrop");
    const input = document.getElementById("cmdInput");
    const list = document.getElementById("cmdList");
    const trigger = document.getElementById("cmdOpenBtn");
    if (!backdrop || !input || !list) return;

    let selectedIdx = 0;
    let currentItems = actions.slice();

    function render() {
      const q = (input.value || "").trim().toLowerCase();
      currentItems = actions.filter(function (a) {
        return !q || (a.title + " " + (a.hint || "")).toLowerCase().indexOf(q) !== -1;
      });
      if (selectedIdx >= currentItems.length) selectedIdx = Math.max(0, currentItems.length - 1);
      if (!currentItems.length) {
        list.innerHTML = '<div class="cmd-empty">No matching sections. Try a different word.</div>';
        return;
      }
      list.innerHTML = currentItems.map(function (a, i) {
        return (
          '<button type="button" class="cmd-item' + (i === selectedIdx ? " is-selected" : "") + '" data-cmd-idx="' + i + '">' +
            "<span>" + a.title + "</span>" +
            (a.hint ? '<small class="cmd-hint">' + a.hint + "</small>" : "") +
          "</button>"
        );
      }).join("");
    }

    function open() {
      backdrop.classList.add("open");
      backdrop.setAttribute("aria-hidden", "false");
      input.value = "";
      selectedIdx = 0;
      render();
      window.setTimeout(function () { input.focus(); }, 20);
    }

    function close() {
      backdrop.classList.remove("open");
      backdrop.setAttribute("aria-hidden", "true");
    }

    function runItem(idx) {
      const item = currentItems[idx];
      if (!item) return;
      close();
      item.run();
    }

    if (trigger) trigger.addEventListener("click", open);
    backdrop.addEventListener("click", function (e) { if (e.target === backdrop) close(); });
    input.addEventListener("input", function () { selectedIdx = 0; render(); });
    list.addEventListener("click", function (e) {
      const btn = e.target.closest(".cmd-item");
      if (btn) runItem(Number(btn.getAttribute("data-cmd-idx")));
    });

    document.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (backdrop.classList.contains("open")) close();
        else open();
        return;
      }
      if (!backdrop.classList.contains("open")) return;
      if (e.key === "Escape") { e.preventDefault(); close(); }
      else if (e.key === "ArrowDown") { e.preventDefault(); selectedIdx = Math.min(currentItems.length - 1, selectedIdx + 1); render(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); selectedIdx = Math.max(0, selectedIdx - 1); render(); }
      else if (e.key === "Enter") { e.preventDefault(); runItem(selectedIdx); }
    });
  }

  return {
    highlightStatusBand: highlightStatusBand,
    triggerTripShockwave: highlightStatusBand,
    initCommandPalette: initCommandPalette,
    prefersReduced: prefersReduced
  };
})();
window.CloudFuseFX = CloudFuseFX;
