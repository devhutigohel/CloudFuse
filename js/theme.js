/* =========================================================
   CloudFuse Theme Controller (Light default, Dark option)
   Persists preference in localStorage and respects initial
   data-theme attribute set in <head>.
   ========================================================= */

const CloudFuseTheme = (function () {
  const THEME_KEY = "cloudfuse_theme_v3";

  function getPreferred() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch (e) {}
    return "light";
  }

  function current() {
    return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  }

  function syncButtons(mode) {
    const label = mode === "light" ? "Dark theme" : "Light theme";
    const tip = mode === "light" ? "Switch to dark theme" : "Switch to light theme";
    document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
      btn.setAttribute("aria-label", tip);
      btn.setAttribute("title", tip);
      btn.setAttribute("aria-pressed", mode === "dark" ? "true" : "false");
      btn.textContent = label;
    });
  }

  function apply(mode) {
    const next = mode === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch (e) {}
    syncButtons(next);
    window.dispatchEvent(new CustomEvent("cloudfuse:themechange", { detail: { theme: next } }));
  }

  function toggle() {
    apply(current() === "light" ? "dark" : "light");
  }

  function init() {
    const mode = getPreferred();
    document.documentElement.setAttribute("data-theme", mode);
    syncButtons(mode);
    document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
      btn.addEventListener("click", toggle);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

  return {
    current: current,
    apply: apply,
    toggle: toggle,
    getPreferred: getPreferred
  };
})();
window.CloudFuseTheme = CloudFuseTheme;
