/* =========================================================
   CloudFuse Plain Line Icons (Offline Inline SVG, 16px)
   Single 1.5px stroke weight, quiet fuse mark for wordmark.
   ========================================================= */
const CloudFuseIcons = (function () {
  const PATHS = {
    fuse: '<line x1="2" y1="12" x2="6" y2="12"/><rect x="6" y="7" width="12" height="10" rx="1"/><line x1="9" y1="12" x2="15" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/>',
    overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    shield: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6l-8-3Z"/>',
    terminal: '<polyline points="4 17 9 12 4 7"/><line x1="12" y1="17" x2="20" y2="17"/>',
    activity: '<polyline points="3 12 7 12 10 5 14 19 17 12 21 12"/>',
    clock: '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/>',
    key: '<circle cx="8" cy="15" r="4"/><line x1="11" y1="12" x2="20" y2="3"/><line x1="17" y1="6" x2="20" y2="9"/>',
    bell: '<path d="M6 10a6 6 0 1 1 12 0c0 5 2 7 2 7H4s2-2 2-7Z"/><path d="M10 20a2 2 0 0 0 4 0"/>',
    chart: '<line x1="4" y1="20" x2="20" y2="20"/><polyline points="5 15 10 10 14 13 19 7"/>',
    server: '<rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/><line x1="7" y1="7" x2="7.01" y2="7"/><line x1="7" y1="17" x2="7.01" y2="17"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M12 3v2M12 19v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M3 12h2M19 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    menu: '<line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/>',
    search: '<circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16" y2="16"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>'
  };

  function get(name, size) {
    const body = PATHS[name] || PATHS.fuse;
    const s = size || 16;
    return (
      '<svg xmlns="http://www.w3.org/2000/svg" width="' + s + '" height="' + s +
      '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" ' +
      'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + "</svg>"
    );
  }

  function hydrate() {
    document.querySelectorAll("[data-lucide]").forEach(function (el) {
      const name = el.getAttribute("data-lucide");
      const size = Number(el.getAttribute("data-size") || 16);
      el.innerHTML = get(name, size);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", hydrate);
  } else {
    hydrate();
  }

  return { get: get, hydrate: hydrate };
})();
window.CloudFuseIcons = CloudFuseIcons;
