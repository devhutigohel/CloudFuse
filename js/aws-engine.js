/* =========================================================
   CloudFuse Multi-Tenant API Client (Bearer Auth)
   - Never trusts client-side permissions; server enforces
     demo vs customer isolation and strict user_id scoping.
   - All requests attach Authorization: Bearer <token>.
   ========================================================= */

const CloudFuseEngine = (function () {
  let state = null;
  let listeners = [];
  let backendOnline = false;

  function isLiveMode() {
    return !!(state && !state.isDemo);
  }

  function getLiveApiUrl() {
    return (state && state.baseUrl) ? state.baseUrl : "";
  }

  function getAnomalyThreshold() {
    const sens = (state && state.sagemakerSensitivity) || "Balanced";
    if (sens === "Strict") return 65;
    if (sens === "Permissive") return 88;
    return 78;
  }

  function notify(eventObj) {
    listeners.forEach(function (fn) {
      try { fn(state, eventObj || null); } catch (e) {}
    });
  }

  async function apiCall(path, method, payload) {
    try {
      const opts = { method: method || "POST", headers: {} };
      if (payload !== undefined && payload !== null) {
        opts.headers["Content-Type"] = "application/json";
        opts.body = JSON.stringify(payload);
      }
      const resp = await CloudFuseAuth.authFetch(path, opts);
      const json = await resp.json().catch(function () { return {}; });
      if (json && json.state) {
        state = json.state;
        notify(json.event || null);
      } else if (!resp.ok && json && json.error) {
        notify({ type: "toast", level: "danger", title: "Action Failed", body: json.error });
      }
      return Object.assign({ httpStatus: resp.status, ok: resp.ok && json.ok !== false }, json);
    } catch (err) {
      notify({ type: "toast", level: "danger", title: "Network Error", body: err.message });
      return { ok: false, httpStatus: 0, error: err.message };
    }
  }

  async function init() {
    const res = await CloudFuseAuth.authFetch("/api/state", { method: "GET" });
    if (res.ok) {
      const data = await res.json();
      if (data && data.ok && data.state) {
        backendOnline = true;
        state = data.state;
        return state;
      }
    }
    return state;
  }

  async function refreshState() {
    return await apiCall("/api/state", "GET");
  }

  async function exportReport(format) {
    const ext = String(format || "json").toLowerCase().trim() === "excel" ? "xlsx" : String(format || "json").toLowerCase().trim();
    try {
      const resp = await CloudFuseAuth.authFetch("/api/export?format=" + encodeURIComponent(ext), { method: "GET" });
      if (!resp.ok) {
        const err = await resp.json().catch(function () { return {}; });
        throw new Error(err.error || ("HTTP " + resp.status));
      }
      const disp = resp.headers.get("content-disposition") || "";
      const m = disp.match(/filename="([^"]+)"/);
      const filename = m ? m[1] : ("cloudfuse-report-" + Date.now() + "." + ext);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = filename; a.style.display = "none";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 3000);
      return { ok: true, filename: filename, format: ext };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async function testEndpointDryRun(id, payload, upstreamAuth) {
    const headers = { "Content-Type": "application/json" };
    if (upstreamAuth) headers["X-Upstream-Authorization"] = upstreamAuth;
    try {
      const resp = await CloudFuseAuth.authFetch("/api/endpoints/" + encodeURIComponent(id) + "/test", {
        method: "POST",
        headers: headers,
        body: JSON.stringify({ payload: payload || { ping: "cloudfuse-dry-run" } })
      });
      const json = await resp.json().catch(function () { return {}; });
      if (json && json.state) { state = json.state; notify(null); }
      return Object.assign({ httpStatus: resp.status, ok: resp.ok && json.ok !== false }, json);
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async function fetchAwsStatus() {
    const r = await CloudFuseAuth.authFetch("/api/aws/status", { method: "GET" });
    if (r.ok) {
      const j = await r.json();
      if (j && j.services) return j.services;
    }
    return [];
  }

  return {
    init: init,
    refreshState: refreshState,
    getState: function () { return state; },
    isLiveMode: isLiveMode,
    isBackendOnline: function () { return backendOnline; },
    getLiveApiUrl: getLiveApiUrl,
    getAnomalyThreshold: getAnomalyThreshold,
    subscribe: function (fn) { listeners.push(fn); },

    // Demo-only simulation actions (server returns 403 for real customers)
    sendNormalRequest: function (isBg) { return apiCall("/api/proxy/request", "POST", { isBackground: !!isBg }); },
    simulateAttack: function (kind) { return apiCall("/api/proxy/simulate", "POST", { kind: kind }); },
    runDemoForwardTest: function (opts) { return apiCall("/api/proxy/demo-test", "POST", opts || {}); },
    runBurstTest: function (opts) { return apiCall("/api/proxy/burst-test", "POST", opts || { count: 10, costPerReq: 10, testBudget: 25 }); },
    tripFuse: function () { return apiCall("/api/fuse/trip", "POST", {}); },
    enableSafeRecovery: function () { return apiCall("/api/fuse/recover", "POST", {}); },
    resetFuse: function () { return apiCall("/api/fuse/reset", "POST", {}); },
    createSecret: function (name) { return apiCall("/api/secrets/add", "POST", { name: name }); },
    rotateSecret: function (id) { return apiCall("/api/secrets/rotate", "POST", { id: id }); },
    revokeSecret: function (id) { return apiCall("/api/secrets/revoke", "POST", { id: id }); },
    acknowledgeIncident: function (id) { return apiCall("/api/incident/acknowledge", "POST", { id: id }); },
    resolveIncident: function (id) { return apiCall("/api/incident/resolve", "POST", { id: id }); },
    addIncidentNote: function (id, note) { return apiCall("/api/incident/note", "POST", { id: id, note: note }); },

    // Multi-tenant Endpoint CRUD & Dry Run
    addEndpoint: function (epObj) { return apiCall("/api/endpoints", "POST", epObj); },
    updateEndpoint: function (id, epObj) { return apiCall("/api/endpoints/" + encodeURIComponent(id) + "/update", "POST", epObj); },
    toggleEndpoint: function (id) { return apiCall("/api/endpoints/" + encodeURIComponent(id) + "/toggle", "POST", {}); },
    removeEndpoint: function (id) { return apiCall("/api/endpoints/" + encodeURIComponent(id) + "/delete", "POST", {}); },
    regenerateEndpointKey: function (id) { return apiCall("/api/endpoints/" + encodeURIComponent(id) + "/regenerate-key", "POST", {}); },
    resetEndpointFuse: function (id) { return apiCall("/api/endpoints/" + encodeURIComponent(id) + "/reset-fuse", "POST", {}); },
    testEndpointDryRun: testEndpointDryRun,

    // Alerts & Verification
    saveAlertSettings: function (cfg) { return apiCall("/api/alerts/settings", "POST", cfg); },
    sendAlertEmailVerify: function () { return apiCall("/api/alerts/verify-email", "POST", {}); },
    sendAlertPhoneVerify: function () { return apiCall("/api/alerts/verify-phone", "POST", {}); },
    confirmAlertEmail: function (token) { return apiCall("/api/alerts/confirm-email", "POST", { token: token }); },
    confirmAlertPhone: function (code) { return apiCall("/api/alerts/confirm-phone", "POST", { code: code }); },
    sendTestAlert: function (msg) { return apiCall("/api/alerts/test", "POST", { message: msg || "" }); },
    addSnsChannel: function (proto, target) { return apiCall("/api/sns/channel", "POST", { protocol: proto, target: target }); },
    removeSnsChannel: function () { return apiCall("/api/sns/channel/remove", "POST", {}); },
    sendTestSns: function () { return apiCall("/api/alerts/test", "POST", {}); },
    getSnsConfig: function () { return apiCall("/api/sns/config", "GET"); },
    saveSnsConfig: function (cfg) { return apiCall("/api/sns/config", "POST", cfg); },

    // Logs, Settings, Export & Account
    clearRequestLog: function () { return apiCall("/api/requests/clear", "POST", {}); },
    updateConfig: function (cfg) { return apiCall("/api/config", "POST", cfg); },
    testConfig: function () { return apiCall("/api/config/test", "POST", {}); },
    fetchAwsStatus: fetchAwsStatus,
    exportReport: exportReport
  };
})();
