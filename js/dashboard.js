/* =========================================================
   CloudFuse Control Room Controller (Classic Ledger UI)
   All permissions and isolation remain enforced by server.py.
   Every user-supplied string is escaped via escapeHtml().
   ========================================================= */

(async function () {
  const user = CloudFuseAuth.requireAuth();
  if (!user) return;

  const esc = CloudFuseAuth.escapeHtml;
  const state = await CloudFuseEngine.init();
  if (!state) return;

  const isDemo = !!user.is_demo;
  let prevFuseState = state.fuseState;
  let awsServicesCache = [];
  let selectedAwsId = "dynamodb";
  let confirmCallback = null;
  let currentSnippetLang = "curl";

  document.getElementById("demoModeBanner").classList.toggle("visible", isDemo);
  document.getElementById("customerPrivacyBanner").classList.toggle("visible", !isDemo);
  document.querySelectorAll(".demo-only").forEach(function (el) { el.style.display = isDemo ? "" : "none"; });
  document.querySelectorAll(".customer-only").forEach(function (el) { el.style.display = isDemo ? "none" : ""; });

  document.getElementById("userName").textContent = user.name || "Operator";
  document.getElementById("userOrg").textContent = isDemo ? "Demo account" : (user.org || "Customer workspace");
  document.getElementById("regionBadge").textContent = isDemo ? "Sandbox workspace" : (state.baseUrl || "Live workspace");
  document.getElementById("logoutBtn").addEventListener("click", function () { CloudFuseAuth.logout(); });

  const qp = new URLSearchParams(window.location.search);
  const verifyAlertTok = qp.get("verify_alert");
  if (verifyAlertTok) {
    CloudFuseEngine.confirmAlertEmail(verifyAlertTok).then(function (r) {
      if (r && r.ok) showToast("success", "Alert email verified", "Email alerts are now active.");
      else showToast("danger", "Verification failed", (r && r.error) || "Link is invalid or expired. Send a new verification link.");
    });
  }

  function stateLabel(st) {
    if (st === "TRIPPED") return "Tripped";
    if (st === "HALF_OPEN") return "Half-open";
    if (st === "WARNING") return "Warning";
    return "Active";
  }

  function statusClass(st) {
    if (st === "TRIPPED" || st === "CRITICAL" || st === "FAILED" || st === "BLOCKED" || st === "REVOKED" || st === "ERROR") return "status-danger";
    if (st === "WARNING" || st === "WARN" || st === "DEMO_OUTBOX" || st === "DEV_OUTBOX" || st === "NOT_CONNECTED" || st === "PAUSED" || st === "UNVERIFIED") return "status-warn";
    if (st === "HALF_OPEN" || st === "CONFIGURED" || st === "INFO" || st === "DRY_RUN") return "status-half";
    return "status-ok";
  }

  function statusHtml(cls, text) {
    return '<span class="status-label ' + cls + '"><span class="status-dot"></span>' + esc(text) + "</span>";
  }

  function bandDescription(st) {
    if (st === "TRIPPED") return "New requests receive HTTP 429 before reaching the upstream provider.";
    if (st === "HALF_OPEN") return "Cooldown elapsed. One probe request is allowed to test recovery.";
    if (st === "WARNING") return "Spending or risk score is close to a configured limit.";
    return "Requests are passing authentication, rate, and budget checks.";
  }

  function showToast(level, title, body) {
    const stack = document.getElementById("toastStack");
    const div = document.createElement("div");
    div.className = "toast " + (level || "");
    div.innerHTML = '<div class="toast-title">' + esc(title) + '</div><div class="toast-body">' + esc(body) + "</div>";
    stack.appendChild(div);
    setTimeout(function () { div.remove(); }, 4600);
  }

  const keyOnceModal = document.getElementById("keyOnceModal");
  function showKeyOnce(rawKey) {
    document.getElementById("keyOnceValue").textContent = rawKey;
    keyOnceModal.classList.add("open");
    keyOnceModal.setAttribute("aria-hidden", "false");
  }
  document.getElementById("keyOnceCloseBtn").addEventListener("click", function () {
    document.getElementById("keyOnceValue").textContent = "";
    keyOnceModal.classList.remove("open");
    keyOnceModal.setAttribute("aria-hidden", "true");
  });
  document.getElementById("keyOnceCopyBtn").addEventListener("click", function () {
    const txt = document.getElementById("keyOnceValue").textContent;
    if (navigator.clipboard && txt) navigator.clipboard.writeText(txt).catch(function () {});
    showToast("success", "Key copied", "Save this key now; it will not be shown again.");
  });

  const confirmModal = document.getElementById("confirmModal");
  function askConfirm(title, body, onConfirm) {
    document.getElementById("confirmTitle").textContent = title;
    document.getElementById("confirmBody").textContent = body;
    confirmCallback = onConfirm;
    confirmModal.classList.add("open");
    confirmModal.setAttribute("aria-hidden", "false");
  }
  function closeConfirm() {
    confirmModal.classList.remove("open");
    confirmModal.setAttribute("aria-hidden", "true");
    confirmCallback = null;
  }
  document.getElementById("confirmCancelBtn").addEventListener("click", closeConfirm);
  document.getElementById("confirmOkBtn").addEventListener("click", function () {
    const fn = confirmCallback;
    closeConfirm();
    if (fn) fn();
  });

  const inspModal = document.getElementById("inspectorModal");
  function closeInspModal() {
    inspModal.classList.remove("open");
    inspModal.setAttribute("aria-hidden", "true");
  }
  document.getElementById("inspModalCloseBtn").addEventListener("click", closeInspModal);
  inspModal.addEventListener("click", function (e) { if (e.target === inspModal) closeInspModal(); });

  const sidebar = document.getElementById("appSidebar");
  document.getElementById("mobileMenuBtn").addEventListener("click", function () { sidebar.classList.toggle("open"); });

  function switchTab(tabName) {
    if (!isDemo && ["protection", "ai", "incidents", "security"].indexOf(tabName) !== -1) tabName = "overview";
    document.querySelectorAll(".nav-item[data-tab]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach(function (panel) {
      panel.classList.toggle("active", panel.id === "tab-" + tabName);
    });
    sidebar.classList.remove("open");
    window.scrollTo(0, 0);
    setTimeout(renderCharts, 30);
    if (tabName === "aws") loadAwsStatus();
  }
  document.querySelectorAll(".nav-item[data-tab]").forEach(function (btn) {
    btn.addEventListener("click", function () { switchTab(btn.getAttribute("data-tab")); });
  });
  document.querySelectorAll("[data-quick-tab]").forEach(function (btn) {
    btn.addEventListener("click", function () { switchTab(btn.getAttribute("data-quick-tab")); });
  });

  const exportBtn = document.getElementById("exportReportBtn");
  const exportDropdown = document.getElementById("exportDropdown");
  const exportWrap = document.getElementById("exportMenuWrap");
  function closeExportMenu() { exportDropdown.classList.remove("open"); exportBtn.setAttribute("aria-expanded", "false"); }
  exportBtn.addEventListener("click", function (e) {
    e.stopPropagation();
    const open = exportDropdown.classList.toggle("open");
    exportBtn.setAttribute("aria-expanded", open ? "true" : "false");
  });
  document.addEventListener("click", function (e) { if (!exportWrap.contains(e.target)) closeExportMenu(); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") { closeExportMenu(); closeConfirm(); closeInspModal(); } });
  exportDropdown.addEventListener("click", async function (e) {
    const opt = e.target.closest(".export-option");
    if (!opt) return;
    const fmt = opt.getAttribute("data-format");
    closeExportMenu();
    exportBtn.disabled = true;
    const res = await CloudFuseEngine.exportReport(fmt);
    exportBtn.disabled = false;
    if (res && res.ok) showToast("success", "Report downloaded", "Saved " + res.filename);
    else showToast("danger", "Download failed", (res && res.error) || "Check server connection and try again.");
  });

  function buildSnippet(ep, baseUrl, lang) {
    const url = (ep && ep.proxyUrl) ? ep.proxyUrl : ((baseUrl || "https://your-cloudfuse-host") + "/api/proxy/live/<ENDPOINT_ID>");
    if (lang === "python") {
      return 'import requests\nresp = requests.post(\n    "' + url + '",\n    headers={\n        "Authorization": "Bearer cf_live_YOUR_PROXY_KEY",\n        "X-Upstream-Authorization": "Bearer YOUR_UPSTREAM_API_KEY",\n    },\n    json={"prompt": "Hello via CloudFuse"},\n    timeout=15,\n)\nprint(resp.status_code, resp.text)';
    }
    if (lang === "js") {
      return 'const resp = await fetch("' + url + '", {\n  method: "POST",\n  headers: {\n    "Content-Type": "application/json",\n    "Authorization": "Bearer cf_live_YOUR_PROXY_KEY",\n    "X-Upstream-Authorization": "Bearer YOUR_UPSTREAM_API_KEY"\n  },\n  body: JSON.stringify({ prompt: "Hello via CloudFuse" })\n});\nconsole.log(resp.status, await resp.text());';
    }
    return 'curl -X POST "' + url + '" \\\n  -H "Content-Type: application/json" \\\n  -H "Authorization: Bearer cf_live_YOUR_PROXY_KEY" \\\n  -H "X-Upstream-Authorization: Bearer YOUR_UPSTREAM_API_KEY" \\\n  -d \'{"prompt":"Hello via CloudFuse"}\'';
  }

  function renderSnippets(s) {
    const first = (s.endpoints || [])[0] || null;
    const snip = buildSnippet(first, s.baseUrl, currentSnippetLang);
    const oUrl = document.getElementById("onboardProxyUrl");
    if (oUrl) oUrl.textContent = first ? first.proxyUrl : "Create an endpoint to generate your proxy URL.";
    const oBox = document.getElementById("onboardSnippetBox");
    if (oBox) oBox.textContent = snip;
    const mBox = document.getElementById("mainSnippetBox");
    if (mBox) mBox.textContent = snip;
    document.querySelectorAll(".snippet-tabs button").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-lang") === currentSnippetLang);
    });
  }
  document.querySelectorAll(".snippet-tabs").forEach(function (grp) {
    grp.addEventListener("click", function (e) {
      const btn = e.target.closest("button[data-lang]");
      if (!btn) return;
      currentSnippetLang = btn.getAttribute("data-lang");
      renderSnippets(CloudFuseEngine.getState());
    });
  });

  function updateCountdown() {
    const el = document.getElementById("windowResetCountdown");
    if (!el) return;
    const now = new Date();
    const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), now.getUTCHours() + 1, 0, 0));
    const sec = Math.max(0, Math.floor((next.getTime() - now.getTime()) / 1000));
    el.textContent = "Resets in " + String(Math.floor(sec / 60)).padStart(2, "0") + "m " + String(sec % 60).padStart(2, "0") + "s UTC";
  }

  function cssVar(name, fb) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fb;
  }

  function renderCharts() {
    const s = CloudFuseEngine.getState();
    if (!s) return;
    const budget = Number(s.hourlyBudget) || 100;
    const spendSeries = s.spendSeries && s.spendSeries.length > 1 ? s.spendSeries : [0, Number(s.hourlySpend) || 0];
    const spendLabels = s.timeLabels && s.timeLabels.length ? s.timeLabels.slice(-spendSeries.length) : ["00:00", "Now"];
    const thresh = CloudFuseEngine.getAnomalyThreshold();
    const brand = cssVar("--brand", "#1D4E7E");
    const danger = cssVar("--danger", "#B02A22");

    CloudFuseChart.drawLineChart("spendingCanvas", {
      values: spendSeries,
      labels: spendLabels,
      threshold: budget,
      thresholdLabel: "Budget ",
      prefix: "₹",
      lineColor: s.fuseState === "TRIPPED" ? danger : brand,
      minMax: Math.max(10, budget * 1.05)
    });
    CloudFuseChart.drawLineChart("trafficCanvas", {
      values: (s.rpmSeries && s.rpmSeries.length) ? s.rpmSeries : [0],
      labels: s.timeLabels || ["Now"],
      threshold: Number(s.rpmThreshold) || 35,
      thresholdLabel: "Limit ",
      unit: " rpm",
      lineColor: s.fuseState === "TRIPPED" ? danger : brand,
      minMax: Math.max(20, (Number(s.rpmThreshold) || 35) * 1.2)
    });
    if (isDemo) {
      CloudFuseChart.drawLineChart("anomalyCanvas", {
        values: s.anomalySeries || [0],
        labels: s.timeLabels || [],
        threshold: thresh,
        thresholdLabel: "Trip ",
        lineColor: brand,
        minMax: 100
      });
    }
    CloudFuseChart.drawBarChart("endpointSpendCanvas", (s.endpoints || []).map(function (ep) {
      const sp = Number(ep.hourlySpent || ep.spent || 0);
      const cap = Number(ep.hourlyBudget || ep.budgetLimit || 100);
      return { label: ep.route, value: sp, cap: cap, valueLabel: "₹" + sp.toFixed(2) + " / ₹" + cap };
    }));
  }

  function renderAwsInfra() {
    const grid = document.getElementById("awsInfraGrid");
    const optBand = document.getElementById("awsOptionalBand");
    if (!grid || !awsServicesCache.length) return;
    const core = awsServicesCache.filter(function (s) { return s.id !== "sagemaker"; });
    const sgm = awsServicesCache.find(function (s) { return s.id === "sagemaker"; });
    grid.innerHTML = core.map(function (svc) {
      return (
        '<button type="button" class="infra-row' + (svc.id === selectedAwsId ? " selected" : "") + '" data-aws-id="' + esc(svc.id) + '">' +
          '<div><strong>' + esc(svc.name) + '</strong><div class="panel-sub" style="margin-top:2px;">' + esc(svc.statusLabel) + "</div></div>" +
          statusHtml(statusClass(svc.status), svc.mode === "LIVE" ? "Active" : "Local") +
        "</button>"
      );
    }).join("");
    if (sgm) {
      optBand.innerHTML =
        '<button type="button" class="infra-row' + (selectedAwsId === "sagemaker" ? " selected" : "") + '" data-aws-id="sagemaker">' +
          '<div><strong>' + esc(sgm.name) + '</strong><div class="panel-sub" style="margin-top:2px;">' + esc(sgm.statusLabel) + "</div></div>" +
          statusHtml(statusClass(sgm.status), sgm.status === "CONFIGURED" ? "Configured" : "Not connected") +
        "</button>";
    }
    const active = awsServicesCache.find(function (s) { return s.id === selectedAwsId; }) || core[0];
    if (active) {
      document.getElementById("awsDetTitle").textContent = active.name;
      document.getElementById("awsDetSub").textContent = "Last checked: " + active.lastChecked;
      const b = document.getElementById("awsDetBadge");
      b.className = "status-label " + statusClass(active.status);
      b.innerHTML = '<span class="status-dot"></span>' + esc(active.status.replace(/_/g, " ").toLowerCase().replace(/^\w/, function (c) { return c.toUpperCase(); }));
      document.getElementById("awsDetBody").textContent = active.purpose + " Status: " + active.statusLabel + ".";
    }
  }
  async function loadAwsStatus() { awsServicesCache = await CloudFuseEngine.fetchAwsStatus(); renderAwsInfra(); }

  function renderAll(s) {
    const health = s.healthState || s.fuseState || "ACTIVE";
    const budget = Number(s.hourlyBudget) || 100;
    const spend = Number(s.hourlySpend) || 0;
    const utilPct = Math.min(100, Math.round((spend / budget) * 100));
    const lastRpm = isDemo && s.rpmSeries && s.rpmSeries.length ? s.rpmSeries[s.rpmSeries.length - 1] : (s.currentRpm || 0);
    const thresh = CloudFuseEngine.getAnomalyThreshold();
    const eps = s.endpoints || [];

    document.getElementById("windowKeyBadge").textContent = (s.windowKey || "UTC") + " UTC";
    document.getElementById("overviewSubtitle").textContent = isDemo
      ? "Sample sandbox figures for the active UTC hour."
      : "Live figures for your private endpoints in the active UTC hour.";

    // Fuse Status Band
    const band = document.getElementById("fuseStatusBand");
    band.setAttribute("data-state", health);
    document.getElementById("fuseBandState").textContent = health;
    document.getElementById("fuseBandDesc").textContent = bandDescription(health);
    if (prevFuseState !== health && window.CloudFuseFX) CloudFuseFX.highlightStatusBand();
    prevFuseState = health;
    document.body.setAttribute("data-fuse-state", health);

    // Only keep open-incidents count badge in sidebar
    const openInc = (s.incidents || []).filter(function (i) { return i.status !== "RESOLVED"; }).length;
    const incBadge = document.getElementById("navIncCount");
    incBadge.textContent = openInc > 0 ? String(openInc) : "";

    // 4-figure summary strip + ruled two-column ledger
    document.getElementById("kpiSpend").textContent = "₹" + spend.toFixed(2);
    document.getElementById("kpiRpm").textContent = String(lastRpm);
    document.getElementById("kpiBlocked").textContent = String(s.blockedBeforeUpstream || 0);
    document.getElementById("kpiFuseStateText").textContent = stateLabel(health);
    document.getElementById("kpiBudget").textContent = "₹" + budget.toLocaleString("en-IN");
    document.getElementById("kpiUtilPct").textContent = utilPct + "%";
    document.getElementById("kpiAnomaly").textContent = (s.sagemakerScore || 0) + " / 100";
    document.getElementById("kpiRpmSub").textContent = (s.rpmThreshold || 35) + " req/min";
    const pBar = document.getElementById("spendProgressBar");
    pBar.style.width = utilPct + "%";
    pBar.style.background = utilPct >= 95 ? cssVar("--danger", "#B02A22") : utilPct >= 80 ? cssVar("--warn", "#8A5300") : cssVar("--brand", "#1D4E7E");

    if (!isDemo) {
      document.getElementById("custOvEndpointsBody").innerHTML = eps.length
        ? eps.map(function (ep) {
            return "<tr>" +
              "<td>" + esc(ep.route) + "</td>" +
              "<td>" + statusHtml(statusClass(ep.fuseState), stateLabel(ep.fuseState)) + "</td>" +
              '<td class="num">' + ep.currentRpm + " / " + ep.rpmLimit + "</td>" +
              '<td class="num">₹' + Number(ep.hourlySpent).toFixed(2) + "</td>" +
              '<td class="num">₹' + Number(ep.dailySpent).toFixed(2) + "</td>" +
              '<td class="num">' + ep.blockedThisHour + "</td>" +
            "</tr>";
          }).join("")
        : '<tr><td colspan="6" class="table-empty">No endpoints yet. Open API management to register your first HTTPS endpoint.</td></tr>';
      renderSnippets(s);
    }

    if (isDemo) {
      const f = s.latestForensic || {};
      document.getElementById("forensicIdBadge").textContent = f.incidentId ? ("Reference: " + f.incidentId) : "Sample incident record";
      document.getElementById("ovIncidentSummary").innerHTML = "<h4>" + esc(f.attackType || "No incidents recorded") + "</h4><p>" + esc(f.summary || "No incident summary yet. Trigger a scenario under Demo controls to generate one.") + "</p>";
      const run = s.lastAttackRun || { label: "Latest simulated run", attackRequests: 48, costPerReq: 2, allowedBeforeTrip: 1, blockedRequests: 47, costWithoutFuse: 96, costWithFuse: 2 };
      document.getElementById("baLabel").textContent = (run.label || "Run") + " (calculated from run figures)";
      document.getElementById("baBeforeCost").textContent = "₹" + Number(run.costWithoutFuse || 0).toFixed(2);
      document.getElementById("baBeforeMeta").textContent = run.attackRequests + " calls at ₹" + Number(run.costPerReq || 2).toFixed(2);
      document.getElementById("baAfterCost").textContent = "₹" + Number(run.costWithFuse || 0).toFixed(2);
      document.getElementById("baAfterMeta").textContent = run.allowedBeforeTrip + " allowed, " + run.blockedRequests + " blocked";
      document.getElementById("baSavingsText").textContent = "Estimated spend avoided on this run: ₹" + Math.max(0, run.costWithoutFuse - run.costWithFuse).toFixed(2) + " (estimate).";

      document.getElementById("cbBadgeBig").textContent = health;
      const sel = document.getElementById("testRouteSelect");
      if (sel) sel.innerHTML = eps.map(function (ep) { return '<option value="' + esc(ep.route) + '">' + esc(ep.route) + "</option>"; }).join("") || '<option value="/v1/bedrock/chat">POST /v1/bedrock/chat</option>';

      const mf = s.sagemakerFactors || { velocityZ: 0.4, payloadRepetition: 8, ipEntropy: 92, costAcceleration: 11 };
      const score = Number(s.sagemakerScore || 0);
      document.getElementById("aiScoreBadge").textContent = score + " / 100";
      document.getElementById("sensitivitySelect").value = s.sagemakerSensitivity || "Balanced";
      document.getElementById("riskVerdictSub").textContent = "Severity: " + (score >= thresh ? "Critical" : score >= 50 ? "Elevated" : "Normal") + " (trips at " + thresh + ")";
      document.getElementById("aiReasonsList").innerHTML = "<strong>Risk score: " + score + " / 100</strong><p style='margin-top:6px;color:var(--muted);'>Velocity Z-score: " + esc(mf.velocityZ) + ". Repeated prompts: " + esc(mf.payloadRepetition) + "%. Budget used: " + utilPct + "%.</p>";
      document.getElementById("mlFactorsBox").innerHTML = [
        { label: "Request velocity (Z-score)", val: mf.velocityZ, pct: Math.min(100, Math.round(mf.velocityZ * 10)), high: mf.velocityZ > 3 },
        { label: "Repeated request ratio", val: mf.payloadRepetition + "%", pct: mf.payloadRepetition, high: mf.payloadRepetition > 70 },
        { label: "Budget utilization", val: utilPct + "%", pct: utilPct, high: utilPct >= 80 }
      ].map(function (it) {
        return '<div><div style="display:flex;justify-content:space-between;font-size:13px;"><span>' + esc(it.label) + '</span><strong class="num ' + (it.high ? "text-danger" : "") + '">' + esc(it.val) + '</strong></div><div class="progress-track"><div class="progress-fill" style="width:' + it.pct + "%;background:" + (it.high ? cssVar("--danger", "#B02A22") : cssVar("--brand", "#1D4E7E")) + ';"></div></div></div>';
      }).join("");

      document.getElementById("incidentTimelineList").innerHTML = (s.incidentTimeline || []).map(function (ev) {
        return '<div class="timeline-item"><span class="timeline-time">' + esc(ev.time) + "</span><div><strong>" + esc(ev.eventType.replace(/_/g, " ")) + "</strong><div style='color:var(--muted);margin-top:2px;'>" + esc(ev.description) + "</div></div>" + statusHtml(statusClass(ev.severity), ev.status.toLowerCase().replace(/^\w/, function (c) { return c.toUpperCase(); })) + "</div>";
      }).join("") || '<p class="table-empty">No timeline events yet. Trigger a scenario under Demo controls.</p>';

      document.getElementById("incidentsList").innerHTML = (s.incidents || []).map(function (inc) {
        return '<div class="info-box"><div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;"><strong>' + esc(inc.id + ": " + inc.reason) + "</strong>" + statusHtml(inc.status === "RESOLVED" ? "status-ok" : "status-danger", inc.status.toLowerCase().replace(/^\w/, function (c) { return c.toUpperCase(); })) + '</div><div class="control-group" style="margin-top:12px;"><button type="button" class="btn btn-secondary btn-sm inc-ack-btn" data-id="' + esc(inc.id) + '">Acknowledge</button><button type="button" class="btn btn-secondary btn-sm inc-res-btn" data-id="' + esc(inc.id) + '">Resolve</button><button type="button" class="btn btn-secondary btn-sm inc-note-btn" data-id="' + esc(inc.id) + '">Add note</button></div></div>';
      }).join("") || '<p class="table-empty">No incidents recorded. Trigger a trip in Demo controls to see one here.</p>';

      document.getElementById("secretsTableBody").innerHTML = (s.secrets || []).map(function (sec) {
        return "<tr>" +
          "<td>" + esc(sec.name) + "</td>" +
          "<td><code>" + esc(sec.masked) + "</code></td>" +
          "<td>" + esc(sec.createdAt || "Sample") + "</td>" +
          "<td>" + esc(sec.lastUsed || "Unused") + "</td>" +
          "<td>" + statusHtml(sec.revoked ? "status-danger" : "status-warn", sec.revoked ? "Revoked" : "Placeholder") + "</td>" +
          '<td><div class="row-actions"><button type="button" class="btn btn-secondary btn-sm sec-rotate-btn" data-id="' + esc(sec.id) + '">Rotate</button><button type="button" class="btn btn-danger btn-sm sec-revoke-btn" data-id="' + esc(sec.id) + '">Revoke</button></div></td>' +
        "</tr>";
      }).join("") || '<tr><td colspan="6" class="table-empty">No placeholders yet. Add one above to test rotation and revocation.</td></tr>';

      document.getElementById("vaultAuditBox").innerHTML = (s.vaultAudit || []).map(function (a) {
        return '<div class="log-line"><span class="log-time">' + esc(a.time) + '</span><span class="log-msg">' + esc(a.target) + "</span></div>";
      }).join("") || '<div class="log-line"><span class="text-muted">No audit events recorded yet.</span></div>';
    }

    document.getElementById("endpointsTableBody").innerHTML = eps.length
      ? eps.map(function (ep) {
          const urlLine = ep.proxyUrl ? '<div style="margin-top:4px;"><code>' + esc(ep.proxyUrl) + "</code></div>" : "";
          const actions = isDemo
            ? '<button type="button" class="btn btn-secondary btn-sm ep-toggle-btn" data-id="' + esc(ep.id) + '">' + (ep.enabled ? "Pause" : "Enable") + '</button><button type="button" class="btn btn-danger btn-sm ep-delete-btn" data-id="' + esc(ep.id) + '" data-route="' + esc(ep.route) + '">Delete</button>'
            : '<button type="button" class="btn btn-primary btn-sm ep-test-btn" data-id="' + esc(ep.id) + '">Test (dry run)</button><button type="button" class="btn btn-secondary btn-sm ep-regen-btn" data-id="' + esc(ep.id) + '">Regenerate key</button><button type="button" class="btn btn-secondary btn-sm ep-reset-btn" data-id="' + esc(ep.id) + '">Reset fuse</button><button type="button" class="btn btn-secondary btn-sm ep-toggle-btn" data-id="' + esc(ep.id) + '">' + (ep.enabled ? "Pause" : "Enable") + '</button><button type="button" class="btn btn-danger btn-sm ep-delete-btn" data-id="' + esc(ep.id) + '" data-route="' + esc(ep.route) + '">Delete</button>';
          return "<tr>" +
            "<td><strong>" + esc(ep.route) + "</strong>" + urlLine + "</td>" +
            "<td>" + esc(ep.upstreamUrl || ep.upstream) + "</td>" +
            "<td><code>" + esc(ep.proxyKeyPrefix || "demo") + "</code></td>" +
            '<td class="num">' + ep.rpmLimit + "</td>" +
            '<td class="num">₹' + Number(ep.hourlySpent || 0).toFixed(2) + " / ₹" + ep.hourlyBudget + "</td>" +
            "<td>" + statusHtml(statusClass(ep.enabled ? ep.fuseState : "PAUSED"), ep.enabled ? stateLabel(ep.fuseState) : "Paused") + "</td>" +
            '<td><div class="row-actions">' + actions + "</div></td></tr>";
        }).join("")
      : '<tr><td colspan="7" class="table-empty">No endpoints registered. Fill in the Register endpoint form to add your first route.</td></tr>';

    const insp = s.requestInspector || [];
    document.getElementById("inspCountBadge").textContent = insp.length + (insp.length === 1 ? " request" : " requests");
    document.getElementById("inspectorTableBody").innerHTML = insp.length
      ? insp.map(function (r, idx) {
          const ok = r.decision === "ALLOWED" && r.statusCode < 400;
          return '<tr data-insp-idx="' + idx + '" style="cursor:pointer;">' +
            "<td><code>" + esc(r.requestId) + "</code></td>" +
            '<td class="num">' + esc((r.timestamp || "").slice(11, 19)) + "</td>" +
            "<td>" + esc(r.method) + "</td>" +
            "<td>" + esc(r.route) + "</td>" +
            '<td class="num">' + r.statusCode + "</td>" +
            "<td>" + statusHtml(ok ? "status-ok" : statusClass(r.decision), r.decision.toLowerCase().replace(/^\w/, function (c) { return c.toUpperCase(); })) + "</td>" +
            "<td>" + (r.upstreamCalled ? "Yes" : "No") + "</td>" +
            '<td class="num">₹' + Number(r.estimatedCost || 0).toFixed(2) + " / ₹" + Number(r.actualCost || 0).toFixed(2) + "</td>" +
            '<td class="num">' + Number(r.latencyMs || 0).toFixed(1) + " ms</td>" +
            "<td>" + esc(r.reason) + ' <button type="button" class="btn btn-text btn-sm insp-open-btn" data-insp-idx="' + idx + '">Inspect</button></td></tr>';
        }).join("")
      : '<tr><td colspan="10" class="table-empty">No requests recorded yet. Send a test request above to populate the inspector.</td></tr>';

    const aset = s.alertSettings || {};
    document.getElementById("alertEmailInput").value = aset.email || "";
    document.getElementById("alertEmailStatus").textContent = aset.emailVerified ? "Verified" : "Unverified";
    document.getElementById("alertPhoneInput").value = aset.phone || "";
    document.getElementById("alertPhoneStatus").textContent = aset.phoneVerified ? "Verified" : "Unverified";
    document.getElementById("alertWebhookInput").value = aset.webhookUrl || "";
    document.getElementById("alertWebhookEnabled").checked = !!aset.webhookEnabled;
    document.getElementById("testAlertQuotaBadge").textContent = (aset.testAlertsToday || 0) + " / " + (aset.testAlertsLimit || 5) + " test alerts today";

    document.getElementById("snsInboxList").innerHTML = (s.snsAlerts || []).map(function (a) {
      return '<div class="alert-card"><div style="display:flex;justify-content:space-between;gap:8px;">' + statusHtml(statusClass(a.status || a.severity), a.severity.toLowerCase().replace(/^\w/, function (c) { return c.toUpperCase(); })) + '<span class="topbar-meta">' + esc(a.id + " at " + a.time) + '</span></div><div class="subject">' + esc(a.subject) + '</div><div class="msg">' + esc(a.message) + "</div></div>";
    }).join("") || '<p class="table-empty">No alerts yet. Click Send test alert to verify delivery.</p>';

    const lvl = document.getElementById("logLevelFilter").value;
    const q = (document.getElementById("logSearchInput").value || "").trim().toLowerCase();
    const fLogs = (s.cloudwatchLogs || []).filter(function (l) {
      return (lvl === "ALL" || l.level === lvl) && (!q || (l.service + " " + l.msg).toLowerCase().indexOf(q) !== -1);
    });
    document.getElementById("cloudwatchStream").innerHTML = fLogs.map(function (l) {
      return '<div class="log-line"><span class="log-time">' + esc(l.time) + "</span>" + statusHtml(statusClass(l.level), l.level.toLowerCase().replace(/^\w/, function (c) { return c.toUpperCase(); })) + '<span class="log-svc">' + esc(l.service) + '</span><span class="log-msg">' + esc(l.msg) + "</span></div>";
    }).join("") || '<div class="log-line"><span class="text-muted">No matching activity entries. Clear the filter to view all logs.</span></div>';

    document.getElementById("requestTableBody").innerHTML = (s.requests || []).slice(0, 15).map(function (r) {
      const bad = r.status.indexOf("429") !== -1 || r.status.indexOf("401") !== -1;
      return "<tr>" +
        '<td class="num">' + esc(r.time) + "</td>" +
        "<td>" + esc(r.route) + "</td>" +
        "<td><code>" + esc(r.key) + "</code></td>" +
        '<td class="num">' + esc(r.ip) + "</td>" +
        '<td class="num">₹' + Number(r.cost).toFixed(2) + "</td>" +
        '<td class="num">' + Number(r.latency || 0).toFixed(1) + " ms</td>" +
        '<td class="num">' + r.anomaly + "</td>" +
        "<td>" + statusHtml(bad ? "status-danger" : "status-ok", r.status) + "</td>" +
      "</tr>";
    }).join("") || '<tr><td colspan="8" class="table-empty">No requests logged. Send a request or run a scenario to begin logging.</td></tr>';

    const minsElapsed = Math.max(5, new Date().getUTCMinutes() + 1);
    document.getElementById("finSpend").textContent = "₹" + spend.toFixed(2);
    document.getElementById("finDaily").textContent = "₹" + Number(s.dailySpend || 0).toFixed(2);
    document.getElementById("finForecast").textContent = "₹" + Math.min(budget * 3, (spend / minsElapsed) * 60).toFixed(2);
    document.getElementById("finUtil").textContent = utilPct + "%";
    document.getElementById("finAccel").textContent = (lastRpm > 0 ? (lastRpm / 14).toFixed(1) : "0.0") + "×";
    const pa = s.pricingAssumptions || {};
    document.getElementById("pricingAssumptionsBody").innerHTML =
      "<tr><td>Model reference</td><td><code>" + esc(pa.model || "custom") + "</code></td><td>Default template</td></tr>" +
      "<tr><td>Billing basis</td><td>Fixed cost or usage field</td><td>Measured on server</td></tr>";

    document.getElementById("cfgBudget").value = budget;
    document.getElementById("cfgRpm").value = s.rpmThreshold || 35;
    document.getElementById("cfgSensitivity").value = s.sagemakerSensitivity || "Balanced";
    document.getElementById("cfgCooldown").value = s.cooldownSeconds || 60;
    if (s.lastConfigCheck && s.lastConfigCheck.checks) {
      document.getElementById("configCheckOutput").innerHTML = s.lastConfigCheck.checks.map(function (c) {
        return '<div class="log-line">' + statusHtml(statusClass(c.status), c.status.replace(/_/g, " ").toLowerCase().replace(/^\w/, function (ch) { return ch.toUpperCase(); })) + "<strong>" + esc(c.name) + '</strong><span class="text-muted">' + esc(c.detail) + "</span></div>";
      }).join("");
    }
    renderCharts();
  }

  if (isDemo) {
    document.getElementById("btnNormalReq").addEventListener("click", function () { CloudFuseEngine.sendNormalRequest(false); });
    document.getElementById("btnSimLoop").addEventListener("click", function () { CloudFuseEngine.simulateAttack("LOOP"); });
    document.getElementById("btnSimKey").addEventListener("click", function () { CloudFuseEngine.simulateAttack("LEAKED_KEY"); });
    document.getElementById("btnBurstQuick").addEventListener("click", function () { switchTab("endpoints"); document.getElementById("runBurstTestBtn").click(); });
    document.getElementById("btnTripManual").addEventListener("click", function () { CloudFuseEngine.tripFuse(); });
    document.getElementById("btnSafeRecovery").addEventListener("click", function () { CloudFuseEngine.enableSafeRecovery(); });
    document.getElementById("btnResetDemo").addEventListener("click", function () { CloudFuseEngine.resetFuse(); });
    document.getElementById("sensitivitySelect").addEventListener("change", function (e) { CloudFuseEngine.updateConfig({ sagemakerSensitivity: e.target.value }); });
    document.getElementById("testValidForwardBtn").addEventListener("click", async function () {
      const res = await CloudFuseEngine.runDemoForwardTest({ route: document.getElementById("testRouteSelect").value, payload: { prompt: document.getElementById("testPromptInput").value } });
      document.getElementById("proxyTestOutput").textContent = JSON.stringify({ ok: res.ok, upstreamCalled: res.upstreamCalled, response: res.upstreamResponse || res.error }, null, 2);
    });
    document.getElementById("runBurstTestBtn").addEventListener("click", async function () {
      const res = await CloudFuseEngine.runBurstTest({ count: 10, costPerReq: 10, testBudget: 25 });
      document.getElementById("burstTestOutput").textContent = JSON.stringify(res ? { total: res.total, allowed: res.allowed, blocked429: res.blocked429, finalSpend: res.finalSpend, bypassedBudget: res.bypassedBudget } : {}, null, 2);
    });
    document.getElementById("addSecretForm").addEventListener("submit", function (e) {
      e.preventDefault();
      CloudFuseEngine.createSecret(document.getElementById("newSecretName").value.trim());
      e.target.reset();
    });
    document.getElementById("secretsTableBody").addEventListener("click", function (e) {
      const rot = e.target.closest(".sec-rotate-btn");
      if (rot) askConfirm("Rotate placeholder", "Update this demo placeholder to a new masked value?", function () { CloudFuseEngine.rotateSecret(rot.getAttribute("data-id")); });
      const rev = e.target.closest(".sec-revoke-btn");
      if (rev) askConfirm("Revoke placeholder", "Mark this demo placeholder as revoked?", function () { CloudFuseEngine.revokeSecret(rev.getAttribute("data-id")); });
    });
    document.getElementById("incidentsList").addEventListener("click", function (e) {
      const ack = e.target.closest(".inc-ack-btn");
      if (ack) CloudFuseEngine.acknowledgeIncident(ack.getAttribute("data-id"));
      const res = e.target.closest(".inc-res-btn");
      if (res) CloudFuseEngine.resolveIncident(res.getAttribute("data-id"));
      const note = e.target.closest(".inc-note-btn");
      if (note) { const t = window.prompt("Enter incident note:"); if (t && t.trim()) CloudFuseEngine.addIncidentNote(note.getAttribute("data-id"), t.trim()); }
    });
  }

  document.getElementById("btnResetFuse").addEventListener("click", function () { CloudFuseEngine.resetFuse(); });
  document.getElementById("clearReqLogBtn").addEventListener("click", function () { CloudFuseEngine.clearRequestLog(); });
  document.getElementById("addEndpointForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    const res = await CloudFuseEngine.addEndpoint({
      route: document.getElementById("newEpRoute").value.trim(),
      upstream: document.getElementById("newEpUpstream").value.trim(),
      upstreamUrl: document.getElementById("newEpUpstreamUrl").value.trim(),
      rpmLimit: Number(document.getElementById("newEpRpm").value || 30),
      fixedCost: Number(document.getElementById("newEpFixedCost").value || 1),
      hourlyBudget: Number(document.getElementById("newEpBudget").value || 500),
      dailyBudget: Number(document.getElementById("newEpDailyBudget").value || 2500),
      usageField: document.getElementById("newEpUsageField").value.trim()
    });
    if (res && res.ok) {
      e.target.reset();
      if (res.proxyKeyOnce) showKeyOnce(res.proxyKeyOnce);
    }
  });

  document.getElementById("endpointsTableBody").addEventListener("click", async function (e) {
    const tog = e.target.closest(".ep-toggle-btn");
    if (tog) { await CloudFuseEngine.toggleEndpoint(tog.getAttribute("data-id")); return; }
    const del = e.target.closest(".ep-delete-btn");
    if (del) { askConfirm("Delete endpoint", 'Remove "' + del.getAttribute("data-route") + '" from protected endpoints?', function () { CloudFuseEngine.removeEndpoint(del.getAttribute("data-id")); }); return; }
    const rst = e.target.closest(".ep-reset-btn");
    if (rst) { await CloudFuseEngine.resetEndpointFuse(rst.getAttribute("data-id")); return; }
    const reg = e.target.closest(".ep-regen-btn");
    if (reg) {
      askConfirm("Regenerate proxy key", "The current proxy key stops working immediately. Continue?", async function () {
        const r = await CloudFuseEngine.regenerateEndpointKey(reg.getAttribute("data-id"));
        if (r && r.proxyKeyOnce) showKeyOnce(r.proxyKeyOnce);
      });
      return;
    }
    const tst = e.target.closest(".ep-test-btn");
    if (tst) {
      const r = await CloudFuseEngine.testEndpointDryRun(tst.getAttribute("data-id"));
      showToast(r && r.ok ? "success" : "warning", "Dry run complete", r && r.ok ? ("Upstream returned HTTP " + r.upstreamStatus + " in " + r.latencyMs + " ms. Live fuse unchanged.") : ((r && r.error) || "Check the upstream URL and retry."));
    }
  });

  document.getElementById("inspectorTableBody").addEventListener("click", function (e) {
    const tr = e.target.closest("[data-insp-idx]");
    if (!tr) return;
    const item = (CloudFuseEngine.getState().requestInspector || [])[Number(tr.getAttribute("data-insp-idx"))];
    if (!item) return;
    document.getElementById("inspModalTitle").textContent = item.requestId + " (" + item.statusCode + ")";
    document.getElementById("inspModalBody").innerHTML =
      "<div><strong>Time:</strong> " + esc(item.timestamp) + "</div>" +
      "<div><strong>Endpoint:</strong> " + esc(item.method + " " + item.route) + ", upstream called: " + (item.upstreamCalled ? "Yes" : "No") + "</div>" +
      "<div><strong>Estimated / actual cost:</strong> ₹" + Number(item.estimatedCost).toFixed(4) + " / ₹" + Number(item.actualCost).toFixed(4) + ", latency: " + Number(item.latencyMs).toFixed(2) + " ms</div>" +
      "<div><strong>Reason:</strong> " + esc(item.reason) + "</div>" +
      "<div><strong>Request preview (redacted)</strong><pre>" + esc(item.requestPreview) + "</pre></div>" +
      "<div><strong>Response preview (redacted)</strong><pre>" + esc(item.responsePreview) + "</pre></div>";
    inspModal.classList.add("open");
    inspModal.setAttribute("aria-hidden", "false");
  });

  document.getElementById("alertSettingsForm").addEventListener("submit", function (e) {
    e.preventDefault();
    CloudFuseEngine.saveAlertSettings({
      email: document.getElementById("alertEmailInput").value.trim(),
      phone: document.getElementById("alertPhoneInput").value.trim(),
      webhookUrl: document.getElementById("alertWebhookInput").value.trim(),
      webhookEnabled: document.getElementById("alertWebhookEnabled").checked
    });
  });
  document.getElementById("verifyEmailBtn").addEventListener("click", async function () {
    const r = await CloudFuseEngine.sendAlertEmailVerify();
    showToast(r && r.ok ? "success" : "danger", "Verification link", (r && (r.message || r.error)) || "Save a valid email first.");
  });
  document.getElementById("verifyPhoneBtn").addEventListener("click", async function () {
    const r = await CloudFuseEngine.sendAlertPhoneVerify();
    showToast(r && r.ok ? "success" : "danger", "Verification code", (r && (r.message || r.error)) || "Save a valid phone number first.");
  });
  document.getElementById("confirmPhoneBtn").addEventListener("click", async function () {
    await CloudFuseEngine.confirmAlertPhone(document.getElementById("confirmPhoneCodeInput").value.trim());
  });
  document.getElementById("sendTestSnsBtn").addEventListener("click", function () { CloudFuseEngine.sendTestAlert(); });
  document.getElementById("logLevelFilter").addEventListener("change", function () { renderAll(CloudFuseEngine.getState()); });
  document.getElementById("logSearchInput").addEventListener("input", function () { renderAll(CloudFuseEngine.getState()); });
  document.getElementById("refreshAwsBtn").addEventListener("click", loadAwsStatus);
  document.getElementById("tab-aws").addEventListener("click", function (e) {
    const card = e.target.closest("[data-aws-id]");
    if (card) { selectedAwsId = card.getAttribute("data-aws-id"); renderAwsInfra(); }
  });
  document.getElementById("dashSettingsForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    const res = await CloudFuseEngine.updateConfig({
      hourlyBudget: document.getElementById("cfgBudget").value,
      rpmThreshold: document.getElementById("cfgRpm").value,
      sagemakerSensitivity: document.getElementById("cfgSensitivity").value,
      cooldownSeconds: document.getElementById("cfgCooldown").value
    });
    const b = document.getElementById("settingsAlert");
    b.textContent = res && res.ok ? "Settings saved." : ((res && res.error) || "Check numeric bounds and try again.");
    b.className = "notice " + (res && res.ok ? "success" : "error");
  });
  document.getElementById("testConfigBtn").addEventListener("click", function () { CloudFuseEngine.testConfig(); });
  document.getElementById("resetProtConfirmBtn").addEventListener("click", function () {
    askConfirm("Reset fuse", "Return the circuit breaker to Active?", function () { CloudFuseEngine.resetFuse(); });
  });

  if (!isDemo) {
    document.getElementById("deleteAccountForm").addEventListener("submit", async function (e) {
      e.preventDefault();
      const pw = document.getElementById("deletePwInput").value;
      askConfirm("Delete account permanently", "All endpoints, logs, alerts, and sessions will be deleted immediately.", async function () {
        const res = await CloudFuseAuth.deleteAccount(pw);
        if (res && res.ok) window.location.href = "index.html";
        else {
          const al = document.getElementById("deleteAlert");
          al.textContent = (res && res.error) || "Account was not deleted. Confirm your password and try again.";
          al.className = "notice error";
        }
      });
    });
  }

  CloudFuseEngine.subscribe(function (updated, ev) {
    if (updated) renderAll(updated);
    if (ev && ev.type === "toast") showToast(ev.level, ev.title, ev.body);
  });
  window.addEventListener("resize", renderCharts);
  window.addEventListener("cloudfuse:themechange", renderCharts);

  if (window.CloudFuseFX) {
    const cmdItems = [
      { title: "Overview", hint: "Summary strip and charts", run: function () { switchTab("overview"); } },
      { title: "API management", hint: "Endpoints and inspector", run: function () { switchTab("endpoints"); } },
      { title: "Alerts and logs", hint: "Destinations and activity", run: function () { switchTab("logs"); } },
      { title: "Spend forecast", hint: "Projected end-of-hour", run: function () { switchTab("finance"); } },
      { title: "Infrastructure", hint: "Component status", run: function () { switchTab("aws"); } },
      { title: "Settings", hint: "Limits and account", run: function () { switchTab("settings"); } }
    ];
    if (isDemo) {
      cmdItems.push({ title: "Demo controls", hint: "Simulate traffic", run: function () { switchTab("protection"); } });
      cmdItems.push({ title: "Risk analysis", hint: "Rule-based scoring", run: function () { switchTab("ai"); } });
      cmdItems.push({ title: "Incidents", hint: "Timeline and notes", run: function () { switchTab("incidents"); } });
      cmdItems.push({ title: "API keys", hint: "Demo placeholders", run: function () { switchTab("security"); } });
    }
    CloudFuseFX.initCommandPalette(cmdItems);
  }

  renderAll(state);
  updateCountdown();
  setInterval(updateCountdown, 1000);
  if (window.CloudFuseIcons) CloudFuseIcons.hydrate();
  if (isDemo) {
    setInterval(function () {
      const tgl = document.getElementById("liveTrafficToggle");
      if (tgl && tgl.checked) CloudFuseEngine.sendNormalRequest(true);
    }, 3200);
  }
})();
