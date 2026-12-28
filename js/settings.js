/* =========================================================
   CloudFuse Dedicated Settings Page Controller (Simplified)
   No raw tokens, no SMTP/Twilio/Fast2SMS/webhook forms.
   ========================================================= */

(async function () {
  const user = CloudFuseAuth.requireAuth();
  if (!user) return;
  const esc = CloudFuseAuth.escapeHtml;
  const state = await CloudFuseEngine.init(user);

  const initials = (user.name || "CF").split(" ").map(function (w) { return w[0] || ""; }).join("").toUpperCase().slice(0, 2) || "CF";
  document.getElementById("userAvatar").textContent = initials;
  document.getElementById("userName").textContent = user.name;
  document.getElementById("userOrg").textContent = user.org + " • " + (user.region || "ap-south-1");
  document.getElementById("logoutBtn").addEventListener("click", function () { CloudFuseAuth.logout(); });
  if (!state) return;

  function showToast(level, title, body) {
    const stack = document.getElementById("toastStack");
    const div = document.createElement("div");
    div.className = "toast " + (level || "");
    div.innerHTML = '<div class="toast-title">' + esc(title) + '</div><div class="toast-body">' + esc(body) + "</div>";
    stack.appendChild(div);
    setTimeout(function () { div.remove(); }, 4600);
  }

  function syncSettings(s) {
    const live = CloudFuseEngine.isLiveMode();
    const liveUrl = CloudFuseEngine.getLiveApiUrl();
    const mb = document.getElementById("modeBadge");
    const sb = document.getElementById("sidebarModeBadge");
    mb.textContent = live ? "LIVE MODE" : "DEMO MODE";
    mb.className = "mode-badge " + (live ? "mode-live" : "mode-demo");
    sb.textContent = live ? "LIVE" : "DEMO";
    sb.className = "mode-badge " + (live ? "mode-live" : "mode-demo");

    document.getElementById("windowBadge").textContent = "WINDOW: " + (s.windowKey || "UTC");
    document.getElementById("cfgBudget").value = s.hourlyBudget || 1000;
    document.getElementById("cfgRpm").value = s.rpmThreshold || 35;
    document.getElementById("cfgSensitivity").value = s.sagemakerSensitivity || "Balanced";
    document.getElementById("cfgUpstreamUrl").value = s.upstreamBaseUrl || "";
    document.getElementById("callerTokenDisplay").textContent = s.callerTokenMasked || "cf_demo••••only";
    document.getElementById("liveUrlDisplay").textContent = live
      ? ("CLOUDFUSE_LIVE_API_URL = \"" + liveUrl + "\" (LIVE)")
      : "CLOUDFUSE_LIVE_API_URL = \"\" (DEMO mode)";
  }

  syncSettings(state);

  document.getElementById("settingsConfigForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    const res = await CloudFuseEngine.updateConfig({
      hourlyBudget: document.getElementById("cfgBudget").value,
      rpmThreshold: document.getElementById("cfgRpm").value,
      sagemakerSensitivity: document.getElementById("cfgSensitivity").value,
      upstreamBaseUrl: document.getElementById("cfgUpstreamUrl").value.trim()
    });
    if (res && res.state) syncSettings(res.state);
    showToast("success", "Settings Saved", "Budget and forwarding settings updated.");
  });

  document.getElementById("rotateCallerTokenBtn").addEventListener("click", async function () {
    const res = await CloudFuseEngine.updateConfig({ rotateCallerToken: true });
    if (res && res.state) syncSettings(res.state);
    showToast("warning", "Demo Token Rotated", "Server generated a new masked local token (previous token rejected with 401).");
  });

  function applySnsUi(cfg) {
    if (!cfg) return;
    const badge = document.getElementById("alertModeBadge");
    badge.className = "badge " + (cfg.snsTopicConfigured ? "badge-ok" : "badge-warn");
    badge.textContent = cfg.snsTopicConfigured
      ? ("LIVE SNS: " + (cfg.snsTopicPreview || "configured"))
      : "DEMO: data/outbox/";
    document.getElementById("snsAwsRegion").value = cfg.awsRegion || "ap-south-1";
  }

  document.getElementById("snsDeliveryForm").addEventListener("submit", async function (e) {
    e.preventDefault();
    const res = await CloudFuseEngine.saveSnsConfig({
      snsTopicArn: document.getElementById("snsTopicArn").value.trim(),
      awsRegion: document.getElementById("snsAwsRegion").value.trim() || "ap-south-1"
    });
    if (res && res.config) {
      applySnsUi(res.config);
      document.getElementById("snsTopicArn").value = "";
    }
  });

  CloudFuseEngine.getSnsConfig().then(function (d) { if (d && d.config) applySnsUi(d.config); });

  const archInfo = {
    auth: "<strong>Caller Auth:</strong> Every request must include <code>x-api-key</code>. Wrong or missing keys return HTTP <code>401</code> before DynamoDB or Bedrock is touched. Raw keys are hashed into a short <code>keyId</code>.",
    window: "<strong>Atomic Counters + TTL:</strong> DynamoDB counts requests with atomic <code>ADD</code> on <code>&lt;keyId&gt;#RPM#&lt;minute&gt;</code> and spend on <code>&lt;keyId&gt;#SPEND#&lt;hour&gt;</code>. New UTC hour starts at 0 automatically and <code>expiresAt</code> TTL deletes old rows.",
    risk: "<strong>Anomaly Scoring (Rule-Based, SageMaker-Compatible Script):</strong> Lambda uses a simple local rule function by default. It only calls a SageMaker endpoint if <code>SAGEMAKER_ENDPOINT</code> is set.",
    forward: "<strong>Upstream Proxy:</strong> Allowed requests are forwarded to Amazon Bedrock (Converse API with <code>maxTokens</code> cap) or <code>MOCK_UPSTREAM_URL</code>. Actual cost is calculated from returned token usage.",
    aws: "<strong>HALF_OPEN Auto Recovery:</strong> When a key is <code>TRIPPED</code>, wait <code>COOLDOWN_SECONDS</code> (default 60s), then allow 1 probe request. Pass &rarr; <code>ACTIVE</code>, fail &rarr; <code>TRIPPED</code>."
  };
  document.querySelectorAll("[data-arch]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const box = document.getElementById("archDetailBox");
      if (box) box.innerHTML = archInfo[btn.getAttribute("data-arch")] || archInfo.auth;
    });
  });

  const codePreviews = {
    lambda:
      "// aws/lambda/circuit_breaker.mjs\n" +
      "// 1. Require x-api-key header -> hash to keyId (never store raw keys)\n" +
      "// 2. Per-key fuse state: <keyId>#FUSE (ACTIVE | TRIPPED | HALF_OPEN)\n" +
      "// 3. Atomic DynamoDB ADD: <keyId>#RPM#<minute> and <keyId>#SPEND#<hour> + expiresAt TTL\n" +
      "// 4. Conditional tripFuseOnce -> sends SNS email alert + Bedrock diagnosis ONCE\n" +
      "// 5. Forward to Bedrock Converse API (maxTokens cap) or MOCK_UPSTREAM_URL\n" +
      "// 6. Protected POST /reset requires x-admin-token === ADMIN_TOKEN",
    sam:
      "# aws/template.yaml — DynamoDB TTL + /proxy & /reset API Gateway\n" +
      "TimeToLiveSpecification:\n" +
      "  AttributeName: expiresAt\n" +
      "  Enabled: true\n" +
      "# Env vars: CALLER_API_KEYS, ADMIN_TOKEN, ALLOWED_ORIGIN,\n" +
      "#           COOLDOWN_SECONDS, MAX_RPM_PER_KEY, HOURLY_BUDGET_LIMIT, MAX_TOKENS_CAP",
    sagemaker:
      "# aws/sagemaker/anomaly_scorer.py\n" +
      "# Rule-based Z-score + entropy script (SageMaker-compatible interface).\n" +
      "# NOT a trained ML model. Lambda uses local scoring unless SAGEMAKER_ENDPOINT is set.",
    iam: JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        { Sid: "CloudFuseDynamoDBStateOnly", Effect: "Allow", Action: ["dynamodb:GetItem", "dynamodb:UpdateItem"], Resource: "arn:aws:dynamodb:ap-south-1:*:table/CloudFuseState" },
        { Sid: "CloudFuseSecretsManagerReadOnly", Effect: "Allow", Action: ["secretsmanager:GetSecretValue"], Resource: "arn:aws:secretsmanager:ap-south-1:*:secret:cloudfuse/caller-api-keys*" },
        { Sid: "CloudFuseBedrockChosenModelOnly", Effect: "Allow", Action: ["bedrock:InvokeModel"], Resource: "arn:aws:bedrock:ap-south-1::foundation-model/amazon.nova-micro-v1:0" },
        { Sid: "CloudFuseSNSAlertsOnly", Effect: "Allow", Action: ["sns:Publish"], Resource: "arn:aws:sns:ap-south-1:*:CloudFuseAlerts" }
      ]
    }, null, 2)
  };
  document.getElementById("awsCodePreview").textContent = codePreviews.lambda;
  document.querySelectorAll(".code-tab-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.getElementById("awsCodePreview").textContent = codePreviews[btn.getAttribute("data-code")] || "";
    });
  });

  CloudFuseEngine.subscribe(function (updated, ev) {
    syncSettings(updated);
    if (ev && ev.type === "toast") showToast(ev.level, ev.title, ev.body);
  });
})();
