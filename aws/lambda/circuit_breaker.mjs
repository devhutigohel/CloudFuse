// =========================================================
// CloudFuse — Deployable AWS Lambda Circuit Breaker Proxy
// Runtime: Node.js 20.x / 22.x / 24.x (ESM)
//
// Simple overview (what happens on every request):
//   1. Check CORS & request size / JSON validity.
//   2. If POST /reset -> check ADMIN_TOKEN and reset the key's fuse.
//   3. Require x-api-key header, verify it, and turn it into a short hashed keyId.
//      (We never store or log raw API keys in DynamoDB or CloudWatch.)
//   4. Check the key's fuse state (ACTIVE, TRIPPED, or HALF_OPEN).
//      - TRIPPED: wait COOLDOWN_SECONDS, then allow ONE test request (HALF_OPEN).
//   5. Atomically count requests/min in DynamoDB (<keyId>#RPM#<minute>).
//   6. Run rule-based anomaly scoring locally (or call SageMaker only if configured).
//   7. If RPM, hourly spend, or risk score is over the limit -> trip fuse ONCE
//      using a conditional DynamoDB update, then send SNS alert + Bedrock summary
//      using the last 20 requests stored for that key.
//   8. Forward allowed requests to Bedrock (Converse API) OR a mock upstream URL,
//      with maxTokens capped on every call.
//   9. Compute ACTUAL cost from returned token usage (not from the request body)
//      and add it atomically to <keyId>#SPEND#<hour> (TTL expires old rows).
//  10. Save request metadata (time, route, tokens) in the key's last-20 log.
// =========================================================

import crypto from "node:crypto";

// ---------- Simple helper: read config from environment ----------
function readConfig(env = process.env) {
  return {
    region: env.AWS_REGION || "ap-south-1",
    tableName: env.DYNAMODB_TABLE || "CloudFuseState",
    // Allowed caller keys can be comma-separated in CALLER_API_KEYS or stored in Secrets Manager
    callerApiKeysEnv: env.CALLER_API_KEYS || "",
    callerKeysSecretId: env.CALLER_KEYS_SECRET_ID || "",
    adminToken: env.ADMIN_TOKEN || "",
    allowedOrigin: env.ALLOWED_ORIGIN || "http://127.0.0.1:8080",
    snsTopicArn: env.SNS_TOPIC_ARN || "",
    bedrockModelId: env.BEDROCK_MODEL_ID || "amazon.nova-micro-v1:0",
    // Optional: leave empty to use the built-in rule-based scorer
    sagemakerEndpoint: env.SAGEMAKER_ENDPOINT || "",
    // Optional: if set, forward allowed requests here instead of Bedrock (useful for testing)
    mockUpstreamUrl: (env.MOCK_UPSTREAM_URL || "").replace(/\/+$/, ""),
    // Limits (never read from the caller's request body!)
    maxRpmPerKey: Math.max(1, Number(env.MAX_RPM_PER_KEY || 20)),
    hourlyBudgetLimit: Math.max(0.0001, Number(env.HOURLY_BUDGET_LIMIT || 100)),
    anomalyTripScore: Math.max(1, Number(env.ANOMALY_TRIP_SCORE || 78)),
    cooldownSeconds: Math.max(1, Number(env.COOLDOWN_SECONDS || 60)),
    maxTokensCap: Math.max(16, Number(env.MAX_TOKENS_CAP || 256)),
    maxBodyBytes: Math.max(256, Number(env.MAX_BODY_BYTES || 16384)),
    // Simple per-1k-token prices in INR (change these env vars for your model)
    inputCostPer1k: Number(env.INPUT_COST_PER_1K_INR || 0.03),
    outputCostPer1k: Number(env.OUTPUT_COST_PER_1K_INR || 0.12),
    // TTL retention for old per-minute and per-hour counter rows
    rpmTtlSeconds: 60 * 60,        // 1 hour
    spendTtlSeconds: 48 * 60 * 60  // 48 hours
  };
}

// ---------- CORS & JSON response helpers ----------
function makeResponse(statusCode, payload, allowedOrigin) {
  return {
    statusCode,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": allowedOrigin,
      "Access-Control-Allow-Headers": "Content-Type,x-api-key,x-admin-token",
      "Access-Control-Allow-Methods": "POST,OPTIONS",
      "Vary": "Origin"
    },
    body: JSON.stringify(payload)
  };
}

function getHeader(headers, name) {
  if (!headers) return "";
  const want = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === want) return String(v || "");
  }
  return "";
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ab.length === 0 || ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

// Turn an API key into a short irreversible ID so raw keys never touch DB keys or logs.
export function hashKeyId(apiKey) {
  return "key_" + crypto.createHash("sha256").update(String(apiKey)).digest("hex").slice(0, 12);
}

// ---------- Time bucket helpers (UTC) ----------
export function getMinuteBucket(nowMs = Date.now()) {
  return new Date(nowMs).toISOString().slice(0, 16); // e.g. "2026-12-23T14:05"
}

export function getHourBucket(nowMs = Date.now()) {
  return new Date(nowMs).toISOString().slice(0, 13); // e.g. "2026-12-23T14"
}

// ---------- Local rule-based anomaly scorer (SageMaker-compatible logic) ----------
// Used by default so no trained ML model or deployed SageMaker endpoint is required.
export function scoreAnomalyLocal({ rpm, avgTokens = 120, costSoFar = 0, hourlyBudget = 100 }) {
  const velocityScore = Math.min(55, Math.max(0, (rpm - 10) * 3));
  const sizeScore = Math.min(25, Math.max(0, (avgTokens - 200) * 0.05));
  const budgetRatio = hourlyBudget > 0 ? costSoFar / hourlyBudget : 0;
  const spendScore = Math.min(20, Math.max(0, budgetRatio * 20));
  return Math.round(Math.min(100, Math.max(5, velocityScore + sizeScore + spendScore)));
}

// ---------- Cost calculator using real token usage ----------
export function calculateCostINR(usage, cfg) {
  const inputTokens = Math.max(0, Number(usage?.inputTokens || 0));
  const outputTokens = Math.max(0, Number(usage?.outputTokens || 0));
  const cost = (inputTokens / 1000) * cfg.inputCostPer1k + (outputTokens / 1000) * cfg.outputCostPer1k;
  // Tiny minimum precision so micro-calls still accumulate accurately
  return Number(cost.toFixed(6));
}

// ---------- Conservative pre-request cost reservation ----------
// Estimates worst-case cost using prompt size + hard maxTokens cap before calling upstream.
export function calculateMaxReservationINR(prompt, maxTokens, cfg) {
  const estInputTokens = Math.max(16, Math.ceil(Buffer.byteLength(String(prompt || ""), "utf8") / 3) + 16);
  const cappedOut = Math.min(cfg.maxTokensCap, Math.max(16, Number(maxTokens || cfg.maxTokensCap)));
  return calculateCostINR({ inputTokens: estInputTokens, outputTokens: cappedOut }, cfg);
}

// Structured log line (never pass raw API keys or prompts!)
function logStructured(level, event, details = {}) {
  try {
    console.log(JSON.stringify({ ts: new Date().toISOString(), level, event, ...details }));
  } catch (_) {}
}

// ---------- Lazy AWS SDK loader (keeps local unit tests zero-dependency) ----------
// On AWS Lambda the real @aws-sdk/* packages are imported once on first request.
async function loadDefaultAwsClients(region) {
  const [ddbMod, smMod, sgmMod, brMod, snsMod] = await Promise.all([
    import("@aws-sdk/client-dynamodb"),
    import("@aws-sdk/client-secrets-manager"),
    import("@aws-sdk/client-sagemaker-runtime"),
    import("@aws-sdk/client-bedrock-runtime"),
    import("@aws-sdk/client-sns")
  ]);

  const ddbClient = new ddbMod.DynamoDBClient({ region });
  const smClient = new smMod.SecretsManagerClient({ region });
  const sgmClient = new sgmMod.SageMakerRuntimeClient({ region });
  const brClient = new brMod.BedrockRuntimeClient({ region });
  const snsClient = new snsMod.SNSClient({ region });

  return {
    ddb: {
      getItem: (params) => ddbClient.send(new ddbMod.GetItemCommand(params)),
      updateItem: (params) => ddbClient.send(new ddbMod.UpdateItemCommand(params))
    },
    secrets: {
      getSecretValue: (params) => smClient.send(new smMod.GetSecretValueCommand(params))
    },
    sagemaker: {
      invokeEndpoint: (params) => sgmClient.send(new sgmMod.InvokeEndpointCommand(params))
    },
    bedrock: {
      converse: (params) => brClient.send(new brMod.ConverseCommand(params))
    },
    sns: {
      publish: (params) => snsClient.send(new snsMod.PublishCommand(params))
    }
  };
}

// ---------- Factory function (real AWS SDK by default; mocked deps in unit tests) ----------
export function createHandler(deps = {}) {
  const cfg = readConfig(deps.env || process.env);
  const nowFn = deps.now || (() => Date.now());
  const fetchFn = deps.fetch || globalThis.fetch;

  let lazyAwsPromise = null;
  async function getClients() {
    if (deps.ddb || deps.secrets || deps.sagemaker || deps.bedrock || deps.sns) {
      return {
        ddb: deps.ddb,
        secrets: deps.secrets,
        sagemaker: deps.sagemaker,
        bedrock: deps.bedrock,
        sns: deps.sns
      };
    }
    if (!lazyAwsPromise) lazyAwsPromise = loadDefaultAwsClients(cfg.region);
    return lazyAwsPromise;
  }

  // Cache caller keys loaded from Secrets Manager for 5 minutes
  let cachedKeys = null;
  let cachedKeysUntil = 0;

  async function loadAllowedCallerKeys() {
    if (cfg.callerApiKeysEnv.trim()) {
      return cfg.callerApiKeysEnv.split(",").map((k) => k.trim()).filter(Boolean);
    }
    if (!cfg.callerKeysSecretId) return [];
    if (cachedKeys && nowFn() < cachedKeysUntil) return cachedKeys;

    const { secrets } = await getClients();
    const resp = await secrets.getSecretValue({ SecretId: cfg.callerKeysSecretId });
    const raw = resp.SecretString || "";
    try {
      const parsed = JSON.parse(raw);
      cachedKeys = Array.isArray(parsed)
        ? parsed.map(String).filter(Boolean)
        : Array.isArray(parsed.keys)
          ? parsed.keys.map(String).filter(Boolean)
          : parsed.apiKey
            ? [String(parsed.apiKey)]
            : [];
    } catch (_) {
      cachedKeys = raw.split(",").map((k) => k.trim()).filter(Boolean);
    }
    cachedKeysUntil = nowFn() + 5 * 60 * 1000;
    return cachedKeys;
  }

  async function authenticateCaller(headers) {
    const provided = getHeader(headers, "x-api-key");
    if (!provided) return { ok: false, statusCode: 401, error: "Missing x-api-key header." };
    const allowed = await loadAllowedCallerKeys();
    if (!allowed.length) {
      return { ok: false, statusCode: 503, error: "Caller API keys are not configured on the server." };
    }
    let matched = false;
    for (const candidate of allowed) {
      if (safeEqual(provided, candidate)) matched = true;
    }
    if (!matched) return { ok: false, statusCode: 401, error: "Invalid x-api-key." };
    return { ok: true, keyId: hashKeyId(provided) };
  }

  // Score risk locally by default; call SageMaker only if SAGEMAKER_ENDPOINT is set.
  async function scoreAnomaly(features) {
    if (!cfg.sagemakerEndpoint) {
      return { score: scoreAnomalyLocal(features), source: "rule-based-local" };
    }
    try {
      const { sagemaker } = await getClients();
      const resp = await sagemaker.invokeEndpoint({
        EndpointName: cfg.sagemakerEndpoint,
        ContentType: "application/json",
        Body: JSON.stringify(features)
      });
      const decoded = JSON.parse(new TextDecoder().decode(resp.Body));
      return { score: Number(decoded.anomaly_score || 0), source: "sagemaker-endpoint" };
    } catch (_) {
      // Safe fallback to local rule-based score if endpoint is unreachable
      return { score: scoreAnomalyLocal(features), source: "rule-based-fallback" };
    }
  }

  // DynamoDB helper: read an item safely
  async function getItem(pk) {
    const { ddb } = await getClients();
    const resp = await ddb.getItem({
      TableName: cfg.tableName,
      Key: { pk: { S: pk } }
    });
    return resp.Item || null;
  }

  // Atomic per-key per-minute request counter with TTL
  async function incrementRpm(keyId, nowMs) {
    const { ddb } = await getClients();
    const minuteBucket = getMinuteBucket(nowMs);
    const pk = `${keyId}#RPM#${minuteBucket}`;
    const expiresAt = Math.floor(nowMs / 1000) + cfg.rpmTtlSeconds;
    const resp = await ddb.updateItem({
      TableName: cfg.tableName,
      Key: { pk: { S: pk } },
      UpdateExpression: "ADD reqCount :one SET expiresAt = :ttl, keyId = :kid",
      ExpressionAttributeValues: {
        ":one": { N: "1" },
        ":ttl": { N: String(expiresAt) },
        ":kid": { S: keyId }
      },
      ReturnValues: "ALL_NEW"
    });
    return { rpm: Number(resp.Attributes?.reqCount?.N || 1), minuteBucket };
  }

  // Read current hourly spend (new UTC hour bucket starts at zero automatically)
  async function getHourlySpend(keyId, nowMs) {
    const hourBucket = getHourBucket(nowMs);
    const item = await getItem(`${keyId}#SPEND#${hourBucket}`);
    return { spend: Number(item?.spend?.N || 0), hourBucket };
  }

  // Atomic signed delta on hourly spend bucket (positive = reserve, negative = refund/reconcile)
  async function addHourlySpend(keyId, costDeltaINR, nowMs) {
    const { ddb } = await getClients();
    const hourBucket = getHourBucket(nowMs);
    const pk = `${keyId}#SPEND#${hourBucket}`;
    const expiresAt = Math.floor(nowMs / 1000) + cfg.spendTtlSeconds;
    const resp = await ddb.updateItem({
      TableName: cfg.tableName,
      Key: { pk: { S: pk } },
      UpdateExpression: "ADD spend :cost SET expiresAt = :ttl, keyId = :kid",
      ExpressionAttributeValues: {
        ":cost": { N: Number(costDeltaINR).toFixed(6) },
        ":ttl": { N: String(expiresAt) },
        ":kid": { S: keyId }
      },
      ReturnValues: "ALL_NEW"
    });
    const rawSpend = Number(resp.Attributes?.spend?.N || 0);
    return { spend: Math.max(0, Number(rawSpend.toFixed(6))), hourBucket };
  }

  // Reserve conservative upper bound BEFORE calling paid upstream; roll back immediately if over cap.
  async function reserveBudgetAtomically(keyId, reserveINR, nowMs) {
    const res = await addHourlySpend(keyId, reserveINR, nowMs);
    if (res.spend > cfg.hourlyBudgetLimit) {
      const rolledBack = await addHourlySpend(keyId, -reserveINR, nowMs);
      return { allowed: false, spend: rolledBack.spend, hourBucket: res.hourBucket };
    }
    return { allowed: true, spend: res.spend, hourBucket: res.hourBucket };
  }

  // Save the last 20 requests (time, route, tokens) for this API key
  async function appendRecentRequest(keyId, entry) {
    const { ddb } = await getClients();
    const pk = `${keyId}#FUSE`;
    const item = await getItem(pk);
    let history = [];
    try {
      if (item?.recentRequests?.S) history = JSON.parse(item.recentRequests.S);
    } catch (_) {
      history = [];
    }
    history.unshift(entry);
    history = history.slice(0, 20);
    await ddb.updateItem({
      TableName: cfg.tableName,
      Key: { pk: { S: pk } },
      UpdateExpression: "SET recentRequests = :rr",
      ExpressionAttributeValues: { ":rr": { S: JSON.stringify(history) } }
    });
    return history;
  }

  // Conditional fuse transition: ONLY returns true if THIS request changed state to TRIPPED.
  async function tripFuseOnce(keyId, reason, nowMs, fromState) {
    const { ddb } = await getClients();
    const pk = `${keyId}#FUSE`;
    const expectedFrom = fromState === "HALF_OPEN" ? "HALF_OPEN" : "ACTIVE";
    try {
      await ddb.updateItem({
        TableName: cfg.tableName,
        Key: { pk: { S: pk } },
        UpdateExpression: "SET fuseState = :tripped, trippedAt = :ts, tripReason = :reason",
        ConditionExpression: expectedFrom === "ACTIVE"
          ? "attribute_not_exists(fuseState) OR fuseState = :expected"
          : "fuseState = :expected",
        ExpressionAttributeValues: {
          ":tripped": { S: "TRIPPED" },
          ":expected": { S: expectedFrom },
          ":ts": { N: String(nowMs) },
          ":reason": { S: reason }
        }
      });
      return true;
    } catch (err) {
      if (err.name === "ConditionalCheckFailedException") return false;
      throw err;
    }
  }

  // After cooldown, let exactly ONE request switch TRIPPED -> HALF_OPEN as a probe.
  async function tryEnterHalfOpen(keyId, nowMs) {
    const { ddb } = await getClients();
    const pk = `${keyId}#FUSE`;
    const cutoff = nowMs - cfg.cooldownSeconds * 1000;
    try {
      await ddb.updateItem({
        TableName: cfg.tableName,
        Key: { pk: { S: pk } },
        UpdateExpression: "SET fuseState = :half, halfOpenAt = :ts",
        ConditionExpression: "fuseState = :tripped AND trippedAt <= :cutoff",
        ExpressionAttributeValues: {
          ":half": { S: "HALF_OPEN" },
          ":tripped": { S: "TRIPPED" },
          ":ts": { N: String(nowMs) },
          ":cutoff": { N: String(cutoff) }
        }
      });
      return true;
    } catch (err) {
      if (err.name === "ConditionalCheckFailedException") return false;
      throw err;
    }
  }

  // Probe passed -> return key from HALF_OPEN back to ACTIVE
  async function closeFuseToActive(keyId, nowMs) {
    const { ddb } = await getClients();
    await ddb.updateItem({
      TableName: cfg.tableName,
      Key: { pk: { S: `${keyId}#FUSE` } },
      UpdateExpression: "SET fuseState = :active, recoveredAt = :ts, tripReason = :none",
      ExpressionAttributeValues: {
        ":active": { S: "ACTIVE" },
        ":ts": { N: String(nowMs) },
        ":none": { S: "" }
      }
    });
  }

  // Short incident diagnosis sent only on the ONE request that trips the fuse
  async function buildIncidentReport(keyId, reason, recentRequests, metrics) {
    const summaryInput = {
      keyId,
      reason,
      metrics,
      lastRequests: recentRequests.slice(0, 20)
    };
    try {
      const { bedrock } = await getClients();
      const resp = await bedrock.converse({
        modelId: cfg.bedrockModelId,
        messages: [{
          role: "user",
          content: [{ text: "Summarize this API fuse trip in 2 short sentences and give 1 practical fix:\n" + JSON.stringify(summaryInput) }]
        }],
        inferenceConfig: { maxTokens: Math.min(180, cfg.maxTokensCap), temperature: 0.2 }
      });
      return resp.output?.message?.content?.[0]?.text || `Fuse tripped for ${reason}.`;
    } catch (_) {
      return `Rule-based summary: ${keyId} tripped due to ${reason}. Check for retry loops or rotate the caller key.`;
    }
  }

  async function sendSnsAlertOnce(keyId, reason, diagnosis, metrics) {
    if (!cfg.snsTopicArn) return false;
    const { sns } = await getClients();
    await sns.publish({
      TopicArn: cfg.snsTopicArn,
      Subject: `[CloudFuse TRIPPED] ${keyId} — ${reason}`,
      Message: [
        `Caller ID: ${keyId}`,
        `Reason: ${reason}`,
        `RPM: ${metrics.rpm} / ${cfg.maxRpmPerKey}`,
        `Hourly Spend (INR): ${metrics.spend.toFixed(4)} / ${cfg.hourlyBudgetLimit}`,
        `Risk Score: ${metrics.riskScore} / 100`,
        `Diagnosis: ${diagnosis}`
      ].join("\n")
    });
    return true;
  }

  // Forward allowed request to either MOCK_UPSTREAM_URL (testing) or Bedrock Converse API
  async function forwardRequest(route, prompt, maxTokens) {
    const cappedTokens = Math.min(cfg.maxTokensCap, Math.max(16, Number(maxTokens || cfg.maxTokensCap)));

    if (cfg.mockUpstreamUrl) {
      const resp = await fetchFn(`${cfg.mockUpstreamUrl}${route}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt, maxTokens: cappedTokens }),
        signal: AbortSignal.timeout(10000)
      });
      const text = await resp.text();
      let json = {};
      try { json = JSON.parse(text); } catch (_) { json = { text }; }
      const usage = json.usage || { inputTokens: 0, outputTokens: 0 };
      return { statusCode: resp.status, output: json, usage, maxTokens: cappedTokens, upstream: "mock-upstream" };
    }

    const { bedrock } = await getClients();
    const resp = await bedrock.converse({
      modelId: cfg.bedrockModelId,
      messages: [{ role: "user", content: [{ text: prompt }] }],
      inferenceConfig: { maxTokens: cappedTokens, temperature: 0.4 }
    });
    const usage = {
      inputTokens: Number(resp.usage?.inputTokens || 0),
      outputTokens: Number(resp.usage?.outputTokens || 0)
    };
    const reply = resp.output?.message?.content?.[0]?.text || "";
    return { statusCode: 200, output: { reply }, usage, maxTokens: cappedTokens, upstream: "bedrock-converse" };
  }

  // ---------- Main Lambda Handler ----------
  return async function handler(event = {}) {
    const method = String(event.httpMethod || event.requestContext?.http?.method || "POST").toUpperCase();
    const path = String(event.path || event.rawPath || "/proxy");

    if (method === "OPTIONS") {
      return makeResponse(200, { ok: true }, cfg.allowedOrigin);
    }

    // Check raw body size before parsing
    const rawBody = typeof event.body === "string"
      ? (event.isBase64Encoded ? Buffer.from(event.body, "base64").toString("utf8") : event.body)
      : "";
    if (Buffer.byteLength(rawBody, "utf8") > cfg.maxBodyBytes) {
      return makeResponse(413, { ok: false, error: `Request body exceeds ${cfg.maxBodyBytes} bytes.` }, cfg.allowedOrigin);
    }

    let body = {};
    if (rawBody.trim()) {
      try {
        body = JSON.parse(rawBody);
      } catch (_) {
        return makeResponse(400, { ok: false, error: "Request body must be valid JSON." }, cfg.allowedOrigin);
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return makeResponse(400, { ok: false, error: "JSON body must be an object." }, cfg.allowedOrigin);
      }
    }

    // ---------- Protected Admin Reset Route (POST /reset) ----------
    if (path.endsWith("/reset")) {
      const providedAdmin = getHeader(event.headers, "x-admin-token");
      if (!cfg.adminToken) {
        return makeResponse(503, { ok: false, error: "ADMIN_TOKEN is not configured." }, cfg.allowedOrigin);
      }
      if (!safeEqual(providedAdmin, cfg.adminToken)) {
        return makeResponse(401, { ok: false, error: "Invalid or missing x-admin-token." }, cfg.allowedOrigin);
      }
      const targetKeyId = String(body.keyId || "").trim();
      const targetApiKey = String(body.apiKey || "").trim();
      const resolvedId = targetKeyId || (targetApiKey ? hashKeyId(targetApiKey) : "");
      if (!resolvedId || !resolvedId.startsWith("key_")) {
        return makeResponse(400, { ok: false, error: "Provide keyId (e.g. key_abc123...) or apiKey to reset." }, cfg.allowedOrigin);
      }
      await closeFuseToActive(resolvedId, nowFn());
      return makeResponse(200, { ok: true, keyId: resolvedId, fuseState: "ACTIVE" }, cfg.allowedOrigin);
    }

    // ---------- 1. Authenticate caller with x-api-key ----------
    const auth = await authenticateCaller(event.headers);
    if (!auth.ok) {
      return makeResponse(auth.statusCode, { ok: false, blocked: true, upstreamCalled: false, error: auth.error }, cfg.allowedOrigin);
    }
    const keyId = auth.keyId;

    // Validate request fields (NOTE: currentRpm, estimatedCost, repetitionPct are IGNORED/NOT USED)
    const prompt = typeof body.prompt === "string" ? body.prompt.trim() : "";
    const route = typeof body.route === "string" && body.route.startsWith("/") ? body.route : "/v1/chat";
    if (!prompt) {
      return makeResponse(400, { ok: false, error: "Missing required non-empty 'prompt' string." }, cfg.allowedOrigin);
    }

    const nowMs = nowFn();

    // ---------- 2. Check this key's fuse state (ACTIVE / TRIPPED / HALF_OPEN) ----------
    const fuseItem = await getItem(`${keyId}#FUSE`);
    let fuseState = fuseItem?.fuseState?.S || "ACTIVE";
    const trippedAt = Number(fuseItem?.trippedAt?.N || 0);
    let isProbeRequest = false;

    if (fuseState === "TRIPPED") {
      const elapsedSec = (nowMs - trippedAt) / 1000;
      if (elapsedSec >= cfg.cooldownSeconds) {
        const entered = await tryEnterHalfOpen(keyId, nowMs);
        if (entered) {
          fuseState = "HALF_OPEN";
          isProbeRequest = true;
        } else {
          return makeResponse(429, {
            ok: false, blocked: true, upstreamCalled: false, keyId, fuseState: "HALF_OPEN",
            message: "Recovery probe already in progress. Try again shortly."
          }, cfg.allowedOrigin);
        }
      } else {
        return makeResponse(429, {
          ok: false, blocked: true, upstreamCalled: false, keyId, fuseState: "TRIPPED",
          retryAfterSeconds: Math.ceil(cfg.cooldownSeconds - elapsedSec),
          message: "Fuse is TRIPPED for this API key. Request blocked before upstream."
        }, cfg.allowedOrigin);
      }
    } else if (fuseState === "HALF_OPEN") {
      // Only the ONE request that transitioned TRIPPED -> HALF_OPEN is allowed to probe.
      return makeResponse(429, {
        ok: false, blocked: true, upstreamCalled: false, keyId, fuseState: "HALF_OPEN",
        message: "Recovery probe already in progress. Try again shortly."
      }, cfg.allowedOrigin);
    }

    // ---------- 3. Atomic RPM counter + conservative pre-request spend reservation ----------
    const requestId = "req_" + crypto.randomBytes(6).toString("hex");
    const cappedMaxTokens = Math.min(cfg.maxTokensCap, Math.max(16, Number(body.maxTokens || cfg.maxTokensCap)));
    const reservedINR = calculateMaxReservationINR(prompt, cappedMaxTokens, cfg);
    const { rpm, minuteBucket } = await incrementRpm(keyId, nowMs);
    const { spend: currentSpend, hourBucket } = await getHourlySpend(keyId, nowMs);
    const risk = await scoreAnomaly({ rpm, costSoFar: currentSpend, hourlyBudget: cfg.hourlyBudgetLimit });

    // ---------- 4. Check RPM / risk / atomic budget reservation ----------
    let tripReason = "";
    let spend = currentSpend;
    if (rpm > cfg.maxRpmPerKey) tripReason = "RPM_LIMIT_EXCEEDED";
    else if (risk.score >= cfg.anomalyTripScore) tripReason = "HIGH_RISK_SCORE";
    else if (currentSpend >= cfg.hourlyBudgetLimit) tripReason = "HOURLY_BUDGET_EXCEEDED";

    let budgetReserved = false;
    if (!tripReason) {
      const reservation = await reserveBudgetAtomically(keyId, reservedINR, nowMs);
      spend = reservation.spend;
      if (!reservation.allowed) {
        tripReason = "HOURLY_BUDGET_EXCEEDED";
      } else {
        budgetReserved = true;
      }
    }

    if (tripReason) {
      const didTrip = await tripFuseOnce(keyId, tripReason, nowMs, isProbeRequest ? "HALF_OPEN" : "ACTIVE");
      let diagnosis = null;
      let alertSent = false;
      if (didTrip) {
        let recent = [];
        try {
          if (fuseItem?.recentRequests?.S) recent = JSON.parse(fuseItem.recentRequests.S);
        } catch (_) { recent = []; }
        diagnosis = await buildIncidentReport(keyId, tripReason, recent, { rpm, spend, riskScore: risk.score });
        alertSent = await sendSnsAlertOnce(keyId, tripReason, diagnosis, { rpm, spend, riskScore: risk.score });
      }
      logStructured("WARN", "request_blocked", { requestId, keyId, route, reason: tripReason, rpm, riskScore: risk.score, alertSent });
      return makeResponse(429, {
        ok: false,
        requestId,
        blocked: true,
        upstreamCalled: false,
        keyId,
        fuseState: "TRIPPED",
        healthState: "TRIPPED",
        reason: tripReason,
        alertSent,
        diagnosis,
        minuteBucket,
        hourBucket,
        rpm,
        reservedCostINR: 0,
        hourlySpend: Number(spend.toFixed(6)),
        riskScore: risk.score,
        riskSource: risk.source
      }, cfg.allowedOrigin);
    }

    // ---------- 5. Forward allowed request to Bedrock (or mock upstream) ----------
    let forwarded;
    try {
      forwarded = await forwardRequest(route, prompt, cappedMaxTokens);
    } catch (err) {
      // Release unused reservation cleanly so failed/timed-out calls do not drain budget
      if (budgetReserved) await addHourlySpend(keyId, -reservedINR, nowMs);
      if (isProbeRequest) await tripFuseOnce(keyId, "PROBE_FAILED", nowMs, "HALF_OPEN");
      logStructured("ERROR", "upstream_failed", { requestId, keyId, route, reservationReleased: budgetReserved });
      return makeResponse(502, {
        ok: false,
        requestId,
        blocked: false,
        upstreamCalled: true,
        reservationReleased: budgetReserved,
        keyId,
        error: `Upstream request failed: ${err.message}`
      }, cfg.allowedOrigin);
    }

    // ---------- 6. Reconcile reservation with ACTUAL cost from returned token usage ----------
    const requestCost = calculateCostINR(forwarded.usage, cfg);
    const delta = Number((requestCost - reservedINR).toFixed(6));
    const updatedSpend = await addHourlySpend(keyId, delta, nowMs);
    const totalTokens = Number(forwarded.usage.inputTokens || 0) + Number(forwarded.usage.outputTokens || 0);
    const nearWarning =
      (updatedSpend.spend / cfg.hourlyBudgetLimit) >= 0.8 ||
      (rpm / cfg.maxRpmPerKey) >= 0.8 ||
      (risk.score / cfg.anomalyTripScore) >= 0.75;

    // Save compact entry (time, route, tokens — never prompt or raw key) in last-20 log
    await appendRecentRequest(keyId, {
      time: new Date(nowMs).toISOString(),
      route,
      tokens: totalTokens
    });

    // If HALF_OPEN probe passed cleanly, return fuse to ACTIVE!
    const finalState = "ACTIVE";
    if (isProbeRequest) {
      await closeFuseToActive(keyId, nowMs);
    }

    logStructured("INFO", "request_forwarded", { requestId, keyId, route, tokens: totalTokens, reservedINR, actualCostINR: requestCost, upstream: forwarded.upstream });
    return makeResponse(forwarded.statusCode, {
      ok: forwarded.statusCode < 400,
      requestId,
      blocked: false,
      upstreamCalled: true,
      upstream: forwarded.upstream,
      keyId,
      fuseState: finalState,
      healthState: nearWarning ? "WARNING" : "ACTIVE",
      recoveredFromHalfOpen: isProbeRequest,
      minuteBucket,
      hourBucket,
      rpm,
      usage: forwarded.usage,
      maxTokensApplied: forwarded.maxTokens,
      reservedCostINR: reservedINR,
      releasedCostINR: Number(Math.max(0, reservedINR - requestCost).toFixed(6)),
      requestCostINR: requestCost,
      hourlySpendINR: Number(updatedSpend.spend.toFixed(6)),
      hourlyBudgetINR: cfg.hourlyBudgetLimit,
      riskScore: risk.score,
      riskSource: risk.source,
      response: forwarded.output
    }, cfg.allowedOrigin);
  };
}

// Default Lambda entrypoint used by AWS SAM
export const handler = createHandler();
