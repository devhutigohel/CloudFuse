// =========================================================
// CloudFuse Lambda Unit Tests (Node built-in node:test)
// Run with: node --test aws/lambda/circuit_breaker.test.mjs
//
// Uses an in-memory mock DynamoDB that supports atomic ADD
// and ConditionExpression checks so we can test concurrency,
// single-alert firing, HALF_OPEN recovery, and hourly resets.
// =========================================================

import test from "node:test";
import assert from "node:assert/strict";
import { createHandler, hashKeyId } from "./circuit_breaker.mjs";

function makeMockDynamoDB() {
  const store = new Map();
  let queue = Promise.resolve();

  function clone(item) {
    return item ? structuredClone(item) : undefined;
  }

  function runOp(op, input = {}) {
    const pk = input.Key?.pk?.S;

    if (op === "GetItem") {
      return { Item: clone(store.get(pk)) };
    }

    if (op === "UpdateItem") {
      const existing = store.get(pk) ? structuredClone(store.get(pk)) : {};
      const vals = input.ExpressionAttributeValues || {};
      const cond = input.ConditionExpression || "";

      // Evaluate the small set of ConditionExpressions used by circuit_breaker.mjs
      if (cond.includes("attribute_not_exists(fuseState) OR fuseState = :expected")) {
        const cur = existing.fuseState?.S;
        if (cur !== undefined && cur !== vals[":expected"].S) {
          const e = new Error("ConditionalCheckFailedException");
          e.name = "ConditionalCheckFailedException";
          throw e;
        }
      } else if (cond.includes("fuseState = :tripped AND trippedAt <= :cutoff")) {
        const cur = existing.fuseState?.S;
        const ts = Number(existing.trippedAt?.N || 0);
        if (cur !== vals[":tripped"].S || ts > Number(vals[":cutoff"].N)) {
          const e = new Error("ConditionalCheckFailedException");
          e.name = "ConditionalCheckFailedException";
          throw e;
        }
      } else if (cond.includes("fuseState = :expected")) {
        if (existing.fuseState?.S !== vals[":expected"].S) {
          const e = new Error("ConditionalCheckFailedException");
          e.name = "ConditionalCheckFailedException";
          throw e;
        }
      }

      const expr = input.UpdateExpression || "";
      // Handle ADD clauses
      const addMatch = expr.match(/ADD\s+(.+?)(?:\s+SET|$)/);
      if (addMatch) {
        for (const pair of addMatch[1].split(",")) {
          const [attr, token] = pair.trim().split(/\s+/);
          const cur = Number(existing[attr]?.N || 0);
          existing[attr] = { N: String(cur + Number(vals[token].N)) };
        }
      }
      // Handle SET clauses
      const setMatch = expr.match(/SET\s+(.+?)(?:\s+ADD|$)/);
      if (setMatch) {
        for (const pair of setMatch[1].split(",")) {
          const [attr, token] = pair.trim().split(/\s*=\s*/);
          existing[attr] = structuredClone(vals[token]);
        }
      }
      store.set(pk, existing);
      return { Attributes: clone(existing) };
    }

    throw new Error(`Unsupported mock DynamoDB op: ${op}`);
  }

  function enqueue(op, input) {
    // Serialize operations to mimic DynamoDB single-item strong serialization
    const next = queue.then(() => runOp(op, input));
    queue = next.catch(() => {});
    return next;
  }

  return {
    store,
    getItem: (input) => enqueue("GetItem", input),
    updateItem: (input) => enqueue("UpdateItem", input)
  };
}

function buildTestHarness(envOverrides = {}) {
  const ddb = makeMockDynamoDB();
  let snsCount = 0;
  let bedrockCalls = 0;
  let clock = Date.UTC(2026, 11, 23, 14, 0, 0);

  const bedrock = {
    async converse() {
      bedrockCalls += 1;
      return {
        output: { message: { content: [{ text: "Hello from mock Bedrock" }] } },
        usage: { inputTokens: 100, outputTokens: 50 }
      };
    }
  };
  const sns = {
    async publish() {
      snsCount += 1;
      return { MessageId: "msg-1" };
    }
  };

  const handler = createHandler({
    env: {
      CALLER_API_KEYS: "test-key-alpha",
      ADMIN_TOKEN: "admin-secret-123",
      ALLOWED_ORIGIN: "http://127.0.0.1:8080",
      SNS_TOPIC_ARN: "arn:aws:sns:ap-south-1:123456789012:CloudFuseAlerts",
      MAX_RPM_PER_KEY: "3",
      HOURLY_BUDGET_LIMIT: "1.0",
      COOLDOWN_SECONDS: "60",
      MAX_TOKENS_CAP: "128",
      ...envOverrides
    },
    ddb,
    bedrock,
    sns,
    now: () => clock
  });

  return {
    handler,
    ddb,
    getSnsCount: () => snsCount,
    getBedrockCalls: () => bedrockCalls,
    setClock: (ms) => { clock = ms; },
    advanceSec: (s) => { clock += s * 1000; }
  };
}

function post(bodyObj, headers = {}) {
  return {
    httpMethod: "POST",
    path: "/proxy",
    headers: { "x-api-key": "test-key-alpha", ...headers },
    body: JSON.stringify(bodyObj)
  };
}

test("1. Wrong or missing API key returns 401 and does not call Bedrock", async () => {
  const h = buildTestHarness();
  const r1 = await h.handler({ httpMethod: "POST", path: "/proxy", headers: {}, body: JSON.stringify({ prompt: "hi" }) });
  const r2 = await h.handler(post({ prompt: "hi" }, { "x-api-key": "wrong-key" }));
  assert.equal(r1.statusCode, 401);
  assert.equal(r2.statusCode, 401);
  assert.equal(h.getBedrockCalls(), 0);
  assert.equal(r2.headers["Access-Control-Allow-Origin"], "http://127.0.0.1:8080");
});

test("2. Normal request forwards to Bedrock, ignores spoofed body fields, computes cost from tokens", async () => {
  const h = buildTestHarness();
  // Spoofed currentRpm=9999 / estimatedCost=9999 must be ignored!
  const res = await h.handler(post({ prompt: "Explain circuit breakers", currentRpm: 9999, estimatedCost: 9999, repetitionPct: 100, maxTokens: 9999 }));
  const body = JSON.parse(res.body);
  assert.equal(res.statusCode, 200);
  assert.equal(body.upstreamCalled, true);
  assert.equal(body.maxTokensApplied, 128);
  assert.deepEqual(body.usage, { inputTokens: 100, outputTokens: 50 });
  // (100/1000)*0.03 + (50/1000)*0.12 = 0.003 + 0.006 = 0.009
  assert.equal(body.requestCostINR, 0.009);
  assert.equal(h.getBedrockCalls(), 1);
  // Ensure last-20 request history was stored without raw API key
  const keyId = hashKeyId("test-key-alpha");
  const fuseItem = h.ddb.store.get(`${keyId}#FUSE`);
  const history = JSON.parse(fuseItem.recentRequests.S);
  assert.equal(history.length, 1);
  assert.equal(history[0].tokens, 150);
  assert.ok(!JSON.stringify(fuseItem).includes("test-key-alpha"));
});

test("3 & 4 & 5. Limit exceeded trips fuse once and sends SNS alert only once under concurrency", async () => {
  const h = buildTestHarness({ MAX_RPM_PER_KEY: "2" });
  const r1 = await h.handler(post({ prompt: "one" }));
  const r2 = await h.handler(post({ prompt: "two" }));
  assert.equal(r1.statusCode, 200);
  assert.equal(r2.statusCode, 200);

  // Fire 5 concurrent requests over the RPM limit
  const burst = await Promise.all(
    Array.from({ length: 5 }, (_, i) => h.handler(post({ prompt: `burst-${i}` })))
  );
  assert.ok(burst.every((r) => r.statusCode === 429));
  assert.equal(h.getSnsCount(), 1, "SNS alert must fire exactly once even under concurrent trips");
  assert.equal(h.getBedrockCalls(), 3, "2 normal calls + 1 diagnosis call only");
});

test("6. HALF_OPEN recovery after cooldown: passes -> ACTIVE, exceeded -> TRIPPED again", async () => {
  const h = buildTestHarness({ MAX_RPM_PER_KEY: "1", COOLDOWN_SECONDS: "60" });
  assert.equal((await h.handler(post({ prompt: "ok" }))).statusCode, 200);
  assert.equal((await h.handler(post({ prompt: "trip" }))).statusCode, 429);

  // During cooldown -> still 429
  h.advanceSec(20);
  const blocked = await h.handler(post({ prompt: "too-soon" }));
  assert.equal(blocked.statusCode, 429);
  assert.equal(JSON.parse(blocked.body).fuseState, "TRIPPED");

  // Advance past cooldown AND into next minute so RPM counter resets to 1 -> probe passes -> ACTIVE!
  h.advanceSec(50);
  const probeOk = await h.handler(post({ prompt: "probe" }));
  const probeBody = JSON.parse(probeOk.body);
  assert.equal(probeOk.statusCode, 200);
  assert.equal(probeBody.recoveredFromHalfOpen, true);
  assert.equal(probeBody.fuseState, "ACTIVE");

  // Trip again, then probe past cooldown in a minute whose RPM counter is already over limit -> returns to TRIPPED
  assert.equal((await h.handler(post({ prompt: "trip-2" }))).statusCode, 429);
  const keyId = hashKeyId("test-key-alpha");
  const targetClock = Date.UTC(2026, 11, 23, 14, 3, 10);
  h.setClock(targetClock);
  h.ddb.store.set(`${keyId}#RPM#2026-12-23T14:03`, { reqCount: { N: "5" } });
  const probeFail = await h.handler(post({ prompt: "probe-fail" }));
  assert.equal(probeFail.statusCode, 429);
  assert.equal(JSON.parse(probeFail.body).fuseState, "TRIPPED");
});

test("7. Spend resets to zero after a new UTC hour bucket", async () => {
  // Pre-request conservative reserve for short prompt + maxTokens=128 is ~0.0159 INR.
  // Cap 0.017 allows call 1 (reconciles to 0.009), then blocks call 2 (0.009 + 0.0159 > 0.017).
  const h = buildTestHarness({ MAX_RPM_PER_KEY: "10", HOURLY_BUDGET_LIMIT: "0.017" });
  const r1 = await h.handler(post({ prompt: "first" }));
  assert.equal(r1.statusCode, 200);
  const b1 = JSON.parse(r1.body);
  assert.ok(b1.reservedCostINR > b1.requestCostINR && b1.releasedCostINR > 0);
  assert.equal(b1.hourlySpendINR, 0.009);

  const r2 = await h.handler(post({ prompt: "second" }));
  assert.equal(r2.statusCode, 429);
  assert.equal(JSON.parse(r2.body).reason, "HOURLY_BUDGET_EXCEEDED");

  // Reset via protected /reset route with ADMIN_TOKEN, then advance 1 hour
  const badReset = await h.handler({ httpMethod: "POST", path: "/reset", headers: { "x-admin-token": "wrong" }, body: JSON.stringify({ keyId: hashKeyId("test-key-alpha") }) });
  assert.equal(badReset.statusCode, 401);
  const goodReset = await h.handler({ httpMethod: "POST", path: "/reset", headers: { "x-admin-token": "admin-secret-123" }, body: JSON.stringify({ keyId: hashKeyId("test-key-alpha") }) });
  assert.equal(goodReset.statusCode, 200);

  h.advanceSec(3605); // New UTC hour bucket -> spend starts at 0!
  const r3 = await h.handler(post({ prompt: "new-hour" }));
  assert.equal(r3.statusCode, 200);
  assert.equal(JSON.parse(r3.body).hourlySpendINR, 0.009);
});

test("9. Upstream failure releases pre-request reservation completely", async () => {
  const ddb = makeMockDynamoDB();
  const failingBedrock = { async converse() { throw new Error("Simulated Bedrock timeout"); } };
  const sns = { async publish() { return { MessageId: "m1" }; } };
  const handler = createHandler({
    env: { CALLER_API_KEYS: "test-key-alpha", HOURLY_BUDGET_LIMIT: "1.0", MAX_TOKENS_CAP: "128" },
    ddb,
    bedrock: failingBedrock,
    sns,
    now: () => Date.UTC(2026, 11, 26, 9, 0, 0)
  });
  const res = await handler(post({ prompt: "trigger failure" }));
  const body = JSON.parse(res.body);
  assert.equal(res.statusCode, 502);
  assert.equal(body.reservationReleased, true);
  const keyId = hashKeyId("test-key-alpha");
  const spendItem = ddb.store.get(`${keyId}#SPEND#2026-12-26T09`);
  assert.equal(Number(spendItem.spend.N), 0);
});

test("10. Concurrent requests cannot bypass atomic pre-request budget reservation", async () => {
  // Each request reserves ~0.0159 INR. Budget 0.02 allows AT MOST 1 concurrent call.
  const h = buildTestHarness({ MAX_RPM_PER_KEY: "50", HOURLY_BUDGET_LIMIT: "0.02" });
  const results = await Promise.all(Array.from({ length: 6 }, (_, i) => h.handler(post({ prompt: `p-${i}` }))));
  const okCount = results.filter((r) => r.statusCode === 200).length;
  const blockedCount = results.filter((r) => r.statusCode === 429).length;
  assert.equal(okCount, 1);
  assert.equal(blockedCount, 5);
});

test("8. Bad request bodies return 400 (invalid JSON / missing prompt) and 413 (oversized)", async () => {
  const h = buildTestHarness({ MAX_BODY_BYTES: "512" });
  const badJson = await h.handler({ httpMethod: "POST", path: "/proxy", headers: { "x-api-key": "test-key-alpha" }, body: "{not json" });
  assert.equal(badJson.statusCode, 400);

  const missingPrompt = await h.handler(post({}));
  assert.equal(missingPrompt.statusCode, 400);

  const tooBig = await h.handler(post({ prompt: "x".repeat(1000) }));
  assert.equal(tooBig.statusCode, 413);
});
