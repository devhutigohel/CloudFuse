# CloudFuse — 2-Minute Stage Script & Judge Q&A

## 2-Minute Stage Script

**[0:00 – 0:20] The Problem**
> "Every developer using AI APIs fears one mistake: pushing an accidental infinite retry loop or leaking an API key overnight. Cloud billing email alerts can take hours — by morning, thousands of rupees are gone. We built **CloudFuse**, a circuit breaker for AI/cloud API spend."

**[0:20 – 0:45] Honest Architecture**
> "Think of CloudFuse like a home fuse box. It sits right in front of your paid AI route. Right now you're looking at **`DEMO` mode**, which simulates AWS locally so anyone can test it in one click. The deployable AWS Lambda lives in `aws/` and swaps into **`LIVE` mode** with a single config variable in `js/config.js`."

**[0:45 – 1:15] Live Demo — Trip, Block, Recover**
1. Point to the **Circuit Breaker States** bar (`ACTIVE`, `TRIPPED`, `HALF_OPEN`) and the **Hourly Spending Overview**.
2. Click **Simulate Retry Loop** -> watch the fuse flip to **`TRIPPED`**, blocking requests with HTTP `429` before calling upstream.
3. Point to **Before vs After CloudFuse** -> *"Here is the estimated cost of the same attack with and without the fuse, labeled clearly as an estimate."*
4. Click **Test HALF_OPEN Probe**, then click **Simulate Normal Call** -> *"After cooldown, one test request checks recovery. If it passes, the fuse closes back to `ACTIVE` automatically."*

**[1:15 – 1:40] Engineering Proof (Routes & Proxy Test tab)**
1. Open **Routes & Proxy Test**.
2. Click **Test Invalid Caller Key (401)** -> *"Bad keys are rejected before touching budget or upstream."*
3. Click **Run 10× Simultaneous Burst Test** -> *"10 parallel requests hit a ₹25 cap at ₹10 each. Atomic locking allows exactly 2 (₹20) and blocks 8 — zero race-condition bypass."*

**[1:40 – 2:00] Close with Layers of Protection & Report**
1. Return to **Overview** and point to **Layers of protection**: *"CloudFuse reacts in seconds per app key; AWS Budgets sits behind it as the slow, account-level safety net."*
2. Click **Download incident report** -> *"And operators get a single printable, secret-free HTML incident report. Thank you!"*

---

## 10 Likely Judge Questions (Simple Answers)

**1. Is this actually deployed on AWS right now?**
> No, the dashboard shows a clear **`DEMO`** badge because demo mode simulates AWS locally (with a real local HTTP forwarding proxy and SQLite). The deployable Node.js Lambda, SAM template, and IAM policy are in `aws/`, and setting one URL in `js/config.js` switches the UI to **`LIVE`**.

**2. How do you stop two simultaneous requests from bypassing the budget?**
> Locally we use SQLite `BEGIN IMMEDIATE` transactions. In AWS Lambda we use DynamoDB atomic `UpdateItem ADD` for per-key RPM and hourly spend counters, plus conditional `UpdateItem` so only one concurrent request can flip the fuse from `ACTIVE` to `TRIPPED` and send the alert.

**3. How does the hourly budget reset work?**
> Each counter's DynamoDB partition key includes the UTC hour bucket (for example `<keyId>#SPEND#2026-12-23T14`). When a new hour starts, it writes to a brand-new key starting at zero, and DynamoDB TTL (`expiresAt`) automatically deletes old rows — no cron job needed.

**4. Why did you remove trusting `currentRpm` and `estimatedCost` from the request body?**
> Because a caller or attacker could lie and send `estimatedCost: 0`. In `circuit_breaker.mjs`, we count RPM on the server, forward the request with a capped `maxTokens`, and calculate cost from the real token usage returned by Bedrock.

**5. Are you using a trained machine learning model in SageMaker?**
> No — we are honest about that. It is **anomaly scoring (rule-based, SageMaker-compatible script)** using simple Z-score and entropy rules. The Lambda runs the local rule function by default and only calls a SageMaker endpoint if `SAGEMAKER_ENDPOINT` is configured.

**6. What happens if someone sends a fake or missing API key?**
> Every request must pass `x-api-key`. We compare it with `crypto.timingSafeEqual` against env/Secrets Manager keys and return HTTP `401` immediately before touching DynamoDB or Bedrock. We only store a short SHA-256 hash (`keyId`), never the raw key.

**7. How does recovery work after a fuse trips?**
> It uses the classic 3-state circuit breaker pattern: `ACTIVE` -> `TRIPPED` -> `HALF_OPEN`. After `COOLDOWN_SECONDS` (default 60s), one probe request is allowed. If it succeeds under limits, the fuse returns to `ACTIVE`; if it fails or exceeds limits, it goes right back to `TRIPPED`. There is also a protected `POST /reset` route gated by `ADMIN_TOKEN`.

**8. What stops an attacker from just bypassing CloudFuse?**
> CloudFuse only protects traffic routed through it — that's listed first in `LIMITATIONS.md`. That's why we show **Layers of protection**: put CloudFuse in front of your app routes for fast per-key blocking, and keep AWS Budgets alerts/actions enabled at the account level as a backstop.

**9. How do you stop alert spam during a 100-request burst?**
> `tripFuseOnce()` uses a DynamoDB `ConditionExpression` requiring the state to be `ACTIVE` (or `HALF_OPEN` for a probe). Only the single request that actually wins that state flip sends the SNS email and Bedrock diagnosis; the other 99 get an instant `429`.

**10. How accurate is your "money saved" number?**
> It is an **estimate** computed from the attack request count multiplied by per-request cost, minus what passed before the fuse tripped. We label it `estimate` everywhere because it is not an audited AWS bill.
