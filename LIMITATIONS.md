# CloudFuse — Limitations & Honest Scope

Because this is a first-year hackathon project, it is important to be clear about what is real, what is simulated, and what weaknesses remain.

## 1. What Is Real vs. Simulated

| Feature | Local DEMO Mode (`server.py` / `file://`) | Deployable AWS Code (`aws/`) |
| --- | --- | --- |
| Request forwarding proxy | Real HTTP proxy (`POST /api/proxy/forward` / `demo-test`) to a loopback mock upstream (or custom URL) | Real Lambda forwarding to Amazon Bedrock (Converse API) or `MOCK_UPSTREAM_URL` |
| Caller authentication | Real constant-time check (`401` on bad/missing key) | Real `x-api-key` check against `CALLER_API_KEYS` or Secrets Manager (`401` on failure) |
| Atomic rate & spend guards | Real SQLite `BEGIN IMMEDIATE` transactions with UTC hour reset | Real DynamoDB atomic `ADD` + conditional `UpdateItem` + `expiresAt` TTL |
| Anomaly scoring | Real Python script (`anomaly_scorer.py`) — **rule-based, NOT a trained ML model** | Local rule-based scorer by default; calls SageMaker only if `SAGEMAKER_ENDPOINT` is set |
| Email alerts | **Simulated locally** by saving `.eml` / `.json` files in `data/outbox/` | Real Amazon SNS email publish (once per fuse trip) after you deploy & confirm the email |
| Incident diagnosis | **Simulated locally** with a rule template labeled `SAMPLE DATA` | Real Bedrock Converse summary using the key's last 20 requests (no raw API key) |
| Test credential vault | **Demo only** — clearly masked placeholders, not connected to Secrets Manager | IAM policy & code read caller keys from Secrets Manager |
| AWS deployment | Not deployed in local demo mode | Ready in `aws/template.yaml` (see `DEPLOY.md`) |

## 2. Known Weaknesses

1. **Only protects traffic that goes through CloudFuse.**
   If a developer calls Bedrock or OpenAI directly with a raw key instead of calling CloudFuse's `/proxy` URL, CloudFuse cannot see or block that request.
2. **Limits a bill; cannot freeze your entire AWS account.**
   CloudFuse blocks requests per API key on the routes behind it. It does **not** shut down EC2 instances, S3 buckets, or other AWS services. That is why we show **"Layers of protection"**: pair CloudFuse (fast, per app) with AWS Budgets alerts/actions (slow, account level).
3. **"Money saved" and "Before vs After" figures are estimates.**
   They are computed from request counts and an estimated cost per request — they are **not** audited AWS invoices.
4. **Spend check in Lambda is post-usage.**
   Because exact AI token cost is only known *after* the model returns token usage, the Lambda reads current spend before calling Bedrock, caps `maxTokens` on every call to bound worst-case cost per request, and adds actual token cost atomically right after the response. A small number of concurrent in-flight requests could slightly exceed the hourly limit before the fuse trips.
5. **Anomaly scoring is rule-based, not trained ML.**
   `anomaly_scorer.py` uses simple threshold/Z-score math compatible with SageMaker's container interface. It can still produce false positives on legitimate traffic spikes or miss slow, low-volume leaks.
6. **Recent request log update is simple.**
   `appendRecentRequest` in the Lambda reads and writes the last-20 JSON array inside the key's `#FUSE` item; under very high concurrency, an individual log entry could overwrite another, though the RPM and spend counters remain atomic.
