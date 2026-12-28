# CloudFuse — AI/Cloud API Spend Circuit Breaker

**CloudFuse** is a simple circuit breaker and forwarding proxy that helps stop runaway AI/cloud API bills (like accidental infinite retry loops or leaked keys) before spending drains your budget.

> **Demo mode simulates AWS locally; the Lambda in `aws/` is the deployable version.**

---

## How It Works (in Plain English)

Just like an electrical fuse in your home:
1. **`ACTIVE`:** Normal requests pass caller auth (`x-api-key`), rule-based anomaly scoring, and atomic budget checks, then forward to the AI API.
2. **`TRIPPED`:** When requests/min, hourly spend, or risk score crosses the limit, the fuse trips and blocks calls with **HTTP `429`** *before* calling the paid API. Only **one** SNS alert and incident note are sent per trip.
3. **`HALF_OPEN`:** After a cooldown (default `60s`), CloudFuse lets **one** test request through. If it passes, the fuse returns to `ACTIVE`; if limits are exceeded again, it returns to `TRIPPED`.

---

## Quick Start (Local Demo Mode)

- **Windows:** Double-click `start_cloudfuse.bat` (or run `python server.py`).
- **Mac / Linux:** Run `./start_cloudfuse.sh` (or run `python3 server.py`).
- **Offline (no server):** Double-click `index.html` directly — browser fallback mode works without Python.
- Open **`http://127.0.0.1:8080/index.html`** and click **One-Click Demo Login**.

### Switching Between `DEMO` and `LIVE` Mode
Edit one variable in [`js/config.js`](js/config.js):
- `""` (empty) = **`DEMO` mode** (simulates AWS locally).
- `"https://.../Prod/proxy"` = **`LIVE` mode** (calls your deployed API Gateway Lambda).

---

## What Is in Each Folder

| Path | What it does |
| --- | --- |
| `index.html`, `login.html`, `dashboard.html`, `settings.html` | Enterprise dark-navy SaaS UI with tagline *"One fuse. Zero runaway bills."*, Lucide inline icons, 10 navigation sections (**Overview**, **Live Protection**, **API Management**, **AI Intelligence**, **Incident Centre**, **Security Vault**, **Alerts & Logs**, **Financial Intelligence**, **AWS Infrastructure**, **Settings**), animated 4-state breaker (`ACTIVE`, `WARNING`, `TRIPPED`, `HALF_OPEN`), 10-step Incident Timeline, Request Inspector, and PDF/Excel/JSON **Download incident report** menu |
| `js/config.js` | Single config switch (`CLOUDFUSE_LIVE_API_URL`) |
| `js/auth.js` | One-click demo login with PBKDF2 + random salt and 5-fail/60s lockout |
| `server.py` | Local demo server with real HTTP forwarding proxy, SQLite atomic hourly windows, localhost-only CORS, masked secrets, PBKDF2 auth, and login rate limiting |
| `notifier.py` | Writes `.eml` / `.json` alert copies to `data/outbox/` in demo mode (or publishes to SNS in live mode if `SNS_TOPIC_ARN` + `boto3` are configured) |
| `report_exporter.py` | Generates a single printable, secret-free **HTML** incident report |
| `aws/lambda/circuit_breaker.mjs` | Deployable AWS Lambda: `x-api-key` auth, atomic DynamoDB RPM & hourly spend counters with TTL, per-key `ACTIVE`/`TRIPPED`/`HALF_OPEN` fuse, conditional single-trip alert, Bedrock Converse forwarding (`maxTokens` capped) or `MOCK_UPSTREAM_URL`, protected `POST /reset`, restricted CORS |
| `aws/lambda/circuit_breaker.test.mjs` | Node built-in unit tests with a mocked DynamoDB |
| `aws/sagemaker/anomaly_scorer.py` | **Anomaly scoring (rule-based, SageMaker-compatible script)** — not a trained ML model |
| `aws/template.yaml` & `aws/iam-least-privilege-policy.json` | SAM template (DynamoDB TTL, `/proxy`, `/reset`, env vars) and least-privilege IAM policy |

---

## Extra Docs

- [`LIMITATIONS.md`](LIMITATIONS.md) — What is simulated, what is real, and known weaknesses.
- [`DEPLOY.md`](DEPLOY.md) — Step-by-step AWS SAM deployment, env vars, `curl` tests, and a 100-request burst test.
- [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md) — 2-minute stage script + 10 likely judge questions and simple answers.

---

## Running Tests

```bash
# 1. AWS Lambda unit tests (mocked DynamoDB, zero npm install needed)
node --test aws/lambda/circuit_breaker.test.mjs

# 2. Full-stack local prototype tests (includes Lambda tests if Node is installed)
python tests/run_tests.py
```
