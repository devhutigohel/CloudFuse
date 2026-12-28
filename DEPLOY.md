# CloudFuse — AWS Deployment Guide (`DEPLOY.md`)

Follow these steps to deploy the real AWS Lambda circuit breaker in `aws/` and connect it to the dashboard in **`LIVE` mode**.

## Prerequisites

- An AWS account with permissions to create IAM roles, DynamoDB, SNS, Secrets Manager, API Gateway, and Lambda.
- **AWS CLI** (`aws configure`) and **AWS SAM CLI** installed.
- **Node.js 20+** and `npm`.
- Amazon Bedrock model access enabled in your region for `amazon.nova-micro-v1:0` (or pick another model ID).

---

## Step 1: Run Local Lambda Unit Tests First

```bash
node --test aws/lambda/circuit_breaker.test.mjs
```

(These run offline using a mocked DynamoDB and need no `npm install`.)

---

## Step 2: Install Lambda Dependencies & Build with SAM

```bash
cd aws/lambda
npm install --omit=dev
cd ..
sam build --template-file template.yaml
```

---

## Step 3: Deploy the Stack with SAM

Replace the example values with your own real email and strong random secrets:

```bash
sam deploy --guided --stack-name cloudfuse-stack --region ap-south-1 \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    AlertEmail="you@example.com" \
    AllowedOrigin="http://127.0.0.1:8080" \
    CallerApiKeys="replace-with-random-caller-key-1" \
    AdminToken="replace-with-random-admin-token" \
    BedrockModelId="amazon.nova-micro-v1:0" \
    HourlyBudgetLimit=100 \
    MaxRpmPerKey=20 \
    CooldownSeconds=60 \
    MaxTokensCap=256
```

Save the two URLs printed in **Outputs**:
- `ApiGatewayProxyUrl` (`https://.../Prod/proxy`)
- `ApiGatewayResetUrl` (`https://.../Prod/reset`)

---

## Step 4: Confirm the SNS Email Subscription

1. Open the inbox for `AlertEmail`.
2. Find the email titled **"AWS Notification - Subscription Confirmation"**.
3. Click **Confirm subscription**. Without this click, AWS SNS will not deliver trip alert emails.

---

## Step 5: Environment Variables Reference

SAM sets these on the Lambda automatically (you can edit them later in Lambda -> Configuration -> Environment variables):

| Variable | Purpose |
| --- | --- |
| `DYNAMODB_TABLE` | DynamoDB state table (`CloudFuseState`, TTL on `expiresAt`) |
| `CALLER_API_KEYS` | Comma-separated allowed `x-api-key` values (or leave blank to load from `CALLER_KEYS_SECRET_ID`) |
| `ADMIN_TOKEN` | Secret required in `x-admin-token` for `POST /reset` |
| `ALLOWED_ORIGIN` | Exact browser origin allowed by CORS (never `"*"`) |
| `SNS_TOPIC_ARN` | SNS topic that sends one email alert per fuse trip |
| `BEDROCK_MODEL_ID` | Model ID for Bedrock Converse forwarding & incident summaries |
| `HOURLY_BUDGET_LIMIT` | Per-key hourly spend cap (resets every UTC hour bucket) |
| `MAX_RPM_PER_KEY` | Max requests per minute per key |
| `COOLDOWN_SECONDS` | Seconds before a `TRIPPED` key allows one `HALF_OPEN` probe (default `60`) |
| `MAX_TOKENS_CAP` | Hard `maxTokens` limit applied to every model call |
| `SAGEMAKER_ENDPOINT` | Optional; leave empty (`''`) to use local rule-based anomaly scoring |
| `MOCK_UPSTREAM_URL` | Optional; set to a test HTTP server URL to avoid calling Bedrock during load tests |

---

## Step 6: Test with `curl`

Set your values in your terminal:

```bash
export PROXY_URL="https://YOUR_ID.execute-api.ap-south-1.amazonaws.com/Prod/proxy"
export RESET_URL="https://YOUR_ID.execute-api.ap-south-1.amazonaws.com/Prod/reset"
export API_KEY="replace-with-random-caller-key-1"
export ADMIN_TOKEN="replace-with-random-admin-token"
```

### 6a. Wrong API key (must return HTTP `401`)
```bash
curl -i -X POST "$PROXY_URL" \
  -H "Content-Type: application/json" \
  -H "x-api-key: wrong-key" \
  -d '{"prompt":"hello"}'
```

### 6b. Normal allowed request (returns HTTP `200` + real token usage & cost)
```bash
curl -i -X POST "$PROXY_URL" \
  -H "Content-Type: application/json" \
  -H "x-api-key: $API_KEY" \
  -d '{"prompt":"Explain a circuit breaker in one sentence."}'
```

### 6c. Send 100 quick requests to trip the fuse (expect `429` + 1 SNS email)

**Bash / macOS / Linux:**
```bash
for i in $(seq 1 100); do
  code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$PROXY_URL" \
    -H "Content-Type: application/json" \
    -H "x-api-key: $API_KEY" \
    -d '{"prompt":"burst test"}')
  echo "req $i -> HTTP $code"
done
```

**Windows PowerShell:**
```powershell
$PROXY_URL = "https://YOUR_ID.execute-api.ap-south-1.amazonaws.com/Prod/proxy"
$API_KEY = "replace-with-random-caller-key-1"
1..100 | ForEach-Object {
  try {
    $r = Invoke-WebRequest -Method POST -Uri $PROXY_URL -ContentType "application/json" `
      -Headers @{ "x-api-key" = $API_KEY } -Body '{"prompt":"burst test"}' -UseBasicParsing
    "req $_ -> HTTP $($r.StatusCode)"
  } catch {
    "req $_ -> HTTP $([int]$_.Exception.Response.StatusCode)"
  }
}
```

### 6d. Reset the fuse with `ADMIN_TOKEN`
```bash
curl -i -X POST "$RESET_URL" \
  -H "Content-Type: application/json" \
  -H "x-admin-token: $ADMIN_TOKEN" \
  -d "{\"apiKey\":\"$API_KEY\"}"
```

---

## Step 7: Switch the Dashboard to `LIVE` Mode

Open [`js/config.js`](js/config.js) and paste `ApiGatewayProxyUrl`:

```js
window.CLOUDFUSE_LIVE_API_URL = "https://YOUR_ID.execute-api.ap-south-1.amazonaws.com/Prod/proxy";
```

Reload the dashboard — the badge changes from **`DEMO`** to **`LIVE`**.
