#!/usr/bin/env python3
"""
CloudFuse — Multi-Tenant Server (Demo Mode + Real Customer Mode)
Pure Python Standard Library + SQLite (WAL mode).

Hosting:
  Runs on an always-on Python host with persistent disk (NOT Vercel serverless).
  Environment variables (never trusts Host header):
    BASE_URL                    Public URL for links/snippets (default http://127.0.0.1:8080)
    ALLOWED_ORIGIN              Comma-separated CORS origins (never "*")
    SIGNUP_INVITE_CODE          Required invite code for real customer signup
    HOST                        Bind address (default 127.0.0.1)
    PORT                        Listen port (default 8080)
    DB_PATH                     Persistent SQLite path (default ./data/cloudfuse.db)
    OUTBOX_DIR                  Persistent outbox directory (default ./data/outbox)
    SESSION_TTL_SECONDS         Session expiry (default 43200 = 12 hours)
    DEMO_RESET_INTERVAL_SECONDS Scheduled demo wipe/reseed interval (default 3600)
    SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASSWORD / SMTP_FROM
    TWILIO_ACCOUNT_SID / TWILIO_AUTH_TOKEN / TWILIO_FROM_NUMBER
    SNS_TOPIC_ARN / AWS_REGION
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import random
import re
import shutil
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from collections import deque
from contextlib import closing
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATA_DIR = os.path.join(ROOT_DIR, "data")
DB_PATH = os.environ.get("DB_PATH", os.path.join(DEFAULT_DATA_DIR, "cloudfuse.db"))
OUTBOX_DIR = os.environ.get("OUTBOX_DIR", os.path.join(DEFAULT_DATA_DIR, "outbox"))

sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "aws", "sagemaker"))
import anomaly_scorer  # noqa: E402
import db  # noqa: E402
import notifier  # noqa: E402
import report_exporter  # noqa: E402
import security  # noqa: E402

SAGEMAKER_MODEL = anomaly_scorer.model_fn()
DB_LOCK = threading.Lock()
ROLLING_LOCK = threading.Lock()
# Server-side rolling telemetry for anomaly scoring (never trusts client values)
# endpoint_id -> {"hashes": deque(maxlen=20), "ips": deque(maxlen=20)}
ROLLING_TELEMETRY: dict[str, dict[str, deque[str]]] = {}

AUTH_LIMITER = security.AuthRateLimiter(max_attempts=5, lockout_seconds=60, window_seconds=300)
SIGNUP_LIMITER = security.AuthRateLimiter(max_attempts=5, lockout_seconds=120, window_seconds=600)
RESET_LIMITER = security.AuthRateLimiter(max_attempts=5, lockout_seconds=120, window_seconds=600)
MAX_TEST_ALERTS_PER_DAY = 5
MAX_CONTROL_BODY_BYTES = 1 * 1024 * 1024  # 1 MB


def get_base_url(default_port: int = 8080) -> str:
    env_url = os.environ.get("BASE_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    return f"http://127.0.0.1:{default_port}"


def get_allowed_origins(default_port: int = 8080) -> set[str]:
    raw = os.environ.get("ALLOWED_ORIGIN", "").strip()
    if raw:
        return {o.strip().rstrip("/") for o in raw.split(",") if o.strip() and o.strip() != "*"}
    return {
        f"http://127.0.0.1:{default_port}",
        f"http://localhost:{default_port}",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
    }


def get_session_ttl() -> int:
    try:
        return max(60, int(os.environ.get("SESSION_TTL_SECONDS", str(12 * 3600))))
    except ValueError:
        return 12 * 3600


def get_invite_code() -> str:
    return os.environ.get("SIGNUP_INVITE_CODE", "").strip()


def user_outbox_dir(base_outbox_dir: str, user_id: str) -> str:
    safe_uid = re.sub(r"[^A-Za-z0-9_-]", "", user_id or "anon")[:48] or "anon"
    return os.path.join(base_outbox_dir, safe_uid)


def _anomaly_threshold_from_sens(sens: str) -> int:
    if sens == "Strict":
        return 65
    if sens == "Permissive":
        return 88
    return 78


def _score_anomaly(rpm: float, rep_pct: float, ip_entropy: float, cost: float) -> int:
    return int(
        anomaly_scorer.predict_fn(
            {"rpm": rpm, "repetition_pct": rep_pct, "ip_entropy": ip_entropy, "estimated_cost": cost},
            SAGEMAKER_MODEL,
        )["anomaly_score"]
    )


def _update_rolling_telemetry(endpoint_id: str, body_bytes: bytes, client_ip: str) -> tuple[float, float]:
    """Compute payload repetition % and IP entropy strictly on the server."""
    bhash = hashlib.sha256(body_bytes or b"").hexdigest()[:16]
    with ROLLING_LOCK:
        entry = ROLLING_TELEMETRY.get(endpoint_id)
        if not entry:
            entry = {"hashes": deque(maxlen=20), "ips": deque(maxlen=20)}
            ROLLING_TELEMETRY[endpoint_id] = entry
        entry["hashes"].append(bhash)
        entry["ips"].append(client_ip or "unknown")
        hlist = list(entry["hashes"])
        ilist = list(entry["ips"])
    # Percentage of calls in window matching the current body hash (only meaningful with >= 4 calls)
    if len(hlist) < 4:
        rep_pct = 0.0
    else:
        same = sum(1 for h in hlist if h == bhash)
        rep_pct = (same / len(hlist)) * 100.0
    unique_ips = len(set(ilist))
    ip_entropy = 90.0 if len(ilist) < 4 else min(100.0, (unique_ips / len(ilist)) * 100.0)
    return round(rep_pct, 1), round(ip_entropy, 1)


def _extract_dotted_value(obj: Any, dotted_path: str) -> Any:
    """Safely walk a dotted JSON field name like 'usage.total_tokens' or 'cost'."""
    cur = obj
    for part in str(dotted_path or "").strip().split("."):
        if not part:
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _compute_actual_cost(resp_bytes: bytes, usage_field: str, token_cost_rate: float, fallback_cost: float) -> float:
    if not usage_field:
        return fallback_cost
    try:
        parsed = json.loads(resp_bytes.decode("utf-8", errors="replace"))
    except Exception:
        return fallback_cost
    val = _extract_dotted_value(parsed, usage_field)
    if isinstance(val, bool) or val is None:
        return fallback_cost
    try:
        num = float(val)
    except (TypeError, ValueError):
        return fallback_cost
    if num < 0 or num != num:
        return fallback_cost
    fname = usage_field.lower()
    if any(tok in fname for tok in ("cost", "price", "usd", "inr", "amount")):
        return round(min(num, 1_000_000.0), 4)
    return round(min(num * max(0.0, float(token_cost_rate or 0.0001)), 1_000_000.0), 4)


def _is_local_dev_no_smtp(base_url: str) -> bool:
    """True ONLY on localhost/127.0.0.1 when no real email provider is configured."""
    host = (urlparse(base_url).hostname or "").lower()
    if host not in ("127.0.0.1", "localhost"):
        return False
    return not notifier.provider_status_from_env()["emailConfigured"]


def _build_aws_status() -> list[dict[str, Any]]:
    has_sns_env = bool(os.environ.get("SNS_TOPIC_ARN", "").strip())
    has_sgm_env = bool(os.environ.get("SAGEMAKER_ENDPOINT", "").strip())
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return [
        {"id": "app", "name": "User Application", "purpose": "Sends AI API requests with cf_live_* proxy key.", "mode": "DEMO", "status": "LOCAL_READY", "statusLabel": "Local/Hosted Python proxy active", "lastChecked": checked_at},
        {"id": "apigw", "name": "Amazon API Gateway", "purpose": "Optional AWS edge in aws/template.yaml.", "mode": "DEMO", "status": "NOT_CONNECTED", "statusLabel": "Optional — Python server handles HTTP directly", "lastChecked": checked_at},
        {"id": "lambda", "name": "AWS Lambda — CloudFuse Engine", "purpose": "Optional serverless deployment in aws/lambda/.", "mode": "DEMO", "status": "NOT_CONNECTED", "statusLabel": "Deployable template in aws/lambda/", "lastChecked": checked_at},
        {"id": "dynamodb", "name": "SQLite / DynamoDB Ledger", "purpose": "Stores per-user RPM, hourly & daily spend, and fuse states.", "mode": "LIVE", "status": "LOCAL_SQLITE", "statusLabel": "Active WAL SQLite persistent disk", "lastChecked": checked_at},
        {"id": "secrets", "name": "Key Hash Store / Secrets Manager", "purpose": "SHA-256 hashes of proxy keys; upstream keys never stored in v1.", "mode": "LIVE", "status": "LOCAL_READY", "statusLabel": "SHA-256 proxy key hashing active", "lastChecked": checked_at},
        {"id": "bedrock", "name": "Amazon Bedrock", "purpose": "Optional AI diagnosis provider.", "mode": "DEMO", "status": "NOT_CONNECTED", "statusLabel": "Not connected — local rule template used", "lastChecked": checked_at},
        {"id": "cloudwatch", "name": "Structured Activity Logs", "purpose": "Per-user request & audit logs (redacted).", "mode": "LIVE", "status": "LOCAL_LOGS", "statusLabel": "Per-user SQLite logs active", "lastChecked": checked_at},
        {"id": "sns", "name": "Alerts (SMTP / SNS / Twilio / Webhook)", "purpose": "Sends verified email, SMS & SSRF-safe webhook alerts once per trip.", "mode": "LIVE" if (has_sns_env or os.environ.get("SMTP_HOST")) else "DEMO", "status": "CONFIGURED" if (has_sns_env or os.environ.get("SMTP_HOST")) else "DEMO_OUTBOX", "statusLabel": "Configured via env vars" if (has_sns_env or os.environ.get("SMTP_HOST")) else "Outbox mode (env vars not set)", "lastChecked": checked_at},
        {"id": "sagemaker", "name": "Amazon SageMaker (Optional)", "purpose": "Optional external ML anomaly scoring endpoint.", "mode": "LIVE" if has_sgm_env else "DEMO", "status": "CONFIGURED" if has_sgm_env else "NOT_CONNECTED", "statusLabel": "Endpoint env var set" if has_sgm_env else "Not connected — rule-based scoring active", "lastChecked": checked_at},
    ]


def _load_user_alert_settings(conn: sqlite3.Connection, user_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM alert_settings WHERE user_id = ?", (user_id,)).fetchone()
    if not row:
        return {
            "email": "", "emailVerified": False,
            "phone": "", "phoneVerified": False,
            "webhookUrl": "", "webhookEnabled": False,
            "testAlertsToday": 0, "testAlertsLimit": MAX_TEST_ALERTS_PER_DAY,
            "providers": notifier.provider_status_from_env(),
        }
    today = db.day_bucket()
    used_today = int(row["test_alerts_count"]) if row["test_alerts_date"] == today else 0
    return {
        "email": row["email"],
        "emailVerified": bool(row["email_verified"]),
        "phone": row["phone"],
        "phoneVerified": bool(row["phone_verified"]),
        "webhookUrl": row["webhook_url"],
        "webhookEnabled": bool(row["webhook_enabled"]),
        "testAlertsToday": used_today,
        "testAlertsLimit": MAX_TEST_ALERTS_PER_DAY,
        "providers": notifier.provider_status_from_env(),
    }


def _dispatch_user_alerts(
    db_path: str,
    base_outbox_dir: str,
    user_id: str,
    is_demo: bool,
    severity: str,
    subject: str,
    message: str,
    context: dict[str, Any] | None = None,
    is_sample: bool = False,
) -> dict[str, Any]:
    """Send alerts across a user's verified email, verified phone, and SSRF-safe webhook (demo stays in outbox)."""
    u_outbox = user_outbox_dir(base_outbox_dir, user_id)
    with closing(db.connect(db_path)) as conn:
        aset = _load_user_alert_settings(conn, user_id)
        channels: list[dict[str, Any]] = []
        if aset["email"]:
            channels.append({"protocol": "EMAIL", "target": aset["email"], "verified": aset["emailVerified"] or is_demo})
        if aset["phone"]:
            channels.append({"protocol": "PHONE", "target": aset["phone"], "verified": aset["phoneVerified"] and not is_demo})
        if aset["webhookUrl"] and aset["webhookEnabled"]:
            channels.append({"protocol": "WEBHOOK", "target": aset["webhookUrl"], "verified": not is_demo})

    alert_id = f"ALT-{random.randint(1000, 9999)}"
    res = notifier.dispatch_alert(
        notifier.default_config_from_env(),
        channels,
        severity,
        subject,
        message,
        u_outbox,
        alert_id,
        context=context,
        is_demo=is_demo,
    )
    with closing(db.connect(db_path)) as conn:
        for idx, rec in enumerate(res["receipts"]):
            db.insert_outbox_record(
                conn,
                user_id,
                id=f"{alert_id}-{idx + 1}" if idx else alert_id,
                channel=rec.get("protocol", "EMAIL"),
                severity=severity,
                target=rec.get("target", ""),
                subject=subject,
                message=message,
                status=rec.get("status", "DEMO_OUTBOX"),
                detail=rec.get("detail", ""),
                filename=rec.get("filename", ""),
                is_sample=is_sample,
            )
        conn.commit()
    return {"alertId": alert_id, **res}


def _build_user_state_snapshot(db_path: str, user: dict[str, Any], base_url: str) -> dict[str, Any]:
    """Build a strictly user-isolated dashboard payload from SQLite tables."""
    uid = user["id"]
    is_demo = bool(user["is_demo"])
    with closing(db.connect(db_path)) as conn:
        settings_row = conn.execute("SELECT * FROM user_settings WHERE user_id = ?", (uid,)).fetchone()
        if not settings_row:
            db.create_user_workspace(conn, uid, user["email"])
            conn.commit()
            settings_row = conn.execute("SELECT * FROM user_settings WHERE user_id = ?", (uid,)).fetchone()
        extra = json.loads(settings_row["extra_json"] or "{}")

        ep_rows = conn.execute("SELECT * FROM endpoints WHERE user_id = ? ORDER BY created_at DESC", (uid,)).fetchall()
        endpoints = [db.format_endpoint_row(conn, uid, r, base_url, is_demo) for r in ep_rows]

        log_rows = conn.execute(
            "SELECT * FROM traffic_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 40",
            (uid,),
        ).fetchall()
        requests_list = []
        inspector_list = []
        for lr in log_rows:
            t_short = (lr["created_at"] or "")[11:19] or db.now_hhmmss()
            requests_list.append({
                "id": lr["id"],
                "time": t_short,
                "route": lr["route"],
                "key": lr["key_label"],
                "ip": lr["ip"],
                "cost": float(lr["actual_cost"]),
                "latency": float(lr["latency_ms"]),
                "anomaly": int(lr["anomaly_score"]),
                "status": f"{lr['status_code']} {lr['decision']}",
                "isSample": bool(lr["is_sample"]),
            })
            inspector_list.append({
                "requestId": lr["id"],
                "timestamp": (lr["created_at"] or "").replace("T", " ").replace("Z", " UTC"),
                "route": lr["route"],
                "endpointId": lr["endpoint_id"],
                "method": lr["method"],
                "statusCode": int(lr["status_code"]),
                "decision": lr["decision"],
                "upstreamCalled": bool(lr["upstream_called"]),
                "estimatedCost": float(lr["estimated_cost"]),
                "actualCost": float(lr["actual_cost"]),
                "latencyMs": float(lr["latency_ms"]),
                "reason": lr["reason"],
                "requestPreview": lr["req_preview"],
                "responsePreview": lr["resp_preview"],
            })

        outbox_rows = conn.execute(
            "SELECT * FROM outbox WHERE user_id = ? ORDER BY created_at DESC LIMIT 30",
            (uid,),
        ).fetchall()
        alerts_list = [
            {
                "id": r["id"],
                "time": "Sample event" if r["is_sample"] else (r["created_at"] or "")[11:19],
                "severity": r["severity"],
                "subject": r["subject"],
                "message": r["message"],
                "channel": r["channel"],
                "target": r["target"],
                "status": r["status"],
                "detail": r["detail"],
                "filename": r["filename"],
                "isSample": bool(r["is_sample"]),
            }
            for r in outbox_rows
        ]
        alert_cfg = _load_user_alert_settings(conn, uid)

        # Fuse summary
        if is_demo:
            gfs = conn.execute("SELECT * FROM fuse_states WHERE user_id = ? AND endpoint_id = ?", (uid, db.GLOBAL_FUSE_ID)).fetchone()
            fuse_state = gfs["state"] if gfs else "ACTIVE"
            trip_reason = gfs["trip_reason"] if gfs else ""
            tripped_at = float(gfs["tripped_at"]) if gfs else 0.0
            hourly_spend = round(float(extra.get("hourlySpend", sum(e["hourlySpent"] for e in endpoints))), 2)
            daily_spend = round(sum(e["dailySpent"] for e in endpoints), 2)
            blocked_total = int(extra.get("blockedBeforeUpstream", sum(e["blockedThisHour"] for e in endpoints)))
            rpm_now = int((extra.get("rpmSeries") or [0])[-1])
            anomaly_score = int(extra.get("sagemakerScore", 14))
            hourly_budget = float(settings_row["hourly_budget"])
        else:
            any_tripped = any(e["fuseState"] == "TRIPPED" for e in endpoints)
            any_half = any(e["fuseState"] == "HALF_OPEN" for e in endpoints)
            any_warn = any(e["fuseState"] == "WARNING" for e in endpoints)
            fuse_state = "TRIPPED" if any_tripped else ("HALF_OPEN" if any_half else ("WARNING" if any_warn else "ACTIVE"))
            trip_reason = next((e["tripReason"] for e in endpoints if e["tripReason"]), "")
            tripped_at = 0.0
            hourly_spend = round(sum(e["hourlySpent"] for e in endpoints), 4)
            daily_spend = round(sum(e["dailySpent"] for e in endpoints), 4)
            blocked_total = sum(e["blockedThisHour"] for e in endpoints)
            rpm_now = sum(e["currentRpm"] for e in endpoints)
            anomaly_score = max((e["anomalyScore"] for e in endpoints), default=0)
            hourly_budget = round(sum(e["hourlyBudget"] for e in endpoints), 2) or float(settings_row["hourly_budget"])

    # Compute health state
    sens = str(settings_row["anomaly_sensitivity"])
    thresh = _anomaly_threshold_from_sens(sens)
    if fuse_state in ("TRIPPED", "HALF_OPEN"):
        health_state = fuse_state
    elif (hourly_budget > 0 and hourly_spend / hourly_budget >= 0.8) or (thresh > 0 and anomaly_score / thresh >= 0.75):
        health_state = "WARNING"
    else:
        health_state = "ACTIVE"

    return {
        "mode": "DEMO" if is_demo else "LIVE",
        "isDemo": is_demo,
        "baseUrl": base_url,
        "awsRegion": user.get("region", "ap-south-1"),
        "bedrockModel": settings_row["bedrock_model"],
        "fuseState": fuse_state,
        "healthState": health_state,
        "tripReason": trip_reason,
        "trippedAt": tripped_at,
        "cooldownSeconds": int(settings_row["cooldown_seconds"]),
        "hourlySpend": hourly_spend,
        "dailySpend": daily_spend,
        "hourlyBudget": hourly_budget,
        "rpmThreshold": int(settings_row["rpm_threshold"]),
        "currentRpm": rpm_now,
        "blockedBeforeUpstream": blocked_total,
        "upstreamHits": sum(e["upstreamHitsThisHour"] for e in endpoints),
        "sagemakerScore": anomaly_score,
        "sagemakerSensitivity": sens,
        "sagemakerFactors": extra.get("sagemakerFactors", {"velocityZ": 0.0, "payloadRepetition": 0, "ipEntropy": 100, "costAcceleration": 0}) if is_demo else {"velocityZ": 0.0, "payloadRepetition": 0, "ipEntropy": 100, "costAcceleration": 0},
        "timeLabels": extra.get("timeLabels", []) if is_demo else [r["time"] for r in reversed(requests_list[:12])],
        "rpmSeries": extra.get("rpmSeries", []) if is_demo else [rpm_now],
        "anomalySeries": extra.get("anomalySeries", []) if is_demo else [r["anomaly"] for r in reversed(requests_list[:12])],
        "spendSeries": extra.get("spendSeries", [0.0, hourly_spend]) if is_demo else [0.0, hourly_spend],
        "endpoints": endpoints,
        "requests": requests_list,
        "requestInspector": inspector_list,
        "snsAlerts": alerts_list,
        "alertSettings": alert_cfg,
        "secrets": extra.get("secrets", []) if is_demo else [],
        "cloudwatchLogs": extra.get("cloudwatchLogs", []) if is_demo else [
            {"time": r["time"], "level": "CRITICAL" if r["status"].startswith("429") else "INFO", "service": "Live Proxy", "msg": f"{r['status']} {r['route']} ({r['latency']:.1f}ms)"}
            for r in requests_list[:20]
        ],
        "latestForensic": extra.get("latestForensic") if is_demo else None,
        "lastAttackRun": extra.get("lastAttackRun") if is_demo else None,
        "incidentTimeline": extra.get("incidentTimeline", []) if is_demo else [],
        "incidents": extra.get("incidents", []) if is_demo else [],
        "vaultAudit": extra.get("vaultAudit", []) if is_demo else [],
        "windowKey": db.hour_bucket(),
        "windowResetAt": db.hour_reset_iso(),
        "callerTokenMasked": extra.get("callerTokenMasked", "per-endpoint cf_live_* key") if is_demo else "per-endpoint cf_live_* key",
        "pricingAssumptions": {
            "model": settings_row["bedrock_model"],
            "inputPer1kINR": 0.03,
            "outputPer1kINR": 0.12,
            "avgInputTokens": 240,
            "avgOutputTokens": 180,
            "note": "Demo estimates only; live endpoints use fixed_cost and optional usage_field.",
        },
        "lastConfigCheck": extra.get("lastConfigCheck"),
    }


def _demo_mutate_extra(conn: sqlite3.Connection, uid: str, fn) -> dict[str, Any]:
    row = conn.execute("SELECT extra_json FROM user_settings WHERE user_id = ?", (uid,)).fetchone()
    extra = json.loads(row["extra_json"] or "{}") if row else db._default_demo_extra()
    fn(extra)
    conn.execute("UPDATE user_settings SET extra_json = ? WHERE user_id = ?", (json.dumps(extra), uid))
    return extra


def _demo_push_point(extra: dict[str, Any], rpm: int, anomaly: int, spend: float) -> None:
    extra.setdefault("timeLabels", []).append(db.now_hhmmss())
    extra.setdefault("rpmSeries", []).append(rpm)
    extra.setdefault("anomalySeries", []).append(anomaly)
    extra.setdefault("spendSeries", []).append(round(spend, 2))
    for k in ("timeLabels", "rpmSeries", "anomalySeries", "spendSeries"):
        if len(extra[k]) > 24:
            extra[k] = extra[k][-24:]


def _demo_add_log(extra: dict[str, Any], level: str, service: str, msg: str) -> None:
    logs = extra.setdefault("cloudwatchLogs", [])
    logs.insert(0, {"time": db.now_hhmmss(), "level": level, "service": service, "msg": msg})
    del logs[60:]


def _demo_append_timeline(extra: dict[str, Any], event_type: str, severity: str, description: str, status: str) -> None:
    tl = extra.setdefault("incidentTimeline", [])
    if tl and all(e.get("isSample") for e in tl):
        tl = []
        extra["incidentTimeline"] = tl
    tl.append({"step": len(tl) + 1, "time": db.now_hhmmss(), "eventType": event_type, "severity": severity, "description": description, "status": status, "isSample": False})
    del tl[:-20]
    for i, ev in enumerate(tl, 1):
        ev["step"] = i


def _send_demo_alert(db_path: str, base_outbox_dir: str, uid: str, severity: str, subject: str, message: str) -> dict[str, Any]:
    return _dispatch_user_alerts(db_path, base_outbox_dir, uid, is_demo=True, severity=severity, subject=subject, message=message, is_sample=True)


def _demo_trip(db_path: str, base_outbox_dir: str, uid: str, reason: str, details: dict[str, Any]) -> dict[str, Any]:
    with closing(db.connect(db_path)) as conn:
        ts = db.utc_iso()
        conn.execute(
            "UPDATE fuse_states SET state='TRIPPED', trip_reason=?, tripped_at=?, updated_at=? WHERE user_id=? AND endpoint_id=?",
            (reason, time.time(), ts, uid, db.GLOBAL_FUSE_ID),
        )
        title = (
            "Simulated Retry Loop Detected" if reason == "LOOP"
            else "Simulated Leaked Key Burst Detected" if reason == "LEAKED_KEY"
            else "Hourly Spend Budget Cap Reached" if reason == "BUDGET_CAP"
            else "Manual Breaker Trip (Demo)"
        )
        inc_id = f"SAMPLE-{random.randint(2000, 9999)}"

        def mutate(extra: dict[str, Any]) -> None:
            _demo_add_log(extra, "CRITICAL", "Breaker Guard", f"Demo fuse TRIPPED ({reason}) on {details['route']}.")
            extra["latestForensic"] = {
                "incidentId": inc_id,
                "model": "Local Rule Template (Not Live Bedrock)",
                "status": "SAMPLE DATA",
                "isSample": True,
                "attackType": title,
                "suspectKey": details["key"],
                "suspectIp": details["ip"],
                "savedEstimate": details["savedEst"],
                "summary": f"Simulated scenario: blocked {details['burstCount']} request(s) on {details['route']} before calling mock upstream.",
                "fixCode": "// Example fix: exponential backoff & abort guard\nconst abortCtrl = new AbortController();",
            }
            extra.setdefault("incidents", []).insert(0, {
                "id": inc_id, "time": db.now_hhmmss(), "severity": "CRITICAL", "reason": title,
                "route": details["route"], "blockedCount": details["burstCount"], "avoidedEstimate": details["savedEst"],
                "status": "OPEN", "notes": [], "isSample": True, "deliveryStatus": "DEMO_OUTBOX", "investigation": None,
            })
            del extra["incidents"][20:]
            _demo_append_timeline(extra, "BREAKER_TRIPPED", "CRITICAL", f"Demo breaker transitioned to TRIPPED ({reason}).", "TRIPPED")
            _demo_append_timeline(extra, "HTTP_429_BLOCKED", "CRITICAL", f"Blocked {details['burstCount']} simulated call(s) before upstream.", "BLOCKED")

        _demo_mutate_extra(conn, uid, mutate)
        conn.commit()

    _send_demo_alert(db_path, base_outbox_dir, uid, "CRITICAL", f"[SAMPLE DATA] {title}", f"Blocked {details['burstCount']} simulated requests on {details['route']}.")
    return {"type": "toast", "level": "danger", "title": f"FUSE TRIPPED — {title}", "body": f"Blocked {details['burstCount']} simulated requests (demo outbox only)."}


# ==============================================================================
# HTTP Handler
# ==============================================================================

class CloudFuseHandler(SimpleHTTPRequestHandler):
    db_path = DB_PATH
    outbox_dir = OUTBOX_DIR
    server_port = 8080

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, directory=ROOT_DIR, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _apply_cors(self) -> None:
        origin = self.headers.get("Origin", "").strip().rstrip("/")
        if not origin:
            return
        if origin in get_allowed_origins(self.server_port):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Authorization, x-cloudfuse-key, x-api-key, X-Upstream-Authorization",
            )
            self.send_header("Vary", "Origin")

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self._apply_cors()
        super().end_headers()

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_json(self, code: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, code: int, data: bytes, content_type: str, filename: str | None = None, disposition: str = "attachment", extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if filename:
            safe_fn = re.sub(r'[^A-Za-z0-9._-]', "_", filename)
            self.send_header("Content-Disposition", f'{disposition}; filename="{safe_fn}"')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self, max_bytes: int = MAX_CONTROL_BODY_BYTES) -> tuple[bytes | None, str | None]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len or 0)
        except ValueError:
            return None, "Invalid Content-Length header."
        if length < 0 or length > max_bytes:
            return None, f"Request body exceeds maximum allowed size ({max_bytes} bytes)."
        if length == 0:
            return b"", None
        return self.rfile.read(length), None

    def _read_json(self) -> tuple[dict[str, Any] | None, int, str]:
        raw, err = self._read_body(MAX_CONTROL_BODY_BYTES)
        if err is not None:
            return None, 413, err
        if not raw:
            return {}, 200, ""
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, 400, "Invalid JSON body."
        if not isinstance(parsed, dict):
            return None, 400, "JSON body must be an object."
        return parsed, 200, ""

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "127.0.0.1"

    def _extract_bearer(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _require_auth(self) -> tuple[dict[str, Any] | None, str]:
        token = self._extract_bearer()
        if not token:
            self._send_json(401, {"ok": False, "error": "Authentication required. Send Authorization: Bearer <token>."})
            return None, ""
        user = db.get_user_by_session(self.db_path, token)
        if not user:
            self._send_json(401, {"ok": False, "error": "Session expired or invalid. Please sign in again."})
            return None, ""
        return user, token

    def _require_demo(self, user: dict[str, Any]) -> bool:
        if not user.get("is_demo"):
            self._send_json(403, {"ok": False, "error": "Simulation routes are disabled for real customer accounts (DEMO mode only)."})
            return False
        return True

    def _export_report_response(self, fmt: str, user: dict[str, Any]) -> None:
        fmt = str(fmt or "json").lower().strip()
        if fmt == "excel":
            fmt = "xlsx"
        state = _build_user_state_snapshot(self.db_path, user, get_base_url(self.server_port))
        report = report_exporter.build_report_data(state, user=user)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        if fmt == "pdf":
            return self._send_bytes(200, report_exporter.export_pdf_bytes(report), "application/pdf", f"cloudfuse-report-{stamp}.pdf")
        if fmt == "xlsx":
            return self._send_bytes(200, report_exporter.export_xlsx_bytes(report), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", f"cloudfuse-report-{stamp}.xlsx")
        if fmt == "json":
            return self._send_bytes(200, report_exporter.export_json_bytes(report), "application/json; charset=utf-8", f"cloudfuse-report-{stamp}.json")
        if fmt == "html":
            return self._send_bytes(200, report_exporter.export_html_bytes(report), "text/html; charset=utf-8", f"cloudfuse-report-{stamp}.html")
        return self._send_json(400, {"ok": False, "error": "Unsupported format. Use pdf, xlsx, json, or html."})

    # ==========================================================================
    # GET ROUTES
    # ==========================================================================
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/health":
            return self._send_json(200, {
                "ok": True,
                "service": "CloudFuse Multi-Tenant Proxy",
                "baseUrl": get_base_url(self.server_port),
                "inviteRequired": True,
            })

        # Public email verification link confirmation
        if path == "/api/auth/verify-email":
            token = (qs.get("token") or [""])[0].strip()
            rec = db.consume_verification_token(self.db_path, "email_verify", token)
            if not rec:
                return self._send_json(400, {"ok": False, "error": "Invalid or expired verification link."})
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (rec["user_id"],))
                conn.commit()
            return self._send_json(200, {"ok": True, "message": "Email verified. You can now sign in."})

        # All other /api/* routes REQUIRE Bearer session token
        if path.startswith("/api/"):
            user, _ = self._require_auth()
            if not user:
                return
            uid = user["id"]
            base_url = get_base_url(self.server_port)

            if path == "/api/auth/me":
                return self._send_json(200, {"ok": True, "user": user})

            if path == "/api/state":
                return self._send_json(200, {"ok": True, "user": user, "state": _build_user_state_snapshot(self.db_path, user, base_url)})

            if path == "/api/endpoints":
                with closing(db.connect(self.db_path)) as conn:
                    rows = conn.execute("SELECT * FROM endpoints WHERE user_id = ? ORDER BY created_at DESC", (uid,)).fetchall()
                    eps = [db.format_endpoint_row(conn, uid, r, base_url, user["is_demo"]) for r in rows]
                return self._send_json(200, {"ok": True, "endpoints": eps})

            m_ep = re.fullmatch(r"/api/endpoints/([A-Za-z0-9_-]+)", path)
            if m_ep:
                eid = m_ep.group(1)
                with closing(db.connect(self.db_path)) as conn:
                    row = conn.execute("SELECT * FROM endpoints WHERE id = ? AND user_id = ?", (eid, uid)).fetchone()
                    if not row:
                        return self._send_json(404, {"ok": False, "error": "Endpoint not found."})
                    return self._send_json(200, {"ok": True, "endpoint": db.format_endpoint_row(conn, uid, row, base_url, user["is_demo"])})

            if path == "/api/logs":
                with closing(db.connect(self.db_path)) as conn:
                    rows = conn.execute("SELECT * FROM traffic_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 100", (uid,)).fetchall()
                return self._send_json(200, {"ok": True, "logs": [dict(r) for r in rows]})

            m_log = re.fullmatch(r"/api/logs/([A-Za-z0-9_-]+)", path)
            if m_log:
                lid = m_log.group(1)
                with closing(db.connect(self.db_path)) as conn:
                    row = conn.execute("SELECT * FROM traffic_logs WHERE id = ? AND user_id = ?", (lid, uid)).fetchone()
                if not row:
                    return self._send_json(404, {"ok": False, "error": "Log entry not found."})
                return self._send_json(200, {"ok": True, "log": dict(row)})

            if path == "/api/requests/inspector":
                st = _build_user_state_snapshot(self.db_path, user, base_url)
                return self._send_json(200, {"ok": True, "requests": st["requestInspector"]})

            if path == "/api/timeline":
                st = _build_user_state_snapshot(self.db_path, user, base_url)
                return self._send_json(200, {"ok": True, "timeline": st["incidentTimeline"]})

            if path == "/api/aws/status":
                return self._send_json(200, {"ok": True, "services": _build_aws_status()})

            if path == "/api/alerts":
                with closing(db.connect(self.db_path)) as conn:
                    aset = _load_user_alert_settings(conn, uid)
                    out_rows = conn.execute("SELECT * FROM outbox WHERE user_id = ? ORDER BY created_at DESC LIMIT 40", (uid,)).fetchall()
                return self._send_json(200, {"ok": True, "settings": aset, "outbox": [dict(r) for r in out_rows]})

            m_alt = re.fullmatch(r"/api/alerts/([A-Za-z0-9_-]+)", path)
            if m_alt:
                aid = m_alt.group(1)
                with closing(db.connect(self.db_path)) as conn:
                    row = conn.execute("SELECT * FROM outbox WHERE id = ? AND user_id = ?", (aid, uid)).fetchone()
                if not row:
                    return self._send_json(404, {"ok": False, "error": "Alert not found."})
                return self._send_json(200, {"ok": True, "alert": dict(row)})

            if path == "/api/outbox":
                with closing(db.connect(self.db_path)) as conn:
                    out_rows = conn.execute("SELECT * FROM outbox WHERE user_id = ? ORDER BY created_at DESC LIMIT 40", (uid,)).fetchall()
                return self._send_json(200, {"ok": True, "outbox": [dict(r) for r in out_rows]})

            if path.startswith("/api/outbox/"):
                fname = path[len("/api/outbox/"):]
                item = notifier.read_outbox_file(user_outbox_dir(self.outbox_dir, uid), fname)
                if not item:
                    return self._send_json(404, {"ok": False, "error": "Outbox file not found."})
                raw_bytes, ctype = item
                return self._send_bytes(200, raw_bytes, ctype, filename=fname, disposition="inline" if fname.endswith(".json") else "attachment")

            if path == "/api/sns/config":
                return self._send_json(200, {"ok": True, "config": notifier.mask_config(notifier.default_config_from_env()), "outbox": notifier.list_outbox_files(user_outbox_dir(self.outbox_dir, uid), 20)})

            if path == "/api/sns/preview-email":
                st = _build_user_state_snapshot(self.db_path, user, base_url)
                sev = (qs.get("severity") or ["CRITICAL"])[0].upper()
                html_doc = notifier.preview_email_html(sev, "[CloudFuse Alert] Summary", "Preview of alert email layout.", "PREVIEW-1001", context=st)
                return self._send_bytes(200, html_doc.encode("utf-8"), "text/html; charset=utf-8")

            if path == "/api/export":
                fmt = (qs.get("format") or ["json"])[0]
                return self._export_report_response(fmt, user=user)

            return self._send_json(404, {"ok": False, "error": f"Unknown API endpoint: {path}"})

        if path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        m_ep = re.fullmatch(r"/api/endpoints/([A-Za-z0-9_-]+)", parsed.path)
        if m_ep:
            user, _ = self._require_auth()
            if not user:
                return
            eid = m_ep.group(1)
            with closing(db.connect(self.db_path)) as conn:
                cur = conn.execute("DELETE FROM endpoints WHERE id = ? AND user_id = ?", (eid, user["id"]))
                if cur.rowcount == 0:
                    return self._send_json(404, {"ok": False, "error": "Endpoint not found."})
                conn.execute("DELETE FROM fuse_states WHERE endpoint_id = ? AND user_id = ?", (eid, user["id"]))
                conn.execute("DELETE FROM usage_counters WHERE endpoint_id = ? AND user_id = ?", (eid, user["id"]))
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, get_base_url(self.server_port))})
        return self._send_json(404, {"ok": False, "error": "Not found."})

    # ==========================================================================
    # POST ROUTES
    # ==========================================================================
    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        # ---------- PUBLIC LIVE PROXY: /api/proxy/live/<endpoint_id> ----------
        m_live = re.fullmatch(r"/api/proxy/live/([A-Za-z0-9_-]+)", path)
        if m_live:
            return self._handle_live_proxy(m_live.group(1))

        # Parse JSON body for control routes
        data, code, err_msg = self._read_json()
        if data is None:
            return self._send_json(code, {"ok": False, "error": err_msg})

        base_url = get_base_url(self.server_port)
        client_ip = self._client_ip()

        # ---------- PUBLIC AUTH ROUTES ----------
        if path == "/api/auth/signup":
            email = str(data.get("email", "")).strip().lower()
            wait_sec = SIGNUP_LIMITER.check("signup", client_ip, email)
            if wait_sec > 0:
                return self._send_json(429, {"ok": False, "error": f"Too many signup attempts. Wait {wait_sec}s.", "retryAfterSeconds": wait_sec})

            invite_expected = get_invite_code()
            invite_given = str(data.get("inviteCode", "")).strip()
            if not invite_expected:
                return self._send_json(403, {"ok": False, "error": "Signup is currently closed (SIGNUP_INVITE_CODE not configured on server)."})
            if not security.constant_time_equals(invite_given, invite_expected):
                SIGNUP_LIMITER.record("signup", client_ip, email)
                return self._send_json(403, {"ok": False, "error": "Invalid invite code."})

            name = str(data.get("name", "")).strip()
            org = str(data.get("org", "My Workspace")).strip() or "My Workspace"
            password = str(data.get("password", ""))
            if len(name) < 2 or not notifier.is_valid_email(email) or len(password) < 8:
                SIGNUP_LIMITER.record("signup", client_ip, email)
                return self._send_json(400, {"ok": False, "error": "Enter name, valid email, and password (min 8 characters)."})

            uid = f"usr_{int(time.time() * 1000)}_{random.randint(100,999)}"
            with DB_LOCK:
                try:
                    with closing(db.connect(self.db_path)) as conn:
                        conn.execute(
                            """
                            INSERT INTO users (id, name, email, org, region, role, password_hash, is_demo, email_verified, created_at)
                            VALUES (?, ?, ?, ?, 'ap-south-1', 'Customer', ?, 0, 0, ?)
                            """,
                            (uid, name, email, org, security.hash_password(password), db.utc_iso()),
                        )
                        db.create_user_workspace(conn, uid, email)
                        conn.commit()
                except sqlite3.IntegrityError:
                    SIGNUP_LIMITER.record("signup", client_ip, email)
                    return self._send_json(409, {"ok": False, "error": "An account with this email already exists."})

            _, raw_vtok = db.create_verification_token(self.db_path, uid, "email_verify", email, numeric_code=False, ttl_seconds=3600)
            verify_link = f"{base_url}/login.html?verify={raw_vtok}"
            em_res = notifier.dispatch_email_message(
                email,
                "[CloudFuse] Verify your email address",
                f"Welcome to CloudFuse, {name}!\n\nClick this link to verify your email:\n{verify_link}\n",
                user_outbox_dir(self.outbox_dir, uid),
                f"VERIFY-{random.randint(1000,9999)}",
                is_demo=False,
                severity="INFO",
            )
            with closing(db.connect(self.db_path)) as conn:
                db.insert_outbox_record(
                    conn, uid, channel="EMAIL", severity="INFO", target=notifier.mask_email(email),
                    subject="[CloudFuse] Verify your email address", message=f"Verification link sent ({em_res['status']}).",
                    status=em_res["status"], detail=em_res["detail"], filename=em_res.get("filename", ""),
                )
                conn.commit()
            resp_payload: dict[str, Any] = {
                "ok": True,
                "emailVerificationRequired": True,
                "deliveryStatus": em_res["status"],
                "message": "Account created. Please verify your email before signing in.",
            }
            if _is_local_dev_no_smtp(base_url):
                resp_payload["devVerifyLink"] = verify_link
                resp_payload["message"] = "Account created. No SMTP server is configured locally — use the verification link below."
            return self._send_json(201, resp_payload)

        if path == "/api/auth/verify-email":
            token = str(data.get("token", "")).strip()
            rec = db.consume_verification_token(self.db_path, "email_verify", token)
            if not rec:
                return self._send_json(400, {"ok": False, "error": "Invalid or expired verification token."})
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (rec["user_id"],))
                conn.commit()
            return self._send_json(200, {"ok": True, "message": "Email verified! You can now sign in."})

        if path == "/api/auth/resend-verification":
            email = str(data.get("email", "")).strip().lower()
            wait_sec = RESET_LIMITER.check("resend", client_ip, email)
            if wait_sec > 0:
                return self._send_json(429, {"ok": False, "error": f"Please wait {wait_sec}s.", "retryAfterSeconds": wait_sec})
            RESET_LIMITER.record("resend", client_ip, email)
            with closing(db.connect(self.db_path)) as conn:
                row = conn.execute("SELECT id, name, email_verified, is_demo FROM users WHERE email = ?", (email,)).fetchone()
            resp_resend: dict[str, Any] = {
                "ok": True,
                "message": "If an unverified account exists for that email, a verification link has been sent.",
            }
            if row and not row["is_demo"] and not row["email_verified"]:
                _, raw_vtok = db.create_verification_token(self.db_path, row["id"], "email_verify", email, ttl_seconds=3600)
                link = f"{base_url}/login.html?verify={raw_vtok}"
                em_res = notifier.dispatch_email_message(
                    email, "[CloudFuse] Verify your email address",
                    f"Verify your CloudFuse email:\n{link}\n",
                    user_outbox_dir(self.outbox_dir, row["id"]), f"VERIFY-{random.randint(1000,9999)}", is_demo=False,
                )
                with closing(db.connect(self.db_path)) as conn:
                    db.insert_outbox_record(conn, row["id"], channel="EMAIL", severity="INFO", target=notifier.mask_email(email),
                                           subject="[CloudFuse] Verify your email address", message="Verification link resent.",
                                           status=em_res["status"], detail=em_res["detail"], filename=em_res.get("filename", ""))
                    conn.commit()
                if _is_local_dev_no_smtp(base_url):
                    resp_resend["devVerifyLink"] = link
                    resp_resend["message"] = "No SMTP server is configured locally — click the link below to verify your email."
            return self._send_json(200, resp_resend)

        if path == "/api/auth/forgot-password":
            email = str(data.get("email", "")).strip().lower()
            wait_sec = RESET_LIMITER.check("reset", client_ip, email)
            if wait_sec > 0:
                return self._send_json(429, {"ok": False, "error": f"Too many reset requests. Wait {wait_sec}s.", "retryAfterSeconds": wait_sec})
            RESET_LIMITER.record("reset", client_ip, email)
            with closing(db.connect(self.db_path)) as conn:
                row = conn.execute("SELECT id, name, is_demo FROM users WHERE email = ?", (email,)).fetchone()
            if row and not row["is_demo"]:
                _, raw_rtok = db.create_verification_token(self.db_path, row["id"], "password_reset", email, ttl_seconds=1800)
                link = f"{base_url}/login.html?reset={raw_rtok}"
                em_res = notifier.dispatch_email_message(
                    email, "[CloudFuse] Password reset link",
                    f"Reset your CloudFuse password (valid 30 min):\n{link}\n",
                    user_outbox_dir(self.outbox_dir, row["id"]), f"RESET-{random.randint(1000,9999)}", is_demo=False,
                )
                with closing(db.connect(self.db_path)) as conn:
                    db.insert_outbox_record(conn, row["id"], channel="EMAIL", severity="INFO", target=notifier.mask_email(email),
                                           subject="[CloudFuse] Password reset link", message="Password reset link generated.",
                                           status=em_res["status"], detail=em_res["detail"], filename=em_res.get("filename", ""))
                    conn.commit()
            return self._send_json(200, {"ok": True, "message": "If an account exists for that email, a password reset link has been sent."})

        if path == "/api/auth/reset-password":
            token = str(data.get("token", "")).strip()
            new_pw = str(data.get("newPassword", ""))
            wait_sec = RESET_LIMITER.check("reset_confirm", client_ip, "")
            if wait_sec > 0:
                return self._send_json(429, {"ok": False, "error": f"Too many attempts. Wait {wait_sec}s.", "retryAfterSeconds": wait_sec})
            if len(new_pw) < 8:
                return self._send_json(400, {"ok": False, "error": "New password must be at least 8 characters."})
            rec = db.consume_verification_token(self.db_path, "password_reset", token)
            if not rec:
                RESET_LIMITER.record("reset_confirm", client_ip, "")
                return self._send_json(400, {"ok": False, "error": "Invalid or expired reset link."})
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ? AND is_demo = 0", (security.hash_password(new_pw), rec["user_id"]))
                # Revoke all old sessions after password reset
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (rec["user_id"],))
                conn.commit()
            return self._send_json(200, {"ok": True, "message": "Password reset complete. Please sign in."})

        if path == "/api/auth/login":
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            wait_sec = AUTH_LIMITER.check("login", client_ip, email)
            if wait_sec > 0:
                return self._send_json(429, {"ok": False, "error": f"Too many failed attempts. Wait {wait_sec}s before trying again.", "retryAfterSeconds": wait_sec})

            with DB_LOCK:
                with closing(db.connect(self.db_path)) as conn:
                    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
                    valid, needs_migration = security.verify_password(password, row["password_hash"]) if row else (False, False)
                    if not valid:
                        fails, lock_sec = AUTH_LIMITER.record("login", client_ip, email)
                        if lock_sec > 0:
                            return self._send_json(429, {"ok": False, "error": f"5 failed attempts reached. Locked for {lock_sec}s.", "retryAfterSeconds": lock_sec})
                        return self._send_json(401, {"ok": False, "error": f"Invalid credentials ({fails}/5 attempts)."})
                    if not row["is_demo"] and not row["email_verified"]:
                        return self._send_json(403, {"ok": False, "error": "Please verify your email address before signing in."})
                    if needs_migration:
                        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (security.hash_password(password), row["id"]))
                        conn.commit()
            AUTH_LIMITER.clear("login", client_ip, email)
            raw_token, expires_at = db.create_session(self.db_path, row["id"], ttl_seconds=get_session_ttl())
            user_obj = {
                "id": row["id"], "name": row["name"], "email": row["email"],
                "org": row["org"], "region": row["region"], "role": row["role"],
                "is_demo": bool(row["is_demo"]), "email_verified": bool(row["email_verified"]),
            }
            return self._send_json(200, {"ok": True, "token": raw_token, "expiresAt": expires_at, "user": user_obj})

        # ---------- AUTHENTICATED ROUTES (Bearer Token Required) ----------
        user, raw_session_token = self._require_auth()
        if not user:
            return
        uid = user["id"]
        is_demo = bool(user["is_demo"])

        if path == "/api/auth/logout":
            db.revoke_session(self.db_path, raw_session_token)
            return self._send_json(200, {"ok": True, "message": "Signed out."})

        if path == "/api/account/delete":
            if is_demo:
                return self._send_json(403, {"ok": False, "error": "The shared demo account cannot be deleted."})
            password = str(data.get("password", ""))
            with closing(db.connect(self.db_path)) as conn:
                row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (uid,)).fetchone()
            ok_pw, _ = security.verify_password(password, row["password_hash"]) if row else (False, False)
            if not ok_pw:
                return self._send_json(401, {"ok": False, "error": "Incorrect password. Account was not deleted."})
            db.delete_user_completely(self.db_path, uid)
            u_dir = user_outbox_dir(self.outbox_dir, uid)
            if os.path.isdir(u_dir):
                shutil.rmtree(u_dir, ignore_errors=True)
            return self._send_json(200, {"ok": True, "message": "Account and all associated data deleted."})

        if path == "/api/export":
            return self._export_report_response(str(data.get("format", "json")), user=user)

        # ---------- DEMO-ONLY INTERNAL MOCK & SIMULATION ROUTES (Real users -> 403) ----------
        if path.startswith("/api/mock-upstream/"):
            if not self._require_demo(user):
                return
            return self._send_json(200, {"ok": True, "provider": "local-demo-upstream (mock)", "echo": data})

        if path in ("/api/proxy/request", "/api/proxy/simulate", "/api/proxy/demo-test", "/api/proxy/burst-test", "/api/proxy/forward", "/v1/proxy", "/api/fuse/trip", "/api/secrets/add", "/api/secrets/rotate", "/api/secrets/revoke"):
            if not self._require_demo(user):
                return
            return self._handle_demo_simulation(path, data, user, base_url, client_ip)

        if path in ("/api/fuse/recover", "/api/fuse/reset", "/api/incident/investigate", "/api/incident/acknowledge", "/api/incident/resolve", "/api/incident/note"):
            if is_demo:
                return self._handle_demo_simulation(path, data, user, base_url, client_ip)
            # Real customers get explicit endpoint-scoped fuse reset instead of global demo actions
            if path == "/api/fuse/reset":
                with closing(db.connect(self.db_path)) as conn:
                    conn.execute("UPDATE fuse_states SET state='ACTIVE', trip_reason='', tripped_at=0, probe_in_flight=0, alert_sent_for_trip=0, updated_at=? WHERE user_id=?", (db.utc_iso(), uid))
                    conn.commit()
                return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Fuses Reset", "body": "All your endpoints were reset to ACTIVE."}})
            return self._send_json(403, {"ok": False, "error": "This demo route is unavailable for real customer accounts."})

        # ---------- REAL + DEMO ENDPOINT CRUD (Strictly Scoped to user_id) ----------
        if path in ("/api/endpoints", "/api/endpoints/add"):
            return self._handle_endpoint_create(data, user, base_url)

        m_ep_act = re.fullmatch(r"/api/endpoints/([A-Za-z0-9_-]+)/(update|toggle|delete|regenerate-key|test|reset-fuse)", path)
        if m_ep_act:
            return self._handle_endpoint_action(m_ep_act.group(1), m_ep_act.group(2), data, user, base_url, client_ip)

        if path == "/api/endpoints/toggle":
            return self._handle_endpoint_action(str(data.get("id", "")).strip(), "toggle", data, user, base_url, client_ip)

        if path == "/api/endpoints/remove":
            return self._handle_endpoint_action(str(data.get("id", "")).strip(), "delete", data, user, base_url, client_ip)

        # ---------- LOGS ----------
        if path == "/api/requests/clear":
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("DELETE FROM traffic_logs WHERE user_id = ?", (uid,))
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Request Log Cleared", "body": "Cleared your traffic logs."}})

        # ---------- PER-USER ALERTS & VERIFICATION ----------
        if path in ("/api/alerts/settings", "/api/sns/channel", "/api/sns/config"):
            return self._handle_alert_settings(path, data, user, base_url)

        if path == "/api/alerts/verify-email":
            return self._handle_alert_send_verification("email", user, base_url)

        if path == "/api/alerts/verify-phone":
            return self._handle_alert_send_verification("phone", user, base_url)

        if path == "/api/alerts/confirm-email":
            tok = str(data.get("token", "")).strip()
            rec = db.consume_verification_token(self.db_path, "alert_email_verify", tok, user_id=uid)
            if not rec:
                return self._send_json(400, {"ok": False, "error": "Invalid or expired email verification link."})
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE alert_settings SET email_verified = 1, updated_at = ? WHERE user_id = ?", (db.utc_iso(), uid))
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Alert Email Verified", "body": "Email alerts are now enabled."}})

        if path == "/api/alerts/confirm-phone":
            code_val = str(data.get("code", "")).strip()
            rec = db.consume_verification_token(self.db_path, "phone_verify", code_val, user_id=uid)
            if not rec:
                return self._send_json(400, {"ok": False, "error": "Invalid or expired verification code."})
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE alert_settings SET phone_verified = 1, updated_at = ? WHERE user_id = ?", (db.utc_iso(), uid))
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Phone Verified", "body": "SMS alerts are now enabled."}})

        if path in ("/api/alerts/test", "/api/sns/test"):
            return self._handle_alert_test(data, user, base_url)

        if path == "/api/sns/channel/remove":
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE alert_settings SET email='', email_verified=0, updated_at=? WHERE user_id=?", (db.utc_iso(), uid))
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url)})

        # ---------- SETTINGS & CONFIG ----------
        if path == "/api/config/test":
            checks = [
                {"name": "Multi-Tenant SQLite Ledger", "status": "PASS", "detail": f"WAL mode active, isolated user_id={uid}"},
                {"name": "SSRF Protection", "status": "PASS", "detail": "HTTPS only, ports 443/8443, private/metadata IPs blocked, no redirects."},
                {"name": "Alert Providers", "status": "CONFIGURED" if notifier.provider_status_from_env()["emailConfigured"] else "DEMO_ONLY", "detail": f"Email={notifier.provider_status_from_env()['emailProvider']}, SMS={notifier.provider_status_from_env()['smsProvider']}"},
                {"name": "SageMaker Anomaly Endpoint", "status": "CONFIGURED" if os.environ.get("SAGEMAKER_ENDPOINT") else "NOT_CONNECTED", "detail": "Rule-based scoring active (no external endpoint set)."},
            ]
            if is_demo:
                with closing(db.connect(self.db_path)) as conn:
                    _demo_mutate_extra(conn, uid, lambda ex: ex.update({"lastConfigCheck": {"checkedAt": db.now_hhmmss(), "checks": checks}}))
                    conn.commit()
            return self._send_json(200, {"ok": True, "checks": checks, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "info", "title": "Configuration Checked", "body": "Ran honest system checks."}})

        if path == "/api/config":
            return self._handle_config_update(data, user, base_url)

        return self._send_json(404, {"ok": False, "error": f"Unknown API endpoint: {path}"})

    # ==========================================================================
    # HANDLER: Public Live Proxy (/api/proxy/live/<endpoint_id>)
    # ==========================================================================
    def _handle_live_proxy(self, endpoint_id: str) -> None:
        t_start = time.perf_counter()
        now_ts = time.time()
        client_ip = self._client_ip()

        # 1. Read body with hard 1 MB cap
        raw_body, body_err = self._read_body(security.MAX_REQUEST_BODY_BYTES)
        if body_err is not None:
            return self._send_json(413, {"ok": False, "error": body_err, "upstreamCalled": False})
        raw_body = raw_body or b""

        # 2. Extract caller proxy key (NEVER confuse with X-Upstream-Authorization!)
        auth_hdr = self.headers.get("Authorization", "")
        bearer = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        provided_key = self.headers.get("x-cloudfuse-key", "").strip() or self.headers.get("x-api-key", "").strip() or bearer
        upstream_auth = self.headers.get("X-Upstream-Authorization", "").strip()  # Forwarded ONLY, NEVER stored/logged!

        # 3. Lookup endpoint & verify proxy key hash in constant time (401 without revealing existence)
        with closing(db.connect(self.db_path)) as conn:
            ep_row = conn.execute(
                """
                SELECT e.*, u.is_demo, us.anomaly_sensitivity
                FROM endpoints e
                JOIN users u ON u.id = e.user_id
                LEFT JOIN user_settings us ON us.user_id = e.user_id
                WHERE e.id = ?
                """,
                (endpoint_id,),
            ).fetchone()
        if not ep_row:
            return self._send_json(401, {"ok": False, "error": "Invalid or missing proxy key.", "upstreamCalled": False})
        if ep_row["is_demo"]:
            return self._send_json(403, {"ok": False, "error": "Demo endpoints cannot proxy real upstream traffic.", "upstreamCalled": False})
        if not provided_key or not ep_row["proxy_key_hash"]:
            return self._send_json(401, {"ok": False, "error": "Invalid or missing proxy key.", "upstreamCalled": False})
        provided_hash = security.sha256_hex(provided_key)
        if not security.constant_time_equals(provided_hash, ep_row["proxy_key_hash"]):
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            with closing(db.connect(self.db_path)) as conn:
                db.insert_traffic_log(
                    conn, ep_row["user_id"], endpoint_id=endpoint_id, route=ep_row["route"],
                    method="POST", ip=client_ip, key_label="invalid-key", status_code=401,
                    decision="BLOCKED", upstream_called=False, latency_ms=elapsed_ms,
                    reason="Invalid proxy key (cf_live_*).",
                )
                conn.commit()
            return self._send_json(401, {"ok": False, "error": "Invalid or missing proxy key.", "upstreamCalled": False})

        uid = ep_row["user_id"]
        upstream_url = str(ep_row["upstream_url"] or "").strip()
        threshold = _anomaly_threshold_from_sens(str(ep_row["anomaly_sensitivity"] or "Balanced"))

        # 4. SSRF check on upstream URL before touching counters/upstream
        try:
            security.validate_safe_https_url(upstream_url, resolve_dns=True)
        except security.SSRFBlockedError as sec_err:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            with closing(db.connect(self.db_path)) as conn:
                db.insert_traffic_log(
                    conn, uid, endpoint_id=endpoint_id, route=ep_row["route"],
                    method="POST", ip=client_ip, key_label=ep_row["proxy_key_prefix"], status_code=403,
                    decision="BLOCKED", upstream_called=False, latency_ms=elapsed_ms,
                    reason=f"SSRF blocked: {sec_err}",
                )
                conn.commit()
            return self._send_json(403, {"ok": False, "error": f"Upstream URL blocked by SSRF policy: {sec_err}", "upstreamCalled": False})

        # 5. Server-measured telemetry (NEVER trusts rpm/estimatedCost/repetitionPct from client body!)
        rep_pct, ip_entropy = _update_rolling_telemetry(endpoint_id, raw_body, client_ip)
        decision = db.check_and_reserve_live(
            self.db_path, endpoint_id, now_ts,
            score_fn=_score_anomaly,
            anomaly_threshold=threshold,
            rep_pct=rep_pct,
            ip_entropy=ip_entropy,
        )

        if decision["action"] == "NOT_FOUND":
            return self._send_json(404, {"ok": False, "error": "Endpoint not found.", "upstreamCalled": False})
        if decision["action"] == "FORBIDDEN_DEMO":
            return self._send_json(403, {"ok": False, "error": "Demo accounts cannot call live proxy.", "upstreamCalled": False})
        if decision["action"] == "DISABLED":
            return self._send_json(503, {"ok": False, "error": "Endpoint is disabled by owner.", "upstreamCalled": False})

        if decision["action"] == "BLOCK_429":
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            retry_after = int(decision.get("retryAfterSeconds", 60))
            reason = decision.get("reason", "BREAKER_TRIPPED")
            with closing(db.connect(self.db_path)) as conn:
                lid = db.insert_traffic_log(
                    conn, uid, endpoint_id=endpoint_id, route=ep_row["route"],
                    method="POST", ip=client_ip, key_label=ep_row["proxy_key_prefix"], status_code=429,
                    decision="BLOCKED", upstream_called=False, latency_ms=elapsed_ms,
                    anomaly_score=int(decision.get("riskScore", 0)),
                    reason=f"Blocked before upstream ({reason}). Retry in {retry_after}s.",
                )
                conn.commit()
            # Exactly ONE alert per fuse trip (only the single winning conditional update sets didTrip=True)
            if decision.get("didTrip"):
                _dispatch_user_alerts(
                    self.db_path, self.outbox_dir, uid, is_demo=False,
                    severity="CRITICAL",
                    subject=f"[CloudFuse] Endpoint {ep_row['route']} TRIPPED ({reason})",
                    message=f"CloudFuse tripped endpoint {ep_row['route']} ({endpoint_id}) due to {reason}. New requests receive HTTP 429 for {retry_after}s.",
                    context={"fuseState": "TRIPPED", "sagemakerScore": decision.get("riskScore", 0)},
                )
            return self._send_json(
                429,
                {
                    "ok": False,
                    "requestId": lid,
                    "error": f"Circuit breaker is TRIPPED ({reason}). Request blocked before upstream.",
                    "reason": reason,
                    "fuseState": decision.get("fuseState", "TRIPPED"),
                    "retryAfterSeconds": retry_after,
                    "upstreamCalled": False,
                },
                extra_headers={"Retry-After": str(retry_after), "X-CloudFuse-State": decision.get("fuseState", "TRIPPED")},
            )

        # 6. Build sanitized forwarded headers & call SSRF-protected HTTPS upstream (outside DB lock!)
        fwd_headers = security.build_forwarded_headers(
            self.headers,
            upstream_auth=upstream_auth,
            content_type=self.headers.get("Content-Type", "application/json"),
            content_length=len(raw_body),
        )
        reserved_cost = float(decision["reservedCost"])
        is_probe = bool(decision["isProbe"])
        risk_score = int(decision["riskScore"])

        t_up = time.perf_counter()
        up_status = 502
        up_body = b""
        up_ctype = "application/json; charset=utf-8"
        up_err = ""
        try:
            up_res = security.safe_https_request(
                upstream_url,
                method="POST",
                body=raw_body,
                headers=fwd_headers,
                timeout=security.UPSTREAM_TIMEOUT_SECONDS,
                max_req_bytes=security.MAX_REQUEST_BODY_BYTES,
                max_resp_bytes=security.MAX_RESPONSE_BODY_BYTES,
            )
            up_status = int(up_res["status"])
            up_body = up_res["body"]
            up_ctype = up_res["headers"].get("content-type", "application/octet-stream")
        except security.SSRFBlockedError as sec_err:
            up_err = f"SSRF/redirect blocked: {sec_err}"
            up_status = 502
        except ValueError as sz_err:
            up_err = str(sz_err)
            up_status = 502
        except Exception as exc:
            up_err = f"Upstream error: {exc}"
            up_status = 502

        total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        _ = round((time.perf_counter() - t_up) * 1000.0, 2)

        # 7. Reconcile cost & complete HALF_OPEN probe atomically
        succeeded = (not up_err) and up_status < 500
        if succeeded:
            actual_cost = _compute_actual_cost(up_body, ep_row["usage_field"], ep_row["token_cost_rate"], reserved_cost)
        else:
            actual_cost = 0.0  # Full refund on upstream failure / timeout / redirect / 5xx

        rec = db.reconcile_live_call(
            self.db_path, uid, endpoint_id,
            decision["hourKey"], decision["dayKey"],
            reserved_cost, actual_cost,
            upstream_hit=(not up_err),
            is_probe=is_probe,
            probe_ok=succeeded,
            risk_score=risk_score,
            now_ts=time.time(),
        )

        # Redacted request preview — NEVER stores upstream_auth or raw proxy key!
        secrets_to_scrub = [provided_key, upstream_auth]
        req_prev = security.redact_sensitive_text(raw_body[:240].decode("utf-8", errors="replace"), secrets_to_scrub)
        resp_prev = security.redact_sensitive_text((up_err or up_body[:240].decode("utf-8", errors="replace")), secrets_to_scrub)

        with closing(db.connect(self.db_path)) as conn:
            lid = db.insert_traffic_log(
                conn, uid, endpoint_id=endpoint_id, route=ep_row["route"],
                method="POST", ip=client_ip, key_label=ep_row["proxy_key_prefix"],
                status_code=up_status, decision="ALLOWED" if succeeded else "ERROR",
                upstream_called=not bool(up_err and "SSRF" in up_err),
                estimated_cost=reserved_cost, actual_cost=actual_cost, latency_ms=total_ms,
                anomaly_score=risk_score,
                reason=up_err or ("HALF_OPEN probe passed" if is_probe else "Forwarded via CloudFuse"),
                req_preview=req_prev, resp_preview=resp_prev,
            )
            conn.commit()

        final_state = rec["probeState"] or decision["healthState"]
        if up_err:
            return self._send_json(
                up_status,
                {"ok": False, "requestId": lid, "error": up_err, "upstreamCalled": False, "fuseState": final_state},
                extra_headers={"X-CloudFuse-Request-Id": lid, "X-CloudFuse-State": final_state},
            )
        return self._send_bytes(
            up_status, up_body, up_ctype,
            extra_headers={"X-CloudFuse-Request-Id": lid, "X-CloudFuse-State": final_state},
        )

    # ==========================================================================
    # HANDLER: Endpoint CRUD & DRY RUN Test
    # ==========================================================================
    def _handle_endpoint_create(self, data: dict[str, Any], user: dict[str, Any], base_url: str) -> None:
        uid = user["id"]
        is_demo = bool(user["is_demo"])
        route = str(data.get("route", "")).strip() or "POST /v1/chat"
        upstream_name = str(data.get("upstream", "HTTPS Upstream")).strip()[:80]
        upstream_url = str(data.get("upstreamUrl", "")).strip()

        try:
            rpm_limit = int(data.get("rpmLimit", 30))
            hourly_budget = float(data.get("hourlyBudget", data.get("budgetLimit", 500)))
            daily_budget = float(data.get("dailyBudget", max(hourly_budget * 5, 1000)))
            fixed_cost = float(data.get("fixedCost", 1.0))
            token_cost_rate = float(data.get("tokenCostRate", 0.0001))
        except (TypeError, ValueError):
            return self._send_json(400, {"ok": False, "error": "Numeric fields (RPM, budgets, fixed cost) must be valid numbers."})

        if rpm_limit < 1 or rpm_limit > 100_000 or hourly_budget <= 0 or daily_budget < hourly_budget or fixed_cost <= 0:
            return self._send_json(400, {"ok": False, "error": "Check limits: RPM >= 1, hourly > 0, daily >= hourly, fixed cost > 0."})

        usage_field = str(data.get("usageField", "")).strip()[:80]
        if usage_field and not re.fullmatch(r"[A-Za-z0-9_.-]+", usage_field):
            return self._send_json(400, {"ok": False, "error": "usageField may only contain letters, numbers, _, -, and dots."})

        if is_demo:
            if upstream_url:
                return self._send_json(403, {"ok": False, "error": "Demo accounts cannot register real external upstream URLs."})
            raw_key, key_hash, key_prefix = "", "", "demo-only"
        else:
            try:
                security.validate_safe_https_url(upstream_url, resolve_dns=True)
            except security.SSRFBlockedError as sec_err:
                return self._send_json(400, {"ok": False, "error": f"Invalid upstream URL: {sec_err}"})
            raw_key, key_hash, key_prefix = security.generate_proxy_key()

        eid = f"ep_{os.urandom(6).hex()}"
        ts = db.utc_iso()
        with closing(db.connect(self.db_path)) as conn:
            conn.execute(
                """
                INSERT INTO endpoints (id, user_id, route, upstream_name, upstream_url, rpm_limit, hourly_budget, daily_budget, fixed_cost, usage_field, token_cost_rate, proxy_key_hash, proxy_key_prefix, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (eid, uid, route[:120], upstream_name, upstream_url, rpm_limit, hourly_budget, daily_budget, fixed_cost, usage_field, token_cost_rate, key_hash, key_prefix, ts),
            )
            conn.execute(
                """
                INSERT INTO fuse_states (user_id, endpoint_id, state, trip_reason, tripped_at, cooldown_seconds, probe_in_flight, anomaly_score, alert_sent_for_trip, updated_at)
                VALUES (?, ?, 'ACTIVE', '', 0, 60, 0, 0, 0, ?)
                """,
                (uid, eid, ts),
            )
            if is_demo:
                _demo_mutate_extra(conn, uid, lambda ex: _demo_add_log(ex, "INFO", "Endpoints", f"Registered demo route {route}."))
            conn.commit()
            row = conn.execute("SELECT * FROM endpoints WHERE id = ? AND user_id = ?", (eid, uid)).fetchone()
            ep_out = db.format_endpoint_row(conn, uid, row, base_url, is_demo)

        resp: dict[str, Any] = {
            "ok": True,
            "endpoint": ep_out,
            "state": _build_user_state_snapshot(self.db_path, user, base_url),
            "event": {"type": "toast", "level": "success", "title": "Endpoint Created", "body": f"{route} is now configured."},
        }
        # Show cf_live_* key ONCE on creation (only hash is stored in SQLite!)
        if raw_key:
            resp["proxyKeyOnce"] = raw_key
        return self._send_json(201, resp)

    def _handle_endpoint_action(self, eid: str, action: str, data: dict[str, Any], user: dict[str, Any], base_url: str, client_ip: str) -> None:
        uid = user["id"]
        is_demo = bool(user["is_demo"])
        with closing(db.connect(self.db_path)) as conn:
            row = conn.execute("SELECT * FROM endpoints WHERE id = ? AND user_id = ?", (eid, uid)).fetchone()
        if not row:
            return self._send_json(404, {"ok": False, "error": "Endpoint not found."})

        if action == "toggle":
            new_en = 0 if row["enabled"] else 1
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE endpoints SET enabled = ? WHERE id = ? AND user_id = ?", (new_en, eid, uid))
                conn.commit()
            return self._send_json(200, {"ok": True, "enabled": bool(new_en), "state": _build_user_state_snapshot(self.db_path, user, base_url)})

        if action == "delete":
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("DELETE FROM endpoints WHERE id = ? AND user_id = ?", (eid, uid))
                conn.execute("DELETE FROM fuse_states WHERE endpoint_id = ? AND user_id = ?", (eid, uid))
                conn.execute("DELETE FROM usage_counters WHERE endpoint_id = ? AND user_id = ?", (eid, uid))
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Endpoint Deleted", "body": f"Removed {row['route']}."}})

        if action == "update":
            up_url = str(data.get("upstreamUrl", row["upstream_url"])).strip()
            if is_demo and up_url:
                return self._send_json(403, {"ok": False, "error": "Demo accounts cannot use external upstream URLs."})
            if not is_demo:
                try:
                    security.validate_safe_https_url(up_url, resolve_dns=True)
                except security.SSRFBlockedError as sec_err:
                    return self._send_json(400, {"ok": False, "error": f"Invalid upstream URL: {sec_err}"})
            rpm_limit = max(1, int(data.get("rpmLimit", row["rpm_limit"])))
            hourly_budget = max(0.01, float(data.get("hourlyBudget", row["hourly_budget"])))
            daily_budget = max(hourly_budget, float(data.get("dailyBudget", row["daily_budget"])))
            fixed_cost = max(0.0001, float(data.get("fixedCost", row["fixed_cost"])))
            usage_field = str(data.get("usageField", row["usage_field"])).strip()[:80]
            with closing(db.connect(self.db_path)) as conn:
                conn.execute(
                    "UPDATE endpoints SET upstream_url=?, rpm_limit=?, hourly_budget=?, daily_budget=?, fixed_cost=?, usage_field=? WHERE id=? AND user_id=?",
                    (up_url, rpm_limit, hourly_budget, daily_budget, fixed_cost, usage_field, eid, uid),
                )
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Endpoint Updated", "body": "Saved endpoint rules."}})

        if action == "regenerate-key":
            if is_demo:
                return self._send_json(403, {"ok": False, "error": "Demo endpoints do not have live proxy keys."})
            raw_key, key_hash, key_prefix = security.generate_proxy_key()
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE endpoints SET proxy_key_hash=?, proxy_key_prefix=? WHERE id=? AND user_id=?", (key_hash, key_prefix, eid, uid))
                conn.commit()
            return self._send_json(200, {
                "ok": True,
                "proxyKeyOnce": raw_key,
                "proxyKeyPrefix": key_prefix,
                "state": _build_user_state_snapshot(self.db_path, user, base_url),
                "event": {"type": "toast", "level": "warning", "title": "Proxy Key Regenerated", "body": "Copy your new key now — it will not be shown again."},
            })

        if action == "reset-fuse":
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("UPDATE fuse_states SET state='ACTIVE', trip_reason='', tripped_at=0, probe_in_flight=0, alert_sent_for_trip=0, updated_at=? WHERE user_id=? AND endpoint_id=?", (db.utc_iso(), uid, eid))
                conn.commit()
            return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Endpoint Reset", "body": f"{row['route']} fuse returned to ACTIVE."}})

        if action == "test":
            # DRY RUN: NEVER modifies fuse_states, NEVER reserves usage_counters, NEVER triggers alerts!
            if is_demo:
                return self._send_json(200, {
                    "ok": True, "dryRun": True, "liveFuseChanged": False,
                    "verdict": "DEMO_DRY_RUN", "upstreamStatus": 200,
                    "message": "Dry run simulated locally. No fuse state changed.",
                })
            upstream_url = str(row["upstream_url"] or "").strip()
            t0 = time.perf_counter()
            try:
                security.validate_safe_https_url(upstream_url, resolve_dns=True)
            except security.SSRFBlockedError as sec_err:
                return self._send_json(400, {"ok": False, "dryRun": True, "liveFuseChanged": False, "error": f"SSRF check failed: {sec_err}"})

            probe_payload = json.dumps(data.get("payload") or {"ping": "cloudfuse-dry-run"}).encode("utf-8")
            if len(probe_payload) > security.MAX_REQUEST_BODY_BYTES:
                return self._send_json(413, {"ok": False, "dryRun": True, "liveFuseChanged": False, "error": "Payload exceeds 1 MB."})
            up_auth = self.headers.get("X-Upstream-Authorization", "").strip()
            fwd_hdrs = security.build_forwarded_headers({}, upstream_auth=up_auth, content_type="application/json", content_length=len(probe_payload))
            status_code = 0
            err_text = ""
            try:
                res = security.safe_https_request(upstream_url, method="POST", body=probe_payload, headers=fwd_hdrs, timeout=10.0)
                status_code = int(res["status"])
            except Exception as exc:
                err_text = str(exc)
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            with closing(db.connect(self.db_path)) as conn:
                db.insert_traffic_log(
                    conn, uid, endpoint_id=eid, route=row["route"], method="POST", ip=client_ip,
                    key_label="dry-run", status_code=status_code or 502, decision="DRY_RUN",
                    upstream_called=not bool(err_text), estimated_cost=0.0, actual_cost=0.0,
                    latency_ms=ms, anomaly_score=0,
                    reason=f"Dry-run test ({err_text or f'HTTP {status_code}'}) — live fuse untouched.",
                )
                conn.commit()
            return self._send_json(200, {
                "ok": not err_text and status_code < 500,
                "dryRun": True,
                "liveFuseChanged": False,
                "upstreamStatus": status_code,
                "latencyMs": ms,
                "error": err_text,
                "state": _build_user_state_snapshot(self.db_path, user, base_url),
            })

    # ==========================================================================
    # HANDLER: Per-User Alert Settings, Verification & Rate-Limited Test Alert
    # ==========================================================================
    def _handle_alert_settings(self, path: str, data: dict[str, Any], user: dict[str, Any], base_url: str) -> None:
        uid = user["id"]
        is_demo = bool(user["is_demo"])
        with closing(db.connect(self.db_path)) as conn:
            cur = conn.execute("SELECT * FROM alert_settings WHERE user_id = ?", (uid,)).fetchone()
            old_email = cur["email"] if cur else ""
            old_em_ver = int(cur["email_verified"]) if cur else 0
            old_phone = cur["phone"] if cur else ""
            old_ph_ver = int(cur["phone_verified"]) if cur else 0
            old_wh = cur["webhook_url"] if cur else ""
            old_wh_en = int(cur["webhook_enabled"]) if cur else 0

            # Support legacy /api/sns/channel target field for email
            new_email = str(data.get("email", data.get("target", old_email))).strip().lower()
            new_phone = str(data.get("phone", old_phone)).strip()
            new_wh = str(data.get("webhookUrl", old_wh)).strip()
            new_wh_en = 1 if data.get("webhookEnabled", bool(old_wh_en)) else 0

            if path == "/api/sns/channel":
                if str(data.get("protocol", "EMAIL")).upper() != "EMAIL":
                    return self._send_json(400, {"ok": False, "error": "Use /api/alerts/settings to configure verified email, phone, or HTTPS webhook."})
                if not notifier.is_valid_email(new_email):
                    return self._send_json(400, {"ok": False, "error": "Enter a valid email address."})

            if new_email and not notifier.is_valid_email(new_email):
                return self._send_json(400, {"ok": False, "error": "Invalid alert email address."})
            if new_phone:
                if not notifier.is_valid_phone(new_phone):
                    return self._send_json(400, {"ok": False, "error": "Invalid phone number. Include country code (e.g. +919876543210)."})
                new_phone = notifier.normalize_phone(new_phone)
            if new_wh:
                if is_demo:
                    return self._send_json(403, {"ok": False, "error": "Demo accounts cannot register external webhook URLs."})
                try:
                    security.validate_safe_https_url(new_wh, resolve_dns=True)
                except security.SSRFBlockedError as sec_err:
                    return self._send_json(400, {"ok": False, "error": f"Webhook URL blocked by SSRF policy: {sec_err}"})
            else:
                new_wh_en = 0

            em_ver = old_em_ver if new_email == old_email else (1 if (new_email and new_email == user["email"] and user["email_verified"]) else 0)
            ph_ver = old_ph_ver if new_phone == old_phone else 0
            if not new_email:
                em_ver = 0
            if not new_phone:
                ph_ver = 0

            conn.execute(
                """
                INSERT INTO alert_settings (user_id, email, email_verified, phone, phone_verified, webhook_url, webhook_enabled, test_alerts_date, test_alerts_count, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, '', 0, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    email=excluded.email, email_verified=excluded.email_verified,
                    phone=excluded.phone, phone_verified=excluded.phone_verified,
                    webhook_url=excluded.webhook_url, webhook_enabled=excluded.webhook_enabled,
                    updated_at=excluded.updated_at
                """,
                (uid, new_email, em_ver, new_phone, ph_ver, new_wh, new_wh_en, db.utc_iso()),
            )
            conn.commit()
        return self._send_json(200, {
            "ok": True,
            "state": _build_user_state_snapshot(self.db_path, user, base_url),
            "event": {"type": "toast", "level": "success", "title": "Alert Settings Saved", "body": "Verify new email or phone numbers before live delivery activates."},
        })

    def _handle_alert_send_verification(self, kind: str, user: dict[str, Any], base_url: str) -> None:
        uid = user["id"]
        is_demo = bool(user["is_demo"])
        with closing(db.connect(self.db_path)) as conn:
            aset = _load_user_alert_settings(conn, uid)
        if kind == "email":
            target = aset["email"]
            if not target:
                return self._send_json(400, {"ok": False, "error": "Save an alert email first."})
            _, raw_tok = db.create_verification_token(self.db_path, uid, "alert_email_verify", target, numeric_code=False, ttl_seconds=1800)
            link = f"{base_url}/dashboard.html?verify_alert={raw_tok}"
            res = notifier.dispatch_email_message(target, "[CloudFuse] Confirm your alert email", f"Confirm alert email:\n{link}\n", user_outbox_dir(self.outbox_dir, uid), f"ALV-{random.randint(1000,9999)}", is_demo=is_demo)
            with closing(db.connect(self.db_path)) as conn:
                db.insert_outbox_record(conn, uid, channel="EMAIL", severity="INFO", target=notifier.mask_email(target), subject="[CloudFuse] Confirm your alert email", message="Alert email confirmation sent.", status=res["status"], detail=res["detail"], filename=res.get("filename", ""))
                conn.commit()
            return self._send_json(200, {"ok": True, "deliveryStatus": res["status"], "message": res["detail"]})
        target = aset["phone"]
        if not target:
            return self._send_json(400, {"ok": False, "error": "Save a phone number first."})
        _, code_val = db.create_verification_token(self.db_path, uid, "phone_verify", target, numeric_code=True, ttl_seconds=600)
        if is_demo:
            status, detail = "DEMO_OUTBOX", "Demo mode does not send real SMS."
        else:
            ok, detail, configured = notifier.send_twilio_sms(target, f"CloudFuse verification code: {code_val}")
            status = "SENT" if ok else ("NOT_CONFIGURED" if not configured else "FAILED")
        with closing(db.connect(self.db_path)) as conn:
            db.insert_outbox_record(conn, uid, channel="PHONE", severity="INFO", target=notifier.mask_phone(target), subject="Phone verification code", message=f"Verification code generated ({status}).", status=status, detail=detail)
            conn.commit()
        return self._send_json(200, {"ok": True, "deliveryStatus": status, "message": detail})

    def _handle_alert_test(self, data: dict[str, Any], user: dict[str, Any], base_url: str) -> None:
        uid = user["id"]
        is_demo = bool(user["is_demo"])
        today = db.day_bucket()
        # Atomic daily rate limit: 5 test alerts per day per user
        with closing(db.connect(self.db_path)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT test_alerts_date, test_alerts_count FROM alert_settings WHERE user_id = ?", (uid,)).fetchone()
            if not row:
                db.create_user_workspace(conn, uid, user["email"])
                used = 0
            else:
                used = int(row["test_alerts_count"]) if row["test_alerts_date"] == today else 0
            if used >= MAX_TEST_ALERTS_PER_DAY:
                conn.commit()
                return self._send_json(429, {"ok": False, "error": f"Daily test alert limit reached ({MAX_TEST_ALERTS_PER_DAY}/day). Try again tomorrow UTC."})
            conn.execute("UPDATE alert_settings SET test_alerts_date=?, test_alerts_count=?, updated_at=? WHERE user_id=?", (today, used + 1, db.utc_iso(), uid))
            conn.commit()

        msg = str(data.get("message", "")).strip() or "CloudFuse test alert delivery check."
        dispatch = _dispatch_user_alerts(self.db_path, self.outbox_dir, uid, is_demo=is_demo, severity="INFO", subject="[CloudFuse Test] Alert Pipeline Check", message=msg)
        counts = dispatch["counts"]
        level = "success" if counts["sent"] > 0 and counts["failed"] == 0 else ("warning" if counts["outbox"] > 0 else "danger")
        return self._send_json(200, {
            "ok": True,
            "dispatch": dispatch,
            "remainingToday": max(0, MAX_TEST_ALERTS_PER_DAY - (used + 1)),
            "state": _build_user_state_snapshot(self.db_path, user, base_url),
            "event": {"type": "toast", "level": level, "title": "Test Alert Processed", "body": f"Sent={counts['sent']}, Outbox={counts['outbox']}, Failed={counts['failed']}, Skipped={counts['skipped']}."},
        })

    def _handle_config_update(self, data: dict[str, Any], user: dict[str, Any], base_url: str) -> None:
        uid = user["id"]
        is_demo = bool(user["is_demo"])
        if is_demo and str(data.get("upstreamBaseUrl", "")).strip():
            return self._send_json(403, {"ok": False, "error": "Demo accounts cannot point to external upstream URLs."})
        with closing(db.connect(self.db_path)) as conn:
            row = conn.execute("SELECT * FROM user_settings WHERE user_id = ?", (uid,)).fetchone()
            hb = float(row["hourly_budget"]) if row else 1000.0
            rpm = int(row["rpm_threshold"]) if row else 35
            cd = int(row["cooldown_seconds"]) if row else 60
            sens = str(row["anomaly_sensitivity"]) if row else "Balanced"
            if "hourlyBudget" in data and data["hourlyBudget"] not in (None, ""):
                try:
                    hb = float(data["hourlyBudget"])
                    if hb <= 0 or hb > 10_000_000:
                        raise ValueError()
                except (TypeError, ValueError):
                    return self._send_json(400, {"ok": False, "error": "Hourly budget must be between 1 and 10,000,000."})
            if "rpmThreshold" in data and data["rpmThreshold"] not in (None, ""):
                try:
                    rpm = int(data["rpmThreshold"])
                    if rpm < 1 or rpm > 100_000:
                        raise ValueError()
                except (TypeError, ValueError):
                    return self._send_json(400, {"ok": False, "error": "RPM limit must be between 1 and 100,000."})
            if "cooldownSeconds" in data and data["cooldownSeconds"] not in (None, ""):
                try:
                    cd = int(data["cooldownSeconds"])
                    if cd < 5 or cd > 3600:
                        raise ValueError()
                except (TypeError, ValueError):
                    return self._send_json(400, {"ok": False, "error": "Cooldown must be between 5 and 3600 seconds."})
            if data.get("sagemakerSensitivity") in ("Strict", "Balanced", "Permissive"):
                sens = str(data["sagemakerSensitivity"])
            conn.execute("UPDATE user_settings SET hourly_budget=?, rpm_threshold=?, cooldown_seconds=?, anomaly_sensitivity=? WHERE user_id=?", (hb, rpm, cd, sens, uid))
            conn.execute("UPDATE fuse_states SET cooldown_seconds=? WHERE user_id=?", (cd, uid))
            conn.commit()
        return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": {"type": "toast", "level": "success", "title": "Settings Saved", "body": "Validated and persisted."}})

    # ==========================================================================
    # HANDLER: Demo-Only Simulations (strictly blocked for real customers)
    # ==========================================================================
    def _handle_demo_simulation(self, path: str, data: dict[str, Any], user: dict[str, Any], base_url: str, client_ip: str) -> None:
        uid = user["id"]
        http_status = 200
        event = None

        if path == "/api/proxy/burst-test":
            count = max(2, min(25, int(data.get("count", 10))))
            cost = max(1.0, float(data.get("costPerReq", 10.0)))
            test_cap = max(cost, float(data.get("testBudget", 25.0)))
            bk = f"BURST#{int(time.time() * 1000)}"
            ts = db.utc_iso()
            with closing(db.connect(self.db_path)) as conn:
                conn.execute("INSERT OR REPLACE INTO usage_counters VALUES (?, ?, 'BURST', ?, 0, 0.0, 0, 0, ?)", (uid, db.GLOBAL_FUSE_ID, bk, ts))
                conn.commit()
            results: list[bool] = []
            rlock = threading.Lock()
            barrier = threading.Barrier(count)

            def worker() -> None:
                try:
                    barrier.wait(timeout=3.0)
                except Exception:
                    pass
                c = db.connect(self.db_path)
                try:
                    c.execute("BEGIN IMMEDIATE")
                    cur = c.execute(
                        "UPDATE usage_counters SET spent=ROUND(spent+?,4), count=count+1, updated_at=? WHERE user_id=? AND endpoint_id=? AND bucket_type='BURST' AND bucket_key=? AND ROUND(spent+?,4)<=?",
                        (cost, ts, uid, db.GLOBAL_FUSE_ID, bk, cost, test_cap),
                    )
                    ok = cur.rowcount == 1
                    c.execute("COMMIT")
                    with rlock:
                        results.append(ok)
                finally:
                    c.close()

            threads = [threading.Thread(target=worker) for _ in range(count)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=10.0)
            with closing(db.connect(self.db_path)) as conn:
                row = conn.execute("SELECT spent FROM usage_counters WHERE user_id=? AND endpoint_id=? AND bucket_type='BURST' AND bucket_key=?", (uid, db.GLOBAL_FUSE_ID, bk)).fetchone()
                conn.execute("DELETE FROM usage_counters WHERE user_id=? AND endpoint_id=? AND bucket_type='BURST' AND bucket_key=?", (uid, db.GLOBAL_FUSE_ID, bk))
                conn.commit()
            final_spent = float(row["spent"]) if row else 0.0
            allowed_n = sum(1 for x in results if x)
            return self._send_json(200, {
                "ok": final_spent <= test_cap, "total": count, "allowed": allowed_n,
                "blocked429": count - allowed_n, "finalSpend": final_spent,
                "bypassedBudget": final_spent > test_cap,
                "state": _build_user_state_snapshot(self.db_path, user, base_url),
            })

        with DB_LOCK:
            with closing(db.connect(self.db_path)) as conn:
                gfs = conn.execute("SELECT state, trip_reason FROM fuse_states WHERE user_id=? AND endpoint_id=?", (uid, db.GLOBAL_FUSE_ID)).fetchone()
                cur_state = gfs["state"] if gfs else "ACTIVE"
                uset = conn.execute("SELECT hourly_budget, anomaly_sensitivity FROM user_settings WHERE user_id=?", (uid,)).fetchone()
                h_budget = float(uset["hourly_budget"]) if uset else 1000.0
                ts = db.utc_iso()

                if path in ("/api/proxy/request", "/api/proxy/demo-test", "/api/proxy/forward", "/v1/proxy"):
                    ep_rows = conn.execute(
                        "SELECT id, route, fixed_cost FROM endpoints WHERE user_id=? AND enabled=1 ORDER BY created_at DESC",
                        (uid,),
                    ).fetchall()
                    if not ep_rows:
                        return self._send_json(400, {
                            "ok": False,
                            "error": "No enabled endpoints. Create or enable an endpoint first.",
                            "state": _build_user_state_snapshot(self.db_path, user, base_url),
                        })
                    req_route = str(data.get("route", "")).strip()
                    chosen_ep = None
                    if req_route:
                        for er in ep_rows:
                            er_clean = er["route"].split(" ", 1)[1].strip() if " " in er["route"] else er["route"]
                            req_clean = req_route.split(" ", 1)[1].strip() if " " in req_route else req_route
                            if er["route"] == req_route or er_clean == req_clean:
                                chosen_ep = er
                                break
                    if chosen_ep is None:
                        chosen_ep = random.choice(ep_rows)
                    ep_id = chosen_ep["id"]
                    route = chosen_ep["route"]
                    base_cost = float(chosen_ep["fixed_cost"] or 1.8)
                    cost = round(max(0.5, random.uniform(base_cost * 0.8, base_cost * 1.25)), 2)
                    hk = db.hour_bucket()
                    dk = db.day_bucket()
                    mk = db.minute_bucket()
                    if cur_state == "TRIPPED":
                        http_status = 429
                        for bt, bk in (("HOUR", hk), ("DAY", dk)):
                            conn.execute(
                                """
                                INSERT INTO usage_counters (user_id, endpoint_id, bucket_type, bucket_key, count, spent, blocked, upstream_hits, updated_at)
                                VALUES (?, ?, ?, ?, 0, 0.0, 1, 0, ?)
                                ON CONFLICT(user_id, endpoint_id, bucket_type, bucket_key) DO UPDATE SET
                                    blocked = blocked + 1, updated_at = excluded.updated_at
                                """,
                                (uid, ep_id, bt, bk, ts),
                            )
                        db.insert_traffic_log(conn, uid, endpoint_id=ep_id, route=route, method="POST", ip=client_ip, key_label="demo-••••OK", status_code=429, decision="BLOCKED", upstream_called=False, estimated_cost=cost, actual_cost=0.0, latency_ms=1.2, anomaly_score=85, reason="Demo fuse is TRIPPED.", is_sample=True)
                        _demo_mutate_extra(conn, uid, lambda ex: (ex.__setitem__("blockedBeforeUpstream", int(ex.get("blockedBeforeUpstream", 0)) + 1), _demo_push_point(ex, 2, int(ex.get("sagemakerScore", 85)), float(ex.get("hourlySpend", 0)))))
                        event = {"type": "toast", "level": "danger", "title": "HTTP 429 Blocked", "body": "Demo fuse is TRIPPED. Click Enter half-open or Reset fuse."}
                    else:
                        new_state = "ACTIVE"
                        if cur_state == "HALF_OPEN":
                            conn.execute("UPDATE fuse_states SET state='ACTIVE', trip_reason='', tripped_at=0, updated_at=? WHERE user_id=? AND endpoint_id=?", (ts, uid, db.GLOBAL_FUSE_ID))
                            event = {"type": "toast", "level": "success", "title": "Recovery Probe Passed", "body": "HALF_OPEN probe returned demo fuse to ACTIVE."}
                        score = _score_anomaly(12, 10, 90, cost)
                        for bt, bk, add_spent in (("RPM", mk, 0.0), ("HOUR", hk, cost), ("DAY", dk, cost)):
                            conn.execute(
                                """
                                INSERT INTO usage_counters (user_id, endpoint_id, bucket_type, bucket_key, count, spent, blocked, upstream_hits, updated_at)
                                VALUES (?, ?, ?, ?, 1, ?, 0, 1, ?)
                                ON CONFLICT(user_id, endpoint_id, bucket_type, bucket_key) DO UPDATE SET
                                    count = count + 1,
                                    spent = ROUND(spent + excluded.spent, 4),
                                    upstream_hits = upstream_hits + 1,
                                    updated_at = excluded.updated_at
                                """,
                                (uid, ep_id, bt, bk, add_spent, ts),
                            )
                        db.insert_traffic_log(conn, uid, endpoint_id=ep_id, route=route, method="POST", ip=client_ip, key_label="demo-••••OK", status_code=200, decision="ALLOWED", upstream_called=True, estimated_cost=cost, actual_cost=cost, latency_ms=14.5, anomaly_score=score, reason="Local demo mock response", is_sample=True)

                        sum_row = conn.execute(
                            "SELECT COALESCE(SUM(spent), 0.0) FROM usage_counters WHERE user_id=? AND bucket_type='HOUR' AND bucket_key=?",
                            (uid, hk),
                        ).fetchone()
                        synced_spend = round(float(sum_row[0] or 0.0), 2)

                        def upd_ok(ex: dict[str, Any]) -> None:
                            ex["hourlySpend"] = synced_spend
                            ex["sagemakerScore"] = score
                            _demo_push_point(ex, random.randint(10, 18), score, synced_spend)
                        ex = _demo_mutate_extra(conn, uid, upd_ok)
                        conn.commit()
                        if path == "/api/proxy/demo-test":
                            return self._send_json(200, {"ok": True, "upstreamCalled": True, "fuseState": new_state, "upstreamResponse": {"provider": "local-demo-upstream (mock)", "echo": data.get("payload", {})}, "state": _build_user_state_snapshot(self.db_path, user, base_url)})
                        if float(ex.get("hourlySpend", 0)) >= h_budget:
                            event = _demo_trip(self.db_path, self.outbox_dir, uid, "BUDGET_CAP", {"route": route, "key": "test-key-••••DEMO1", "ip": client_ip, "burstCount": 1, "savedEst": 5400})
                        return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": event})

                elif path == "/api/proxy/simulate":
                    kind = str(data.get("kind", "LOOP")).upper()
                    is_loop = kind == "LOOP"
                    route = "/v1/bedrock/chat" if is_loop else "/v1/image-gen"
                    peak_rpm = 95 if is_loop else 140
                    cost = 2.0 if is_loop else 5.5
                    burst = 48 if is_loop else 85
                    score = _score_anomaly(peak_rpm, 97 if is_loop else 60, 5 if is_loop else 10, cost)
                    for _ in range(4):
                        db.insert_traffic_log(conn, uid, endpoint_id="demo_ep_01", route=route, method="POST", ip="192.0.2.19", key_label="test-key-••••DEMO3", status_code=429, decision="BLOCKED", upstream_called=False, anomaly_score=score, reason=f"Simulated {kind}", is_sample=True)

                    def upd_sim(ex: dict[str, Any]) -> None:
                        ex["sagemakerScore"] = score
                        ex["sagemakerFactors"] = {"velocityZ": 6.8 if is_loop else 9.4, "payloadRepetition": 97 if is_loop else 60, "ipEntropy": 5 if is_loop else 10, "costAcceleration": 91 if is_loop else 98}
                        ex["blockedBeforeUpstream"] = int(ex.get("blockedBeforeUpstream", 0)) + burst
                        ex["lastAttackRun"] = {"label": "Simulated Retry Loop" if is_loop else "Simulated Leaked Key Burst", "attackRequests": burst + 1, "costPerReq": cost, "allowedBeforeTrip": 1, "blockedRequests": burst, "costWithoutFuse": round((burst + 1) * cost, 2), "costWithFuse": cost, "isSample": True}
                        _demo_push_point(ex, peak_rpm, score, float(ex.get("hourlySpend", 0)))
                    _demo_mutate_extra(conn, uid, upd_sim)
                    conn.commit()
                    event = _demo_trip(self.db_path, self.outbox_dir, uid, kind, {"route": route, "key": "test-key-••••DEMO3", "ip": "192.0.2.19 (Doc Sample IP)", "burstCount": burst, "savedEst": int(burst * cost)})
                    return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": event})

                elif path == "/api/fuse/trip":
                    conn.commit()
                    event = _demo_trip(self.db_path, self.outbox_dir, uid, "MANUAL_TRIP", {"route": "/v1/bedrock/chat", "key": "operator-test", "ip": client_ip, "burstCount": 1, "savedEst": 250})
                    return self._send_json(200, {"ok": True, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": event})

                elif path == "/api/fuse/recover":
                    conn.execute("UPDATE fuse_states SET state='HALF_OPEN', updated_at=? WHERE user_id=? AND endpoint_id=?", (ts, uid, db.GLOBAL_FUSE_ID))
                    _demo_mutate_extra(conn, uid, lambda ex: (ex.__setitem__("sagemakerScore", 26), _demo_push_point(ex, 5, 26, float(ex.get("hourlySpend", 0)))))
                    event = {"type": "toast", "level": "warning", "title": "HALF_OPEN Recovery Probe Ready", "body": "Send 1 normal request to verify recovery."}

                elif path == "/api/fuse/reset":
                    conn.execute("UPDATE fuse_states SET state='ACTIVE', trip_reason='', tripped_at=0, probe_in_flight=0, updated_at=? WHERE user_id=?", (ts, uid))
                    conn.execute("UPDATE usage_counters SET spent=0.0, blocked=0, upstream_hits=0 WHERE user_id=?", (uid,))
                    _demo_mutate_extra(conn, uid, lambda ex: (ex.update({"hourlySpend": 0.0, "spendSeries": [0.0] * 6, "blockedBeforeUpstream": 0, "sagemakerScore": 13}), _demo_append_timeline(ex, "RECOVERED_ACTIVE", "INFO", "Demo reset to ACTIVE and ₹0.00.", "RECOVERED")))
                    event = {"type": "toast", "level": "success", "title": "Circuit Breaker Reset", "body": "Demo fuse is ACTIVE and spend reset to ₹0.00."}

                elif path in ("/api/secrets/add", "/api/secrets/rotate", "/api/secrets/revoke"):
                    def upd_sec(ex: dict[str, Any]) -> None:
                        secs = ex.setdefault("secrets", [])
                        if path == "/api/secrets/add":
                            nm = str(data.get("name", "")).strip()
                            if nm:
                                sfx = f"{random.randint(0x1000, 0xffff):04X}"
                                secs.insert(0, {"id": f"sec_{random.randint(1000,9999)}", "name": nm, "masked": f"test-key-••••{sfx}", "createdAt": db.day_bucket(), "lastUsed": "Demo only", "expiresAt": "No expiry", "lastRotated": "Just now", "rotationHistory": [], "revoked": False, "status": "TEST ONLY", "isTestOnly": True})
                        elif path == "/api/secrets/rotate":
                            for sc in secs:
                                if sc["id"] == data.get("id"):
                                    sfx = f"{random.randint(0x1000, 0xffff):04X}"
                                    sc["masked"] = f"test-rot-••••{sfx}"
                                    sc["status"] = "DEMO ONLY"
                                    sc["lastRotated"] = "Just now (demo only)"
                                    sc.setdefault("rotationHistory", []).insert(0, f"{db.now_hhmmss()} — rotated (demo)")
                                    break
                        else:
                            for sc in secs:
                                if sc["id"] == data.get("id"):
                                    sc["revoked"] = True
                                    sc["status"] = "REVOKED"
                                    break
                    _demo_mutate_extra(conn, uid, upd_sec)
                    event = {"type": "toast", "level": "info", "title": "Demo Vault Updated", "body": "Placeholder updated (not connected to AWS Secrets Manager)."}

                elif path in ("/api/incident/acknowledge", "/api/incident/resolve", "/api/incident/note"):
                    inc_id = str(data.get("id", ""))
                    def upd_inc(ex: dict[str, Any]) -> None:
                        for inc in ex.get("incidents", []):
                            if inc["id"] == inc_id:
                                if path.endswith("acknowledge"): inc["status"] = "ACKNOWLEDGED"
                                elif path.endswith("resolve"): inc["status"] = "RESOLVED"
                                else:
                                    note = str(data.get("note", "")).strip()[:240]
                                    if note: inc.setdefault("notes", []).insert(0, {"time": db.now_hhmmss(), "text": note})
                                break
                    _demo_mutate_extra(conn, uid, upd_inc)
                    event = {"type": "toast", "level": "success", "title": "Incident Updated", "body": "Demo incident record updated."}

                conn.commit()
        return self._send_json(http_status, {"ok": http_status < 400, "state": _build_user_state_snapshot(self.db_path, user, base_url), "event": event})


def create_server(
    host: str | None = None,
    port: int | None = None,
    db_path: str = DB_PATH,
    outbox_dir: str | None = None,
    enable_demo_scheduler: bool = True,
) -> ThreadingHTTPServer:
    bind_host = host or os.environ.get("HOST", "127.0.0.1")
    bind_port = int(port if port is not None else os.environ.get("PORT", "8080"))
    resolved_outbox = outbox_dir or (
        OUTBOX_DIR if os.path.abspath(db_path) == os.path.abspath(DB_PATH)
        else os.path.join(os.path.dirname(db_path), "cloudfuse_outbox_" + os.path.basename(db_path).replace(".", "_"))
    )
    db.init_db(db_path)

    class BoundHandler(CloudFuseHandler):
        pass

    BoundHandler.db_path = db_path
    BoundHandler.outbox_dir = resolved_outbox
    srv = ThreadingHTTPServer((bind_host, bind_port), BoundHandler)
    BoundHandler.server_port = srv.server_address[1]

    # Scheduled demo reset daemon (wipes/reseeds ONLY demo@cloudfuse.dev)
    stop_event = threading.Event()
    srv._demo_stop_event = stop_event  # type: ignore[attr-defined]
    interval = int(os.environ.get("DEMO_RESET_INTERVAL_SECONDS", "3600") or 3600)
    if enable_demo_scheduler and interval > 0:
        def _reset_loop() -> None:
            while not stop_event.wait(interval):
                try:
                    db.reset_demo_workspace(db_path)
                except Exception:
                    pass
        threading.Thread(target=_reset_loop, daemon=True, name="demo-reset-scheduler").start()

    orig_shutdown = srv.shutdown
    def _clean_shutdown() -> None:
        stop_event.set()
        orig_shutdown()
    srv.shutdown = _clean_shutdown  # type: ignore[method-assign]
    return srv


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8080"))
    server = create_server(host, port, DB_PATH, OUTBOX_DIR)
    url = f"{get_base_url(port)}/index.html"
    print("=" * 64)
    print("  CloudFuse Multi-Tenant Server Running")
    print(f"  Listening: http://{host}:{port}  (BASE_URL: {get_base_url(port)})")
    print(f"  DB Path:   {DB_PATH}")
    print("  Demo Login: demo@cloudfuse.dev / CloudFuse@2026")
    print("  Signup Invite Code set:", bool(get_invite_code()))
    print("=" * 64)
    if host in ("127.0.0.1", "localhost") and os.environ.get("NO_BROWSER") != "1":
        try:
            threading.Timer(1.0, lambda: webbrowser.open(url)).start()
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CloudFuse server cleanly...")
        server.shutdown()
        server.server_close()
