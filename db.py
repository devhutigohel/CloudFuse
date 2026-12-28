#!/usr/bin/env python3
"""
CloudFuse Multi-Tenant SQLite Data Layer (Zero External Dependencies)

Every data table includes `user_id` and every query by ID filters by `user_id`.
Uses SQLite WAL mode + BEGIN IMMEDIATE transactions for atomic RPM counting,
budget reservation, trip-once conditional updates, and HALF_OPEN single probes.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any

import security

DEMO_USER_ID = "usr_demo_001"
DEMO_EMAIL = "demo@cloudfuse.dev"
DEMO_PASSWORD_DEFAULT = "CloudFuse@2026"
GLOBAL_FUSE_ID = "__GLOBAL__"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso() -> str:
    return utc_now().isoformat().replace("+00:00", "Z")


def now_hhmmss() -> str:
    return datetime.now().strftime("%H:%M:%S")


def minute_bucket(dt: datetime | None = None) -> str:
    return (dt or utc_now()).strftime("%Y-%m-%dT%H:%M")


def hour_bucket(dt: datetime | None = None) -> str:
    return (dt or utc_now()).strftime("%Y-%m-%dT%H")


def day_bucket(dt: datetime | None = None) -> str:
    return (dt or utc_now()).strftime("%Y-%m-%d")


def hour_reset_iso(dt: datetime | None = None) -> str:
    base = dt or utc_now()
    nxt = (base + timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
    return nxt.isoformat().replace("+00:00", "Z")


def connect(db_path: str, timeout: float = 10.0) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path: str) -> None:
    """Create all multi-tenant tables and seed the isolated demo account."""
    with closing(connect(db_path)) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                org TEXT NOT NULL,
                region TEXT NOT NULL DEFAULT 'ap-south-1',
                role TEXT NOT NULL DEFAULT 'Customer',
                password_hash TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0,
                email_verified INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

            CREATE TABLE IF NOT EXISTS verification_tokens (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                purpose TEXT NOT NULL,
                target TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_verif_user ON verification_tokens(user_id);
            CREATE INDEX IF NOT EXISTS idx_verif_hash ON verification_tokens(token_hash);

            CREATE TABLE IF NOT EXISTS endpoints (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                route TEXT NOT NULL,
                upstream_name TEXT NOT NULL DEFAULT 'HTTPS Upstream',
                upstream_url TEXT NOT NULL DEFAULT '',
                rpm_limit INTEGER NOT NULL DEFAULT 30,
                hourly_budget REAL NOT NULL DEFAULT 500.0,
                daily_budget REAL NOT NULL DEFAULT 5000.0,
                fixed_cost REAL NOT NULL DEFAULT 1.0,
                usage_field TEXT NOT NULL DEFAULT '',
                token_cost_rate REAL NOT NULL DEFAULT 0.0001,
                proxy_key_hash TEXT NOT NULL DEFAULT '',
                proxy_key_prefix TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_endpoints_user ON endpoints(user_id);

            CREATE TABLE IF NOT EXISTS fuse_states (
                user_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'ACTIVE',
                trip_reason TEXT NOT NULL DEFAULT '',
                tripped_at REAL NOT NULL DEFAULT 0,
                cooldown_seconds INTEGER NOT NULL DEFAULT 60,
                probe_in_flight INTEGER NOT NULL DEFAULT 0,
                anomaly_score INTEGER NOT NULL DEFAULT 0,
                alert_sent_for_trip INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS usage_counters (
                user_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                bucket_type TEXT NOT NULL,
                bucket_key TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 0,
                spent REAL NOT NULL DEFAULT 0.0,
                blocked INTEGER NOT NULL DEFAULT 0,
                upstream_hits INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id, bucket_type, bucket_key),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS traffic_logs (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL DEFAULT '',
                route TEXT NOT NULL,
                method TEXT NOT NULL DEFAULT 'POST',
                ip TEXT NOT NULL DEFAULT '',
                key_label TEXT NOT NULL DEFAULT 'masked',
                status_code INTEGER NOT NULL DEFAULT 200,
                decision TEXT NOT NULL DEFAULT 'ALLOWED',
                upstream_called INTEGER NOT NULL DEFAULT 0,
                estimated_cost REAL NOT NULL DEFAULT 0.0,
                actual_cost REAL NOT NULL DEFAULT 0.0,
                latency_ms REAL NOT NULL DEFAULT 0.0,
                anomaly_score INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL DEFAULT '',
                req_preview TEXT NOT NULL DEFAULT '',
                resp_preview TEXT NOT NULL DEFAULT '',
                is_sample INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_logs_user_created ON traffic_logs(user_id, created_at DESC);

            CREATE TABLE IF NOT EXISTS alert_settings (
                user_id TEXT PRIMARY KEY,
                email TEXT NOT NULL DEFAULT '',
                email_verified INTEGER NOT NULL DEFAULT 0,
                phone TEXT NOT NULL DEFAULT '',
                phone_verified INTEGER NOT NULL DEFAULT 0,
                webhook_url TEXT NOT NULL DEFAULT '',
                webhook_enabled INTEGER NOT NULL DEFAULT 0,
                test_alerts_date TEXT NOT NULL DEFAULT '',
                test_alerts_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS outbox (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                severity TEXT NOT NULL,
                target TEXT NOT NULL,
                subject TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                filename TEXT NOT NULL DEFAULT '',
                is_sample INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_outbox_user ON outbox(user_id, created_at DESC);

            CREATE TABLE IF NOT EXISTS user_settings (
                user_id TEXT PRIMARY KEY,
                hourly_budget REAL NOT NULL DEFAULT 1000.0,
                rpm_threshold INTEGER NOT NULL DEFAULT 35,
                cooldown_seconds INTEGER NOT NULL DEFAULT 60,
                anomaly_sensitivity TEXT NOT NULL DEFAULT 'Balanced',
                bedrock_model TEXT NOT NULL DEFAULT 'amazon.nova-micro-v1:0',
                extra_json TEXT NOT NULL DEFAULT '{}',
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
        # Ensure legacy columns on upgraded DBs if users table existed before refactor
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "is_demo" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0")
        if "email_verified" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0")

        # Seed demo user if missing
        demo_row = conn.execute("SELECT id FROM users WHERE email = ?", (DEMO_EMAIL,)).fetchone()
        if demo_row is None:
            conn.execute(
                """
                INSERT INTO users (id, name, email, org, region, role, password_hash, is_demo, email_verified, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
                """,
                (
                    DEMO_USER_ID,
                    "Aarav Mehta (Demo)",
                    DEMO_EMAIL,
                    "CloudFuse Demo Sandbox",
                    "ap-south-1",
                    "Demo Operator",
                    security.hash_password(os.environ.get("DEMO_PASSWORD", DEMO_PASSWORD_DEFAULT)),
                    utc_iso(),
                ),
            )
        else:
            # Make sure the demo account always carries is_demo=1 and email_verified=1
            conn.execute("UPDATE users SET is_demo = 1, email_verified = 1 WHERE id = ?", (demo_row["id"],))
        conn.commit()

    # Seed demo workspace only if it has no settings row yet
    with closing(connect(db_path)) as conn:
        demo_uid = get_demo_user_id(conn)
        has_settings = conn.execute("SELECT 1 FROM user_settings WHERE user_id = ?", (demo_uid,)).fetchone()
    if not has_settings:
        reset_demo_workspace(db_path)


def get_demo_user_id(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT id FROM users WHERE email = ?", (DEMO_EMAIL,)).fetchone()
    return str(row["id"]) if row else DEMO_USER_ID


def demo_timeline_samples() -> list[dict[str, Any]]:
    return [
        {"step": 1, "time": "Sample 09:00:02", "eventType": "NORMAL_TRAFFIC", "severity": "INFO", "description": "Normal API traffic flowing through CloudFuse proxy.", "status": "PASSED", "isSample": True},
        {"step": 2, "time": "Sample 09:01:14", "eventType": "UNUSUAL_TRAFFIC", "severity": "WARN", "description": "Repeated prompt pattern detected on /v1/bedrock/chat.", "status": "DETECTED", "isSample": True},
        {"step": 3, "time": "Sample 09:01:18", "eventType": "RISK_INCREASED", "severity": "WARN", "description": "Rule-based anomaly score climbed from 18 to 89/100.", "status": "ELEVATED", "isSample": True},
        {"step": 4, "time": "Sample 09:01:19", "eventType": "THRESHOLD_EXCEEDED", "severity": "CRITICAL", "description": "Request rate exceeded configured endpoint RPM limit.", "status": "BREACHED", "isSample": True},
        {"step": 5, "time": "Sample 09:01:19", "eventType": "BREAKER_TRIPPED", "severity": "CRITICAL", "description": "Circuit breaker transitioned atomically ACTIVE -> TRIPPED.", "status": "TRIPPED", "isSample": True},
        {"step": 6, "time": "Sample 09:01:20", "eventType": "HTTP_429_BLOCKED", "severity": "CRITICAL", "description": "Incoming burst rejected with HTTP 429 before upstream.", "status": "BLOCKED", "isSample": True},
        {"step": 7, "time": "Sample 09:01:20", "eventType": "ALERT_GENERATED", "severity": "WARN", "description": "Single demo notification saved to demo outbox.", "status": "DEMO_OUTBOX", "isSample": True},
        {"step": 8, "time": "Sample 09:01:21", "eventType": "COOLDOWN_STARTED", "severity": "INFO", "description": "60-second recovery cooldown timer started.", "status": "COOLING", "isSample": True},
        {"step": 9, "time": "Sample 09:02:21", "eventType": "HALF_OPEN_PROBE", "severity": "WARN", "description": "One test request evaluated in HALF_OPEN state.", "status": "TESTING", "isSample": True},
        {"step": 10, "time": "Sample 09:02:22", "eventType": "RECOVERED_ACTIVE", "severity": "INFO", "description": "Probe passed under limits — breaker returned to ACTIVE.", "status": "RECOVERED", "isSample": True},
    ]


def _default_demo_extra() -> dict[str, Any]:
    now_ts = time.time()
    init_times = [datetime.fromtimestamp(now_ts - (20 - i) * 4).strftime("%H:%M:%S") for i in range(20)]
    return {
        "totalSaved": 48650,
        "blockedThreats": 14280,
        "sagemakerScore": 14,
        "sagemakerFactors": {"velocityZ": 0.4, "payloadRepetition": 8, "ipEntropy": 92, "costAcceleration": 11},
        "timeLabels": init_times,
        "rpmSeries": [8, 11, 9, 13, 12, 10, 14, 15, 11, 13, 16, 12, 14, 11, 13, 15, 12, 14, 13, 12],
        "anomalySeries": [11, 14, 12, 16, 15, 13, 18, 19, 14, 15, 21, 16, 17, 14, 15, 18, 15, 16, 14, 13],
        "spendSeries": [0.0, 112.0, 240.0, 388.0, 512.0, 613.7],
        "hourlySpend": 613.70,
        "windowKey": hour_bucket(),
        "windowBlockedCount": 0,
        "windowUpstreamHits": 0,
        "upstreamHits": 0,
        "blockedBeforeUpstream": 0,
        "blockedAuthCount": 0,
        "latencySamples": [],
        "secrets": [
            {"id": "sec_01", "name": "test/bedrock/demo-credential", "masked": "test-key-••••DEMO1", "createdAt": "2026-12-01", "lastUsed": "Demo only", "expiresAt": "No expiry (demo)", "lastRotated": "Sample entry", "rotationHistory": [], "revoked": False, "status": "TEST ONLY", "isTestOnly": True},
            {"id": "sec_02", "name": "test/fallback/demo-credential", "masked": "test-key-••••DEMO2", "createdAt": "2026-12-01", "lastUsed": "Demo only", "expiresAt": "No expiry (demo)", "lastRotated": "Sample entry", "rotationHistory": [], "revoked": False, "status": "TEST ONLY", "isTestOnly": True},
            {"id": "sec_03", "name": "test/staging/demo-credential", "masked": "test-key-••••DEMO3", "createdAt": "2026-12-01", "lastUsed": "Demo only", "expiresAt": "No expiry (demo)", "lastRotated": "Sample entry", "rotationHistory": [], "revoked": False, "status": "TEST ONLY", "isTestOnly": True},
        ],
        "cloudwatchLogs": [
            {"time": now_hhmmss(), "level": "INFO", "service": "Demo Sandbox", "msg": "Sample data loaded for demo@cloudfuse.dev (isolated from real customers)."},
            {"time": now_hhmmss(), "level": "INFO", "service": "Anomaly Scorer", "msg": "Rule-based anomaly scorer (SageMaker-compatible script) loaded."},
            {"time": now_hhmmss(), "level": "INFO", "service": "Window State", "msg": f"Active UTC hourly window {hour_bucket()} initialized."},
        ],
        "latestForensic": {
            "incidentId": "SAMPLE-1042",
            "model": "Illustrative Example (Not Live Bedrock)",
            "status": "SAMPLE DATA",
            "isSample": True,
            "attackType": "Sample Scenario — Frontend Retry Loop",
            "suspectKey": "test-key-••••DEMO3",
            "suspectIp": "192.0.2.19 (RFC 5737 doc IP)",
            "savedEstimate": 18400,
            "summary": "This is clearly labeled sample data showing what an incident diagnosis looks like when repeated identical prompts trip the breaker.",
            "fixCode": "// Example fix: add dependency array & abort guard\nuseEffect(() => {\n  if (!promptReady) return;\n  callCloudFuseProxy('/v1/bedrock/chat', payload);\n}, [promptId]);",
        },
        "lastAttackRun": {
            "label": "Sample Retry Loop (48 requests)",
            "attackRequests": 48,
            "costPerReq": 2.0,
            "allowedBeforeTrip": 1,
            "blockedRequests": 47,
            "costWithoutFuse": 96.0,
            "costWithFuse": 2.0,
            "isSample": True,
        },
        "incidentTimeline": demo_timeline_samples(),
        "incidents": [{
            "id": "SAMPLE-1042",
            "time": "Sample event",
            "severity": "CRITICAL",
            "reason": "Retry Loop (Sample)",
            "route": "/v1/bedrock/chat",
            "blockedCount": 47,
            "avoidedEstimate": 94.0,
            "status": "OPEN",
            "notes": [],
            "isSample": True,
            "deliveryStatus": "DEMO_OUTBOX",
            "investigation": None,
        }],
        "vaultAudit": [{"time": "Sample", "action": "INITIALIZED", "target": "Demo vault placeholders loaded (no real keys)."}],
        "callerTokenHash": security.sha256_hex(os.environ.get("CLOUDFUSE_CALLER_TOKEN", "cf_demo_caller_local_only")),
        "callerTokenMasked": "cf_demo••••only",
    }


def reset_demo_workspace(db_path: str) -> None:
    """Wipe and re-seed ONLY the demo account's rows (never touches real customer rows)."""
    ts = utc_iso()
    wk = hour_bucket()
    dk = day_bucket()
    with closing(connect(db_path)) as conn:
        demo_uid = get_demo_user_id(conn)
        conn.execute("BEGIN IMMEDIATE")
        for tbl in ("endpoints", "fuse_states", "usage_counters", "traffic_logs", "outbox", "user_settings", "alert_settings"):
            conn.execute(f"DELETE FROM {tbl} WHERE user_id = ?", (demo_uid,))

        demo_eps = [
            ("demo_ep_01", "POST /v1/bedrock/chat", "Amazon Bedrock (demo mock)", 35, 1000.0, 10000.0, 1.80, 382.40),
            ("demo_ep_02", "POST /v1/embeddings", "Titan Embeddings v2 (demo mock)", 60, 600.0, 6000.0, 0.45, 114.80),
            ("demo_ep_03", "POST /v1/image-gen", "Nova Canvas (demo mock)", 20, 1500.0, 15000.0, 5.50, 88.50),
            ("demo_ep_04", "POST /v1/checkout-ai", "Checkout Assistant (demo mock)", 40, 800.0, 8000.0, 2.10, 28.00),
        ]
        for eid, route, uname, rpm, hcap, dcap, fcost, spent in demo_eps:
            conn.execute(
                """
                INSERT INTO endpoints (id, user_id, route, upstream_name, upstream_url, rpm_limit, hourly_budget, daily_budget, fixed_cost, usage_field, token_cost_rate, proxy_key_hash, proxy_key_prefix, enabled, created_at)
                VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, '', 0.0001, '', 'demo-only', 1, ?)
                """,
                (eid, demo_uid, route, uname, rpm, hcap, dcap, fcost, ts),
            )
            conn.execute(
                """
                INSERT INTO fuse_states (user_id, endpoint_id, state, trip_reason, tripped_at, cooldown_seconds, probe_in_flight, anomaly_score, alert_sent_for_trip, updated_at)
                VALUES (?, ?, 'ACTIVE', '', 0, 60, 0, 14, 0, ?)
                """,
                (demo_uid, eid, ts),
            )
            conn.execute(
                """
                INSERT INTO usage_counters (user_id, endpoint_id, bucket_type, bucket_key, count, spent, blocked, upstream_hits, updated_at)
                VALUES (?, ?, 'HOUR', ?, 1, ?, 0, 1, ?)
                """,
                (demo_uid, eid, wk, spent, ts),
            )
            conn.execute(
                """
                INSERT INTO usage_counters (user_id, endpoint_id, bucket_type, bucket_key, count, spent, blocked, upstream_hits, updated_at)
                VALUES (?, ?, 'DAY', ?, 1, ?, 0, 1, ?)
                """,
                (demo_uid, eid, dk, spent, ts),
            )

        conn.execute(
            """
            INSERT INTO fuse_states (user_id, endpoint_id, state, trip_reason, tripped_at, cooldown_seconds, probe_in_flight, anomaly_score, alert_sent_for_trip, updated_at)
            VALUES (?, ?, 'ACTIVE', '', 0, 60, 0, 14, 0, ?)
            """,
            (demo_uid, GLOBAL_FUSE_ID, ts),
        )
        conn.execute(
            """
            INSERT INTO alert_settings (user_id, email, email_verified, phone, phone_verified, webhook_url, webhook_enabled, test_alerts_date, test_alerts_count, updated_at)
            VALUES (?, ?, 1, '', 0, '', 0, '', 0, ?)
            """,
            (demo_uid, DEMO_EMAIL, ts),
        )
        sample_logs = [
            ("dlog_1", "demo_ep_01", "/v1/bedrock/chat", "POST", "127.0.0.1", "test-key-••••DEMO1", 200, "ALLOWED", 1, 1.80, 1.80, 0.0, 13, "Sample traffic log", "{}", "{}", 1),
            ("dlog_2", "demo_ep_02", "/v1/embeddings", "POST", "127.0.0.1", "test-key-••••DEMO1", 200, "ALLOWED", 1, 0.45, 0.45, 0.0, 11, "Sample traffic log", "{}", "{}", 1),
            ("dlog_3", "demo_ep_04", "/v1/checkout-ai", "POST", "127.0.0.1", "test-key-••••DEMO2", 200, "ALLOWED", 1, 2.10, 2.10, 0.0, 16, "Sample traffic log", "{}", "{}", 1),
        ]
        for row in sample_logs:
            conn.execute(
                """
                INSERT INTO traffic_logs (id, user_id, endpoint_id, route, method, ip, key_label, status_code, decision, upstream_called, estimated_cost, actual_cost, latency_ms, anomaly_score, reason, req_preview, resp_preview, is_sample, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (row[0], demo_uid, *row[1:], ts),
            )
        sample_outbox = [
            ("SAMPLE-902", "EMAIL", "CRITICAL", DEMO_EMAIL, "[SAMPLE DATA] Example Fuse Trip Alert", "Illustrative sample alert showing how CloudFuse reports blocked loop bursts.", "DEMO_OUTBOX", "Sample data", "", 1),
            ("SAMPLE-901", "EMAIL", "INFO", DEMO_EMAIL, "[SAMPLE DATA] Example Configuration Audit", "Illustrative sample audit confirming test credentials are masked.", "DEMO_OUTBOX", "Sample data", "", 1),
        ]
        for row in sample_outbox:
            conn.execute(
                """
                INSERT INTO outbox (id, user_id, channel, severity, target, subject, message, status, detail, filename, is_sample, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (row[0], demo_uid, *row[1:], ts),
            )
        conn.execute(
            """
            INSERT INTO user_settings (user_id, hourly_budget, rpm_threshold, cooldown_seconds, anomaly_sensitivity, bedrock_model, extra_json)
            VALUES (?, 1000.0, 35, 60, 'Balanced', 'amazon.nova-micro-v1:0', ?)
            """,
            (demo_uid, json.dumps(_default_demo_extra())),
        )
        conn.commit()


def create_user_workspace(conn: sqlite3.Connection, user_id: str, email: str) -> None:
    """Create an EMPTY workspace for a brand-new real customer (zero demo data)."""
    ts = utc_iso()
    conn.execute(
        """
        INSERT OR IGNORE INTO alert_settings (user_id, email, email_verified, phone, phone_verified, webhook_url, webhook_enabled, test_alerts_date, test_alerts_count, updated_at)
        VALUES (?, ?, 0, '', 0, '', 0, '', 0, ?)
        """,
        (user_id, email, ts),
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO user_settings (user_id, hourly_budget, rpm_threshold, cooldown_seconds, anomaly_sensitivity, bedrock_model, extra_json)
        VALUES (?, 100.0, 30, 60, 'Balanced', 'amazon.nova-micro-v1:0', '{}')
        """,
        (user_id,),
    )


def delete_user_completely(db_path: str, user_id: str) -> bool:
    """Delete a non-demo user and ALL of their data across every table."""
    with closing(connect(db_path)) as conn:
        row = conn.execute("SELECT is_demo FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or row["is_demo"]:
            return False
        conn.execute("BEGIN IMMEDIATE")
        for tbl in ("sessions", "verification_tokens", "endpoints", "fuse_states", "usage_counters", "traffic_logs", "alert_settings", "outbox", "user_settings"):
            conn.execute(f"DELETE FROM {tbl} WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    return True


# ==============================================================================
# Sessions (Random token stored SHA-256 hashed with expiry)
# ==============================================================================

def create_session(db_path: str, user_id: str, ttl_seconds: int = 12 * 3600) -> tuple[str, float]:
    raw, thash = security.generate_session_token()
    now = time.time()
    expires = now + ttl_seconds
    with closing(connect(db_path)) as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (thash, user_id, now, expires),
        )
        conn.commit()
    return raw, expires


def get_user_by_session(db_path: str, raw_token: str) -> dict[str, Any] | None:
    if not raw_token:
        return None
    thash = security.sha256_hex(raw_token)
    now = time.time()
    with closing(connect(db_path)) as conn:
        row = conn.execute(
            """
            SELECT u.id, u.name, u.email, u.org, u.region, u.role, u.is_demo, u.email_verified, s.expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (thash,),
        ).fetchone()
        if not row:
            return None
        if float(row["expires_at"]) <= now:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (thash,))
            conn.commit()
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "email": row["email"],
            "org": row["org"],
            "region": row["region"],
            "role": row["role"],
            "is_demo": bool(row["is_demo"]),
            "email_verified": bool(row["email_verified"]),
        }


def revoke_session(db_path: str, raw_token: str) -> None:
    if not raw_token:
        return
    with closing(connect(db_path)) as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (security.sha256_hex(raw_token),))
        conn.commit()


# ==============================================================================
# Verification & Reset Tokens
# ==============================================================================

def create_verification_token(
    db_path: str,
    user_id: str,
    purpose: str,
    target: str,
    numeric_code: bool = False,
    ttl_seconds: int = 1800,
) -> tuple[str, str]:
    raw, thash = security.generate_numeric_code() if numeric_code else security.generate_verify_token()
    tid = f"vt_{secrets.token_hex(8)}"
    expires = time.time() + ttl_seconds
    with closing(connect(db_path)) as conn:
        conn.execute("UPDATE verification_tokens SET used = 1 WHERE user_id = ? AND purpose = ? AND used = 0", (user_id, purpose))
        conn.execute(
            """
            INSERT INTO verification_tokens (id, user_id, purpose, target, token_hash, expires_at, used, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (tid, user_id, purpose, target, thash, expires, utc_iso()),
        )
        conn.commit()
    return tid, raw


def consume_verification_token(
    db_path: str,
    purpose: str,
    raw_token: str,
    user_id: str | None = None,
) -> dict[str, Any] | None:
    if not raw_token:
        return None
    thash = security.sha256_hex(raw_token)
    now = time.time()
    with closing(connect(db_path)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        if user_id:
            row = conn.execute(
                "SELECT * FROM verification_tokens WHERE token_hash = ? AND purpose = ? AND user_id = ? AND used = 0",
                (thash, purpose, user_id),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM verification_tokens WHERE token_hash = ? AND purpose = ? AND used = 0",
                (thash, purpose),
            ).fetchone()
        if not row or float(row["expires_at"]) <= now:
            conn.commit()
            return None
        conn.execute("UPDATE verification_tokens SET used = 1 WHERE id = ?", (row["id"],))
        conn.commit()
        return dict(row)


# ==============================================================================
# Live Proxy Atomic State Machine & Counters
# ==============================================================================

def _upsert_counter(conn: sqlite3.Connection, uid: str, eid: str, btype: str, bkey: str, ts: str) -> None:
    conn.execute(
        """
        INSERT OR IGNORE INTO usage_counters (user_id, endpoint_id, bucket_type, bucket_key, count, spent, blocked, upstream_hits, updated_at)
        VALUES (?, ?, ?, ?, 0, 0.0, 0, 0, ?)
        """,
        (uid, eid, btype, bkey, ts),
    )


def check_and_reserve_live(
    db_path: str,
    endpoint_id: str,
    now_ts: float,
    score_fn,
    anomaly_threshold: int,
    rep_pct: float,
    ip_entropy: float,
) -> dict[str, Any]:
    """
    Atomically check fuse state, count RPM, evaluate server-side anomaly score,
    and reserve fixed_cost against BOTH hourly AND daily budgets.
    Guarantees concurrent requests cannot bypass budgets or double-trip alerts.
    """
    dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
    mk = minute_bucket(dt)
    hk = hour_bucket(dt)
    dk = day_bucket(dt)
    ts = dt.isoformat().replace("+00:00", "Z")

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        ep = conn.execute("SELECT * FROM endpoints WHERE id = ?", (endpoint_id,)).fetchone()
        if not ep:
            conn.commit()
            return {"action": "NOT_FOUND"}
        uid = ep["user_id"]
        if not ep["enabled"]:
            conn.commit()
            return {"action": "DISABLED", "endpoint": dict(ep)}

        user_row = conn.execute("SELECT is_demo FROM users WHERE id = ?", (uid,)).fetchone()
        if not user_row or user_row["is_demo"]:
            conn.commit()
            return {"action": "FORBIDDEN_DEMO"}

        conn.execute(
            """
            INSERT OR IGNORE INTO fuse_states (user_id, endpoint_id, state, trip_reason, tripped_at, cooldown_seconds, probe_in_flight, anomaly_score, alert_sent_for_trip, updated_at)
            VALUES (?, ?, 'ACTIVE', '', 0, 60, 0, 0, 0, ?)
            """,
            (uid, endpoint_id, ts),
        )
        fs = conn.execute("SELECT * FROM fuse_states WHERE user_id = ? AND endpoint_id = ?", (uid, endpoint_id)).fetchone()
        cur_state = fs["state"]
        cooldown = max(5, int(fs["cooldown_seconds"] or 60))
        tripped_at = float(fs["tripped_at"] or 0.0)
        is_probe = False

        _upsert_counter(conn, uid, endpoint_id, "RPM", mk, ts)
        _upsert_counter(conn, uid, endpoint_id, "HOUR", hk, ts)
        _upsert_counter(conn, uid, endpoint_id, "DAY", dk, ts)

        if cur_state == "TRIPPED":
            elapsed = now_ts - tripped_at
            if elapsed < cooldown:
                retry_after = max(1, int(cooldown - elapsed + 0.999))
                conn.execute(
                    "UPDATE usage_counters SET blocked = blocked + 1, updated_at = ? WHERE user_id = ? AND endpoint_id = ? AND bucket_type IN ('HOUR','DAY') AND bucket_key IN (?,?)",
                    (ts, uid, endpoint_id, hk, dk),
                )
                conn.commit()
                return {
                    "action": "BLOCK_429",
                    "reason": fs["trip_reason"] or "BREAKER_TRIPPED",
                    "fuseState": "TRIPPED",
                    "retryAfterSeconds": retry_after,
                    "didTrip": False,
                    "endpoint": dict(ep),
                    "userId": uid,
                    "hourKey": hk,
                    "dayKey": dk,
                }
            # Cooldown expired: allow exactly ONE HALF_OPEN probe
            flip = conn.execute(
                """
                UPDATE fuse_states SET state = 'HALF_OPEN', probe_in_flight = 1, updated_at = ?
                WHERE user_id = ? AND endpoint_id = ? AND state = 'TRIPPED' AND tripped_at <= ?
                """,
                (ts, uid, endpoint_id, now_ts - cooldown),
            )
            if flip.rowcount != 1:
                conn.commit()
                return {
                    "action": "BLOCK_429",
                    "reason": "PROBE_IN_FLIGHT",
                    "fuseState": "HALF_OPEN",
                    "retryAfterSeconds": 5,
                    "didTrip": False,
                    "endpoint": dict(ep),
                    "userId": uid,
                    "hourKey": hk,
                    "dayKey": dk,
                }
            is_probe = True
        elif cur_state == "HALF_OPEN":
            if int(fs["probe_in_flight"] or 0) == 1:
                conn.execute(
                    "UPDATE usage_counters SET blocked = blocked + 1, updated_at = ? WHERE user_id = ? AND endpoint_id = ? AND bucket_type IN ('HOUR','DAY') AND bucket_key IN (?,?)",
                    (ts, uid, endpoint_id, hk, dk),
                )
                conn.commit()
                return {
                    "action": "BLOCK_429",
                    "reason": "PROBE_IN_FLIGHT",
                    "fuseState": "HALF_OPEN",
                    "retryAfterSeconds": 5,
                    "didTrip": False,
                    "endpoint": dict(ep),
                    "userId": uid,
                    "hourKey": hk,
                    "dayKey": dk,
                }
            conn.execute(
                "UPDATE fuse_states SET probe_in_flight = 1, updated_at = ? WHERE user_id = ? AND endpoint_id = ? AND state = 'HALF_OPEN'",
                (ts, uid, endpoint_id),
            )
            is_probe = True

        # Atomic RPM count (server-measured only)
        conn.execute(
            "UPDATE usage_counters SET count = count + 1, updated_at = ? WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'RPM' AND bucket_key = ?",
            (ts, uid, endpoint_id, mk),
        )
        rpm_count = int(
            conn.execute(
                "SELECT count FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'RPM' AND bucket_key = ?",
                (uid, endpoint_id, mk),
            ).fetchone()["count"]
        )

        fixed_cost = max(0.0001, float(ep["fixed_cost"]))
        risk_score = int(score_fn(rpm_count, rep_pct, ip_entropy, fixed_cost))
        trip_reason = ""

        if rpm_count > int(ep["rpm_limit"]):
            trip_reason = "RPM_LIMIT"
        elif risk_score >= anomaly_threshold:
            trip_reason = "RISK_THRESHOLD"

        hour_spent = 0.0
        day_spent = 0.0
        if not trip_reason:
            # Atomic hourly budget reservation
            h_cur = conn.execute(
                """
                UPDATE usage_counters
                SET spent = ROUND(spent + ?, 4), count = count + 1, updated_at = ?
                WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'HOUR' AND bucket_key = ?
                  AND ROUND(spent + ?, 4) <= ?
                """,
                (fixed_cost, ts, uid, endpoint_id, hk, fixed_cost, float(ep["hourly_budget"])),
            )
            if h_cur.rowcount != 1:
                trip_reason = "HOURLY_BUDGET_CAP"
            else:
                # Atomic daily budget reservation
                d_cur = conn.execute(
                    """
                    UPDATE usage_counters
                    SET spent = ROUND(spent + ?, 4), count = count + 1, updated_at = ?
                    WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'DAY' AND bucket_key = ?
                      AND ROUND(spent + ?, 4) <= ?
                    """,
                    (fixed_cost, ts, uid, endpoint_id, dk, fixed_cost, float(ep["daily_budget"])),
                )
                if d_cur.rowcount != 1:
                    # Roll back hourly reservation within same transaction
                    conn.execute(
                        "UPDATE usage_counters SET spent = MAX(0.0, ROUND(spent - ?, 4)), count = MAX(0, count - 1), updated_at = ? WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'HOUR' AND bucket_key = ?",
                        (fixed_cost, ts, uid, endpoint_id, hk),
                    )
                    trip_reason = "DAILY_BUDGET_CAP"
                else:
                    hour_spent = float(conn.execute("SELECT spent FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'HOUR' AND bucket_key = ?", (uid, endpoint_id, hk)).fetchone()["spent"])
                    day_spent = float(conn.execute("SELECT spent FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'DAY' AND bucket_key = ?", (uid, endpoint_id, dk)).fetchone()["spent"])

        if trip_reason:
            # Conditional trip-once update: alert fires ONLY on the single request transitioning to TRIPPED
            trip_cur = conn.execute(
                """
                UPDATE fuse_states
                SET state = 'TRIPPED', trip_reason = ?, tripped_at = ?, probe_in_flight = 0,
                    anomaly_score = ?, alert_sent_for_trip = 1, updated_at = ?
                WHERE user_id = ? AND endpoint_id = ? AND state IN ('ACTIVE', 'WARNING', 'HALF_OPEN')
                """,
                (trip_reason, now_ts, risk_score, ts, uid, endpoint_id),
            )
            did_trip = trip_cur.rowcount == 1
            conn.execute(
                "UPDATE usage_counters SET blocked = blocked + 1, updated_at = ? WHERE user_id = ? AND endpoint_id = ? AND bucket_type IN ('HOUR','DAY') AND bucket_key IN (?,?)",
                (ts, uid, endpoint_id, hk, dk),
            )
            conn.commit()
            return {
                "action": "BLOCK_429",
                "reason": trip_reason,
                "fuseState": "TRIPPED",
                "retryAfterSeconds": cooldown,
                "didTrip": did_trip,
                "rpmCount": rpm_count,
                "riskScore": risk_score,
                "endpoint": dict(ep),
                "userId": uid,
                "hourKey": hk,
                "dayKey": dk,
            }

        # Allowed — compute WARNING vs ACTIVE without overwriting HALF_OPEN probe flag
        h_ratio = hour_spent / max(0.0001, float(ep["hourly_budget"]))
        d_ratio = day_spent / max(0.0001, float(ep["daily_budget"]))
        health = "WARNING" if (h_ratio >= 0.8 or d_ratio >= 0.8 or risk_score >= anomaly_threshold * 0.75) else "ACTIVE"
        if not is_probe:
            conn.execute(
                "UPDATE fuse_states SET state = ?, anomaly_score = ?, updated_at = ? WHERE user_id = ? AND endpoint_id = ?",
                (health, risk_score, ts, uid, endpoint_id),
            )
        conn.commit()
        return {
            "action": "ALLOW",
            "isProbe": is_probe,
            "endpoint": dict(ep),
            "userId": uid,
            "hourKey": hk,
            "dayKey": dk,
            "reservedCost": fixed_cost,
            "rpmCount": rpm_count,
            "riskScore": risk_score,
            "healthState": "HALF_OPEN" if is_probe else health,
            "hourSpent": hour_spent,
            "daySpent": day_spent,
        }
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        conn.close()


def reconcile_live_call(
    db_path: str,
    user_id: str,
    endpoint_id: str,
    hour_key: str,
    day_key: str,
    reserved_cost: float,
    actual_cost: float,
    upstream_hit: bool,
    is_probe: bool,
    probe_ok: bool,
    risk_score: int,
    now_ts: float,
) -> dict[str, Any]:
    """Reconcile pre-reserved cost against actual usage (or refund on error) and complete HALF_OPEN probe."""
    ts = utc_iso()
    delta = round(float(actual_cost) - float(reserved_cost), 4)
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            UPDATE usage_counters
            SET spent = MAX(0.0, ROUND(spent + ?, 4)),
                upstream_hits = upstream_hits + ?,
                updated_at = ?
            WHERE user_id = ? AND endpoint_id = ? AND bucket_type IN ('HOUR','DAY') AND bucket_key IN (?,?)
            """,
            (delta, 1 if upstream_hit else 0, ts, user_id, endpoint_id, hour_key, day_key),
        )
        new_state = None
        if is_probe:
            if probe_ok:
                conn.execute(
                    """
                    UPDATE fuse_states
                    SET state = 'ACTIVE', trip_reason = '', tripped_at = 0, probe_in_flight = 0,
                        alert_sent_for_trip = 0, anomaly_score = ?, updated_at = ?
                    WHERE user_id = ? AND endpoint_id = ? AND state = 'HALF_OPEN'
                    """,
                    (risk_score, ts, user_id, endpoint_id),
                )
                new_state = "ACTIVE"
            else:
                conn.execute(
                    """
                    UPDATE fuse_states
                    SET state = 'TRIPPED', trip_reason = 'PROBE_FAILED', tripped_at = ?,
                        probe_in_flight = 0, anomaly_score = ?, updated_at = ?
                    WHERE user_id = ? AND endpoint_id = ? AND state = 'HALF_OPEN'
                    """,
                    (now_ts, risk_score, ts, user_id, endpoint_id),
                )
                new_state = "TRIPPED"
        h_row = conn.execute(
            "SELECT spent FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'HOUR' AND bucket_key = ?",
            (user_id, endpoint_id, hour_key),
        ).fetchone()
        d_row = conn.execute(
            "SELECT spent FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'DAY' AND bucket_key = ?",
            (user_id, endpoint_id, day_key),
        ).fetchone()
        conn.commit()
        return {
            "hourSpent": float(h_row["spent"]) if h_row else 0.0,
            "daySpent": float(d_row["spent"]) if d_row else 0.0,
            "probeState": new_state,
        }
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        conn.close()


# ==============================================================================
# Scoped Helpers (ALWAYS filter by user_id)
# ==============================================================================

def insert_traffic_log(conn: sqlite3.Connection, user_id: str, **fields: Any) -> str:
    lid = fields.get("id") or f"log_{secrets.token_hex(6)}"
    conn.execute(
        """
        INSERT INTO traffic_logs (
            id, user_id, endpoint_id, route, method, ip, key_label, status_code, decision,
            upstream_called, estimated_cost, actual_cost, latency_ms, anomaly_score, reason,
            req_preview, resp_preview, is_sample, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            lid, user_id,
            str(fields.get("endpoint_id", "")),
            str(fields.get("route", "")),
            str(fields.get("method", "POST")),
            str(fields.get("ip", "")),
            str(fields.get("key_label", "masked")),
            int(fields.get("status_code", 200)),
            str(fields.get("decision", "ALLOWED")),
            1 if fields.get("upstream_called") else 0,
            round(float(fields.get("estimated_cost", 0.0)), 4),
            round(float(fields.get("actual_cost", 0.0)), 4),
            round(float(fields.get("latency_ms", 0.0)), 2),
            int(fields.get("anomaly_score", 0)),
            str(fields.get("reason", ""))[:300],
            str(fields.get("req_preview", ""))[:300],
            str(fields.get("resp_preview", ""))[:300],
            1 if fields.get("is_sample") else 0,
            str(fields.get("created_at") or utc_iso()),
        ),
    )
    return lid


def insert_outbox_record(conn: sqlite3.Connection, user_id: str, **fields: Any) -> str:
    oid = fields.get("id") or f"ALT-{secrets.randbelow(9000) + 1000}"
    conn.execute(
        """
        INSERT INTO outbox (id, user_id, channel, severity, target, subject, message, status, detail, filename, is_sample, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            oid, user_id,
            str(fields.get("channel", "EMAIL")),
            str(fields.get("severity", "INFO")),
            str(fields.get("target", "")),
            str(fields.get("subject", "")),
            str(fields.get("message", "")),
            str(fields.get("status", "DEMO_OUTBOX")),
            str(fields.get("detail", "")),
            str(fields.get("filename", "")),
            1 if fields.get("is_sample") else 0,
            str(fields.get("created_at") or utc_iso()),
        ),
    )
    return oid


def format_endpoint_row(conn: sqlite3.Connection, user_id: str, row: sqlite3.Row, base_url: str, is_demo: bool) -> dict[str, Any]:
    eid = row["id"]
    hk = hour_bucket()
    dk = day_bucket()
    mk = minute_bucket()
    h = conn.execute("SELECT spent, blocked, upstream_hits FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'HOUR' AND bucket_key = ?", (user_id, eid, hk)).fetchone()
    d = conn.execute("SELECT spent, blocked, upstream_hits FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'DAY' AND bucket_key = ?", (user_id, eid, dk)).fetchone()
    m = conn.execute("SELECT count FROM usage_counters WHERE user_id = ? AND endpoint_id = ? AND bucket_type = 'RPM' AND bucket_key = ?", (user_id, eid, mk)).fetchone()
    fs = conn.execute("SELECT state, trip_reason, tripped_at, cooldown_seconds, anomaly_score FROM fuse_states WHERE user_id = ? AND endpoint_id = ?", (user_id, eid)).fetchone()

    spent_hr = float(h["spent"]) if h else 0.0
    spent_day = float(d["spent"]) if d else 0.0
    blocked_hr = int(h["blocked"]) if h else 0
    hits_hr = int(h["upstream_hits"]) if h else 0
    rpm_now = int(m["count"]) if m else 0
    fstate = fs["state"] if fs else "ACTIVE"
    proxy_url = f"{base_url.rstrip('/')}/api/proxy/live/{eid}" if not is_demo else ""

    return {
        "id": eid,
        "route": row["route"],
        "upstream": row["upstream_name"],
        "upstreamUrl": row["upstream_url"],
        "rpmLimit": int(row["rpm_limit"]),
        "currentRpm": rpm_now,
        "budgetLimit": float(row["hourly_budget"]),
        "hourlyBudget": float(row["hourly_budget"]),
        "dailyBudget": float(row["daily_budget"]),
        "fixedCost": float(row["fixed_cost"]),
        "usageField": row["usage_field"],
        "tokenCostRate": float(row["token_cost_rate"]),
        "proxyKeyPrefix": row["proxy_key_prefix"],
        "proxyUrl": proxy_url,
        "spent": round(spent_hr, 4),
        "hourlySpent": round(spent_hr, 4),
        "dailySpent": round(spent_day, 4),
        "blockedThisHour": blocked_hr,
        "upstreamHitsThisHour": hits_hr,
        "fuseState": fstate,
        "tripReason": fs["trip_reason"] if fs else "",
        "cooldownSeconds": int(fs["cooldown_seconds"]) if fs else 60,
        "anomalyScore": int(fs["anomaly_score"]) if fs else 0,
        "enabled": bool(row["enabled"]),
        "status": "PAUSED" if not row["enabled"] else ("TRIPPED" if fstate == "TRIPPED" else "PROTECTED"),
        "createdAt": row["created_at"],
    }
