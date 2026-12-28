#!/usr/bin/env python3
"""
CloudFuse Alert Notifier (Multi-Tenant, Zero Credentials in Code)

Channel support (ALL credentials read strictly from environment variables):
  - EMAIL: SMTP (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM)
           OR Amazon SNS (SNS_TOPIC_ARN, AWS_REGION) when configured
  - PHONE: Twilio SMS (TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER)
  - WEBHOOK: HTTPS-only SSRF-protected POST (via security.safe_https_request)

Demo isolation:
  - For demo accounts (is_demo=True), NO external SMTP, SNS, Twilio, or webhook
    requests are ever made. Notifications are saved strictly to the demo outbox.
  - For real customers, only verified email/phone targets and SSRF-validated
    HTTPS webhooks receive alerts. If env vars are missing, status is honestly
    reported as NOT_CONFIGURED (or DEV_OUTBOX for verification/reset links in local dev).
"""

from __future__ import annotations

import base64
import html
import json
import os
import re
import smtplib
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any

import security

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[1-9]\d{7,14}$")
SAFE_OUTBOX_FILE_RE = re.compile(r"^[A-Za-z0-9_.-]+\.(eml|json)$")


def is_valid_email(value: str) -> bool:
    return bool(EMAIL_RE.match((value or "").strip()))


def is_valid_phone(value: str) -> bool:
    cleaned = re.sub(r"[\s()-]", "", value or "")
    return bool(PHONE_RE.match(cleaned))


def normalize_phone(value: str) -> str:
    cleaned = re.sub(r"[\s()-]", "", (value or "").strip())
    if cleaned and not cleaned.startswith("+"):
        return "+" + cleaned
    return cleaned


def mask_email(value: str) -> str:
    s = (value or "").strip()
    if "@" not in s:
        return "not-set"
    name, domain = s.split("@", 1)
    if len(name) <= 2:
        return f"{name[:1]}••@{domain}"
    return f"{name[:2]}••••@{domain}"


def mask_phone(value: str) -> str:
    s = normalize_phone(value)
    if len(s) < 6:
        return "not-set"
    return f"{s[:3]}••••{s[-3:]}"


def provider_status_from_env() -> dict[str, Any]:
    """Report which real delivery providers are configured via env vars (never returns secrets)."""
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_from = os.environ.get("SMTP_FROM", "").strip()
    sns_arn = os.environ.get("SNS_TOPIC_ARN", "").strip()
    tw_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    tw_tok = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    tw_from = os.environ.get("TWILIO_FROM_NUMBER", "").strip()
    return {
        "emailConfigured": bool((smtp_host and smtp_from) or sns_arn),
        "emailProvider": "SMTP" if (smtp_host and smtp_from) else ("SNS" if sns_arn else "NONE"),
        "smsConfigured": bool(tw_sid and tw_tok and tw_from),
        "smsProvider": "TWILIO" if (tw_sid and tw_tok and tw_from) else "NONE",
        "webhookEnabled": True,
    }


def default_config_from_env() -> dict[str, Any]:
    return {
        "snsTopicArn": os.environ.get("SNS_TOPIC_ARN", "").strip(),
        "awsRegion": os.environ.get("AWS_REGION", "ap-south-1").strip() or "ap-south-1",
        "saveOutboxCopies": True,
    }


def mask_config(cfg: dict[str, Any]) -> dict[str, Any]:
    arn = str((cfg or {}).get("snsTopicArn") or "").strip()
    arn_preview = ""
    if arn:
        parts = arn.split(":")
        arn_preview = f"arn:aws:sns:{parts[3]}:••••:{parts[-1]}" if len(parts) >= 6 else "configured"
    prov = provider_status_from_env()
    return {
        "mode": "LIVE" if (prov["emailConfigured"] or arn) else "DEMO_OUTBOX",
        "snsTopicConfigured": bool(arn),
        "snsTopicPreview": arn_preview,
        "awsRegion": str((cfg or {}).get("awsRegion") or "ap-south-1"),
        "providers": prov,
        "saveOutboxCopies": True,
    }


def _safe_id(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "", value or "alert")[:24] or "alert"


def preview_email_html(
    severity: str,
    subject: str,
    message: str,
    alert_id: str,
    context: dict[str, Any] | None = None,
) -> str:
    ctx = context or {}
    sev = (severity or "INFO").upper()
    accent = "#dc2626" if sev == "CRITICAL" else "#d97706" if sev == "WARN" else "#2563eb"
    forensic = ctx.get("forensic") or {}
    summary_text = html.escape(str(forensic.get("summary") or "CloudFuse alert notification."))
    is_sample = bool(forensic.get("isSample"))
    diag_label = "Sample Context (DEMO)" if is_sample else "Incident Summary"

    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{html.escape(subject)}</title></head>
<body style="margin:0;padding:24px;background:#0b1220;font-family:Inter,Arial,sans-serif;color:#e2e8f0;">
  <div style="max-width:600px;margin:0 auto;background:#111a2e;border:1px solid #1e293b;border-radius:12px;overflow:hidden;">
    <div style="background:{accent};color:#ffffff;padding:16px 20px;">
      <div style="font-size:12px;letter-spacing:0.06em;text-transform:uppercase;opacity:0.9;">CloudFuse Circuit Breaker &middot; {html.escape(sev)}</div>
      <h2 style="margin:6px 0 0;font-size:18px;">{html.escape(subject)}</h2>
    </div>
    <div style="padding:20px;line-height:1.5;font-size:14px;">
      <p style="margin-top:0;white-space:pre-line;">{html.escape(message)}</p>
      <table style="width:100%;border-collapse:collapse;margin:16px 0;font-size:13px;">
        <tr><td style="padding:6px 8px;border-bottom:1px solid #1e293b;color:#94a3b8;">Alert ID</td><td style="padding:6px 8px;border-bottom:1px solid #1e293b;font-weight:bold;">{html.escape(alert_id)}</td></tr>
        <tr><td style="padding:6px 8px;border-bottom:1px solid #1e293b;color:#94a3b8;">Fuse State</td><td style="padding:6px 8px;border-bottom:1px solid #1e293b;font-weight:bold;">{html.escape(str(ctx.get("fuseState", "ACTIVE")))}</td></tr>
        <tr><td style="padding:6px 8px;border-bottom:1px solid #1e293b;color:#94a3b8;">Hourly Spend</td><td style="padding:6px 8px;border-bottom:1px solid #1e293b;">Rs. {float(ctx.get("hourlySpend", 0)):.2f} / Rs. {float(ctx.get("hourlyBudget", 0)):.2f}</td></tr>
        <tr><td style="padding:6px 8px;border-bottom:1px solid #1e293b;color:#94a3b8;">Risk Score</td><td style="padding:6px 8px;border-bottom:1px solid #1e293b;">{int(ctx.get("sagemakerScore", 0))} / 100 (rule-based)</td></tr>
      </table>
      <div style="background:#0f172a;border-radius:8px;padding:12px;font-size:13px;">
        <div style="font-weight:bold;margin-bottom:4px;">{diag_label}</div>
        <div>{summary_text}</div>
      </div>
    </div>
  </div>
</body>
</html>"""


def _write_outbox_email(
    outbox_dir: str,
    alert_id: str,
    to_email: str,
    severity: str,
    subject: str,
    message: str,
    context: dict[str, Any] | None,
    mode_label: str = "DEMO_OUTBOX",
) -> tuple[str, str]:
    os.makedirs(outbox_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = f"{stamp}_{_safe_id(alert_id)}"

    eml_path = os.path.join(outbox_dir, f"{base}.eml")
    json_path = os.path.join(outbox_dir, f"{base}.json")

    msg = EmailMessage()
    msg["From"] = os.environ.get("SMTP_FROM", "cloudfuse@localhost")
    msg["To"] = to_email
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="cloudfuse.local")
    msg.set_content(f"{subject}\n\n{message}\n\n(Mode: {mode_label})\n")
    msg.add_alternative(preview_email_html(severity, subject, message, alert_id, context=context), subtype="html")
    with open(eml_path, "wb") as f:
        f.write(bytes(msg))

    payload = {
        "alertId": alert_id,
        "timestamp": stamp,
        "mode": mode_label,
        "severity": severity,
        "to": to_email,
        "subject": subject,
        "message": message,
        "fuseState": (context or {}).get("fuseState", "ACTIVE"),
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    return os.path.basename(eml_path), os.path.basename(json_path)


def send_smtp_email(to_email: str, subject: str, message: str, html_body: str = "") -> tuple[bool, str, bool]:
    """
    Send real email via SMTP env vars.
    Returns (ok, detail, was_configured).
    """
    host = os.environ.get("SMTP_HOST", "").strip()
    sender = os.environ.get("SMTP_FROM", "").strip()
    if not host or not sender:
        return False, "SMTP_HOST / SMTP_FROM environment variables not configured.", False
    port = int(os.environ.get("SMTP_PORT", "587") or 587)
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "")
    use_tls = os.environ.get("SMTP_USE_TLS", "1").strip() != "0"

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to_email
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid()
    msg.set_content(message)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    try:
        with smtplib.SMTP(host, port, timeout=10.0) as smtp:
            if use_tls:
                smtp.starttls()
            if user and password:
                smtp.login(user, password)
            smtp.send_message(msg)
        return True, f"Sent via SMTP ({host}:{port})", True
    except Exception as exc:
        return False, f"SMTP error: {exc}", True


def send_sns_email(topic_arn: str, region: str, subject: str, message: str) -> tuple[bool, str]:
    try:
        import boto3  # type: ignore
    except ImportError:
        return False, "boto3 not installed; set SMTP_HOST/SMTP_FROM or deploy aws/lambda/circuit_breaker.mjs."
    try:
        client = boto3.client("sns", region_name=region)
        resp = client.publish(TopicArn=topic_arn, Subject=subject[:100], Message=message)
        return True, f"SNS MessageId={resp.get('MessageId', 'ok')}"
    except Exception as exc:
        return False, f"SNS error: {exc}"


def send_twilio_sms(to_phone: str, body: str) -> tuple[bool, str, bool]:
    """
    Send SMS via Twilio REST API using env vars ONLY (zero external dependencies).
    Returns (ok, detail, was_configured).
    """
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    from_num = os.environ.get("TWILIO_FROM_NUMBER", "").strip()
    if not (sid and token and from_num):
        return False, "TWILIO_ACCOUNT_SID / TWILIO_AUTH_TOKEN / TWILIO_FROM_NUMBER not configured.", False

    url = f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(sid)}/Messages.json"
    form = urllib.parse.urlencode({"To": normalize_phone(to_phone), "From": from_num, "Body": body[:1600]}).encode("utf-8")
    basic = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")
    try:
        res = security.safe_https_request(
            url,
            method="POST",
            body=form,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": f"Basic {basic}",
            },
            timeout=10.0,
        )
        if 200 <= res["status"] < 300:
            return True, f"Twilio SMS sent (HTTP {res['status']})", True
        return False, f"Twilio returned HTTP {res['status']}", True
    except Exception as exc:
        return False, f"Twilio error: {exc}", True


def send_webhook_alert(webhook_url: str, payload: dict[str, Any]) -> tuple[bool, str]:
    """Deliver a JSON alert payload to a customer webhook using SSRF-safe HTTPS."""
    body = json.dumps(payload).encode("utf-8")
    try:
        res = security.safe_https_request(
            webhook_url,
            method="POST",
            body=body,
            headers={"Content-Type": "application/json", "X-CloudFuse-Event": "circuit_breaker_alert"},
            timeout=10.0,
        )
        if 200 <= res["status"] < 300:
            return True, f"Webhook delivered (HTTP {res['status']})"
        return False, f"Webhook returned HTTP {res['status']}"
    except security.SSRFBlockedError as exc:
        return False, f"Webhook blocked (SSRF): {exc}"
    except Exception as exc:
        return False, f"Webhook error: {exc}"


def dispatch_email_message(
    to_email: str,
    subject: str,
    message: str,
    outbox_dir: str,
    alert_id: str,
    is_demo: bool = False,
    severity: str = "INFO",
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Send an email for either verification/reset or alerting.
    Demo users ALWAYS write locally to outbox_dir (never send real email).
    """
    html_body = preview_email_html(severity, subject, message, alert_id, context=context)
    if is_demo:
        eml, jsn = _write_outbox_email(outbox_dir, alert_id, to_email, severity, subject, message, context, "DEMO_OUTBOX")
        return {"status": "DEMO_OUTBOX", "detail": f"Demo mode saved locally ({eml}).", "filename": eml, "jsonFile": jsn}

    ok, detail, configured = send_smtp_email(to_email, subject, message, html_body)
    if configured:
        return {"status": "SENT" if ok else "FAILED", "detail": detail, "filename": ""}

    sns_arn = os.environ.get("SNS_TOPIC_ARN", "").strip()
    if sns_arn and severity in ("CRITICAL", "WARN", "INFO") and "verify" not in subject.lower() and "reset" not in subject.lower():
        sns_ok, sns_detail = send_sns_email(sns_arn, os.environ.get("AWS_REGION", "ap-south-1"), subject, message)
        return {"status": "SENT" if sns_ok else "FAILED", "detail": sns_detail, "filename": ""}

    # Honest fallback for local development when no SMTP env var is configured
    eml, jsn = _write_outbox_email(outbox_dir, alert_id, to_email, severity, subject, message, context, "DEV_OUTBOX")
    return {"status": "DEV_OUTBOX", "detail": f"SMTP not configured — saved to user outbox ({eml}).", "filename": eml, "jsonFile": jsn}


def dispatch_alert(
    cfg: dict[str, Any],
    channels: list[dict[str, Any]],
    severity: str,
    subject: str,
    message: str,
    outbox_dir: str,
    alert_id: str,
    context: dict[str, Any] | None = None,
    is_demo: bool = True,
) -> dict[str, Any]:
    """
    Backward-compatible + multi-channel alert dispatcher.
    Strictly blocks real external sends when is_demo=True.
    """
    receipts = []
    counts = {"sent": 0, "outbox": 0, "failed": 0, "skipped": 0}
    target_list = list(channels or [])
    if is_demo and not target_list:
        target_list = [{"protocol": "EMAIL", "target": "demo@cloudfuse.dev", "verified": True}]

    for ch in target_list:
        proto = str(ch.get("protocol", "EMAIL")).upper()
        target = str(ch.get("target", "")).strip()
        verified = bool(ch.get("verified", is_demo))
        if not target:
            continue

        if proto == "EMAIL":
            if not is_valid_email(target):
                counts["skipped"] += 1
                receipts.append({"protocol": "EMAIL", "target": target, "status": "SKIPPED", "detail": "Invalid email."})
                continue
            if not is_demo and not verified:
                counts["skipped"] += 1
                receipts.append({"protocol": "EMAIL", "target": mask_email(target), "status": "SKIPPED", "detail": "Email not verified."})
                continue
            res = dispatch_email_message(target, subject, message, outbox_dir, alert_id, is_demo=is_demo, severity=severity, context=context)
            st = res["status"]
            if st == "SENT":
                counts["sent"] += 1
            elif st in ("DEMO_OUTBOX", "DEV_OUTBOX"):
                counts["outbox"] += 1
            else:
                counts["failed"] += 1
            receipts.append({"protocol": "EMAIL", "target": target if is_demo else mask_email(target), "status": st, "detail": res["detail"], "filename": res.get("filename", "")})

        elif proto == "PHONE":
            if is_demo:
                counts["outbox"] += 1
                receipts.append({"protocol": "PHONE", "target": mask_phone(target), "status": "DEMO_OUTBOX", "detail": "Demo mode does not send real SMS."})
                continue
            if not verified:
                counts["skipped"] += 1
                receipts.append({"protocol": "PHONE", "target": mask_phone(target), "status": "SKIPPED", "detail": "Phone not verified."})
                continue
            ok, detail, configured = send_twilio_sms(target, f"{subject}: {message}")
            if not configured:
                counts["skipped"] += 1
                receipts.append({"protocol": "PHONE", "target": mask_phone(target), "status": "NOT_CONFIGURED", "detail": detail})
            elif ok:
                counts["sent"] += 1
                receipts.append({"protocol": "PHONE", "target": mask_phone(target), "status": "SENT", "detail": detail})
            else:
                counts["failed"] += 1
                receipts.append({"protocol": "PHONE", "target": mask_phone(target), "status": "FAILED", "detail": detail})

        elif proto == "WEBHOOK":
            if is_demo:
                counts["outbox"] += 1
                receipts.append({"protocol": "WEBHOOK", "target": "demo-webhook", "status": "DEMO_OUTBOX", "detail": "Demo mode does not call external webhooks."})
                continue
            ok, detail = send_webhook_alert(target, {
                "alertId": alert_id,
                "severity": severity,
                "subject": subject,
                "message": message,
                "fuseState": (context or {}).get("fuseState", "TRIPPED"),
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            })
            if ok:
                counts["sent"] += 1
                receipts.append({"protocol": "WEBHOOK", "target": target[:64], "status": "SENT", "detail": detail})
            else:
                counts["failed"] += 1
                receipts.append({"protocol": "WEBHOOK", "target": target[:64], "status": "FAILED", "detail": detail})

    return {"receipts": receipts, "counts": counts}


def list_outbox_files(outbox_dir: str, limit: int = 20) -> list[dict[str, Any]]:
    if not os.path.isdir(outbox_dir):
        return []
    entries = []
    for name in os.listdir(outbox_dir):
        if not SAFE_OUTBOX_FILE_RE.match(name):
            continue
        full = os.path.join(outbox_dir, name)
        if not os.path.isfile(full):
            continue
        st = os.stat(full)
        entries.append({
            "filename": name,
            "kind": "email" if name.endswith(".eml") else "json",
            "sizeBytes": st.st_size,
            "modifiedAt": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "mtime": st.st_mtime,
        })
    entries.sort(key=lambda x: x["mtime"], reverse=True)
    for item in entries:
        item.pop("mtime", None)
    return entries[:limit]


def read_outbox_file(outbox_dir: str, filename: str) -> tuple[bytes, str] | None:
    if not SAFE_OUTBOX_FILE_RE.match(filename or ""):
        return None
    root_real = os.path.realpath(outbox_dir)
    target_real = os.path.realpath(os.path.join(outbox_dir, filename))
    if os.path.dirname(target_real) != root_real or not os.path.isfile(target_real):
        return None
    with open(target_real, "rb") as f:
        raw = f.read()
    ctype = "message/rfc822" if filename.endswith(".eml") else "application/json; charset=utf-8"
    return raw, ctype
