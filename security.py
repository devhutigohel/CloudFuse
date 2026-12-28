#!/usr/bin/env python3
"""
CloudFuse Security Helpers (Pure Python Standard Library)

Covers:
  - Password hashing: PBKDF2-HMAC-SHA256 with random per-user salt (+ legacy migration)
  - Random session tokens & proxy keys: SHA-256 hashed at rest, constant-time compare
  - Sliding-window rate limiting (per IP + per email)
  - SSRF protection & pinned-IP HTTPS forwarding (no redirects, 10s timeout, size caps)
  - Hop-by-hop & x-cloudfuse* header stripping
  - Spreadsheet formula-injection neutralization
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import os
import secrets
import socket
import ssl
import threading
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

PBKDF2_ROUNDS = 200_000
ALLOWED_HTTPS_PORTS = (443, 8443)
MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024   # 1 MB
MAX_RESPONSE_BODY_BYTES = 2 * 1024 * 1024  # 2 MB
UPSTREAM_TIMEOUT_SECONDS = 10.0

# RFC 7230 hop-by-hop headers (never forwarded across a proxy)
HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
})

# Headers CloudFuse strips or handles itself before contacting an upstream API
SENSITIVE_HEADER_KEYS = frozenset({
    "authorization",
    "x-api-key",
    "x-upstream-authorization",
    "cookie",
    "host",
    "content-length",
})


# ==============================================================================
# Passwords, Tokens & Keys
# ==============================================================================

def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, PBKDF2_ROUNDS)
    return f"pbkdf2$sha256${PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> tuple[bool, bool]:
    """
    Verify password against PBKDF2 (preferred) or legacy fixed-salt SHA-256.
    Returns (is_valid, needs_migration).
    """
    stored = str(stored_hash or "")
    pw = str(password or "")
    if stored.startswith("pbkdf2$sha256$"):
        parts = stored.split("$")
        if len(parts) != 5:
            return False, False
        try:
            rounds = int(parts[2])
            salt = bytes.fromhex(parts[3])
            expected = parts[4]
        except ValueError:
            return False, False
        actual = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, rounds).hex()
        return hmac.compare_digest(actual, expected), False

    # Legacy fixed-salt SHA-256 auto-migration path (never used for new hashes)
    legacy = hashlib.sha256(("cf_salt_2026:" + pw).encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored), True


def sha256_hex(value: str) -> str:
    """Return lowercase SHA-256 hex digest of a string."""
    return hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing side-channels."""
    return hmac.compare_digest(str(a or "").encode("utf-8"), str(b or "").encode("utf-8"))


def generate_session_token() -> tuple[str, str]:
    """Return (raw_token, sha256_hash). Raw token is sent once to the client."""
    raw = secrets.token_urlsafe(32)
    return raw, sha256_hex(raw)


def generate_proxy_key() -> tuple[str, str, str]:
    """
    Generate a live endpoint proxy key: cf_live_<random>.
    Returns (raw_key, sha256_hash, masked_preview). Only the hash is stored.
    """
    raw = "cf_live_" + secrets.token_urlsafe(24)
    preview = f"{raw[:12]}••••{raw[-4:]}"
    return raw, sha256_hex(raw), preview


def generate_verify_token() -> tuple[str, str]:
    """Generate a URL-safe verification/reset token and its SHA-256 hash."""
    raw = secrets.token_urlsafe(24)
    return raw, sha256_hex(raw)


def generate_numeric_code() -> tuple[str, str]:
    """Generate a 6-digit numeric verification code (for phone ownership) and its hash."""
    code = f"{secrets.randbelow(900000) + 100000}"
    return code, sha256_hex(code)


def mask_token(value: str) -> str:
    s = str(value or "")
    if not s:
        return "not-set"
    if len(s) <= 8:
        return "••••"
    return f"{s[:4]}••••{s[-4:]}"


def redact_sensitive_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Scrub bearer tokens or proxy keys from logs/previews before storing."""
    out = str(text or "")
    for sec in extra_secrets or []:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "[REDACTED]")
    return out


# ==============================================================================
# Rate Limiting (Per-IP & Per-Email Sliding Window)
# ==============================================================================

class AuthRateLimiter:
    """Thread-safe failure/attempt rate limiter keyed by (action, ip) and (action, email)."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 60, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str], dict[str, Any]] = {}

    def _keys(self, action: str, ip: str, email: str = "") -> list[tuple[str, str]]:
        keys = [(f"{action}:ip", (ip or "unknown").strip())]
        clean_email = (email or "").strip().lower()
        if clean_email:
            keys.append((f"{action}:email", clean_email))
        return keys

    def check(self, action: str, ip: str, email: str = "") -> int:
        """Return remaining lockout seconds (0 if allowed)."""
        now = time.time()
        max_wait = 0
        with self._lock:
            for key in self._keys(action, ip, email):
                entry = self._entries.get(key)
                if not entry:
                    continue
                locked_until = float(entry.get("locked_until", 0.0))
                if locked_until > now:
                    max_wait = max(max_wait, int(locked_until - now + 0.999))
                elif locked_until and locked_until <= now:
                    self._entries.pop(key, None)
        return max_wait

    def record(self, action: str, ip: str, email: str = "") -> tuple[int, int]:
        """Record an attempt/failure. Returns (max_count, lockout_seconds)."""
        now = time.time()
        max_count = 0
        lock_sec = 0
        with self._lock:
            for key in self._keys(action, ip, email):
                entry = self._entries.get(key)
                if not entry or (now - float(entry.get("first_at", now))) > self.window_seconds:
                    entry = {"count": 0, "first_at": now, "locked_until": 0.0}
                entry["count"] += 1
                if entry["count"] >= self.max_attempts:
                    entry["locked_until"] = now + self.lockout_seconds
                    lock_sec = max(lock_sec, self.lockout_seconds)
                self._entries[key] = entry
                max_count = max(max_count, entry["count"])
        return max_count, lock_sec

    def clear(self, action: str, ip: str, email: str = "") -> None:
        with self._lock:
            for key in self._keys(action, ip, email):
                self._entries.pop(key, None)


# ==============================================================================
# SSRF Protection & Pinned-IP HTTPS Forwarding
# ==============================================================================

class SSRFBlockedError(ValueError):
    """Raised when an upstream or webhook URL violates SSRF safety policy."""


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Block private, loopback, link-local, multicast, CGNAT, reserved & metadata IPs."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    # Explicit cloud metadata address check (also covered by is_link_local)
    if str(ip_obj) == "169.254.169.254":
        return True
    # Carrier-grade NAT 100.64.0.0/10
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            return True
        if ip_obj in ipaddress.ip_network("0.0.0.0/8"):
            return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_safe_https_url(
    url: str,
    resolver: Callable[..., list[Any]] | None = None,
    resolve_dns: bool = True,
) -> tuple[str, int, str, list[str]]:
    """
    Validate an upstream or webhook URL strictly:
      - Scheme must be https
      - Port must be 443 or 8443
      - No embedded username/password
      - Resolve DNS and reject ANY private/loopback/link-local/multicast/metadata IP
    Returns (hostname, port, path_with_query, validated_ip_list).
    """
    raw = str(url or "").strip()
    if not raw or len(raw) > 2048:
        raise SSRFBlockedError("URL is empty or exceeds maximum length (2048 chars).")
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError("Only https:// URLs are allowed.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs containing embedded credentials are not allowed.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError("URL must include a valid hostname.")
    if hostname in ("localhost", "metadata.google.internal", "metadata") or hostname.endswith(".localhost"):
        raise SSRFBlockedError(f"Blocked forbidden hostname: {hostname}")

    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise SSRFBlockedError("Invalid port number.") from exc
    if port not in ALLOWED_HTTPS_PORTS:
        raise SSRFBlockedError(f"Port {port} is blocked. Only ports 443 and 8443 are allowed.")

    # Reject raw IP literals that are private/loopback/metadata even before DNS lookup
    try:
        lit_ip = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(lit_ip):
            raise SSRFBlockedError(f"Blocked forbidden IP address: {lit_ip}")
        validated_ips = [str(lit_ip)]
    except ValueError as exc:
        if isinstance(exc, SSRFBlockedError):
            raise
        validated_ips = []
        if resolve_dns:
            fn = resolver or socket.getaddrinfo
            try:
                infos = fn(hostname, port, type=socket.SOCK_STREAM)
            except Exception as dns_exc:
                raise SSRFBlockedError(f"DNS resolution failed for {hostname}: {dns_exc}") from dns_exc
            if not infos:
                raise SSRFBlockedError(f"DNS returned no addresses for {hostname}.")
            for info in infos:
                sockaddr = info[4]
                ip_str = sockaddr[0]
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                except ValueError as ip_exc:
                    raise SSRFBlockedError(f"DNS returned invalid IP: {ip_str}") from ip_exc
                if _is_forbidden_ip(ip_obj):
                    raise SSRFBlockedError(f"Blocked resolved private/reserved IP ({ip_obj}) for {hostname}.")
                if ip_str not in validated_ips:
                    validated_ips.append(ip_str)

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return hostname, port, path, validated_ips


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a pre-validated IP while verifying TLS against hostname."""

    def __init__(self, pinned_ip: str, tls_hostname: str, port: int, timeout: float):
        ctx = ssl.create_default_context()
        super().__init__(tls_hostname, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._tls_hostname = tls_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._tls_hostname)


def build_forwarded_headers(
    incoming_headers: Any,
    upstream_auth: str = "",
    content_type: str = "",
    content_length: int = 0,
) -> dict[str, str]:
    """
    Copy safe request headers to send upstream:
      - Strip all hop-by-hop headers (including headers named in Connection)
      - Strip host, authorization, x-api-key, cookie, x-cloudfuse*, x-upstream-authorization
      - Forward X-Upstream-Authorization strictly as Authorization (never logged/stored)
    """
    conn_tokens: set[str] = set()
    if incoming_headers:
        for k, v in incoming_headers.items():
            if k.lower() == "connection":
                for tok in str(v).split(","):
                    if tok.strip():
                        conn_tokens.add(tok.strip().lower())

    out: dict[str, str] = {}
    if incoming_headers:
        for k, v in incoming_headers.items():
            kl = k.lower().strip()
            if kl in HOP_BY_HOP_HEADERS or kl in conn_tokens or kl in SENSITIVE_HEADER_KEYS:
                continue
            if kl.startswith("x-cloudfuse") or kl.startswith("x-forwarded-") or kl.startswith("proxy-"):
                continue
            out[k] = str(v)

    if content_type:
        out["Content-Type"] = content_type
    if content_length > 0:
        out["Content-Length"] = str(content_length)
    if upstream_auth:
        out["Authorization"] = upstream_auth
    return out


def safe_https_request(
    url: str,
    method: str = "POST",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    timeout: float = UPSTREAM_TIMEOUT_SECONDS,
    max_req_bytes: int = MAX_REQUEST_BODY_BYTES,
    max_resp_bytes: int = MAX_RESPONSE_BODY_BYTES,
    resolver: Callable[..., list[Any]] | None = None,
    _connect_fn: Callable[[str, str, int, float], Any] | None = None,
) -> dict[str, Any]:
    """
    Execute an SSRF-protected HTTPS request:
      - Validates HTTPS scheme, ports 443/8443, and DNS-resolved IP allowlist
      - Re-checks resolved IP and pins connection to validated IP (stops DNS rebinding)
      - Never follows redirects (inspects 3xx Location safely & returns redirectBlocked=True)
      - Enforces timeout (10s), max request body (1 MB), and max response body (2 MB)
    """
    if body and len(body) > max_req_bytes:
        raise ValueError(f"Request body exceeds maximum allowed size ({max_req_bytes} bytes).")

    hostname, port, path, ips = validate_safe_https_url(url, resolver=resolver, resolve_dns=True)
    if not ips:
        raise SSRFBlockedError(f"No validated IP available for {hostname}.")
    pinned_ip = ips[0]

    # Secondary defense: re-verify the chosen pinned IP right before opening the socket
    if _is_forbidden_ip(ipaddress.ip_address(pinned_ip)):
        raise SSRFBlockedError(f"Blocked forbidden pinned IP: {pinned_ip}")

    conn_factory = _connect_fn or (lambda ip, host, p, t: _PinnedHTTPSConnection(ip, host, p, t))
    conn = conn_factory(pinned_ip, hostname, port, timeout)
    fwd_headers = dict(headers or {})
    fwd_headers.setdefault("Host", hostname if port == 443 else f"{hostname}:{port}")
    fwd_headers.setdefault("User-Agent", "CloudFuse-Proxy/1.0")
    try:
        conn.request(method.upper(), path, body=body if body else None, headers=fwd_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}

        # Do NOT follow redirects! Report redirect clearly and re-check target for audit clarity.
        if status in (301, 302, 303, 307, 308):
            location = resp_headers.get("location", "")
            loc_warning = "Redirects are disabled for SSRF protection."
            if location:
                abs_loc = urljoin(url, location)
                try:
                    validate_safe_https_url(abs_loc, resolver=resolver, resolve_dns=True)
                except SSRFBlockedError as sec_err:
                    loc_warning = f"Blocked redirect to unsafe target ({sec_err})."
            raise SSRFBlockedError(f"Upstream returned HTTP {status} redirect. {loc_warning}")

        # Bounded read (max 2 MB + 1 byte check)
        raw = resp.read(max_resp_bytes + 1)
        if len(raw) > max_resp_bytes:
            raise ValueError(f"Upstream response exceeded maximum allowed size ({max_resp_bytes} bytes).")

        return {
            "status": status,
            "headers": resp_headers,
            "body": raw,
            "pinnedIp": pinned_ip,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ==============================================================================
# Spreadsheet Formula Injection Neutralization
# ==============================================================================

def neutralize_spreadsheet_cell(value: Any) -> Any:
    """
    Prevent CSV/Excel formula injection (OWASP).
    Strings starting with =, +, -, @, tab, or CR are prefixed with a single quote.
    Actual numeric int/float values are left numeric.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s
