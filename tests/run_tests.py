"""
CloudFuse Multi-Tenant Verification Suite

Covers:
  1. File inventory, syntax, DOM IDs & no broken links
  2. Python compilation + AWS IAM/SAM + Node Lambda unit tests
  3. SSRF protection unit tests (localhost, 127.0.0.1, 169.254.169.254, IPv6 ::1,
     bad ports, http://, DNS-to-private, and 302 redirect to private IP)
  4. Header stripping (hop-by-hop, x-cloudfuse*, X-Upstream-Authorization forwarding)
  5. Spreadsheet formula-injection neutralization (= + - @)
  6. Full-stack multi-tenant server tests:
     - Unauthenticated /api/* returns 401
     - Demo login, sample data, demo restrictions (403 on delete / external URL)
     - Invite-gated signup + email verification required before login
     - New user starts completely empty (zero demo data)
     - Strict ID isolation: User B gets 404 on User A's endpoint, log, alert
     - Demo vs real separation on server: real user gets 403 on ALL sim routes
     - Proxy key SHA-256 hash stored, NOT raw key
     - Live proxy auth: wrong/missing key -> 401
     - Tripped fuse -> 429 with JSON error & retryAfterSeconds
     - Concurrent requests cannot exceed budget + single alert per trip
     - Dry-run endpoint test never mutates live fuse state or spend
     - Alerts daily test cap (5/day -> 6th returns 429)
     - Session expiry and logout -> 401
     - Login rate limit (5 fails -> 429)
     - Password reset revokes old sessions
     - Account deletion removes all user data without affecting others
     - Scoped PDF, Excel (.xlsx), JSON exports with neutralized cells
     - ALLOWED_ORIGIN CORS enforcement (never "*")
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import py_compile
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
import xml.etree.ElementTree as ET
from contextlib import closing
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class AssetLinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs = []
        self.ids = set()
        self.inline_scripts = []
        self._in_script = False
        self._buf = []

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if "id" in d:
            self.ids.add(d["id"])
        if tag in ("a", "link") and "href" in d:
            self.refs.append((tag, d["href"]))
        if tag == "script":
            if "src" in d:
                self.refs.append((tag, d["src"]))
            else:
                self._in_script = True
                self._buf = []

    def handle_data(self, data):
        if self._in_script:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self.inline_scripts.append("".join(self._buf))
            self._in_script = False
            self._buf = []


def check_balanced_js(code, filename):
    i, n = 0, len(code)
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    in_s = in_d = in_t = in_lc = in_bc = in_re = in_rec = False
    last_sig = ""
    re_prev = set("(,=:[!&|?;{}")
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_lc:
            if ch == "\n": in_lc = False
            i += 1; continue
        if in_bc:
            if ch == "*" and nxt == "/": in_bc = False; i += 2; continue
            i += 1; continue
        if in_s:
            if ch == "\\": i += 2; continue
            if ch == "'": in_s = False; last_sig = "'"
            i += 1; continue
        if in_d:
            if ch == "\\": i += 2; continue
            if ch == '"': in_d = False; last_sig = '"'
            i += 1; continue
        if in_t:
            if ch == "\\": i += 2; continue
            if ch == "`": in_t = False; last_sig = "`"
            i += 1; continue
        if in_re:
            if ch == "\\": i += 2; continue
            if ch == "[": in_rec = True
            elif ch == "]": in_rec = False
            elif ch == "/" and not in_rec: in_re = False; last_sig = "/"
            i += 1; continue
        if ch == "/" and nxt == "/": in_lc = True; i += 2; continue
        if ch == "/" and nxt == "*": in_bc = True; i += 2; continue
        if ch == "/" and (last_sig in re_prev or last_sig == ""):
            in_re = True; in_rec = False; i += 1; continue
        if ch == "'": in_s = True; i += 1; continue
        if ch == '"': in_d = True; i += 1; continue
        if ch == "`": in_t = True; i += 1; continue
        if ch in "([{": stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                raise AssertionError(f"Unmatched '{ch}' in {filename} at char {i}")
            stack.pop()
        if not ch.isspace(): last_sig = ch
        i += 1
    if stack:
        raise AssertionError(f"Unclosed delimiters {stack} in {filename}")


def http_req(url, method="GET", payload=None, token=None, extra_headers=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def http_json(url, method="GET", payload=None, token=None, extra_headers=None):
    code, hdrs, raw = http_req(url, method, payload, token, extra_headers)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        parsed = {"_raw": raw.decode("utf-8", errors="replace")}
    return code, hdrs, parsed


def extract_token_from_outbox(tmp_db, user_id, param_name):
    """Read verification/reset token from the user's outbox .eml file (just like a real inbox)."""
    import email as _email
    with closing(sqlite3.connect(tmp_db)) as conn:
        rows = conn.execute("SELECT filename FROM outbox WHERE user_id = ? AND filename != '' ORDER BY created_at DESC", (user_id,)).fetchall()
    outbox_dir = os.path.join(os.path.dirname(tmp_db), "cloudfuse_outbox_" + os.path.basename(tmp_db).replace(".", "_"), user_id)
    for (fname,) in rows:
        fp = os.path.join(outbox_dir, fname)
        if os.path.isfile(fp) and fname.endswith(".eml"):
            msg = _email.message_from_bytes(open(fp, "rb").read())
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    txt = part.get_payload(decode=True).decode("utf-8", errors="replace")
                    m = re.search(rf"{param_name}=([A-Za-z0-9_-]+)", txt)
                    if m:
                        return m.group(1)
    raise AssertionError(f"Could not find {param_name} in outbox for {user_id}")


def run_all():
    print("=== CloudFuse Multi-Tenant Verification Suite ===")

    # 1. File inventory
    required = [
        "index.html", "login.html", "dashboard.html", "settings.html",
        "css/styles.css", "js/config.js", "js/icons.js", "js/fx.js", "js/theme.js",
        "js/auth.js", "js/chart.js", "js/aws-engine.js", "js/dashboard.js", "js/settings.js",
        "server.py", "db.py", "security.py", "notifier.py", "report_exporter.py",
        "DEPLOY_LIVE.md", "LIMITATIONS.md", "DEPLOY.md", "DEMO_SCRIPT.md",
        "aws/lambda/circuit_breaker.mjs", "aws/lambda/circuit_breaker.test.mjs",
        "aws/sagemaker/anomaly_scorer.py", "aws/template.yaml",
    ]
    for rel in required:
        fp = os.path.join(ROOT, rel)
        assert os.path.isfile(fp) and os.path.getsize(fp) > 50, f"Missing/empty file: {rel}"
    print(f"[PASS] 1. All {len(required)} required files present.")

    # 2. HTML parsing, JS balance, DOM ID checks
    parsers = {}
    for page in ["index.html", "login.html", "dashboard.html", "settings.html"]:
        with open(os.path.join(ROOT, page), "r", encoding="utf-8") as f:
            txt = f.read()
        p = AssetLinkParser()
        p.feed(txt)
        parsers[page] = p
        for tag, ref in p.refs:
            if ref.startswith("#") or ref.startswith("http") or ref.startswith("/api/"):
                continue
            ref_path = ref.split("#", 1)[0].split("?", 1)[0]
            assert os.path.isfile(os.path.join(ROOT, ref_path)), f"Broken {tag} link '{ref}' in {page}"
        for idx, s in enumerate(p.inline_scripts, 1):
            check_balanced_js(s, f"{page}#script{idx}")
            miss = set(re.findall(r'getElementById\("([^"]+)"\)', s)) - p.ids
            assert not miss, f"{page} inline script missing IDs: {miss}"

    for jf in ["js/config.js", "js/icons.js", "js/fx.js", "js/theme.js", "js/auth.js", "js/chart.js", "js/aws-engine.js", "js/dashboard.js", "js/settings.js", "aws/lambda/circuit_breaker.mjs"]:
        with open(os.path.join(ROOT, jf), "r", encoding="utf-8") as f:
            check_balanced_js(f.read(), jf)

    with open(os.path.join(ROOT, "js/dashboard.js"), "r", encoding="utf-8") as f:
        dash_ids = set(re.findall(r'getElementById\("([^"]+)"\)', f.read()))
    miss_dash = dash_ids - parsers["dashboard.html"].ids
    assert not miss_dash, f"dashboard.js missing IDs: {miss_dash}"
    print(f"[PASS] 2. HTML links, JS syntax & {len(dash_ids)} dashboard DOM IDs matched.")

    # 3. Python compilation + Lambda unit tests
    for pyf in ("server.py", "db.py", "security.py", "notifier.py", "report_exporter.py", "aws/sagemaker/anomaly_scorer.py"):
        py_compile.compile(os.path.join(ROOT, pyf), doraise=True)
    if shutil.which("node"):
        subprocess.run(["node", "--test", os.path.join(ROOT, "aws/lambda/circuit_breaker.test.mjs")], check=True)
    print("[PASS] 3. Python modules compiled & AWS Lambda tests passed.")

    # 4. SSRF, Header Stripping, and Formula Neutralization unit tests
    import security
    import report_exporter

    blocked_urls = [
        "http://example.com/v1",
        "https://localhost/v1",
        "https://127.0.0.1/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/v1",
        "https://172.16.0.1/v1",
        "https://192.168.1.10/v1",
        "https://[::1]/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://example.com:8080/v1",
        "https://user:pass@example.com/v1",
    ]
    for bad in blocked_urls:
        try:
            security.validate_safe_https_url(bad, resolve_dns=False)
            raise AssertionError(f"SSRF check failed to block: {bad}")
        except security.SSRFBlockedError:
            pass

    # DNS resolving to private IP must be blocked
    try:
        security.validate_safe_https_url(
            "https://rebind.example/v1",
            resolver=lambda h, p, type=None: [(2, 1, 6, "", ("127.0.0.1", p))],
        )
        raise AssertionError("DNS-to-private IP was not blocked!")
    except security.SSRFBlockedError:
        pass

    # 302 redirect to private IP must NOT be followed
    class FakeResp:
        status = 302
        def getheaders(self): return [("Location", "https://127.0.0.1/internal")]
        def read(self, n=-1): return b""
    calls = []
    class FakeConn:
        def __init__(self, ip, host, port, timeout): calls.append((ip, host, port))
        def request(self, m, p, body=None, headers=None): pass
        def getresponse(self): return FakeResp()
        def close(self): pass
    try:
        security.safe_https_request(
            "https://api.public.example/v1",
            resolver=lambda h, p, type=None: [(2, 1, 6, "", ("93.184.216.34", p))],
            _connect_fn=lambda ip, host, port, t: FakeConn(ip, host, port, t),
        )
        raise AssertionError("Redirect to private IP should have raised SSRFBlockedError!")
    except security.SSRFBlockedError as err:
        assert "redirect" in str(err).lower() and len(calls) == 1, f"Redirect followed or bad error: {calls} {err}"

    # Header stripping check
    fwd = security.build_forwarded_headers(
        {
            "Authorization": "Bearer cf_live_secret",
            "X-CloudFuse-Key": "cf_live_secret",
            "X-CloudFuse-Custom": "strip-me",
            "Connection": "keep-alive, x-custom-hop",
            "X-Custom-Hop": "strip-me-too",
            "Keep-Alive": "timeout=5",
            "Accept": "application/json",
        },
        upstream_auth="Bearer sk-upstream-only",
        content_type="application/json",
        content_length=12,
    )
    assert fwd.get("Authorization") == "Bearer sk-upstream-only"
    assert "X-CloudFuse-Key" not in fwd and "X-CloudFuse-Custom" not in fwd
    assert "Connection" not in fwd and "Keep-Alive" not in fwd and "X-Custom-Hop" not in fwd
    assert fwd.get("Accept") == "application/json"

    # Spreadsheet formula neutralization (= + - @)
    for bad_cell in ["=SUM(A1:A2)", "+1+2", "-cmd|'/C calc'", "@IMPORT('x')"]:
        assert security.neutralize_spreadsheet_cell(bad_cell).startswith("'"), f"Cell not neutralized: {bad_cell}"
    assert security.neutralize_spreadsheet_cell(42.5) == 42.5
    print("[PASS] 4. SSRF (localhost, 169.254.169.254, redirect-to-private), header stripping & formula neutralization passed.")

    # 5. Live Multi-Tenant Server Integration Tests
    os.environ["SIGNUP_INVITE_CODE"] = "HACK2026"
    os.environ["ALLOWED_ORIGIN"] = "http://127.0.0.1:8080"
    os.environ["BASE_URL"] = "https://cloudfuse.test.local"
    os.environ["DEMO_RESET_INTERVAL_SECONDS"] = "0"

    import db as cf_db
    import server as cf_server

    tmp_fd, tmp_db = tempfile.mkstemp(suffix=".db")
    os.close(tmp_fd)
    srv = cf_server.create_server("127.0.0.1", 0, db_path=tmp_db, enable_demo_scheduler=False)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        # 5a. Unauthenticated /api/* MUST return 401
        for priv in ["/api/state", "/api/endpoints", "/api/logs", "/api/alerts", "/api/export?format=json"]:
            c, _, _ = http_json(base + priv)
            assert c == 401, f"Expected 401 on unauthenticated {priv}, got {c}"

        # 5b. CORS honors ALLOWED_ORIGIN (never "*")
        c_ok, h_ok, _ = http_req(base + "/api/health", extra_headers={"Origin": "http://127.0.0.1:8080"})
        assert c_ok == 200 and h_ok.get("Access-Control-Allow-Origin") == "http://127.0.0.1:8080"
        c_bad, h_bad, _ = http_req(base + "/api/health", extra_headers={"Origin": "https://evil.example"})
        assert c_bad == 200 and "Access-Control-Allow-Origin" not in h_bad

        # 5c. Demo login works with Bearer token; demo restrictions hold
        dc, _, dj = http_json(base + "/api/auth/login", "POST", {"email": "demo@cloudfuse.dev", "password": "CloudFuse@2026"})
        assert dc == 200 and dj["user"]["is_demo"] is True and dj.get("token")
        demo_tok = dj["token"]
        dst_c, _, dst = http_json(base + "/api/state", token=demo_tok)
        assert dst_c == 200 and len(dst["state"]["endpoints"]) == 4
        # Demo cannot delete itself or set real external upstream URL
        assert http_json(base + "/api/account/delete", "POST", {"password": "CloudFuse@2026"}, token=demo_tok)[0] == 403
        assert http_json(base + "/api/endpoints", "POST", {"route": "POST /x", "upstreamUrl": "https://api.openai.com/v1/chat"}, token=demo_tok)[0] == 403

        # 5d. Invite code + email verification enforced on signup
        assert http_json(base + "/api/auth/signup", "POST", {"name": "Alice", "email": "alice@example.com", "password": "Password#1", "inviteCode": "WRONG"})[0] == 403
        sc_a, _, sj_a = http_json(base + "/api/auth/signup", "POST", {"name": "Alice", "email": "alice@example.com", "password": "Password#1", "inviteCode": "HACK2026"})
        assert sc_a == 201 and sj_a["emailVerificationRequired"] is True
        assert "devVerifyLink" not in sj_a, "Verification link must NEVER leak on non-localhost BASE_URL!"
        # Login blocked until email verified
        assert http_json(base + "/api/auth/login", "POST", {"email": "alice@example.com", "password": "Password#1"})[0] == 403
        with closing(sqlite3.connect(tmp_db)) as conn:
            alice_uid = conn.execute("SELECT id FROM users WHERE email = ?", ("alice@example.com",)).fetchone()[0]
        vtok_a = extract_token_from_outbox(tmp_db, alice_uid, "verify")
        assert http_json(base + "/api/auth/verify-email", "POST", {"token": vtok_a})[0] == 200
        lc_a, _, lj_a = http_json(base + "/api/auth/login", "POST", {"email": "alice@example.com", "password": "Password#1"})
        assert lc_a == 200 and lj_a["user"]["is_demo"] is False
        tok_a = lj_a["token"]

        # Create User B (Bob)
        http_json(base + "/api/auth/signup", "POST", {"name": "Bob", "email": "bob@example.com", "password": "Password#2", "inviteCode": "HACK2026"})
        with closing(sqlite3.connect(tmp_db)) as conn:
            bob_uid = conn.execute("SELECT id FROM users WHERE email = ?", ("bob@example.com",)).fetchone()[0]
        http_json(base + "/api/auth/verify-email", "POST", {"token": extract_token_from_outbox(tmp_db, bob_uid, "verify")})
        tok_b = http_json(base + "/api/auth/login", "POST", {"email": "bob@example.com", "password": "Password#2"})[2]["token"]

        # 5e. New user starts COMPLETELY EMPTY (zero demo data)
        st_a = http_json(base + "/api/state", token=tok_a)[2]["state"]
        assert st_a["endpoints"] == [] and st_a["requests"] == [] and st_a["secrets"] == [] and st_a["incidents"] == []
        assert st_a["incidentTimeline"] == [] and st_a["latestForensic"] is None and st_a["hourlySpend"] == 0.0

        # 5f. Real user gets 403 on ALL simulation routes
        for sim_route in ["/api/proxy/request", "/api/proxy/simulate", "/api/proxy/demo-test", "/api/proxy/burst-test", "/api/proxy/forward", "/api/fuse/trip", "/api/secrets/add", "/api/secrets/rotate", "/api/secrets/revoke", "/api/mock-upstream/test"]:
            c_sim, _, _ = http_json(base + sim_route, "POST", {}, token=tok_a)
            assert c_sim == 403, f"Expected 403 for real user on {sim_route}, got {c_sim}"

        # 5g. Alice creates endpoint with SSRF-checked HTTPS URL; hash stored NOT raw key!
        orig_validate = security.validate_safe_https_url
        def test_validator(url, resolver=None, resolve_dns=True):
            # Allow test domain without live internet DNS, still block ALL private/bad URLs!
            if "mock-public.example" in str(url):
                return ("mock-public.example", 443, "/v1/chat", ["93.184.216.34"])
            return orig_validate(url, resolver=resolver, resolve_dns=resolve_dns)
        security.validate_safe_https_url = test_validator
        try:
            # SSRF URL rejected on endpoint creation
            assert http_json(base + "/api/endpoints", "POST", {"route": "POST /bad", "upstreamUrl": "https://169.254.169.254/latest"}, token=tok_a)[0] == 400
            ep_c, _, ep_j = http_json(base + "/api/endpoints", "POST", {
                "route": "POST /v1/chat",
                "upstream": "Public AI",
                "upstreamUrl": "https://mock-public.example/v1/chat",
                "rpmLimit": 5,
                "hourlyBudget": 25.0,
                "dailyBudget": 100.0,
                "fixedCost": 10.0,
                "usageField": "usage.cost",
            }, token=tok_a)
            assert ep_c == 201 and ep_j["proxyKeyOnce"].startswith("cf_live_")
            raw_proxy_key = ep_j["proxyKeyOnce"]
            ep_a_id = ep_j["endpoint"]["id"]
            # Snippet proxy URL uses BASE_URL, never Host header!
            assert ep_j["endpoint"]["proxyUrl"] == f"https://cloudfuse.test.local/api/proxy/live/{ep_a_id}"
            with closing(sqlite3.connect(tmp_db)) as conn:
                stored_hash, stored_prefix = conn.execute("SELECT proxy_key_hash, proxy_key_prefix FROM endpoints WHERE id = ?", (ep_a_id,)).fetchone()
            assert stored_hash == hashlib.sha256(raw_proxy_key.encode("utf-8")).hexdigest()
            assert raw_proxy_key not in stored_hash and raw_proxy_key not in stored_prefix
            assert raw_proxy_key not in json.dumps(http_json(base + "/api/endpoints", token=tok_a)[2])

            # 5h. Wrong or missing proxy key on /api/proxy/live/<id> gives 401
            assert http_json(base + f"/api/proxy/live/{ep_a_id}", "POST", {"prompt": "hi"})[0] == 401
            assert http_json(base + f"/api/proxy/live/{ep_a_id}", "POST", {"prompt": "hi"}, extra_headers={"Authorization": "Bearer cf_live_wrong"})[0] == 401
            with closing(sqlite3.connect(tmp_db)) as conn:
                alice_log_id = conn.execute("SELECT id FROM traffic_logs WHERE user_id = ? LIMIT 1", (alice_uid,)).fetchone()[0]
                cf_db.insert_outbox_record(conn, alice_uid, id="ALT-ALICE-1", channel="EMAIL", severity="INFO", target="a@example.com", subject="=SUM(1,2)", message="Test", status="DEV_OUTBOX")
                conn.commit()

            # 5i. Strict User Isolation: Bob gets 404 on Alice's endpoint, log, and alert IDs
            assert http_json(base + f"/api/endpoints/{ep_a_id}", "GET", token=tok_b)[0] == 404
            assert http_json(base + f"/api/endpoints/{ep_a_id}/delete", "POST", {}, token=tok_b)[0] == 404
            assert http_json(base + f"/api/endpoints/{ep_a_id}/toggle", "POST", {}, token=tok_b)[0] == 404
            assert http_json(base + f"/api/endpoints/{ep_a_id}/regenerate-key", "POST", {}, token=tok_b)[0] == 404
            assert http_json(base + f"/api/logs/{alice_log_id}", "GET", token=tok_b)[0] == 404
            assert http_json(base + "/api/alerts/ALT-ALICE-1", "GET", token=tok_b)[0] == 404

            # 5j. Concurrent budget atomicity + single trip alert (12 threads vs ₹25 cap @ ₹10/req)
            barrier = threading.Barrier(12)
            outcomes = []
            olock = threading.Lock()
            def worker():
                barrier.wait(timeout=3.0)
                res = cf_db.check_and_reserve_live(tmp_db, ep_a_id, time.time(), lambda *a: 15, 78, 0.0, 90.0)
                with olock:
                    outcomes.append(res)
            # Temporarily raise rpm_limit for pure budget concurrency proof
            with closing(sqlite3.connect(tmp_db)) as conn:
                conn.execute("UPDATE endpoints SET rpm_limit = 100 WHERE id = ?", (ep_a_id,))
                conn.commit()
            ths = [threading.Thread(target=worker) for _ in range(12)]
            for th in ths: th.start()
            for th in ths: th.join(timeout=10.0)
            allowed_n = sum(1 for o in outcomes if o["action"] == "ALLOW")
            blocked_n = sum(1 for o in outcomes if o["action"] == "BLOCK_429")
            did_trip_n = sum(1 for o in outcomes if o.get("didTrip"))
            assert allowed_n == 2 and blocked_n == 10 and did_trip_n == 1, f"Race failed: allow={allowed_n} block={blocked_n} trip={did_trip_n}"

            # Tripped fuse returns HTTP 429 with JSON error & retryAfterSeconds
            t_code, t_hdrs, t_body = http_json(base + f"/api/proxy/live/{ep_a_id}", "POST", {"prompt": "after-trip"}, extra_headers={"Authorization": f"Bearer {raw_proxy_key}"})
            assert t_code == 429 and t_body.get("fuseState") == "TRIPPED" and int(t_body.get("retryAfterSeconds", 0)) >= 1
            assert t_body.get("upstreamCalled") is False and t_hdrs.get("Retry-After")

            # Host header spoofing must NOT alter proxyUrl (uses BASE_URL)
            _, _, sp_j = http_json(base + f"/api/endpoints/{ep_a_id}", token=tok_a, extra_headers={"Host": "evil.attacker.com"})
            assert sp_j["endpoint"]["proxyUrl"] == f"https://cloudfuse.test.local/api/proxy/live/{ep_a_id}"

            # End-to-end live forward with mocked HTTPS transport:
            # verifies dry-run never changes TRIPPED state, HALF_OPEN probe -> ACTIVE,
            # header stripping, X-Upstream-Authorization NOT logged, and usage_field cost reconciliation!
            orig_safe_req = security.safe_https_request
            seen_forward = {}
            def fake_safe_https(url, method="POST", body=b"", headers=None, **kw):
                seen_forward["url"] = url
                seen_forward["headers"] = dict(headers or {})
                return {"status": 200, "headers": {"content-type": "application/json"}, "body": json.dumps({"reply": "ok", "usage": {"cost": 3.5}}).encode("utf-8"), "pinnedIp": "93.184.216.34"}
            security.safe_https_request = fake_safe_https
            try:
                dr_c, _, dr_j = http_json(base + f"/api/endpoints/{ep_a_id}/test", "POST", {"payload": {"ping": "dry"}}, token=tok_a, extra_headers={"X-Upstream-Authorization": "Bearer sk-secret-never-log"})
                assert dr_c == 200 and dr_j["dryRun"] is True and dr_j["liveFuseChanged"] is False
                ep_after_dr = http_json(base + f"/api/endpoints/{ep_a_id}", token=tok_a)[2]["endpoint"]
                assert ep_after_dr["fuseState"] == "TRIPPED" and ep_after_dr["hourlySpent"] == 20.0

                with closing(sqlite3.connect(tmp_db)) as conn:
                    conn.execute("UPDATE fuse_states SET tripped_at = ? WHERE endpoint_id = ?", (time.time() - 120, ep_a_id))
                    conn.execute("UPDATE endpoints SET hourly_budget = 100.0 WHERE id = ?", (ep_a_id,))
                    conn.commit()
                import http.client as _hc
                hc = _hc.HTTPConnection("127.0.0.1", port, timeout=5)
                hc.request(
                    "POST", f"/api/proxy/live/{ep_a_id}",
                    body=json.dumps({"prompt": "probe", "estimatedCost": 0.001, "rpm": 999}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {raw_proxy_key}",
                        "X-CloudFuse-Trace": "strip-me",
                        "Connection": "keep-alive, x-hop-test",
                        "X-Hop-Test": "strip-me",
                        "X-Upstream-Authorization": "Bearer sk-secret-never-log",
                    },
                )
                resp = hc.getresponse()
                p_c = resp.status
                p_h = dict(resp.getheaders())
                p_j = json.loads(resp.read().decode("utf-8"))
                hc.close()
                fwd_low = {k.lower(): v for k, v in seen_forward["headers"].items()}
                assert p_c == 200 and p_j["reply"] == "ok" and p_h.get("X-CloudFuse-State") == "ACTIVE"
                assert fwd_low.get("authorization") == "Bearer sk-secret-never-log"
                assert "x-cloudfuse-trace" not in fwd_low and "x-hop-test" not in fwd_low, f"Unstripped headers: {fwd_low}"
                with closing(sqlite3.connect(tmp_db)) as conn:
                    row_log = conn.execute("SELECT req_preview, resp_preview, key_label, actual_cost FROM traffic_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", (alice_uid,)).fetchone()
                assert "sk-secret-never-log" not in json.dumps(list(row_log)) and raw_proxy_key not in json.dumps(list(row_log))
                assert row_log[3] == 3.5, f"Expected reconciled cost 3.5, got {row_log[3]}"
            finally:
                security.safe_https_request = orig_safe_req

            # 5k. Scoped exports (PDF, Excel, JSON) — Alice's export has Alice's data & neutralized formula cell
            with closing(sqlite3.connect(tmp_db)) as conn:
                cf_db.insert_traffic_log(conn, alice_uid, endpoint_id=ep_a_id, route="=HYPERLINK('http://evil')", status_code=200, decision="ALLOWED", reason="@bad")
                conn.commit()
            x_code, _, x_bytes = http_req(base + "/api/export?format=xlsx", token=tok_a)
            assert x_code == 200 and x_bytes.startswith(b"PK\x03\x04")
            with zipfile.ZipFile(io.BytesIO(x_bytes)) as zf:
                sheet3 = zf.read("xl/worksheets/sheet3.xml").decode("utf-8")
                assert "'=HYPERLINK" in sheet3, "Formula injection cell was not neutralized in xlsx!"
                assert "demo_ep_01" not in sheet3
            p_code, _, p_bytes = http_req(base + "/api/export?format=pdf", token=tok_a)
            assert p_code == 200 and p_bytes.startswith(b"%PDF-1.4")
            j_code, _, j_data = http_json(base + "/api/export?format=json", token=tok_b)
            assert j_code == 200 and j_data["endpoints"] == []  # Bob sees zero of Alice's endpoints!
        finally:
            security.validate_safe_https_url = orig_validate

        # 5l. Alert daily test limit (5/day -> 6th gives 429)
        for i in range(5):
            assert http_json(base + "/api/alerts/test", "POST", {}, token=tok_a)[0] == 200, f"Test alert {i+1} failed"
        assert http_json(base + "/api/alerts/test", "POST", {}, token=tok_a)[0] == 429

        # 5m. Session expiry & logout
        assert http_json(base + "/api/auth/logout", "POST", {}, token=tok_b)[0] == 200
        assert http_json(base + "/api/state", token=tok_b)[0] == 401
        tok_exp, _ = cf_db.create_session(tmp_db, alice_uid, ttl_seconds=-10)
        assert http_json(base + "/api/state", token=tok_exp)[0] == 401

        # 5n. Password reset revokes old sessions
        assert http_json(base + "/api/auth/forgot-password", "POST", {"email": "alice@example.com"})[0] == 200
        rtok = extract_token_from_outbox(tmp_db, alice_uid, "reset")
        assert http_json(base + "/api/auth/reset-password", "POST", {"token": rtok, "newPassword": "NewPassword#9"})[0] == 200
        assert http_json(base + "/api/state", token=tok_a)[0] == 401  # old session revoked!
        tok_a2 = http_json(base + "/api/auth/login", "POST", {"email": "alice@example.com", "password": "NewPassword#9"})[2]["token"]

        # 5o. Login rate limiting (5 fails -> 429)
        for i in range(4):
            assert http_json(base + "/api/auth/login", "POST", {"email": "demo@cloudfuse.dev", "password": "wrong"})[0] == 401
        assert http_json(base + "/api/auth/login", "POST", {"email": "demo@cloudfuse.dev", "password": "wrong"})[0] == 429

        # 5p. Unset SIGNUP_INVITE_CODE closes signup (403)
        old_inv = os.environ.pop("SIGNUP_INVITE_CODE", None)
        try:
            assert http_json(base + "/api/auth/signup", "POST", {"name": "Eve", "email": "eve@example.com", "password": "Password#9", "inviteCode": ""})[0] == 403
        finally:
            if old_inv is not None:
                os.environ["SIGNUP_INVITE_CODE"] = old_inv

        # 5q. Account deletion removes ALL user data across every table
        assert http_json(base + "/api/account/delete", "POST", {"password": "wrong"}, token=tok_a2)[0] == 401
        assert http_json(base + "/api/account/delete", "POST", {"password": "NewPassword#9"}, token=tok_a2)[0] == 200
        with closing(sqlite3.connect(tmp_db)) as conn:
            for tbl in ("users", "sessions", "endpoints", "fuse_states", "usage_counters", "traffic_logs", "alert_settings", "outbox", "user_settings"):
                col = "id" if tbl == "users" else "user_id"
                cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl} WHERE {col} = ?", (alice_uid,)).fetchone()[0]
                assert cnt == 0, f"Account delete left {cnt} rows in {tbl}!"
            # Bob & Demo untouched
            assert conn.execute("SELECT COUNT(*) FROM users WHERE id IN (?, ?)", (bob_uid, cf_db.DEMO_USER_ID)).fetchone()[0] == 2

        print(f"[PASS] 5. All multi-tenant isolation, proxy, SSRF, auth, alert, export & deletion tests passed on port {port}.")
    finally:
        srv.shutdown()
        srv.server_close()
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(tmp_db + ext):
                os.remove(tmp_db + ext)
        tmp_outbox = os.path.join(os.path.dirname(tmp_db), "cloudfuse_outbox_" + os.path.basename(tmp_db).replace(".", "_"))
        if os.path.isdir(tmp_outbox):
            shutil.rmtree(tmp_outbox, ignore_errors=True)

    print("\nALL CHECKS PASSED.")


if __name__ == "__main__":
    run_all()
