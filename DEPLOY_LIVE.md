# Deploying CloudFuse Live (Multi-Tenant Mode)

CloudFuse runs using Python's standard library + SQLite (WAL mode). It requires an **always-on Python host with a persistent disk** (for example: a Linux VPS, Railway, Render with a Persistent Disk, or Fly.io with a Volume).

> **Important:** Do **not** deploy this server to Vercel serverless functions. Serverless filesystems are ephemeral and cannot persist SQLite data, session tokens, atomic rate/budget counters, or user outbox files.

---

## 1. Environment Variables

Set these variables in your host environment (never commit real secrets to git):

| Variable | Required? | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `BASE_URL` | **Yes (live)** | `http://127.0.0.1:8080` | Exact public HTTPS origin used for email verification links, password reset links, and proxy URL snippets. **Never trusts the `Host` header.** |
| `ALLOWED_ORIGIN` | **Yes (live)** | localhost origins | Comma-separated browser origins allowed by CORS (e.g. `https://app.yourdomain.com`). Never `*`. |
| `SIGNUP_INVITE_CODE` | **Yes (live)** | *(empty = signup closed)* | Secret invite code required for real customer signup. |
| `HOST` | Yes (containers) | `127.0.0.1` | Bind address (`0.0.0.0` behind Nginx/Caddy reverse proxy). |
| `PORT` | Optional | `8080` | Listening port. |
| `DB_PATH` | **Yes (live)** | `./data/cloudfuse.db` | Path on your **persistent disk/volume** (e.g. `/var/data/cloudfuse.db`). |
| `OUTBOX_DIR` | **Yes (live)** | `./data/outbox` | Directory on persistent disk for demo/dev outbox files. |
| `SESSION_TTL_SECONDS` | Optional | `43200` (12h) | Bearer session token lifetime. |
| `DEMO_RESET_INTERVAL_SECONDS` | Optional | `3600` (1h) | Automatically wipes and reseeds **only** `demo@cloudfuse.dev` (set `0` to disable). |
| `DEMO_PASSWORD` | Optional | `CloudFuse@2026` | Password for the shared demo account. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | For real email | *(unset)* | Real SMTP delivery for email verification, password resets, and fuse-trip email alerts. |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` | For real SMS | *(unset)* | Real SMS verification codes & fuse-trip SMS alerts (via Twilio HTTPS API). |
| `SNS_TOPIC_ARN`, `AWS_REGION` | Optional | *(unset)* | Optional Amazon SNS topic fallback for email alerts (requires `boto3` + IAM). |

---

## 2. Hosting Steps (Linux VPS + systemd + Caddy HTTPS)

1. **Copy the app** to `/opt/cloudfuse` and create a persistent data directory:
   ```bash
   sudo mkdir -p /var/data/cloudfuse/outbox
   sudo useradd -r -s /bin/false cloudfuse || true
   sudo chown -R cloudfuse:cloudfuse /opt/cloudfuse /var/data/cloudfuse
   ```

2. **Create `/etc/cloudfuse.env`** (chmod `600`):
   ```ini
   HOST=127.0.0.1
   PORT=8080
   BASE_URL=https://cloudfuse.yourdomain.com
   ALLOWED_ORIGIN=https://cloudfuse.yourdomain.com
   SIGNUP_INVITE_CODE=REPLACE_WITH_LONG_RANDOM_INVITE_CODE
   DB_PATH=/var/data/cloudfuse/cloudfuse.db
   OUTBOX_DIR=/var/data/cloudfuse/outbox
   SESSION_TTL_SECONDS=43200
   DEMO_RESET_INTERVAL_SECONDS=3600
   NO_BROWSER=1
   # Optional SMTP:
   # SMTP_HOST=smtp.example.com
   # SMTP_PORT=587
   # SMTP_USER=...
   # SMTP_PASSWORD=...
   # SMTP_FROM=alerts@yourdomain.com
   ```

3. **Create `/etc/systemd/system/cloudfuse.service`**:
   ```ini
   [Unit]
   Description=CloudFuse Multi-Tenant Proxy
   After=network.target

   [Service]
   User=cloudfuse
   WorkingDirectory=/opt/cloudfuse
   EnvironmentFile=/etc/cloudfuse.env
   ExecStart=/usr/bin/python3 /opt/cloudfuse/server.py
   Restart=always
   RestartSec=3

   [Install]
   WantedBy=multi-user.target
   ```
   Enable and start:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now cloudfuse
   ```

4. **Put HTTPS in front (Caddy example)**:
   ```caddyfile
   cloudfuse.yourdomain.com {
     reverse_proxy 127.0.0.1:8080
   }
   ```
   *(Caddy automatically issues & renews TLS certificates.)*

5. **On Railway / Render / Fly.io**:
   - Mount a persistent volume at `/data`.
   - Set `HOST=0.0.0.0`, `DB_PATH=/data/cloudfuse.db`, `OUTBOX_DIR=/data/outbox`, `BASE_URL`, `ALLOWED_ORIGIN`, `SIGNUP_INVITE_CODE`, and `NO_BROWSER=1`.
   - Start command: `python3 server.py`.

---

## 3. SQLite Backup & Restore (Safe for WAL Mode)

Never copy `cloudfuse.db` with plain `cp` while writes are happening. Use SQLite's online `.backup` API:

```bash
# Safe online backup (cron daily at 03:00 UTC)
sqlite3 /var/data/cloudfuse/cloudfuse.db ".backup '/var/backups/cloudfuse-$(date -u +%Y%m%d).db'"
```

Restore procedure:
```bash
sudo systemctl stop cloudfuse
cp /var/backups/cloudfuse-YYYYMMDD.db /var/data/cloudfuse/cloudfuse.db
rm -f /var/data/cloudfuse/cloudfuse.db-wal /var/data/cloudfuse/cloudfuse.db-shm
sudo chown cloudfuse:cloudfuse /var/data/cloudfuse/cloudfuse.db
sudo systemctl start cloudfuse
```

Keep off-site encrypted copies (e.g., S3 with versioning + lifecycle rules) and verify a test restore monthly.

---

## 4. Launch Checklist

- [ ] `BASE_URL` uses `https://` and matches your public domain exactly.
- [ ] `ALLOWED_ORIGIN` lists only your exact frontend origin (never `*`).
- [ ] `SIGNUP_INVITE_CODE` is long and random (rotate when onboarding closes).
- [ ] `DB_PATH` and `OUTBOX_DIR` live on a persistent disk/volume with automated daily `.backup` cron.
- [ ] `SMTP_*` (and optional `TWILIO_*`) credentials are set in env vars only (none in code or git).
- [ ] `DEMO_PASSWORD` is changed if desired; `DEMO_RESET_INTERVAL_SECONDS=3600` keeps the demo clean.
- [ ] TLS/HTTPS enabled via Caddy/Nginx/platform edge.
- [ ] Reverse proxy forwards `Authorization`, `X-Upstream-Authorization`, `x-cloudfuse-key`, and `x-api-key` headers without logging `X-Upstream-Authorization`.
- [ ] `python3 tests/run_tests.py` passes cleanly on the deployment build.
- [ ] Verified with a real test customer account: empty start, endpoint creation, one-time `cf_live_*` key, dry-run test, tripped `429`, alert delivery, and clean account deletion.
