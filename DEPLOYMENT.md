# Deploying TrustVault on Render and PostgreSQL

This guide covers manual deployment of TrustVault using **Render** (Python Web Service) and **Render PostgreSQL**.

> **Important:** Do not commit `.env` files, database dumps, or real credentials to Git. Enter all secrets in Render's **Environment** settings.

---

## 1. Before You Deploy

- **Python version:** TrustVault uses `X | None` union type annotations (Python 3.10+) and was tested on Python 3.12. `.python-version` pins `3.12` so Render builds with Python 3.12 automatically.
- **Dependencies:** Production runtime dependencies are isolated in `requirements.txt` (`fastapi`, `uvicorn`, `jinja2`, `python-multipart`, `sqlalchemy`, `psycopg2-binary`, `argon2-cffi`). Development-only tools (`pytest`, `pytest-cov`, `httpx`) live in `requirements-dev.txt` and are not required to start the server.
- **Document persistence:** Uploaded file bytes are stored inside PostgreSQL (`documents.content` `BYTEA`), not on the web container's ephemeral disk. Uploads persist across service restarts and redeployments as long as your PostgreSQL database persists.
  - **Render Free PostgreSQL warning:** Render Free PostgreSQL instances expire and are deleted after 30 days. Use a paid PostgreSQL plan (for example `basic-256mb` or higher) and enable backups for real data.
- **Upload limits & memory:** `BodyLimit` (`app/limits.py`) streams and rejects uploads larger than `10 MB` (+ `64 KB` multipart overhead) and other POST bodies larger than `64 KB` with HTTP `413`. Because uploads/downloads hold up to `10 MB` in memory per active request, avoid high concurrency on 512 MB RAM instances.

---

## 2. Create the Render PostgreSQL Database

1. In the Render Dashboard, choose **New + -> PostgreSQL**.
2. Name the database (for example, `trustvault-db`) and select the region where your web service will run.
3. Choose a persistent paid plan for production data (or Free for short-lived evaluation only).
4. Once provisioned, open the database **Info** page and copy:
   - **Internal Database URL** (used by the Render Web Service in the same region).
   - **External Database URL** (used only if you connect from outside Render, e.g., with `psql` from your machine; requires TLS/`?sslmode=require`).

`app/db.py` (`normalize_db_url`) automatically converts both `postgres://` and `postgresql://` URLs to `postgresql+psycopg2://` and enables `pool_pre_ping=True`.

---

## 3. Create the Render Web Service

1. In the Render Dashboard, choose **New + -> Web Service** and connect your repository.
   *(If your repository root is a parent folder, set **Root Directory** to the folder containing `app/`, `migrations/`, and `requirements.txt`.)*
2. Configure the service:
   - **Runtime:** `Python 3`
   - **Build Command:**
     ```text
     pip install -r requirements.txt
     ```
   - **Start Command:**
     ```text
     uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips="*"
     ```
     *(Matches `Procfile`. Render terminates HTTPS at its proxy and sends `X-Forwarded-For` and `X-Forwarded-Proto`; `--proxy-headers --forwarded-allow-ips="*"` is safe only when the app is reachable solely through Render's proxy.)*
   - **Health Check Path:**
     ```text
     /healthz
     ```
     `GET /healthz` checks PostgreSQL connectivity (`SELECT 1`) and returns HTTP `200` (`{"status":"ok"}`) when healthy or `503` (`{"status":"unavailable"}`) when the database is unreachable, without exposing connection details.

*(Alternatively, `render.yaml` is included at the repository root if you choose to deploy via Render Blueprints; it places both the web service and the `basic-256mb` PostgreSQL database in the same `oregon` region.)*

---

## 4. Configure Environment Variables

In the Render Web Service **Environment** tab, configure the following variables manually.

> **Note on `SECRET_KEY`:** TrustVault does **not** use a `SECRET_KEY` variable. Session tokens are random 256-bit tokens stored as SHA-256 hashes in PostgreSQL, and CSRF tokens are random per-session / double-submit tokens. The required production cryptographic secret is `AUDIT_HMAC_KEY`.

### Required in Production

| Variable | Value / Guidance |
|---|---|
| `DATABASE_URL` | Your Render PostgreSQL **Internal Database URL** (starts with `postgres://` or `postgresql://`). Production refuses to start on SQLite. |
| `AUDIT_HMAC_KEY` | Random secret, **at least 32 characters**, used for HMAC-SHA256 audit checkpoints. Generate locally with:<br>`python -c "import secrets; print(secrets.token_urlsafe(48))"` |

### Strongly Recommended (Initial Admin Account)

| Variable | Value / Guidance |
|---|---|
| `ADMIN_EMAIL` | Email address for the initial administrator account (created at startup if absent). |
| `ADMIN_PASSWORD` | Password for the initial administrator (**must be at least 12 characters**; startup refuses shorter values). |

### Variables to Leave Unset / Optional

| Variable | Value / Guidance |
|---|---|
| `ENV` | **Leave unset** (defaults to `production`). Never set `ENV=development` or `ENV=test` on Render — doing so disables the `Secure` cookie flag and permits SQLite. |
| `MIGRATION_DATABASE_URL` | Leave unset unless `DATABASE_URL` uses the restricted runtime role (`trustvault_app` from `scripts/db_roles.sql`), in which case this **must** be set to the database owner URL. |
| `LOGIN_IP_LIMIT` | Optional integer override (default `30` per 10 min). |
| `SIGNUP_IP_LIMIT` | Optional integer override (default `10` per hour). |
| `SHARE_LIMIT` | Optional integer override (default `30` per hour). |
| `INTEGRITY_FAIL_LIMIT` | Optional integer override (default `5` per hour per document). |
| `USER_SEARCH_LIMIT` | Optional integer override (default `20` per hour). |
| `PASSWORD_CHANGE_LIMIT` | Optional integer override (default `10` per hour). |
| `OTP_VERIFY_LIMIT` | Optional integer override (default `10` per 10 min). |
| `OTP_RESEND_LIMIT` | Optional integer override (default `5` per 10 min). |
| `CLAMAV_ENABLED` | Optional boolean (`false` by default). Set `true` only when a `clamd` daemon is running. |
| `CLAMAV_HOST`, `CLAMAV_PORT`, `CLAMAV_SOCKET`, `CLAMAV_TIMEOUT` | Optional `clamd` connection settings (defaults: `127.0.0.1`, `3310`, empty socket, `10`s). |
| `EMAIL_PROVIDER`, `BREVO_API_KEY`, `BREVO_FROM_EMAIL`, `BREVO_FROM_NAME` | Optional Brevo HTTPS transactional email settings (`EMAIL_PROVIDER=brevo`, `BREVO_FROM_NAME=TrustVault`); uses HTTPS (`443`), which works on Render Free web services. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`, `SMTP_USE_TLS` | Optional outbound STARTTLS SMTP settings for Email 2FA (`587`, `true`; e.g., `smtp.gmail.com` with an App Password; `SMTP_USER`/`SMTP_FROM` are accepted as aliases). |

---

## 5. Database Migrations

TrustVault runs migrations automatically on startup inside FastAPI's `lifespan` (`app/main.py::init_db` -> `migrations/runner.py::run`):

- Applies versions `1` through `6` inside a transaction and records them in `schema_migrations`:
  - `v1`: `users`, `sessions`, `documents`, `grants` (`grants_one_active` partial unique index), `audit_log`
  - `v2`: Append-only PostgreSQL triggers (`audit_no_update_delete`, `audit_no_truncate`) on `audit_log`
  - `v3`: `audit_head`, `rate_limits`, `sessions.created_at`/`last_seen`
  - `v4`: Document SHA-256 fingerprint columns & backfill, grant history/expiry columns, `audit_checkpoints` + triggers, indexes (`grants_user_idx`, `documents_owner_idx`, `audit_action_doc_idx`)
  - `v5`: 2FA (`users.two_factor_enabled`, `otp_challenges`, `recovery_codes`), login monitoring (`users.last_login_*`, `login_events`), malware scan/quarantine columns on `documents`, and `notifications`
  - `v6`: Smart expiring download limits (`grants.max_downloads`, `grants.download_count`) and `integrity_verifications` (`integrity_verif_doc_idx`)
- Uses `SELECT pg_advisory_xact_lock(727273)` on PostgreSQL so concurrent startups cannot race.
- Safe, additive, and idempotent across restarts and redeployments.

No separate manual migration command is required for initial deployment.

---

## 6. Restricted PostgreSQL Role and Audit-Table Protections

TrustVault enforces tamper-evidence at multiple layers:

1. **Application + triggers (always active after first boot):**
   Migrations `v2` and `v4` create `audit_log_immutable()` and `BEFORE UPDATE OR DELETE` / `BEFORE TRUNCATE` triggers on `audit_log` and `audit_checkpoints`, plus single-row lock serialization via `audit_head` and SHA-256 hash chaining.
2. **Restricted runtime role (`scripts/db_roles.sql`, optional):**
   Removes `UPDATE`, `DELETE`, `TRUNCATE`, and DDL privileges on `audit_log` and `audit_checkpoints` from the runtime app role (`trustvault_app`), while granting `SELECT, INSERT, UPDATE, DELETE` on all runtime tables (`users`, `sessions`, `documents`, `grants`, `rate_limits`, `otp_challenges`, `recovery_codes`, `login_events`, `notifications`, `integrity_verifications`).

### Important Render PostgreSQL Limitation

Render Managed PostgreSQL provides a single database user that is **not** a PostgreSQL `SUPERUSER` and typically does **not** have `CREATEROLE` privileges. Running `scripts/db_roles.sql` on Render PostgreSQL will fail with:

```text
ERROR: permission denied to create role
```

When using the default Render PostgreSQL role:
- The append-only triggers on `audit_log` and `audit_checkpoints`, hash chain verification, and offline HMAC checkpoint receipts **all still work**.
- The **Audit integrity** page (`/audit/integrity`) will accurately report the connected role as **`Not restricted`** (meaning only the triggers, not role permissions, block `UPDATE`/`DELETE`/`TRUNCATE` for raw SQL connections made as that role).

### Applying `scripts/db_roles.sql` (On PostgreSQL Hosts Supporting `CREATEROLE` / Superuser)

If you host PostgreSQL on an instance where your admin user has `CREATEROLE` (for example self-managed PostgreSQL, AWS RDS, or Google Cloud SQL):

1. Deploy once so `init_db()` creates all tables and `schema_migrations`.
2. Edit `scripts/db_roles.sql` (or pass a substituted copy) to replace `'CHANGE_ME'` with a strong password. Never commit the real password.
3. Run the script as the database owner/superuser:
   ```bash
   psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/db_roles.sql
   ```
4. Update Render environment variables:
   - `MIGRATION_DATABASE_URL` = owner/admin Postgres URL (required so `migrations/runner.py` can run `CREATE TABLE IF NOT EXISTS schema_migrations` without `permission denied for schema public`).
   - `DATABASE_URL` = `postgresql://trustvault_app:<PASSWORD>@<HOST>:<PORT>/<DBNAME>?sslmode=require` (or Internal URL without `sslmode` if same private network).
5. Restart the service and verify `/audit/integrity` shows **`Restricted`**.

---

## 7. Security Settings Verified for Render HTTPS

- **Session cookies (`tv_session`) & pre-login CSRF cookie (`tv_pre`):** `HttpOnly=True`, `SameSite=Lax`, `Secure=True` (enforced whenever `ENV` is unset or `production`).
- **HTTPS:** Render serves `https://<your-service>.onrender.com` and redirects HTTP to HTTPS at the edge.
- **CSRF & Origin protection:** Every state-changing `POST` validates a per-session CSRF token (or pre-login double-submit cookie on `/login` and `/signup`), and `guard` verifies that any `Origin` header matches the `Host` header.
- **Cache & XSS headers:** `Cache-Control: no-store` on all pages and documents, strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`.

---

## 8. Post-Deployment Verification Checklist

After the Render deploy finishes:

1. Check health endpoint:
   ```bash
   curl -i https://<your-service>.onrender.com/healthz
   ```
   Expect `HTTP/2 200` and `{"status":"ok"}`.
2. Run the black-box walkthrough against the live HTTPS URL (from your local machine with `httpx` installed):
   ```bash
   ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='<your-admin-password>' \
     python scripts/smoke_walkthrough.py https://<your-service>.onrender.com
   ```
   *(Be mindful of `SIGNUP_IP_LIMIT` = 10/hour per IP if running repeatedly.)*
3. Sign in as the admin user, open **`/audit/integrity`**, verify the chain reports **`VALID`**, create a checkpoint, and **download and store the checkpoint receipt outside the database**.
4. Verify persistence across restart: upload a test document, trigger a **Manual Deploy / Restart** in Render, and confirm the document still downloads and verifies its SHA-256 fingerprint after restart.

---

## 9. Optional: ClamAV Malware Scanning & Email 2FA (SMTP)

### ClamAV Malware Scanning
- **Local development (Docker):**
  ```bash
  docker run -d --name trustvault-clamd -p 3310:3310 clamav/clamav:stable
  ```
  Wait until `clamd` finishes downloading virus definitions (`docker logs -f trustvault-clamd`), then set:
  ```bash
  export CLAMAV_ENABLED=true
  export CLAMAV_HOST=127.0.0.1
  export CLAMAV_PORT=3310
  ```
- **Production (Render):** Render's Python runtime does not run `clamd` inside the same web container. To enable malware scanning in production, deploy a separate private ClamAV Docker service (for example from `clamav/clamav:stable` exposing TCP `3310` on Render's private network) and set `CLAMAV_ENABLED=true`, `CLAMAV_HOST=<private-service-host>`, `CLAMAV_PORT=3310`, `CLAMAV_TIMEOUT=15` (or `CLAMAV_SOCKET` when using a local Unix socket).
- **Fail-closed guarantee:** When `CLAMAV_ENABLED=true`, uploads are blocked from preview/download unless `scan_status` reaches `CLEAN`. If `clamd` is unreachable, uploads are marked `FAILED` and blocked until scanned cleanly. When `CLAMAV_ENABLED=false`, TrustVault reports `Scanner off` rather than claiming files were scanned.

### Email 2FA (SMTP / Brevo)
- **Brevo HTTPS API (recommended for Render Free tier):** Set `EMAIL_PROVIDER=brevo`, `BREVO_API_KEY`, `BREVO_FROM_EMAIL` (verified sender in Brevo), and `BREVO_FROM_NAME=TrustVault`. Because Brevo delivers via HTTPS port `443`, it is not affected by Render's Free-tier outbound SMTP port block.
- **SMTP:** Set `SMTP_HOST`, `SMTP_PORT` (`587` recommended), `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`, and `SMTP_USE_TLS=true` in Render's **Environment** tab before users enable Email OTP 2FA in production (`SMTP_USER` and `SMTP_FROM` remain supported as fallback aliases).
- For Gmail SMTP, use `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_USE_TLS=true`, your Gmail address for `SMTP_USERNAME` and `SMTP_FROM_EMAIL`, and your generated Google **App Password** for `SMTP_PASSWORD`.
- `app/mailer.py` connects using `smtplib.SMTP` + `STARTTLS` (`SMTP_USE_TLS=true`, default port `587`) or `smtplib.SMTP_SSL` when `SMTP_PORT=465` and `SMTP_USE_TLS=true`.
- **Important Render plan requirement:** Render blocks outbound SMTP ports (`25`, `465`, and `587`) on **Free** web services, which causes `TimeoutError`/`OSError` (`"Unable to deliver verification email."`) even when Gmail credentials are valid. A paid Render web instance (such as `starter` in `render.yaml`) is required for outbound SMTP on ports `587` or `465` (port `25` remains blocked on all plans).
- In `ENV=development`/`test` when the active email provider (`EMAIL_PROVIDER`) is unconfigured, OTP codes are stored in the in-memory `DEV_OUTBOX` (never written to application logs). In production (`ENV` unset), Email 2FA refuses setup/sending with HTTP `503` if the selected provider is unconfigured.

---

## 10. Backup and Recovery (PostgreSQL)

Because TrustVault stores uploaded file bytes (`documents.content`), grants, user accounts, and the append-only audit chain in PostgreSQL, database backups protect both metadata and uploaded documents:

- **Render Managed Backups:** Use a paid PostgreSQL plan (`basic-256mb` or higher) and verify automated backups are enabled in Render's database **Backups** tab (Free databases expire after 30 days).
- **Logical Off-Site Backups (`pg_dump`):** Run logical backups over TLS using your **External Database URL**:
  ```bash
  pg_dump "$DATABASE_URL" --format=custom --no-owner --no-acl -f trustvault-$(date +%F).dump
  ```
- **Secrets & Checkpoint Receipts Stored Outside the DB:** Keep `AUDIT_HMAC_KEY` and downloaded offline checkpoint receipts (`/audit/checkpoints/<id>/receipt`) in an external secret/artifact vault. A restored database cannot validate prior HMAC checkpoint receipts if `AUDIT_HMAC_KEY` changes.
- **Non-Destructive Restore Drill (into a separate recovery database):**
  1. Provision a **separate temporary PostgreSQL database** (never overwrite production directly).
  2. Restore the dump using `pg_restore --no-owner --no-acl --dbname="$RESTORE_DATABASE_URL" trustvault-YYYY-MM-DD.dump`.
  3. Boot a temporary instance pointing to `$RESTORE_DATABASE_URL` with the original `AUDIT_HMAC_KEY`, verify `GET /healthz` returns `200 {"status":"ok"}`, sign in as admin to confirm `/audit/integrity` reports `VALID`, and spot-check document SHA-256 verification before cutting over traffic or discarding the test DB.

