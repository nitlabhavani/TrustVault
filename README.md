# TrustVault

**A document-sharing system where the wrong person genuinely cannot reach a file, you can prove who did, and a revoked
link stops working immediately.**

People upload confidential documents and share them with specific colleagues at a chosen permission level (view or
download). The owner can revoke at any time. Every security-relevant action is written to an append-only, hash-chained
audit log, and every document carries a SHA-256 fingerprint that is re-checked each time it is served.

> **Status.** The code runs and is tested (see [TESTING.md](TESTING.md)). It has **not been deployed to a public URL
> yet**, so nothing in the deployment section has been verified on a live host. See [Limitations](#limitations).

![Overview](docs/screenshots/overview.png)

## Contents
[Features](#features) · [Try it in five minutes](#try-it-in-five-minutes) · [Architecture](#architecture) ·
[Technology](#technology) · [Pages and routes](#pages-and-routes) · [Database](#database) ·
[Configuration](#configuration) · [Install and run](#install-and-run) · [Migrations](#migrations) ·
[Testing](#testing) · [Deployment](#deployment) · [Security design](#security-design) · [Limitations](#limitations) ·
[Repository layout](#repository-layout)

## Features

**The five guarantees (the hard gates)**

| | Guarantee | How it is met |
|---|---|---|
| G1 | No unauthorised access | One function, `authorize()`, called by every document route and reading the database on every request. A user with no relation to a document gets the same 404 as for an id that does not exist. |
| G2 | Revoke means revoked, immediately | No share tokens, signed URLs or cached permissions exist. The "link" is just the document URL, usable only by a signed-in user with a live grant, so revoking kills every path at once. |
| G3 | Permission levels enforced | `view` allows the metadata page and inline preview; only `download` allows the attachment endpoint. Enforced in `authorize()`, not in the UI. |
| G4 | Owners only | Share, revoke, delete, the access page and a document's timeline require *owner or admin*, decided from the database. Client-supplied owner ids are never read. |
| G5 | Tamper-evident audit trail | Each entry is chained to the previous one by SHA-256, written in the same transaction as the action, protected by database triggers, and verifiable by `/audit/verify` and an admin page. |

**Beyond the brief**
- **Document fingerprint.** SHA-256 at upload, recomputed before every preview or download. A mismatch serves nothing,
  records an `integrity_failure` event and marks the document failed.
- **Access passport.** Per-document profile (owner, size, fingerprint, integrity, active and ended grants, who granted
  and revoked, views, downloads, last access). Every number is a query over real rows; recipients see a limited version.
- **Access control centre.** Exact-email user search, grant or change a permission, optional expiry, revoke, ended-grant
  history, access history.
- **Evidence timeline.** Chronological, filterable, paginated. Permission changes are their own event.
- **Audit integrity centre (admins).** Recomputes the chain, cross-checks the stored head, creates HMAC-signed
  checkpoints, exports receipts and checks a saved receipt against the live log.
- **Security overview dashboard**, **security settings** (password change, sign out other sessions), **profile**.
- A strict Content-Security-Policy on every page, self-hosted fonts, and no inline scripts or styles.

![Integrity failure](docs/screenshots/overview-integrity-failure.png)

## Try it in five minutes

```bash
git clone <your repo url> trustvault && cd trustvault
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# local mode (see "Configuration" for why ENV=development is needed)
export ENV=development
export AUDIT_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='an-admin-password-12+'
uvicorn app.main:app --port 8000
```

Open <http://127.0.0.1:8000>, create two accounts in two browsers (or one normal and one private window), and follow
the evaluator flow:

1. Sign up as **A** and **B**. 2. As A, upload a file (it is private). 3. As B, try its URL: 404.
4. As A, open *Access control* for the document, find B by email, share with **view**.
5. As B: the preview works, the download is refused (403). 6. As A, change B to **download**: now it downloads.
7. As A, revoke B. 8. As B, reload the **same URLs**: all refused. 9. As A, open the document to see its **Access passport**.
10. Sign in as the admin and open **Audit integrity** to verify the chain.

The same flow as a script, over real HTTP, against any running server (local or deployed):

```bash
ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='an-admin-password-12+' \
  python scripts/smoke_walkthrough.py http://127.0.0.1:8000        # 25 checks, exit code 0 only if all pass
```

## Architecture

```mermaid
flowchart LR
  B[Browser] -->|HTTPS| P[Host proxy]
  P --> BL[BodyLimit<br/>ASGI: size limits]
  BL --> G[guard middleware<br/>NUL / Origin / cross-site checks<br/>no-store, CSP, nosniff]
  G --> R[Routes<br/>main.py, routes_pages.py,<br/>routes_integrity.py]
  R --> A[security.current_auth<br/>session, idle + absolute expiry]
  R --> Z[authz.authorize<br/>live DB decision]
  R --> I[integrity.py<br/>SHA-256 check, checkpoints]
  R --> AU[audit.record<br/>hash chain, row-locked head]
  R --> PA[passport.py / stats.py<br/>read-only queries]
  Z --> DB[(PostgreSQL)]
  A --> DB
  AU --> DB
  I --> DB
  PA --> DB
```

**What happens on a download** (each step can refuse, and a refusal writes nothing):

1. `BodyLimit` and `guard` reject oversize bodies, NUL bytes, cross-origin posts and cross-site content GETs.
2. `current_auth` finds the session by the SHA-256 of the cookie token and checks expiry and idle time.
3. `authorize(db, user, doc_id, "download")` reads the document and the user's live grant. No relation: 404. Too little
   permission: 403.
4. `_serve_verified` recomputes the SHA-256 of the stored bytes. Mismatch: 409, one `integrity_failure` entry, no bytes.
5. `audit.record` takes the single-row lock on `audit_head`, chains the new entry and inserts it; the commit makes
   action and evidence one atomic step. If the commit fails, nothing is served.
6. The response carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Content-Disposition: attachment`.

| Module | Responsibility |
|---|---|
| `app/main.py` | App setup, middleware, accounts, documents, share/revoke/delete, timeline |
| `app/authz.py` | The authorisation decision (`authorize`) and the live "active grant" SQL clause |
| `app/audit.py` | Hash-chained append-only log: record, verify, queries |
| `app/integrity.py` | Fingerprints, HMAC checkpoints, receipts, database-role check |
| `app/security.py` | Passwords, sessions, CSRF, `SafeForm` (no NUL bytes), admin dependency |
| `app/limits.py` | Database-backed rate limits and the streaming body-size limit |
| `app/passport.py`, `app/stats.py` | Access passport and dashboard figures (queries only) |
| `app/routes_pages.py`, `app/routes_integrity.py` | Overview, shared, access control, settings, profile; Audit integrity centre |
| `app/config.py`, `app/db.py`, `app/models.py`, `app/web.py` | Settings and fail-closed validation, engine, ORM models, template helpers |
| `migrations/runner.py` | Versioned migrations, including the fingerprint backfill |

## Technology

Python, **FastAPI** (Starlette), **SQLAlchemy 2**, **PostgreSQL** in production and SQLite for local runs and tests,
**Jinja2** server-rendered pages with one stylesheet and no JavaScript, **Argon2** password hashing, server-side
sessions, **pytest**. Fonts (Newsreader, IBM Plex Sans/Mono, SIL Open Font License) are self-hosted in `app/static/fonts`.

Tested with Python 3.12, FastAPI 0.165, Starlette 1.10, SQLAlchemy 2.1, Pydantic 2.14, Uvicorn 0.55, argon2-cffi 25.1,
psycopg2-binary 2.9, PostgreSQL 16.2. The code uses `X | None` annotations, so Python 3.10+ is required; versions
other than 3.12 were not tested.

## Pages and routes

Everything except `/`, `/login`, `/signup` and `/healthz` requires a signed-in user (otherwise a 303 to `/login`). Every `POST`
requires a CSRF token. "Doc auth" is the `authorize()` need.

| Method | Path | Purpose | Doc auth |
|---|---|---|---|
| GET | `/` | Public landing page (signed out) / Overview dashboard (signed in) | public when signed out |
| GET | `/healthz` | Health check (database connectivity) | public |
| GET, POST | `/signup`, `/login` | Create account, sign in | public |
| GET, POST | `/login/verify` | Two-factor email OTP or recovery-code verification | public (pending 2FA) |
| POST | `/login/verify/resend` | Resend email OTP (with cooldown and rate limit) | public (pending 2FA) |
| POST | `/logout` | Sign out (deletes the session row) | |
| GET | `/documents` | My documents (with integrity & malware scan status) | |
| POST | `/documents` | Upload (10 MB max, optional ClamAV scan) | |
| GET | `/shared` | Documents shared with me | |
| GET | `/documents/{id}` | Document page and access passport | metadata |
| GET | `/documents/{id}/preview` | Inline preview (PDF, PNG, JPEG, GIF, UTF-8 text only) | view |
| GET | `/documents/{id}/download` | Attachment download | download |
| POST | `/documents/{id}/verify` | Verify document SHA-256 integrity and record history | metadata |
| POST | `/documents/{id}/rescan` | Re-run ClamAV scan on an unquarantined document | manage |
| GET | `/documents/{id}/access` | Access control for one document | manage |
| POST | `/documents/{id}/share` | Grant or change access (`level`, optional `expires_in_hours`, `expires_at`, `max_downloads`) | manage |
| POST | `/documents/{id}/revoke` | Revoke a user's access | manage |
| POST | `/documents/{id}/delete` | Delete (bytes destroyed, history kept) | manage |
| GET | `/access` | Access control overview | owner |
| GET | `/audit` | Evidence timeline (`action`, `doc`, `before` filters) | manage for `doc` |
| GET | `/audit/verify` | JSON chain verification | admin |
| GET | `/integrity` | Document Integrity Verification Center | |
| GET | `/audit/integrity` | Audit integrity centre | admin |
| POST | `/audit/integrity/checkpoint` | Create a signed checkpoint | admin |
| GET | `/audit/checkpoints/{id}/receipt` | Download a checkpoint receipt | admin |
| POST | `/audit/integrity/receipt` | Check a pasted receipt | admin |
| GET | `/settings` | Security settings | |
| POST | `/settings/password`, `/settings/sessions/revoke` | Change password; sign out other sessions | |
| GET | `/profile` | My profile & 2FA settings | |
| POST | `/profile/2fa/start`, `/profile/2fa/confirm`, `/profile/2fa/disable`, `/profile/2fa/recovery-codes` | Manage email OTP 2FA & recovery codes | |
| GET | `/security/logins` | Login activity & suspicious login history | |
| GET | `/notifications` | Security notification center | |
| POST | `/notifications/{id}/read`, `/notifications/read-all` | Mark notification(s) as read | |
| GET | `/notifications/poll` | Authenticated JSON polling endpoint for notifications | |

*Who is "manage"?* The owner, or an administrator. *Who is "metadata"?* Owner, admin or anyone with a live grant.
*Admins can manage any document but cannot read its content unless it is shared with them.*

## Database

PostgreSQL 16 schema as created by the migrations (timestamps are UTC, stored without time zone; audit timestamps are
ISO-8601 strings so they hash identically everywhere).

```mermaid
erDiagram
  users ||--o{ sessions : has
  users ||--o{ documents : owns
  documents ||--o{ grants : "shared via"
  users ||--o{ grants : receives
```
`audit_log`, `audit_head`, `audit_checkpoints` and `rate_limits` deliberately have **no foreign keys**: history must
survive deletions and the audit tables must never block or cascade.

| Table | Key columns | Notes |
|---|---|---|
| `users` | `id`, `email` (unique), `password_hash`, `role` (`user`/`admin`, CHECK), `failed_logins`, `locked_until` | Role is never taken from a request |
| `sessions` | `token_hash` (PK, SHA-256 of the cookie), `user_id`, `csrf`, `expires_at`, `created_at`, `last_seen` | Raw tokens are never stored |
| `documents` | `id` (UUID), `owner_id`, `filename`, `mime`, `size`, `content` (bytea), `sha256`, `integrity_status`, `integrity_checked_at`, `deleted_at` | Files live in the database, so they survive redeploys |
| `grants` | `id`, `document_id`, `user_id`, `level` (`view`/`download`, CHECK), `created_at`, `granted_by`, `revoked_at`, `revoked_by`, `ended_reason`, `expires_at` | **Unique partial index: one active grant per (document, user).** Ended grants stay as history |
| `audit_log` | `seq` (PK), `ts`, `actor_id`, `action`, `document_id`, `target_user_id`, `detail`, `prev_hash`, `hash` | Append-only: `UPDATE`/`DELETE` (and `TRUNCATE` on Postgres) raise an error via triggers |
| `audit_head` | `id`=1, `seq`, `hash` | Single row; writers take turns by updating it |
| `audit_checkpoints` | `id`, `seq`, `hash`, `hmac`, `created_at`, `created_by` | Append-only like `audit_log` |
| `rate_limits` | `bucket_key`, `window_start`, `hits` | Rate limits that survive restarts and are shared by workers |
| `schema_migrations` | `version` | Applied migrations |

Indexes: `grants(user_id)`, `documents(owner_id)`, `audit_log(document_id)`, `audit_log(action, document_id)`,
`rate_limits(window_start)`, plus the unique and partial indexes above.

## Configuration

Settings come from environment variables; for local development, `app/config.py` also reads a root `.env` file
using `setdefault` (shell and server environment variables always take precedence). A template is in
[`.env.example`](.env.example). Never commit real values.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `ENV` | no | `production` | **Production is the default.** `development` or `test` turn off `Secure` cookies and allow SQLite. Never set on a server. |
| `DATABASE_URL` | yes in production | `sqlite:///./trustvault.db` | Production must be Postgres; the app refuses to start on SQLite unless `ENV` is `development`/`test`. |
| `MIGRATION_DATABASE_URL` | no | empty | Owner role used only to run migrations, so `DATABASE_URL` can be the restricted role from `scripts/db_roles.sql`. |
| `AUDIT_HMAC_KEY` | yes in production | none | 32+ random characters; signs audit checkpoints. Keep it out of the database. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | no | none | Creates this administrator at startup if absent. Password must be 12+ characters. |
| `LOGIN_IP_LIMIT` | no | 30 / 10 min | Sign-in attempts per address |
| `SIGNUP_IP_LIMIT` | no | 10 / hour | Sign-ups per address |
| `SHARE_LIMIT` | no | 30 / hour | Share attempts per user (also caps email probing) |
| `INTEGRITY_FAIL_LIMIT` | no | 5 / hour | `integrity_failure` entries per document |
| `USER_SEARCH_LIMIT` | no | 20 / hour | Access-control user lookups per user |
| `PASSWORD_CHANGE_LIMIT` | no | 10 / hour | Password change attempts per user |
| `OTP_VERIFY_LIMIT` | no | 10 / 10 min | 2FA verification attempts per IP or user |
| `OTP_RESEND_LIMIT` | no | 5 / 10 min | 2FA resend attempts per IP |
| `CLAMAV_ENABLED` | no | `false` | Enable ClamAV malware scanning on upload/rescan (`true`/`false`) |
| `CLAMAV_HOST` | no | `127.0.0.1` | ClamAV `clamd` TCP host |
| `CLAMAV_PORT` | no | `3310` | ClamAV `clamd` TCP port |
| `CLAMAV_SOCKET` | no | empty | Optional ClamAV Unix socket path (overrides TCP when set) |
| `CLAMAV_TIMEOUT` | no | `10` | ClamAV socket timeout in seconds |
| `EMAIL_PROVIDER` | no | `smtp` | Email 2FA transport (`smtp` or `brevo` for Brevo HTTPS API) |
| `BREVO_API_KEY`, `BREVO_FROM_EMAIL`, `BREVO_FROM_NAME` | no | empty / empty / `TrustVault` | Brevo transactional email API settings when `EMAIL_PROVIDER=brevo` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME` (or `SMTP_USER`), `SMTP_PASSWORD`, `SMTP_FROM_EMAIL` (or `SMTP_FROM`), `SMTP_USE_TLS` | no | empty / `587` / `true` | Outbound STARTTLS SMTP settings for email 2FA OTP delivery (e.g. `smtp.gmail.com` on port `587`) |

Fixed in `app/config.py`: sessions last 8 hours or 30 minutes idle; 5 wrong passwords lock an account for 15 minutes;
uploads are limited to 10 MB and other POST bodies to 64 KB.

## Install and run

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt          # runtime only: requirements.txt
cp .env.example .env                         # edit it, then load it:
set -a; source .env; set +a
uvicorn app.main:app --reload --port 8000
```
Migrations run automatically at startup. With the default `.env.example` the app uses a local SQLite file; to use
Postgres locally set `DATABASE_URL=postgresql://user:pass@localhost:5432/trustvault` (the database must exist).

## Migrations

`migrations/runner.py` applies numbered migrations once each, inside a transaction, and records them in
`schema_migrations`. They run at every startup and are idempotent; on Postgres a transaction-level lock stops two
workers racing. If `MIGRATION_DATABASE_URL` is set, that connection runs them instead of `DATABASE_URL`.

| Version | Adds |
|---|---|
| 1 | users, sessions, documents, grants (unique active grant), audit_log |
| 2 | Append-only triggers on `audit_log` |
| 3 | `audit_head` (seeded from the last real entry), `rate_limits`, session `created_at`/`last_seen` |
| 4 | Document fingerprint columns (existing documents are backfilled by hashing their stored bytes), grant history and expiry columns, `audit_checkpoints` and its triggers, extra indexes |
| 5 | 2FA (`otp_challenges`, `recovery_codes`), `login_events`, malware scan/quarantine columns on `documents`, `notifications` |
| 6 | Smart expiring download limits (`grants.max_downloads`, `grants.download_count`), `integrity_verifications` history table |

All migrations are additive: nothing is dropped or rewritten, and existing records are kept. To add one, append a new
`(version, [statements])` entry to `_versions()` in `migrations/runner.py`; a statement may be SQL or a Python
function (see `_backfill_fingerprints`). Upgrade paths from versions 2 and 3 are covered by tests on SQLite and Postgres.

## Testing

```bash
pytest                                                     # SQLite, throwaway file
TEST_DATABASE_URL=postgresql://user:pass@host/db pytest    # real Postgres (wipes that schema!)
pytest --cov=app --cov=migrations --cov-branch             # coverage
```
Two helper scripts keep the claims honest: `python scripts/smoke_walkthrough.py URL` runs the evaluator flow
against a live server, and `python scripts/check_docs.py` fails if the documents name a test, code location, route or
environment variable that does not exist.

Last results: **169 passed (2 skipped) on SQLite, 170 passed (1 skipped) on PostgreSQL 16, 96% line and branch
coverage, and 30 of 30 deliberately introduced security bugs caught.** Full details, the traceability table and an
honest list of what is not covered are in [TESTING.md](TESTING.md). The threat model is in [THREATS.md](THREATS.md).

## Deployment

> **Not yet verified on a live host.** The steps below describe what the application requires; they have not been
> carried out on a public deployment, and no live URL has been tested.

Any host that runs a Python web process and offers PostgreSQL works (the repository includes a `Procfile`).

1. Create a **persistent PostgreSQL** database. Files are stored in it, so back it up like any other data.
2. Create a web service from this repository. Build: `pip install -r requirements.txt`. Start:
   `uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips="*"` (the `Procfile` already
   does this). Serve it over **HTTPS** only.
3. Set the secrets in the host's secret store: `DATABASE_URL`, `AUDIT_HMAC_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`.
   **Do not set `ENV`** (production is the default). The app refuses to start if the database is SQLite, the signing key
   is shorter than 32 characters, or the admin password is shorter than 12.
4. (Recommended) Run `scripts/db_roles.sql` once as the database owner to create the restricted runtime role, then
   point `DATABASE_URL` at it and set `MIGRATION_DATABASE_URL` to the owner. The *Audit integrity* page reports whether
   the connected role can modify the audit tables.
5. Verify the deployment from outside:
   `ADMIN_EMAIL=... ADMIN_PASSWORD=... python scripts/smoke_walkthrough.py https://your-app.example`
6. As the admin, create a checkpoint on the *Audit integrity* page and **store its receipt somewhere other than the
   database**.

`--forwarded-allow-ips="*"` is only safe when the app is reachable solely through the platform's proxy; otherwise
clients could spoof their address and weaken per-address rate limits.

## Security design

**Authorisation (`app/authz.py`).** Every document route calls `authorize(db, user, doc_id, need)`:

| `need` | Allowed |
|---|---|
| `metadata` | owner, admin, anyone with a live grant |
| `view` | owner, grant `view` or `download` |
| `download` | owner, grant `download` |
| `manage` | owner, admin |

It reads the document and grant from the database each time (no caching). A "live" grant is not revoked and not past its
optional expiry, evaluated in SQL. Unrelated users get **404** (indistinguishable from a missing id); related users with
too little permission get **403**. Admins never get content access without a grant.

**Audit trail (`app/audit.py`, `app/integrity.py`).** `hash = SHA-256(JSON[seq, prev_hash, ts, actor, action, document,
target, detail])`. Entries are written in the same transaction as the action; writers take turns by updating the single
`audit_head` row; triggers reject `UPDATE`/`DELETE`/`TRUNCATE`; `verify()` recomputes the whole chain and cross-checks
the head (so deleted tail rows show up). An optional restricted database role removes even the app's own ability to
alter the log. Admin-created **checkpoints** sign (sequence, head hash) with an HMAC key kept outside the database; the
exported **receipt**, saved elsewhere, is what reveals a complete rewrite of the log.

**Documents.** SHA-256 at upload and before every serve. Only PDF, PNG, JPEG, GIF and UTF-8 text can be previewed, and
only if the bytes match the claimed type; HTML and SVG are never served inline. Filenames are reduced to a safe base
name. Everything else is an `attachment` with `nosniff`.

**Accounts and sessions.** Argon2 hashes; unknown emails run a dummy verification; per-account lockout and per-address
rate limits; 256-bit random session tokens stored only as SHA-256; a new token at every login; idle and absolute
expiry; `HttpOnly`, `SameSite=Lax` and (outside development) `Secure` cookies; per-session CSRF tokens plus a
pre-login double-submit token and an Origin check; changing the password signs out every other session.

**Web layer.** `Content-Security-Policy: default-src 'none'` with only same-origin CSS, fonts and images on every page;
no inline scripts or styles; `Cache-Control: no-store` on every page and document; NUL bytes rejected before they
reach the database; POST-only state changes; API schema endpoints disabled.

## Limitations

Stated plainly, because they matter:

- **Not deployed or tested on a live host.** Postgres testing used an embedded PostgreSQL 16 server, not a hosted one.
- **PDF preview is unverified.** The browsers available while building could not render PDFs even without any CSP, so
  whether the PDF preview displays in Chrome, Firefox and Safari is untested. Images and text were checked in Chromium.
  A fallback link opens the preview in its own tab.
- **The audit log is tamper-evident, not immutable.** A hash chain cannot detect someone who rewrites the whole chain
  and its head. Checkpoints stored only in the database can be deleted by the same person; only a receipt you saved
  elsewhere cannot. Someone with database superuser rights *and* the signing key could forge new checkpoints (not a
  receipt you already hold). Checkpoints are created by hand.
- **The restricted database role is optional.** Without `scripts/db_roles.sql` only the triggers protect the audit tables.
- **Email probing is reduced, not eliminated.** Sharing needs an email, so lookups are exact-match and rate-limited
  but still reveal whether an address is registered; sign-up also says when an address is taken.
- **Integrity is checked when a file is served**, not by a background scan, so a tampered file nobody opens keeps its
  last known status. Fingerprints of documents that pre-date version 4 reflect the bytes at migration time.
- **No sign-up email verification or password reset.** (Email OTP two-factor authentication requires configuring `SMTP_HOST`; ClamAV malware scanning requires `CLAMAV_ENABLED=true` and a running `clamd` daemon.)
- **Files live in the database** with a 10 MB limit; this suits documents, not large media.
- **Rate limiting trusts `X-Forwarded-For`** from the proxy (see Deployment).
- **Verifying the full chain reads every audit entry**; it runs on each visit to the admin pages that show it.
- **No structured production logging or CI pipeline yet.** (`/healthz` provides database-backed health checks.)
- The 30-mutant check was hand-picked; layout and accessibility were checked by hand in Chromium only, not with an
  automated accessibility audit.
- A person who can screenshot or save what a browser previews cannot be stopped by any browser-based preview.

## Repository layout

```
app/            application code (see Architecture); templates/ and static/ (CSS, fonts)
migrations/     versioned migration runner
scripts/        db_roles.sql (restricted DB role), smoke_walkthrough.py (black-box check of any running server),
                check_docs.py (verifies the documents against the code)
tests/          conftest.py + 8 test files, 198 test cases
docs/           screenshots (from a seeded demo database, not real data)
TESTING.md  THREATS.md  PROMPTS.md  README.md  .env.example  Procfile  requirements*.txt
```
