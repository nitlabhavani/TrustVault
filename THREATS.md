# THREATS.md

How TrustVault can be attacked, what stops each attack, where the defence lives in the code, which test proves it, and
what is **not** solved. Test names are the real function names in `tests/` (run `pytest -k <name>`); code references are
`file::function`. Results and the mutation check are in [TESTING.md](TESTING.md).

## Attacker model

| Who | Capability assumed |
|---|---|
| Anonymous visitor | Can send any HTTP request to the public site |
| Ordinary user | Has an account, can call every endpoint directly (curl), can forge ids and form fields |
| Recipient | Holds a `view` or `download` grant on some documents |
| Revoked user | Used to have a grant; still has old URLs, ids, an open session, saved pages |
| Curious or compromised admin | Has the admin role in the app |
| Insider with database access | Can run SQL, possibly as the app's own role, possibly as owner/superuser |
| Cross-site attacker | Controls another website a logged-in user visits |

**Out of scope:** a compromised host or operating system, theft of the signing key *plus* database superuser rights
(discussed in T15 and T19), network-level denial of service, supply-chain attacks on dependencies, social engineering,
and anything a person can do with a document they were legitimately allowed to see (T05).

## Index

| | | | | |
|---|---|---|---|---|
| **A. Access control** | T01 guessed ids | T02 anonymous | T03 revoke | T04 expiry |
| | T05 view vs download | T06 owner-only | T07 escalation | T08 admin content |
| | T09 deleted documents | T10 other people's data | T11 email probing | T12 regression |
| **B. Audit trail** | T13 edit/delete | T14 row tampering | T15 full rewrite | T16 missing/duplicate entries |
| | T17 concurrency | T18 app credentials | T19 checkpoints | T20 log flooding |
| | T21 unknown action | | | |
| **C. Documents** | T22 changed bytes | T23 script in preview | T24 filenames | T25 size and storage |
| **D. Accounts** | T26 passwords | T27 sessions | T28 CSRF | T29 password change |
| | T30 sign-up abuse | | | |
| **E. Web layer** | T31 injection | T32 CSP | T33 caching | T34 methods and errors |
| | T35 misleading numbers | | | |
| **F. Operations** | T36 unsafe config | T37 upgrades | T38 bad data | T39 secrets in the repo |

---

## A. Access control (guarantees G1 to G4)

### T01 Guessing or changing a document id (IDOR, forced browsing, direct API calls)
- **Attack:** A signed-in user edits the id in `/documents/<id>`, requests `/preview` or `/download` with curl, or tries
  other users' ids or random UUIDs.
- **Defence:** Every document route calls `authorize()`, which reads the document and the caller's grant from the
  database. A user with no relation to the document gets **404, identical to a nonexistent id**, so existence is not
  revealed. Ids are random UUIDs, but nothing relies on that.
- **Code:** `app/authz.py::authorize`; callers `app/main.py::detail`, `preview`, `download`;
  `app/routes_pages.py::document_access`.
- **Tests:** `test_stranger_cannot_reach_a_document_any_way`, `test_authorization_matrix` (48 cases),
  `test_injection_and_malformed_ids_never_error_or_leak`, `test_evaluator_walkthrough_g1_to_g5`.
- **Remaining:** Response-time differences between "exists but not yours" and "does not exist" were not measured.

### T02 Anonymous access
- **Attack:** Requests without a session cookie to any page, download or state-changing endpoint.
- **Defence:** `current_auth` raises `NotLoggedIn` and the app answers 303 to `/login` before any handler logic runs.
  Only `/login`, `/signup` and `/static` are public.
- **Code:** `app/security.py::current_auth`, `app/main.py::_not_logged_in`.
- **Tests:** `test_anonymous_is_sent_to_login`, `test_every_post_endpoint_refuses_anonymous_callers_and_changes_nothing`,
  `test_authorization_matrix` (anon rows).
- **Remaining:** None known.

### T03 A revoked user keeps working access (G2)
- **Attack:** After revocation the user replays an old URL or copied id, keeps an open session, or reloads from a
  browser cache.
- **Defence:** There are no share tokens, signed URLs or cached permissions to outlive a revoke. The grant is read from
  the database on every request and `revoke` ends it in one transaction. Every page and document is `Cache-Control:
  no-store`.
- **Code:** `app/authz.py::active_clause`, `active_grant`; `app/main.py::revoke`, `guard` (headers).
- **Tests:** `test_revoke_kills_every_path_immediately`, `test_reshare_after_revoke_works_and_history_is_kept`,
  `test_access_pages_reflect_grants_and_revokes_live`, `test_static_assets_are_cacheable_but_pages_and_documents_never_are`,
  matrix `revoke` cases, `scripts/smoke_walkthrough.py` step 8.
- **Remaining:** **A copy the recipient already downloaded or saved cannot be recalled.** A request that passed
  authorization a moment before the revoke commits still completes.

### T04 Access outlives its intended window
- **Attack:** A time-limited grant keeps working after it should have ended.
- **Defence:** Optional `expires_at` is part of the same SQL clause that defines a live grant, so it is enforced on every
  request. Expiry is additive: explicit revoke always still works. Bad values are rejected.
- **Code:** `app/authz.py::active_clause`; `app/main.py::share`.
- **Tests:** `test_grant_expiry_is_enforced_on_the_server_and_does_not_replace_revocation`, `test_bad_expiry_values_are_rejected`.
- **Remaining:** Uses the server clock; clock skew between several app servers is not handled.

### T05 A view-only user downloads (G3)
- **Attack:** A `view` recipient calls `/download`, or uses the preview endpoint to obtain the raw file.
- **Defence:** `/download` requires `download`. `/preview` only serves PDF, PNG, JPEG, GIF and UTF-8 text, only if the
  bytes match the claimed type; everything else is 415.
- **Code:** `app/authz.py::authorize` (`RANK`), `app/main.py::download`, `preview`, `PREVIEWABLE`.
- **Tests:** `test_view_cannot_download_but_can_preview`, `test_authorization_matrix` (`download-viewer`),
  `test_spoofed_types_never_become_inline_previewable`.
- **Remaining:** **"View" cannot stop copying what the browser displays.** A viewer can screenshot a preview, and a
  browser's PDF viewer typically has its own save button that saves the previewed bytes. The system refuses to *offer*
  the file; it cannot make displayed content uncopyable.

### T06 A non-owner shares, revokes or deletes (G4), or forges ownership
- **Attack:** A stranger, a viewer or a downloader posts to `/share`, `/revoke` or `/delete`, sometimes adding
  `owner_id`, `granted_by` or similar fields.
- **Defence:** These routes need `manage` (owner or admin), decided from the database. Owner and actor ids come from the
  session and the stored row, never from the request; extra form fields are ignored.
- **Code:** `app/main.py::share`, `revoke`, `delete`, `upload`; `app/authz.py::authorize`.
- **Tests:** `test_non_owner_cannot_share_revoke_or_delete`, `test_authorization_matrix` (share/revoke/delete x 6 roles
  with state checks), `test_client_supplied_owner_role_and_integrity_fields_are_ignored`, `test_admin_can_manage_any_document`.
- **Remaining:** Admins are trusted: they can share or delete any document (always recorded in the audit trail).

### T07 Privilege escalation
- **Attack:** Register with `role=admin`; share with `level=owner` or `admin`; abuse odd level strings.
- **Defence:** Role is never read from a request; admin comes only from the environment. Levels are validated against
  `view` and `download`. The database also enforces both with CHECK constraints.
- **Code:** `app/main.py::signup`, `share`; `migrations/runner.py::_versions` (CHECK constraints); `app/config.py`.
- **Tests:** `test_self_signup_cannot_become_admin`, `test_permission_level_escalation_values_are_rejected`,
  `test_sharing_with_the_owner_and_revoking_nothing_are_refused`, `test_database_itself_rejects_duplicate_active_grants_bad_levels_and_orphans`.
- **Remaining:** Whoever controls `ADMIN_EMAIL`/`ADMIN_PASSWORD` in the deployment controls the first admin.

### T08 An admin reads content they were never given
- **Attack:** A curious or compromised admin opens other people's documents.
- **Defence:** Least privilege. Admins can manage (share, revoke, delete, read timelines) but `view` and `download`
  still require a grant, so they get 404 like anyone else.
- **Code:** `app/authz.py::authorize` (admin handled only for `metadata` and `manage`).
- **Tests:** `test_admin_has_no_content_access_without_a_grant`, `test_admin_can_delete_and_sees_everything_but_cannot_read_content`,
  matrix `preview-admin` and `download-admin`.
- **Remaining:** **An admin can share a document with themselves** and then read it. This is not prevented; it is
  recorded as a `share` event naming the admin as actor and target, and the owner sees it in the document's timeline.
  An admin can also delete documents.

### T09 A deleted document stays reachable
- **Attack:** Using a saved link or id after deletion.
- **Defence:** Deletion soft-deletes the row, **destroys the stored bytes**, ends every grant (`document_deleted`) and
  makes `authorize()` return 404 for everyone. The row and its audit history remain.
- **Code:** `app/main.py::delete`, `app/authz.py::authorize`.
- **Tests:** `test_deleted_document_is_gone_for_everyone`, `test_delete_closes_grants_with_a_reason`, matrix `delete-owner`.
- **Remaining:** Database backups taken earlier still contain the bytes.

### T10 Seeing other people's data through the passport, timelines or dashboard
- **Attack:** A recipient tries to learn who else has access, or reads another owner's activity.
- **Defence:** Owners and admins get the full passport; recipients get a version built from their own grant and counts
  only. Timelines are owner-scoped (admins see all); a document's timeline needs `manage`. Full-chain status is
  admin-only.
- **Code:** `app/passport.py::build`, `app/main.py::audit_page`, `app/routes_pages.py::document_access`, `app/stats.py::overview`.
- **Tests:** `test_recipient_passport_is_limited_to_their_own_view`, `test_owner_sees_only_their_documents_trail`,
  `test_timeline_filters_pagination_and_scope`, `test_access_center_is_not_reachable_by_non_owners`,
  `test_admin_sees_chain_status_but_ordinary_users_do_not_get_it`.
- **Remaining:** An owner's timeline shows the emails of everyone who acted on their documents, by design.

### T11 Finding out which email addresses are registered
- **Attack:** Probing the share form, the Access Control search, sign-up or login.
- **Defence:** Search is exact-match only (no prefixes or lists), owner/admin only, and rate-limited (20 per hour per
  user); share attempts are capped (30 per hour); login answers identically for unknown email and wrong password.
- **Code:** `app/routes_pages.py::document_access`, `app/main.py::share`, `login`, `app/limits.py::hit`.
- **Tests:** `test_share_lookups_are_rate_limited_per_user`, `test_user_search_is_exact_rate_limited_and_owner_only`,
  `test_login_does_not_reveal_whether_an_account_exists`, `test_signup_validation_and_case_insensitive_duplicates`.
- **Remaining:** **Reduced, not eliminated.** Sharing needs an email, so a successful share or search confirms the
  address exists; sign-up says "already registered". Login response *timing* was not measured.

### T12 Some role can reach some operation it should not (regression)
- **Attack:** A future change quietly opens a hole.
- **Defence:** An exhaustive matrix of 6 roles x 8 operations checks both the status code and the real effect (or lack of
  effect) on state. All 10 access-control mutants in the mutation check were killed by this file alone.
- **Code:** `tests/test_matrix.py`.
- **Tests:** `test_authorization_matrix`.
- **Remaining:** New routes are not covered until someone adds them to the matrix.

---

## B. Audit trail (guarantee G5)

### T13 Editing or deleting audit entries
- **Attack:** An UPDATE or DELETE on `audit_log` (or `audit_checkpoints`), through the app or a SQL session.
- **Defence:** The app has no edit or delete routes. Database triggers raise an error on `UPDATE`/`DELETE` and, on
  Postgres, `TRUNCATE`.
- **Code:** `migrations/runner.py::_versions` (versions 2 and 4).
- **Tests:** `test_audit_rows_cannot_be_updated_or_deleted`, `test_checkpoint_receipt_roundtrip_and_append_only`.
- **Remaining:** The table owner or a superuser can drop the triggers. That case is T14 to T18.

### T14 Rewriting one entry, or removing the newest or a middle entry
- **Attack:** Someone with raw database rights disables the trigger and edits or deletes rows.
- **Defence:** Each hash covers the previous one, so any edit breaks every later link. `audit_head` is cross-checked, so
  deleting the newest entries is caught as `head_mismatch`.
- **Code:** `app/audit.py::verify`, `record`.
- **Tests:** `test_chain_verifies_and_detects_tampering`, `test_removing_a_middle_entry_is_detected`,
  `test_deleting_the_newest_entries_is_detected_via_the_head`, `test_checkpoint_statuses_distinguish_forgery_deletion_and_rewrite`.
- **Remaining:** Detection happens when `verify` runs (an admin visits the Integrity page or calls `/audit/verify`), not
  continuously.

### T15 Rewriting the whole chain, its head and the checkpoints
- **Attack:** An attacker rewrites history from some point, recomputes every hash, fixes the head and deletes the
  in-database checkpoints. `verify` then reports a valid chain.
- **Defence:** A **receipt** saved outside the database. It carries a sequence number, the chain hash at that point and an
  HMAC under a key that is not in the database. Checking the receipt against the live log exposes the rewrite.
- **Code:** `app/integrity.py::create_checkpoint`, `receipt_text`, `check_receipt`; `app/routes_integrity.py`.
- **Tests:** `test_full_chain_rewrite_passes_verify_but_the_offline_receipt_catches_it` (shows `verify` being fooled),
  `test_deleting_audit_rows_is_caught_by_the_receipt_too`.
- **Remaining:** **Only as strong as the receipts you actually save elsewhere**, and checkpoints are created by hand.
  Entries written *after* the latest receipt can still be rewritten undetected. An attacker holding both database
  superuser rights and the signing key can forge new checkpoints, though not a receipt you already hold. **The log is
  tamper-evident, not immutable.**

### T16 Missing or duplicate entries; an action logged although it failed; bytes served although logging failed
- **Attack:** Failures or retries leave the audit log and reality out of step.
- **Defence:** The audit entry is written in the same transaction as the action, so both commit or neither does. Content
  is returned only after the commit succeeds. Refused requests and no-op changes write nothing.
- **Code:** `app/audit.py::record` (runs in the caller's transaction), `app/main.py::_serve_verified` and each handler's
  single `db.commit()`.
- **Tests:** `test_each_action_writes_exactly_one_entry`, `test_refused_requests_write_nothing_and_login_is_logged`,
  `test_a_rolled_back_action_leaves_no_audit_entry`, `test_if_the_transaction_fails_nothing_is_recorded_and_nothing_is_served`
  (5 actions, fault injected after the audit write), `test_empty_upload_is_refused_and_logs_nothing`,
  `test_sign_out_other_sessions_logs_only_when_something_happened`, `test_password_change_rejects_bad_input_and_logs_nothing`.
- **Remaining:** **Denied attempts and failed logins are deliberately not logged** (the log records actions that
  happened), so brute-force attempts appear only as rate-limit counters, not as audit entries.

### T17 Concurrent writers fork or duplicate the chain
- **Attack:** Simultaneous requests read the same "last" entry.
- **Defence:** Writers take turns on a single `audit_head` row; the database holds the lock until commit. Without the lock,
  65 of 80 concurrent writes collided on Postgres; with it, all succeed.
- **Code:** `app/audit.py::record`.
- **Tests:** `test_concurrent_audit_writes_have_no_gaps_or_forks`, `test_concurrent_requests_still_write_exactly_one_entry_per_action`
  (6 real clients).
- **Remaining:** One global lock serialises all audit writes, which caps throughput. Tested with 8 threads, not with
  production load.

### T18 The application's own database credentials used to rewrite the log
- **Attack:** An attacker gets the app's `DATABASE_URL`.
- **Defence:** `scripts/db_roles.sql` creates a runtime role with only `INSERT`/`SELECT` on the audit tables (plus
  `UPDATE` on the single head row); migrations run under a separate owner via `MIGRATION_DATABASE_URL`. The full app flow
  was run as that role. The Integrity page reports whether the connected role can modify the audit tables.
- **Code:** `scripts/db_roles.sql`, `app/main.py::init_db`, `app/integrity.py::role_privileges`.
- **Tests:** `test_restricted_role_cannot_touch_audit_tables_even_though_it_can_write_normally` (Postgres only),
  `test_integrity_center_is_honest_that_sqlite_has_no_roles`.
- **Remaining:** **Optional**: without running the script only the triggers protect the tables. The runtime role can
  update `audit_head` (writers need it); `verify` detects a changed head.

### T19 Forged, misused or lost checkpoints
- **Attack:** Fake receipts; signing over an already-broken chain; non-admins creating checkpoints.
- **Defence:** HMAC-SHA256 under `AUDIT_HMAC_KEY`, which production refuses to start without (32+ characters). A
  checkpoint is refused if the chain does not verify. Admin-only routes; checkpoint rows are append-only.
- **Code:** `app/integrity.py::_sign`, `create_checkpoint`, `check_checkpoints`; `app/config.py::validate`.
- **Tests:** `test_checkpoint_receipt_roundtrip_and_append_only`, `test_checkpoint_is_refused_over_a_broken_chain`,
  `test_production_requires_a_strong_audit_key`, `test_integrity_center_is_admin_only`.
- **Remaining:** No key rotation. Losing the key means old receipts can no longer be verified.

### T20 Flooding the audit log
- **Attack:** Repeatedly requesting a tampered document, or luring a logged-in user to cross-site links, to fill the log.
- **Defence:** Refused serves are capped at 5 `integrity_failure` entries per document per hour (the request is still
  refused). Cross-site GETs of content (`Sec-Fetch-Site: cross-site`) are redirected before any read or log write.
- **Code:** `app/main.py::_serve_verified`, `guard`; `app/limits.py::hit`.
- **Tests:** `test_integrity_failure_entries_are_capped_per_document`, `test_cross_site_get_of_content_is_not_served_or_logged`.
- **Remaining:** Beyond the cap a repeat failure is not logged (the document stays marked failed). The cross-site check
  relies on browsers sending `Sec-Fetch-Site`.

### T21 An unknown audit action slips in
- **Attack:** A bug or crafted call writes an arbitrary action name, including when Python runs with `-O` (which strips
  `assert`).
- **Defence:** A real `ValueError`, not an `assert`.
- **Code:** `app/audit.py::record`.
- **Tests:** `test_unknown_audit_action_is_rejected_even_with_python_O`.
- **Remaining:** None known.

---

## C. Documents and uploads

### T22 Stored bytes changed behind the application's back
- **Attack:** Someone edits the file contents in the database, or a bad restore corrupts them.
- **Defence:** SHA-256 at upload; recomputed after `authorize()` and before every preview or download. A mismatch (or a
  missing fingerprint) serves nothing, answers 409, records one `integrity_failure` and marks the document failed.
  Strangers still get 404 and never see a hash.
- **Code:** `app/integrity.py::check_document`, `app/main.py::_serve_verified`, `upload`.
- **Tests:** `test_upload_stores_sha256_and_only_authorised_users_see_it`, `test_tampered_bytes_are_never_served_and_failure_is_logged`,
  `test_document_without_a_fingerprint_fails_closed`, `test_overview_turns_red_when_a_document_is_tampered`,
  `test_migration_v4_backfills_fingerprints_without_losing_data`.
- **Remaining:** **The fingerprint is stored in the same database as the bytes**, so someone who can change both defeats
  it; the upload audit entry records the name and size but not the hash. Fingerprints of documents that pre-date
  version 4 were computed from the bytes stored at migration time. Checked on access, not by a background scan.

### T23 Script execution in the preview (stored XSS)
- **Attack:** Upload HTML or SVG, or a file with a misleading extension or type, and get the browser to run it.
- **Defence:** HTML and SVG are never previewable. Only PDF, PNG, JPEG, GIF and UTF-8 text can be inline, and only if the
  bytes match (magic numbers; valid UTF-8). Everything else is `attachment` as `application/octet-stream`; all responses
  carry `nosniff`. Images and text previews carry a locked-down CSP.
- **Code:** `app/main.py::detect_mime`, `PREVIEWABLE`, `_content_headers`, `preview`.
- **Tests:** `test_html_upload_is_never_rendered_inline`, `test_spoofed_types_never_become_inline_previewable`,
  `test_pdf_preview_gets_a_viewer_compatible_csp_but_images_and_text_stay_locked_down`,
  `test_download_level_gets_attachment_with_safe_headers`.
- **Remaining:** **The PDF preview was not verified in a real PDF viewer** (the available browsers could not render PDFs
  at all, even with no CSP), and PDFs get a deliberately permissive policy (`frame-ancestors 'self'` only) as a
  precaution. PDF content runs in the browser's own viewer, not in this site's origin.

### T24 Hostile filenames
- **Attack:** Path traversal, CR/LF header injection, NUL bytes, markup in names, 600-character names.
- **Defence:** Names are reduced to a safe base name (no paths, control characters, `<>`, quotes), capped at 200
  characters and sent as an RFC 5987 `filename*` value; templates escape output.
- **Code:** `app/main.py::clean_filename`, `_content_headers`.
- **Tests:** `test_hostile_filenames_cannot_inject_headers_markup_or_paths`, `test_download_level_gets_attachment_with_safe_headers`.
- **Remaining:** Unicode look-alike (homoglyph) names are not normalised.

### T25 Oversize uploads and storage exhaustion
- **Attack:** Huge or never-ending request bodies; filling the database.
- **Defence:** Upload bodies are limited to 10 MB and other POST bodies to 64 KB, enforced by `Content-Length` and
  **while the body streams in**, so a huge upload is never fully buffered. Empty files are refused.
- **Code:** `app/limits.py::BodyLimit`, `app/main.py::upload`.
- **Tests:** `test_oversize_upload_is_refused_with_413_and_stores_nothing`, `test_streamed_body_without_content_length_is_cut_off`,
  `test_non_upload_posts_have_a_small_body_limit`, `test_empty_upload_is_refused_and_logs_nothing`.
- **Remaining:** **No per-user storage quota**: a user can keep uploading and fill the database. Each upload is held in
  memory (up to 10 MB) while processed.

---

## D. Accounts and sessions

### T26 Password theft and brute force
- **Attack:** Stolen database, password guessing, credential stuffing.
- **Defence:** Argon2 hashes; unknown emails run a dummy verification; 5 wrong passwords lock an account for 15 minutes;
  per-address login rate limit.
- **Code:** `app/security.py::check_password`, `hash_password`; `app/main.py::login`; `app/limits.py::hit`.
- **Tests:** `test_passwords_are_hashed`, `test_login_lockout_and_cookie_flags`, `test_login_attempts_are_rate_limited_per_ip`,
  `test_login_does_not_reveal_whether_an_account_exists`.
- **Remaining:** Length-only password policy, no breached-password check, no two-factor authentication. Lockout can be
  abused to lock someone else out for 15 minutes.

### T27 Session theft, fixation, lifetime
- **Attack:** Steal or plant a session token; keep a session forever; reuse a token after logout.
- **Defence:** 256-bit random tokens stored only as SHA-256; a new token at every login (a planted token never becomes
  valid); 8-hour absolute and 30-minute idle expiry, enforced server-side; logout deletes the row; `HttpOnly`,
  `SameSite=Lax`, and `Secure` unless `ENV` is development or test.
- **Code:** `app/security.py::create_session`, `current_auth`, `set_cookie`; `app/config.py::secure_cookies`.
- **Tests:** `test_session_token_is_stored_only_as_a_hash`, `test_expired_and_idle_sessions_are_rejected_and_deleted`,
  `test_logout_kills_the_session_on_the_server`, `test_unknown_and_malformed_session_tokens_are_rejected`,
  `test_session_fixation_attacker_chosen_token_never_becomes_valid`, `test_active_session_refreshes_last_seen_but_only_occasionally`,
  `test_secure_cookie_is_the_default_unless_dev_is_explicit`, `test_login_lockout_and_cookie_flags`.
- **Remaining:** Sessions are not bound to an IP or device, so a stolen cookie works until it expires or is signed out.

### T28 Cross-site request forgery
- **Attack:** Another site makes a logged-in user's browser post to TrustVault.
- **Defence:** Per-session CSRF token on every POST, a double-submit token for login and sign-up, an Origin check, and
  `SameSite=Lax`.
- **Code:** `app/security.py::require_csrf`, `check_pre_csrf`; `app/main.py::guard`.
- **Tests:** `test_csrf_and_origin_are_enforced`, `test_every_post_endpoint_refuses_a_missing_or_wrong_csrf_token`,
  `test_login_and_signup_need_the_pre_session_token`, `test_settings_actions_need_csrf_and_login`.
- **Remaining:** The Origin check applies only when the browser sends the header; the CSRF token is the primary control.

### T29 A stolen session survives a password change
- **Attack:** An attacker keeps a hijacked session after the victim changes their password.
- **Defence:** Changing the password needs the current one, signs out every other session, resets lockout, writes one
  `password_change` entry and is rate-limited. "Sign out other sessions" does the same without a password change.
- **Code:** `app/routes_pages.py::change_password`, `revoke_other_sessions`.
- **Tests:** `test_password_change_signs_out_other_sessions_and_logs_once`, `test_password_change_rejects_bad_input_and_logs_nothing`,
  `test_password_change_attempts_are_rate_limited`, `test_sign_out_other_sessions_logs_only_when_something_happened`.
- **Remaining:** No password-reset flow and no notification of the change.

### T30 Sign-up abuse and impersonation
- **Attack:** Mass registration; registering an address that belongs to someone else.
- **Defence:** Email validation, case-insensitive uniqueness, a 10-per-hour per-address sign-up limit, passwords of at
  least 10 characters.
- **Code:** `app/main.py::signup`, `app/security.py::EMAIL_RE`.
- **Tests:** `test_signup_validation_and_case_insensitive_duplicates`, `test_signup_is_rate_limited_per_address`.
- **Remaining:** **There is no email verification.** Anyone can register any address, so an attacker could register a
  colleague's address *before the colleague does* and receive documents that an owner later shares to it. Owners must
  confirm the exact address they share with.

---

## E. Web layer and input handling

### T31 Injection and malformed input
- **Attack:** SQL, template or path-traversal payloads; very long ids; NUL bytes (`%00`) that crash database drivers.
- **Defence:** SQLAlchemy parameterised queries; Jinja autoescaping; the static route cannot leave its directory; a
  middleware rejects NUL bytes in the path and query (400) and database-bound form fields use a validated type (422).
  The NUL case was a real bug: it returned HTTP 500 on Postgres while SQLite hid it.
- **Code:** `app/main.py::guard`, `app/security.py::SafeForm`, `app/db.py`.
- **Tests:** `test_injection_and_malformed_ids_never_error_or_leak`, `test_nul_bytes_are_rejected_before_they_can_reach_the_database`,
  `test_static_route_cannot_read_source_or_databases`.
- **Remaining:** No fuzzing campaign beyond these cases.

### T32 Script or style injection, third-party content
- **Attack:** Injected markup runs script, or a page pulls in a hostile third-party resource.
- **Defence:** `Content-Security-Policy: default-src 'none'` with only same-origin CSS, fonts and images; templates contain
  no `<script>`, inline `style` or event handler, so nothing has to be allowed. Fonts are self-hosted.
- **Code:** `app/main.py::PAGE_CSP`, `guard`; `app/templates/`.
- **Tests:** `test_every_page_sends_the_strict_csp_and_has_no_inline_style_or_script`.
- **Remaining:** The app sets no `Strict-Transport-Security` header (the host or proxy should). Effectiveness depends on
  browser CSP support.

### T33 Sensitive pages replayed from a cache
- **Attack:** A shared computer, proxy or back button shows a revoked page or document.
- **Defence:** `Cache-Control: no-store` on every page and document; only `/static` is cacheable.
- **Code:** `app/main.py::guard`.
- **Tests:** `test_static_assets_are_cacheable_but_pages_and_documents_never_are`, `test_download_level_gets_attachment_with_safe_headers`.
- **Remaining:** `no-store` cannot remove a copy the user saved.

### T34 Wrong HTTP methods, schema exposure, error leaks
- **Attack:** Triggering a state change with GET; reading the API schema; learning internals from errors.
- **Defence:** State changes are POST-only (405 otherwise); `/docs`, `/redoc` and `/openapi.json` are disabled; browsers
  get a plain error page and API callers JSON, with the same safe messages.
- **Code:** `app/main.py` (app construction, `http_error`).
- **Tests:** `test_wrong_http_methods_and_hidden_schema_endpoints`, `test_browsers_get_html_errors_and_api_callers_keep_json`.
- **Remaining:** Unhandled exceptions produce the server's default plain 500 response; there is no custom 500 page or
  application logging configuration yet.

### T35 Dashboards and passports that show invented numbers
- **Attack:** Misleading figures give a false sense of security.
- **Defence:** Every figure is a query over real rows (`COUNT`/`MAX` over the audit log, grants and documents). New users
  see empty states, not sample data. Denied and failed requests are not counted.
- **Code:** `app/stats.py::overview`, `app/passport.py::build`.
- **Tests:** `test_overview_numbers_are_the_real_numbers`, `test_new_user_sees_honest_empty_states_not_fake_numbers`,
  `test_passport_numbers_come_from_the_audit_log`, `test_private_document_passport_is_honest_about_having_no_activity`.
- **Remaining:** The statistics derive from the audit log, so if the log were rewritten undetected (T15) the numbers would
  follow it.

---

## F. Operations

### T36 Insecure production configuration
- **Attack:** A forgotten setting leaves cookies insecure, runs on a throwaway database or uses a weak signing key.
- **Defence:** Production is the default. The app refuses to start in production on SQLite, without a 32+ character
  `AUDIT_HMAC_KEY`, or with an admin password under 12 characters. `Secure` cookies are the default.
- **Code:** `app/config.py::validate`, `secure_cookies`; `app/main.py::init_db`.
- **Tests:** `test_production_refuses_unsafe_configuration`, `test_production_requires_a_strong_audit_key`,
  `test_secure_cookie_is_the_default_unless_dev_is_explicit`.
- **Remaining:** Nothing checks that the deployment really uses HTTPS or that a Postgres URL is persistent.
  `--forwarded-allow-ips="*"` in the `Procfile` is only safe behind the platform's proxy.

### T37 Upgrades that lose or corrupt data
- **Attack (accidental):** A migration drops data or breaks the audit chain.
- **Defence:** Migrations are additive and idempotent; version 3 seeds the chain head from the last real entry and
  version 4 backfills fingerprints from stored bytes.
- **Code:** `migrations/runner.py`.
- **Tests:** `test_migration_v3_seeds_head_from_existing_log`, `test_migration_v4_backfills_fingerprints_without_losing_data`,
  `test_postgres_upgrade_from_v3_backfills_bytea_fingerprints`.
- **Remaining:** No downgrade path. Migrations run at application start, so a failing migration blocks start-up.
  Upgrades from a version-1 database holding data were not separately tested.

### T38 Bad data written below the application
- **Attack:** Someone inserts rows directly (two active grants, invalid level or role, orphans, duplicate sequence).
- **Defence:** A partial unique index (one active grant per document and user), CHECK constraints, foreign keys (also
  enabled on SQLite) and the audit primary key.
- **Code:** `migrations/runner.py::_versions`, `app/db.py` (SQLite foreign-key pragma).
- **Tests:** `test_database_itself_rejects_duplicate_active_grants_bad_levels_and_orphans`.
- **Remaining:** The audit tables deliberately have no foreign keys; timestamps are stored without a time zone (UTC).

### T39 Secrets committed to the repository
- **Attack:** Credentials or keys in Git history.
- **Defence:** All secrets come from environment variables; `.env` and database files are git-ignored; `.env.example`
  holds placeholders only.
- **Code:** `.gitignore`, `.env.example`, `app/config.py`.
- **Tests:** None automated. A scan of the working tree for key and password patterns is recorded in `PROMPTS.md`
  (initial security review) and should be repeated against the full Git history before the repository is made public.
- **Remaining:** `tests/conftest.py` contains test-only credentials and a test-only signing key. They are fixtures, not
  deployed secrets, but a scanner will flag them.
