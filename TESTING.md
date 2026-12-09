# TESTING.md

Everything below was produced by actually running the suite. Nothing here is an estimate.

## Run it
```bash
pip install -r requirements.txt
pytest                                                     # SQLite, throwaway file
TEST_DATABASE_URL=postgresql://user:pass@host/db pytest    # real Postgres (WIPES that schema)
pytest --cov=app --cov=migrations --cov-branch             # coverage (needs pytest-cov)
```

## Results (last run)
| Database | Passed | Skipped | Failed |
|---|---|---|---|
| SQLite | 169 | 2 (Postgres-only role + upgrade tests) | 0 |
| PostgreSQL 16 | 170 | 1 (SQLite-only wording test) | 0 |

Line + branch coverage of `app/` and `migrations/`: **96%** (944 statements, 24 missed). The remaining misses are
defensive branches such as "audit_head row is missing" and the Postgres-only privilege query when running on SQLite.

The Postgres server used here is an embedded PostgreSQL 16 over a unix socket, **not** a hosted database.

## Layout
| File | What it proves |
|---|---|
| `test_security.py` | G1-G5 basics with independent accounts, audit triggers, hash chain, cookie flags |
| `test_matrix.py` | **48 cases**: 6 roles x 8 operations, each checking the status AND the effect (or absence of effect) on real state |
| `test_hardening.py` | concurrency, rate limits, body limits, session lifecycle, CSRF on login, config fail-closed, evaluator walkthrough |
| `test_integrity.py` | fingerprints, access passport, grant history and expiry, checkpoints and receipts, restricted DB role, upgrade path |
| `test_ui.py` | pages render real numbers, strict CSP everywhere, settings and password change, access-control search |
| `test_security_controls.py` | CSRF on every POST, mass assignment, upload abuse, injection, fixation, failed-transaction behaviour, DB constraints, NUL bytes |
| `test_advanced_security.py` | Email 2FA + recovery codes, login threat monitoring, ClamAV scanning, security notifications + WebSocket auth, v5 migration |
| `test_document_governance.py` | Document Integrity Verification Center, smart expiring access (`expires_at`, `max_downloads`), concurrent download limit race checks, v6 migration |

## Traceability to the test list in the brief
| Required | Tests |
|---|---|
| Anonymous access | `test_anonymous_is_sent_to_login`, matrix (anon), `test_every_post_endpoint_refuses_anonymous_callers_and_changes_nothing` |
| IDOR, guessed ids, direct URLs and endpoints | `test_stranger_cannot_reach_a_document_any_way`, matrix, `test_injection_and_malformed_ids_never_error_or_leak` |
| View-only download attempts | `test_view_cannot_download_but_can_preview`, matrix `download-viewer` |
| Permission escalation | `test_permission_level_escalation_values_are_rejected`, `test_self_signup_cannot_become_admin`, `test_client_supplied_owner_role_and_integrity_fields_are_ignored` |
| Non-owner sharing / revocation | `test_non_owner_cannot_share_revoke_or_delete`, matrix |
| Immediate revocation, re-share | `test_revoke_kills_every_path_immediately`, `test_reshare_after_revoke_works_and_history_is_kept` |
| Session expiry | `test_expired_and_idle_sessions_are_rejected_and_deleted`, `test_logout_kills_the_session_on_the_server`, `test_session_fixation_attacker_chosen_token_never_becomes_valid` |
| CSRF | `test_csrf_and_origin_are_enforced`, `test_every_post_endpoint_refuses_a_missing_or_wrong_csrf_token`, `test_login_and_signup_need_the_pre_session_token` |
| File content tampering | `test_tampered_bytes_are_never_served_and_failure_is_logged`, `test_document_without_a_fingerprint_fails_closed` |
| Malicious uploads | `test_spoofed_types_never_become_inline_previewable`, `test_hostile_filenames_cannot_inject_headers_markup_or_paths`, `test_html_upload_is_never_rendered_inline`, size-limit tests |
| Audit modification / deletion | `test_audit_rows_cannot_be_updated_or_deleted`, `test_removing_a_middle_entry_is_detected`, `test_deleting_the_newest_entries_is_detected_via_the_head` |
| Audit-chain verification | `test_chain_verifies_and_detects_tampering`, `test_full_chain_rewrite_passes_verify_but_the_offline_receipt_catches_it` |
| Concurrent audit writes | `test_concurrent_audit_writes_have_no_gaps_or_forks`, `test_concurrent_requests_still_write_exactly_one_entry_per_action` |
| Exactly-one-event | `test_each_action_writes_exactly_one_entry`, `test_if_the_transaction_fails_nothing_is_recorded_and_nothing_is_served` |
| Owner-only audit visibility | `test_owner_sees_only_their_documents_trail`, `test_timeline_filters_pagination_and_scope` |
| Admin permissions | `test_admin_can_manage_any_document`, `test_admin_can_delete_and_sees_everything_but_cannot_read_content`, `test_integrity_center_is_admin_only` |

All tests use independently registered accounts and call the endpoints directly; none clicks a button.

## Do the tests actually fail when the code is wrong? (mutation check)
I introduced 30 deliberate security bugs one at a time into a copy of the code and ran the suite with fail-fast.
**Result: 30 of 30 killed, 0 survived.** The 10 access-control mutants (M01-M04, M06-M09, M15, M25) were also run against
`test_matrix.py` alone and all 10 were killed by it, so the matrix is an independent check, not a duplicate.

| # | Bug introduced | First test to fail |
|---|---|---|
| M01 | stranger can read: no-grant users get content | test_stranger_cannot_reach_a_document_any_way |
| M02 | anyone can manage (share/revoke/delete) | test_non_owner_cannot_share_revoke_or_delete[stranger] |
| M03 | permission level ignored (view can download) | test_view_cannot_download_but_can_preview |
| M04 | revoked grants still count as active | test_revoke_kills_every_path_immediately |
| M05 | grant expiry ignored | test_grant_expiry_is_enforced_on_the_server_and_does_not_replace_revocation |
| M06 | revoke does nothing | test_revoke_kills_every_path_immediately |
| M07 | non-owners can share | test_non_owner_cannot_share_revoke_or_delete[viewer] |
| M08 | non-owners can delete | test_non_owner_cannot_share_revoke_or_delete[viewer] |
| M09 | download needs only view | test_view_cannot_download_but_can_preview |
| M10 | CSRF check disabled | test_csrf_and_origin_are_enforced |
| M11 | audit chain not linked to previous hash | test_chain_verifies_and_detects_tampering |
| M12 | successful download not audited | test_each_action_writes_exactly_one_entry |
| M13 | append-only trigger missing (UPDATE) | test_audit_rows_cannot_be_updated_or_deleted |
| M14 | fingerprint never checked before serving | test_tampered_bytes_are_never_served_and_failure_is_logged |
| M15 | admins can read content without a grant | test_admin_has_no_content_access_without_a_grant |
| M16 | account lockout disabled | test_login_lockout_and_cookie_flags |
| M17 | session expiry/idle timeout ignored | test_expired_and_idle_sessions_are_rejected_and_deleted |
| M18 | recipients see every recipient in the passport | test_recipient_passport_is_limited_to_their_own_view |
| M19 | HTML previewable inline (stored XSS) | test_html_upload_is_never_rendered_inline |
| M20 | permission level not validated on share | test_permission_level_escalation_values_are_rejected[owner] |
| M21 | fingerprint comparison always true | test_tampered_bytes_are_never_served_and_failure_is_logged |
| M22 | password change keeps other sessions alive | test_password_change_signs_out_other_sessions_and_logs_once |
| M23 | responses cacheable (revoked docs replayable) | test_download_level_gets_attachment_with_safe_headers |
| M24 | share lookups not rate-limited | test_share_lookups_are_rate_limited_per_user |
| M25 | deleted documents still served | test_deleted_document_is_gone_for_everyone |
| M26 | cross-site content GET not blocked | test_cross_site_get_of_content_is_not_served_or_logged |
| M27 | uploads not size-limited while streaming | test_streamed_body_without_content_length_is_cut_off |
| M28 | login CSRF check removed | test_login_and_signup_need_the_pre_session_token |
| M29 | NUL guard removed from middleware | test_nul_bytes_are_rejected_before_they_can_reach_the_database |
| M30 | NUL validator removed from form fields | test_nul_bytes_are_rejected_before_they_can_reach_the_database |

Limits of this check: the 30 mutants were chosen by hand, not generated by a mutation tool, so a bug I did not think of
may still survive. It shows that the specific, most important protections are guarded, not that every line is.

## Problems the testing process found (and what I did)
- **A real bug, found only on Postgres:** a NUL byte in a URL or form field (`/documents/a%00b`, `/audit?doc=a%00b`)
  returned HTTP 500, because Postgres drivers refuse NUL while SQLite silently accepts it. Fixed centrally (middleware
  rejects NUL in path/query with 400; database-bound form fields use a validated type -> 422). My first fix did not work:
  FastAPI silently dropped the validator when `Form()` sat outside the `Annotated[...]`. A test caught that, and a mutation
  check now guards both layers.
- **Vacuous tests I wrote and then removed:** an assertion ending in `or True`, and cookie-based "this token is rejected"
  tests that would have passed even if the cookie was never sent. The cookie tests now include a control that proves a valid
  cookie presented the same way is accepted.
- **Test mistakes (the application was right):** rate-limit buckets reused across assertions, a user created after the
  fault injector was armed, an audit count taken before a login that legitimately writes an entry.
- SQLite foreign keys were off by default; they are now enabled so local runs enforce what Postgres enforces.

## Documentation is checked too
- `python scripts/check_docs.py` verifies that every test named in THREATS.md, TESTING.md and PROMPTS.md exists, every
  `file::function` reference is real, the README route table matches the 27 real routes in both directions, the README
  environment-variable table matches what the code reads, and the test-case and mutant counts are right. It was given a
  negative control (deliberate errors in a copy of the docs): all were caught.
- `python scripts/smoke_walkthrough.py URL` is a black-box version of the evaluator flow over real HTTP (25 checks). It
  passed against a freshly unpacked copy of the project in a clean virtualenv that followed the README steps exactly;
  `pytest` in that environment gave 169 passed, 2 skipped. A fresh install resolved slightly newer library versions
  (FastAPI 0.166, Uvicorn 0.56) than the ones used in development (0.165, 0.55), and nothing broke.

## What is NOT covered
- No automated browser tests in the suite. The UI was checked by hand in Chromium (see THREATS.md for what that did and
  did not show); PDF rendering could not be verified in the available browsers.
- No load, soak or timing-attack tests; no fuzzing beyond the injection and NUL cases above.
- Nothing has run against a hosted database or a deployed URL yet.
- Mutation testing was manual and partial (see above).
