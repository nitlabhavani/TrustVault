# PROMPTS.md: AI usage log

> **READ THIS FIRST (to the candidate).** This file was drafted by Claude from the real conversation used to build the
> project. The prompts quoted below are the exact messages that were sent in that conversation. Before submitting you
> must (1) read every entry and confirm it matches what actually happened, (2) rewrite it in your own words, (3) add any
> prompts you used anywhere else (other tools, other chats, search), and (4) be ready to explain each entry live. Delete
> anything that is not true for you. Nothing here was invented; if you did something differently, correct it.

## How the work was done
One AI assistant (Claude) in a single conversation, working phase by phase from the candidate's own master prompt. The
candidate wrote the problem framing and the master prompt, chose the stack to keep, and decided when to move to the next
phase. Claude wrote the code, ran the tests and experiments in a sandbox, and wrote the documents. **The only prompts
in this conversation are the 14 messages below.** Test numbers quoted are from real runs in that sandbox.

| # | Exact message | Attachment |
|---|---|---|
| 1 | `snovasys problem statement` | the hiring-challenge problem statement |
| 2 | `start the working process` | |
| 3 | the **MASTER DEVELOPMENT PROMPT: TRUSTVAULT** (opens with "Act as a Senior Application Security Engineer, Backend Architect, Full-Stack Developer, UI/UX Designer and Security Tester." and ends "Start with PHASE 1. Inspect the complete uploaded ZIP before writing or modifying code. Do not jump directly into implementation.") | the same problem statement |
| 4 | `phase2` | |
| 5 | `phase3` | |
| 6 | `Continue` | |
| 7 | `phase4` | |
| 8 | `Continue` | |
| 9 | `Phase5` | |
| 10 | `Continue` | |
| 11 | `phase6` | |
| 12 | `Continue` | |
| 13 | `Phase7` | |
| 14 | `Continue` | |

*(Paste the full master prompt into a file such as docs/prompts/master-prompt.md if you want the complete text in the repository.)*

---

## Task 1: First working version
- **Prompt:** #1 `snovasys problem statement` (with the problem statement), then #2 `start the working process`.
- **What the AI generated:** A plan (stack, schema, how to meet each guarantee), then a FastAPI + SQLAlchemy app with
  sessions, upload, share, revoke, a hash-chained audit log with database triggers, and 22 tests.
- **What was wrong or incomplete:**
  1. A test I (Claude) wrote expected a path-traversal filename to survive in `Content-Disposition`; the sanitiser
     actually removes it entirely, which is correct.
  2. The first `THREATS.md` claimed protections (constant-time login, a hashed session token, the `Secure` flag) for which
     no test existed.
  3. The first `PROMPTS.md` contained an entry describing a design decision as if it had been a mistake that happened.
     It had not. It was removed in Phase 1.
- **How it was discovered:** (1) the failing test; (2) and (3) by re-reading the documents against the code in Phase 1.
- **What changed:** The test was corrected (the code was right); unsupported claims were removed or later backed by
  tests; the invented entry was deleted.
- **Verified by:** `test_download_level_gets_attachment_with_safe_headers`, `test_session_token_is_stored_only_as_a_hash`,
  `test_secure_cookie_is_the_default_unless_dev_is_explicit`.

## Task 2: Implementation audit (Phase 1)
- **Prompt:** #3, the master prompt (Phase 1 only: inspect, do not change code).
- **What the AI generated:** A written audit, backed by experiments run against the real code, not just reading it.
- **What was wrong or incomplete in the original code (found by the audit):** concurrent audit writes collided (6 of 80
  failed on SQLite); the share form revealed which emails exist (303 versus 404); the 10 MB limit ran only after the whole
  body had been read; the `Secure` cookie flag depended on an environment variable being set (fail-open); a normal GET
  wrote audit entries; login and sign-up had no CSRF token; `assert` was used for validation; sessions never expired
  server-side; the Postgres path had never been run.
- **How it was discovered:** by running probes (8 threads writing, a probing request, an 11 MB upload, etc.), not by
  inspection alone.
- **What changed:** Fixed in Phase 3.
- **Verified by:** the Phase 3 tests listed below.

## Task 3: Architecture proposal (Phase 2)
- **Prompt:** #4 `phase2`.
- **What the AI generated:** Proposed migrations, modules, pages and a phase plan.
- **What was wrong or incomplete:** Two parts were not carried out as proposed. The `main.py` router split was never done
  (new code went into separate modules instead), and the proposed migration numbering changed (fingerprint columns moved
  from version 3 to version 4).
- **How it was discovered:** At the end of Phases 3 and 5, when the delivered code was compared with the plan.
- **What changed:** The deviations were reported in those phases' summaries and are reflected in the README's migration table.
- **Verified by:** no test (a planning document); see `migrations/runner.py`.

## Task 4: Security fixes (Phase 3)
- **Prompts:** #5 `phase3`, #6 `Continue`.
- **What the AI generated:** Fixes for the audit findings (row-locked `audit_head`, streaming body limit, fail-closed
  cookies and configuration, pre-login CSRF token, session idle expiry, rate limits, cross-site GET guard) and 20 new tests.
- **What was wrong or incomplete:**
  1. A tamper-test helper failed only when run after the concurrency test, and stopped failing when a debug print was
     added. Cause: SQLite checks `CREATE TRIGGER` names against a per-connection schema cache that only refreshes on a
     read, so a pooled connection thought a dropped trigger still existed.
  2. The new 413 middleware sent one response body per chunk the inner stack emitted, so the client saw "body after
     response completed".
  3. My first attempt to find which test caused (1) used a `-k` pattern that did not match the real test name, so it
     "passed" for the wrong reason.
- **How it was discovered:** (1) by bisecting and then replaying the helper step by step with printed state; (2) by the
  test client's error message; (3) by noticing only one test had been selected.
- **What changed:** The helper now reads before issuing DDL; the middleware answers once; the bisect was redone.
- **Verified by:** `test_concurrent_audit_writes_have_no_gaps_or_forks` (80 of 80 succeed; a negative control without the
  lock failed 65 of 80 on Postgres), `test_streamed_body_without_content_length_is_cut_off`,
  `test_deleting_the_newest_entries_is_detected_via_the_head`. First real PostgreSQL 16 run: 42 tests passed.

## Task 5: Fingerprint, passport, timeline, Integrity Center, checkpoints (Phase 4)
- **Prompts:** #7 `phase4`, #8 `Continue`.
- **What the AI generated:** Migration version 4 (with a fingerprint backfill), `integrity.py`, `passport.py`, the Audit
  integrity centre, a restricted-database-role script, and 24 new tests.
- **What was wrong or incomplete:**
  1. A walkthrough test expected a second `share` event when raising view to download. That became `permission_change`
     on purpose (the master prompt asks for permission changes to be tracked separately), so the expectation was updated.
  2. A Postgres test failed on cleanup because an earlier manual experiment had left grants for the same role in another
     database (roles are cluster-wide).
  3. My packaging command built the zip even though a test had failed (commands were chained with `;`).
- **How it was discovered:** by the failing assertion; by reading the Postgres error; by seeing "1 failed" printed before
  "zipped".
- **What changed:** The expectation was changed knowingly and explained; the scratch database and role were dropped; the
  packaging step was gated on both test suites passing.
- **Verified by:** `test_tampered_bytes_are_never_served_and_failure_is_logged`,
  `test_full_chain_rewrite_passes_verify_but_the_offline_receipt_catches_it` (shows `verify` being fooled),
  `test_restricted_role_cannot_touch_audit_tables_even_though_it_can_write_normally`, plus three deliberate breakages
  (skip the fingerprint check, ignore expiry, show every recipient) that the tests caught.

## Task 6: Dashboard, access control centre, UI (Phase 5)
- **Prompts:** #9 `Phase5`, #10 `Continue`.
- **What the AI generated:** A stylesheet, 12 templates, `stats.py`, `routes_pages.py`, a strict CSP, and 20 new tests.
- **What was wrong or incomplete:**
  1. Login still redirected to `/documents`, not the new Overview.
  2. The six dashboard figures wrapped as 5 plus 1; the mobile nav scrolled sideways with no hint.
  3. The PDF preview was blank in a real browser. An experiment (one valid PDF, five CSP variants, two Chromium modes)
     showed **every variant blank, including the control with no CSP**, so the sandbox's Chromium cannot render PDFs and
     the experiment could not show whether the CSP matters.
  4. Two rate-limit tests reused a bucket the earlier requests had already filled (the limiter was right).
  5. A throwaway PNG generator in a demo script had a typo.
- **How it was discovered:** by running the app in Chromium and reading screenshots and console output; (4) by failing tests.
- **What changed:** Redirect, grid and nav fixed; PDFs now get a permissive policy as a precaution plus an "open in own
  tab" fallback; the PDF gap is recorded as **unverified** in THREATS.md T23 and README Limitations; tests corrected.
- **Verified by:** browser run (no console errors or CSP violations; no horizontal overflow at 390 px; image and text
  previews render; views were counted once per page load: 1, 4, 1), `test_every_page_sends_the_strict_csp_and_has_no_inline_style_or_script`,
  `test_overview_numbers_are_the_real_numbers`, `test_new_user_sees_honest_empty_states_not_fake_numbers`.

## Task 7: Full test suite (Phase 6)
- **Prompts:** #11 `phase6`, #12 `Continue`.
- **What the AI generated:** A comparison of the suite against the master prompt's list, an authorization matrix (48 cases),
  about 40 gap-closing tests, a hand-picked mutation check (30 mutants), and TESTING.md.
- **What was wrong or incomplete:**
  1. **A real bug:** a NUL byte in a URL (`/documents/a%00b`) returned HTTP 500 on PostgreSQL; SQLite hid it.
  2. My first fix did not work: FastAPI silently dropped my validator because `Form()` sat outside the `Annotated`.
  3. Tests I wrote that proved nothing: an assertion ending `or True`, and cookie-rejection tests that would pass even if
     the cookie were never sent.
  4. Test mistakes where the app was right (a user created after the fault injector was armed; an audit baseline taken
     before a legitimate login entry).
- **How it was discovered:** (1) only by running the same suite on real PostgreSQL; (2) by the test written for the fix;
  (3) by re-reading the new tests; (4) by failing assertions.
- **What changed:** NUL bytes are rejected centrally (400) and by a validated form type (422); the vacuous assertion was
  rewritten; cookie tests now include a control showing a *valid* cookie presented the same way is accepted; SQLite
  foreign keys were enabled.
- **Verified by:** `test_nul_bytes_are_rejected_before_they_can_reach_the_database`, `test_authorization_matrix`,
  `test_if_the_transaction_fails_nothing_is_recorded_and_nothing_is_served`, `test_session_fixation_attacker_chosen_token_never_becomes_valid`.
  Results: 169 passed (2 skipped) on SQLite, 170 passed (1 skipped) on Postgres 16, 96% coverage, 30 of 30 mutants killed.

## Task 8: Documentation (Phase 7)
- **Prompts:** #13 `Phase7`, #14 `Continue`.
- **What the AI generated:** The README, THREATS.md (39 threats with attack, defence, code, tests and remaining
  limitation), this file, `.env.example`, split `requirements*.txt`, `scripts/smoke_walkthrough.py` (25 black-box checks
  over HTTP) and `scripts/check_docs.py` (checks the documents against the code).
- **What was wrong or incomplete:**
  1. My first route listing (to build the README route table) showed 15 routes instead of 27: this FastAPI version wraps
     included routers in lazy objects that my loop skipped.
  2. My first `check_docs.py` contained a leftover garbled line and did not even parse.
  3. Writing the "remaining limitations" honestly exposed weaknesses the earlier tables had glossed over: an admin can
     share a document *with themselves* (it is logged, not prevented); there is **no email verification**, so an
     attacker can register an address before its owner and receive documents shared to it; a "view" user can still save
     what a browser displays (including via a PDF viewer's save button); the fingerprint lives in the same database as
     the bytes; there is no per-user storage quota.
  4. A fresh install resolved newer library versions (FastAPI 0.166, Uvicorn 0.56) than I had developed against (0.165, 0.55).
- **How it was discovered:** (1) by comparing the count with the tests that pass for those pages; (2) by running it;
  (3) by writing the limitation for each threat; (4) by installing into a clean virtualenv.
- **What changed:** Routes are now read recursively; the checker was fixed and given a **negative control** (deliberate
  errors in a copy: a missing test, a bogus code reference, a missing route row, a mistyped variable, all caught);
  the weaknesses in (3) are written into THREATS.md and the README; the README steps were followed in a clean virtualenv.
- **Verified by:** `python scripts/check_docs.py` (27 routes, 12 environment variables, 171 test cases, 30 mutation rows
  all match); the clean-environment run: README quick-start then `scripts/smoke_walkthrough.py` passed 25 of 25 against
  a real server, and `pytest` gave 169 passed, 2 skipped on the newer libraries.
- **Secret scan (supports THREATS.md T39):** the working tree (56 files) contains no private keys, cloud keys or tokens and
  no real database URLs. Hits were placeholders (`user:pass@host` in the README) and test-only values (a throwaway
  role password in one test; fixture credentials and a test signing key in `tests/conftest.py`). **Git history was not
  scanned: the sandbox had no repository.** Scan the full history before making the repository public.

---

## What the AI was most often wrong about (the pattern)
1. **Tests that could not fail.** Vacuous assertions and "rejected" checks that never sent the thing being rejected. The
   fix was controls (prove the good case works first) and mutation checks (break the code on purpose).
2. **SQLite hiding Postgres behaviour.** The NUL-byte bug and the trigger-cache surprise only appeared when the same
   suite ran on both.
3. **Claims ahead of evidence.** Documentation that listed protections nobody had tested, or a PDF preview that "should"
   work. Each was either backed by a test or relabelled as unverified.
4. **Incomplete first listings.** The route table and the first fix for NUL bytes both looked complete and were not.

## Still true, said plainly
- No live deployment has been tested yet.
- PDF rendering has not been verified in any real PDF viewer.
- The mutation check used 30 hand-picked mutants, not a mutation-testing tool.

## For the live walkthrough (things you should be able to explain without notes)
`app/authz.py::authorize` (the decision table); why revocation is immediate; how `audit.record` and the `audit_head`
row give "exactly one entry, no forks"; what `verify()` can and cannot detect and why the offline receipt exists; why the
fingerprint check happens after authorization; why unrelated users get 404 and recipients 403; what happens if the commit
fails after the audit write; and each limitation listed in THREATS.md.
