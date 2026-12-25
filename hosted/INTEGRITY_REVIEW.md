# Hosted ledger integrity review (2026-12-23)

Scope: `hosted/server.py`, `hosted/store.py`, `hosted/schema.postgres.sql`, and the role/grant files under
`hosted/lightsail/` that the deployed host uses. Everything below was established by reading the code and by
tests run on a local machine against SQLite and a throwaway local PostgreSQL database. No production system,
remote database or cloud account was contacted.

This review describes what the code does. It makes no claim of cryptographic proof, regulatory compliance or
legal admissibility. The hash chain is a tamper-evidence aid, not a signature.

## Guarantees as tested

VERIFIED: a test shows it and a mutation of the protecting code makes that test fail.
FAILED: a test showed the guarantee did not hold before this review (fixed here unless noted).
NOT VERIFIED: no test, or the property does not exist.

| Area | What the code actually does | Status | Evidence (`hosted/test_integrity_review.py` unless noted) |
|---|---|---|---|
| API keys | Every route needs `Authorization: Bearer <key>`. The server stores only unsalted `sha256(key)` and looks the hash up. Missing, malformed, near-miss, case-changed keys and the stored hash itself all get the same 401 body. Unauthenticated requests write nothing, including no access-log row. | VERIFIED | `Auth.test_bad_missing_and_malformed_keys_get_identical_401_and_no_access`; M2 |
| Key storage | Unsalted SHA-256 is adequate for the CLI's keys (`vk_` + 32 random bytes). It would not be adequate for human-chosen keys; `add_tenant`/`rotate_key` accept any string. | VERIFIED (storage) | same test |
| Tenant isolation | Every query filters by the authenticated tenant. Another tenant's run ids return the same 404 as missing ones, so guessing reveals nothing. A tenant cannot extend, verify, export or attach a verdict to another tenant's chain; run ids are per-tenant namespaces. | VERIFIED | `Isolation.*`; M1 |
| Ingestion | One transaction per batch. The server recomputes each hash; a stale `prev_hash` returns 409 with the current head; a wrong client hash returns 400; any error rolls back the whole batch (events, runs, verdicts). | VERIFIED | `Idempotency.*`, `Inputs.test_malformed_bodies…`, `test_hosted.test_chain_enforcement_409`; M5, M6 |
| Input validation | Event `run_id,type,at,clock_source,payload_json` must be strings. `evidence_hash` was not checked: `5` was accepted, stored as the text `"5"`, and the tenant's chain then failed verification forever. Run and verdict fields are only checked for presence; the verdict enum is a CHECK constraint. `at` is not checked as a time; `payload_json` is not checked as JSON. | FAILED, fixed (F2) | `Inputs.test_evidence_hash_must_be_string_or_null`; M12 |
| Idempotent resubmission | Re-sending an identical batch, with or without `hash`, or any already-stored event, returns 409 and the current head; nothing is duplicated. It is not "200, already stored": a client treats 409 with `head` equal to its own last hash as success. `verify push` avoids this by reading the head first. | VERIFIED | `Idempotency.test_identical_resubmission…`; M5 |
| Concurrent writes | Postgres: `SELECT … FOR UPDATE` on the tenant row inside the append transaction, then the head is re-read; the `(tenant_id, seq)` primary key is a second barrier, so even without the lock a race fails with an error, never a fork. SQLite: `BEGIN IMMEDIATE` plus a process lock. 4 processes × 20 appends and 6 threads × 8 appends through a pooled store gave one contiguous chain with only 201/409 outcomes. | VERIFIED | `Concurrency.test_processes_racing…` (SQLite and PG), `Concurrency.test_pooled_store_threads…` (PG); M3, M4 |
| Read isolation | Without `psycopg_pool` (or with `VERIFY_DB_POOL=1`, which CI uses) one connection is shared, and reads did not take the lock, so another thread's read ran inside an open write transaction and saw uncommitted rows. | FAILED, fixed (F4) | `Concurrency.test_reader_never_sees_another_requests_open_transaction`; M14 |
| Timestamps | `at`, `clock_source` and `run.started_at` are the client's claim, unvalidated; `verdict.at` is copied from the client's event. Only `access_log.at` and `tombstone.purged_at` are server time. Retention and `?since=` compare client strings as text, so an event sent today with `at="1970…"` is purged at the next retention run. | NOT VERIFIED (no server time exists) | `Inputs.test_client_supplied_time_is_trusted_for_retention` |
| Hash chain | `hash = sha256(prev_hash + json.dumps({run_id,type,at,clock_source,payload_json,evidence_hash}, sort_keys=True))`, per tenant from `""`. Not covered: `seq`, `tenant_id`, `payload_sha256` (derived), and the `run`, `verdict`, `tombstone`, `tenant` and `access_log` tables. `verify-chain` checks linkage for every event, plus payload digest and full recompute where the payload exists, and requires a tombstone where it does not. | VERIFIED as described | `Tamper.test_tamper_matrix`; M7–M10 |
| Tamper detection | See the matrix below. | partly | `Tamper.test_tamper_matrix` |
| Append-only | The schema gives the app role SELECT/INSERT only (plus REVOKE). Owner UPDATE/DELETE is stopped by row triggers on 5 tables, payload deletes need a tombstone, and TRUNCATE is stopped on 5 tables. `event_payload` has no TRUNCATE trigger: the owner can truncate it (the chain then reports the break). A superuser or the owner can disable triggers; nothing in the database prevents that. | VERIFIED (app role, owner triggers); gap noted | `Tamper.test_runtime_role_cannot_modify…`, `Tamper.test_owner_can_truncate_event_payload…`; M15, M16 |
| Tombstones | `purge` inserts the tombstone and deletes the payload in one transaction; event rows and hashes stay. For tombstoned events only linkage is checked, so their other fields can be edited undetected, and a fake tombstone plus payload delete looks exactly like retention. | VERIFIED; limits noted | `test_hosted.test_purge_keeps_chain_valid`, matrix |
| Access log | Each authenticated request appends (tenant, server time, method, path, status), readable only by that tenant. It is written in a separate transaction after the request ran: if that insert fails, the client gets no response although its write committed. Not chained. | VERIFIED (scoping, not-logged-on-401) | `test_hosted.test_access_log_and_key_rotation`, `Auth.*` |
| Export | JSONL of the tenant's events plus `{"chain_head"}`; `X-Signature` is HMAC-SHA256 of the exact body with one server-wide `VERIFY_EXPORT_KEY`. The head line and `X-Chain-Head` were read by separate later queries, so a concurrent append produced a signed export whose head did not match its own last event. | FAILED, fixed (F3) | `Export.test_export_head_matches…`; M13 |
| Offline export check | `verify ledger verify` (`verify.core.verify_export`) recomputed tombstoned events from a null payload, so any export taken after retention failed offline verification. It now checks their place in the chain and lists them; the command says what cannot be checked. | FIXED after 0.5.0 (not yet on PyPI) | `Export.test_export_with_tombstones_verifies_offline`, `TestErasedContent` |
| Errors | Malformed bodies (bad JSON/UTF-8, wrong types, deep nesting, constraint violations) get a 400 JSON body with no traceback. Database messages are echoed (constraint names and the caller's own failing row). Database outages on POST are reported as 400, on GET the connection is closed without a response (traceback only in the server log). | VERIFIED (no tracebacks); limits noted | `Inputs.test_malformed_bodies…` |
| Size limits | `Content-Length` over 5 MiB gets 413 before authentication. `Content-Length: -1` made the server read to end of stream with no cap; a non-numeric value dropped the connection with no response; `Transfer-Encoding: chunked` bodies were ignored and answered 201. No per-connection socket timeout. | FAILED, fixed (F1); timeout not fixed | `Inputs.test_body_size_and_framing`; M11 |

### Tamper matrix (direct database edits, bypassing triggers)

| Edit | `GET /v1/verify-chain` | `integrity_check` (no baseline) | with an earlier baseline |
|---|---|---|---|
| change a hashed field (`type`) | broken at that seq | `hash_mismatch` | same |
| change a payload | broken | `payload_sha256_mismatch`, `hash_mismatch` | same |
| change `payload_sha256` only | broken | `payload_sha256_mismatch` | same |
| change a stored `hash` | broken | `hash_mismatch`, `prev_hash_mismatch` | same |
| delete a middle event | broken at next seq | `seq_gap`, `prev_hash_mismatch` | + `events_removed_since_baseline` |
| delete a payload, no tombstone | broken | `payload_missing_without_tombstone` | same |
| swap two events (reorder) | broken | `prev_hash_mismatch` | same |
| delete a tombstoned event | broken (linkage only) | `seq_gap`, `prev_hash_mismatch` | + `events_removed_since_baseline` |
| **truncate the tail** | **ok** | `verdict_not_linked_to_verdict_final_event` only if a verdict pointed into the removed tail | `events_removed_since_baseline` |
| **rewrite history, recompute hashes** | **ok** | **nothing** | `history_changed_since_baseline` |
| **edit a verdict row** | **ok** | `verdict_differs_from_chained_event` | same |
| **verdict row disagrees at ingest** (accepted by the API) | **ok** | `verdict_differs_from_chained_event` | same |
| **edit a tombstoned event's fields** | **ok** | **nothing** | nothing |
| **fake tombstone + delete payload** | **ok** | **nothing** | nothing |
| truncate `event_payload` (owner, no trigger) | broken | `payload_missing_without_tombstone` | same |

Plainly: the chain cannot detect a deleted tail or a consistent rewrite, because anyone with table write access
can compute SHA-256. Only a head obtained earlier and kept elsewhere (a customer's export, or an
`integrity_check` report stored off the server) exposes them, and only for history up to that head. Edits to
the unchained tables (`verdict`, `run`, `tombstone`, `tenant`, `access_log`), to tombstoned events, renumbered
`seq` values or a whole chain moved to another `tenant_id` are invisible to `verify-chain`; `integrity_check`
catches seq gaps, verdict/event disagreement and removal since a baseline, not the rest.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | major | **No anchor for the chain.** Table owner, superuser or the maintenance login (it inherits `verify_owner`) can truncate or rewrite a tenant's history so that `verify-chain` says ok, and the server will HMAC-sign the rewritten export. | Documented. `integrity_check --baseline` detects it after the fact. Recommend storing heads off the server (for example the check's report, or signed heads in write-once storage) on a schedule. |
| 2 | major | **Verdict rows are outside the chain and not checked at ingest.** `/v1/verdicts` and `/v1/runs` serve the `verdict` table, which a client can make disagree with its chained `verdict_final` payload, and which a database edit can change without breaking the chain. | Documented; `integrity_check` reports both. An ingest check is small but changes the API contract for non-`verify` clients, so it is not made here. |
| 3 | major | **Event time is the client's claim.** No server receive time is stored on events; retention and `?since=` use client text. | Documented. Fix needs a new column (for example `received_at`, outside the hash so chains stay compatible): **production migration required.** |
| 4 | major | **Export "signature" is one symmetric key for all tenants.** A customer can verify it only by holding the key that can forge every tenant's export. It proves nothing to a third party. | Documented. An asymmetric signature (published public key) would fix this; not done. |
| 5 | major | `evidence_hash` of the wrong type was accepted and broke the tenant's chain permanently; the operator would see what looks like tampering. | **Fixed (F2).** |
| 6 | minor | Request framing: negative `Content-Length` bypassed the 5 MiB cap (read to EOF), non-numeric dropped the connection, chunked bodies were silently treated as empty (201). Production sits behind a proxy and the migration bridge already rejects these, so exposure depends on the app port staying private. | **Fixed (F1).** |
| 7 | minor | Signed export head could disagree with its own events under concurrent appends. | **Fixed (F3).** |
| 8 | minor | Without a connection pool, reads ran inside other threads' open transactions (dirty reads; a signed export could include rows later rolled back). Production installs `psycopg_pool`; CI's single-connection job and `VERIFY_DB_POOL=1` did not. | **Fixed (F4).** |
| 9 | minor | `event_payload` has no BEFORE TRUNCATE trigger. Detected by the chain, owner-only. | Documented. Fix is one trigger in `schema.postgres.sql`: **production DDL change required.** |
| 10 | minor | Tombstoned events are checked by linkage only; fake tombstones are indistinguishable from retention. | Documented. |
| 11 | minor | Exports taken after retention fail `verify ledger verify` (core library). | Documented; expected-failure test pins it. |
| 12 | minor | Errors: database faults return 400 (clients will not retry correctly); database messages, including the caller's failing row, are echoed; GET-path database failures drop the connection. | Documented. |
| 13 | minor | Access log is written after the action in its own transaction; failed authentication is not logged; the log is not chained. | Documented. |
| 14 | minor | Privileges: `verify_retention` has INSERT on `event` (unneeded); production grants `verify_app` UPDATE(`api_key_sha256`) for the row lock, so the runtime login can replace any tenant's key hash. `pg_advisory_xact_lock` would serialize tenants without any UPDATE grant. | Documented. Changing grants is a **production change.** |
| 15 | minor | No socket timeout in the app's HTTP handler (the bridge uses 30 s): slow clients can hold threads. | Documented (no test written, so not changed). |
| 16 | minor | `purge <tenant> <days>` does not enforce the 30–2555 day contract range; `purge t 0` tombstones everything. | Documented. |
| 17 | minor | A run with several `verdict_final` events gets an arbitrary one for its verdict (`fetchone()` with no ORDER BY). | Documented. |
| 18 | minor | `hosted/README.md` "Known v0 limits" is stale: the access log, key rotation and Postgres tests all exist now. | Documented. |

No critical finding: no cross-tenant read or write, authentication bypass, chain fork or traceback leak was found.

## What changed

- `hosted/server.py`: reject negative or non-numeric `Content-Length` and any `Transfer-Encoding` with 400 (F1);
  build the export's `chain_head` and `X-Chain-Head` from the exported events (F3).
- `hosted/store.py`: `evidence_hash` must be a string or null (F2); without a pool, `PostgresStore.q()` holds a
  re-entrant lock so no thread reads inside another's transaction (F4).
- New `hosted/integrity_check.py` (read-only operator check) and `hosted/test_integrity_review.py` (20 tests).
- No schema, grant or data migration. F1–F4 take effect only when a release containing them is deployed.

## Mutation checks

Each protection was removed in a copy of the code, the named tests were run and had to fail, and the file was
restored byte for byte (harness kept out of the repo; every row below can be reproduced by hand).

| # | Mutation | Result |
|---|---|---|
| M1 | run lookup without `tenant_id=?` | killed (Isolation) |
| M2 | 401 guard disabled | killed (Auth) |
| M3 | Postgres `lock_tenant` made a no-op | killed (both concurrency tests, PG) |
| M4 | SQLite `BEGIN IMMEDIATE` → `BEGIN` | killed (multi-process, SQLite) |
| M5 | append's `prev_hash != head` check removed | killed (Idempotency) |
| M6 | append's client-hash check removed | killed (Inputs) |
| M7 | `verify_chain` linkage check removed | killed (matrix: delete tombstoned event) |
| M8 | `verify_chain` payload digest check removed | killed (matrix: edit `payload_sha256`) |
| M9 | `verify_chain` hash recompute removed | killed (matrix: edit field, edit stored hash) |
| M10 | missing-payload-needs-tombstone check removed | killed (matrix, owner TRUNCATE test) |
| M11–M14 | each fix F1–F4 reverted | killed (its test) |
| M15 | append-only row trigger not created | killed (owner trigger test, matrix via `integrity_check`) |
| M16 | `GRANT UPDATE ON event TO verify_app` after the REVOKE | killed (runtime-role test, matrix via `integrity_check`) |
| M16b | REVOKE line removed | survived, as expected: the GRANT already gives only SELECT, INSERT; the REVOKE only matters on a database with older grants |
| M17–M19 | `integrity_check` seq-gap, baseline-history and verdict cross-checks removed | killed (matrix) |

A first version of M16 put the GRANT before the schema's REVOKE; it survived because the REVOKE cancelled it,
which is the REVOKE doing its job.

## How to run

From `verify/`:

```sh
# SQLite (no setup)
PYTHONPATH=src:. python3 -m unittest hosted.test_integrity_review hosted.test_hosted -v

# PostgreSQL: a throwaway UTF8 database whose name ends in _test; its public schema is wiped per test.
# The fixture also creates NOLOGIN roles verify_app and verify_retention in that cluster if missing.
createdb -E UTF8 -T template0 verify_review_test
VERIFY_TEST_PG_DSN=dbname=verify_review_test PYTHONPATH=src:. python3 -m unittest hosted.test_integrity_review hosted.test_hosted -v
dropdb verify_review_test
```

The Postgres tamper tests need a superuser on the throwaway database (`session_replication_role`). If
`psycopg_pool` is not installed, the pooled-store test uses a small stand-in pool (one real connection per
checkout) so the store's pooled code path still runs against real PostgreSQL.

Integrity check, on the server, as the postgres OS user, once a release containing `hosted/integrity_check.py`
is deployed (it only reads):

```sh
sudo -u postgres env PYTHONPATH=/opt/verify/current/src:/opt/verify/current \
  /opt/verify/current/.venv/bin/python -m hosted.integrity_check --output /var/lib/postgresql/ledger-check-$(date +%F).json
# later runs: add --baseline <previous report>; copy each report off the server so a rewrite cannot also rewrite it
```

Exit 0 means no problems, 1 means problems (one `PROBLEM <code> tenant=<id> at=<seq>` line each), 2 means it could
not run. It uses one REPEATABLE READ, READ ONLY transaction with a 5 s lock timeout, never selects API key hashes,
and prints or saves only tenant ids, counts, sequence numbers, head hashes and problem codes. It also reports
missing or disabled append-only triggers and any UPDATE/DELETE/TRUNCATE privilege held by `verify_app`. Avoid
running it during schema changes: its snapshot would make DDL wait.

## Limitations of this review

- Local PostgreSQL was 14; production runs 16. CI runs `test_hosted` on 16, not these tests.
- `psycopg_pool` was not installed locally; the pooled path ran through the stand-in, not the real pool.
- The local test schema is applied by a superuser; the real `verify_runtime` login and production grants were
  not exercised (that is `hosted/lightsail/runtime_role_checks.py`, run on the host).
- The production database was not read, so whether existing chains already contain a finding-5 break is
  unknown. Running `integrity_check` once on the server answers that.
- Proxy behaviour (Caddy, the migration bridge) for the framing cases was read from code and configuration, not
  tested.
- `seq` renumbering and moving a whole chain between tenants were reasoned about, not tested.
