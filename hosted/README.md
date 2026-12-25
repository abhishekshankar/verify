# Verify hosted ledger v0

Multi-tenant, append-only, hash-chained evidence ledger (docs 03 and 07 in `04-preproduction/`).
Stdlib-only server; Postgres driver loads only if `psycopg` is installed.

**Deployed** at `https://ledger.optimise.work`: one EC2 instance in us-west-2 (Ubuntu 24.04, PostgreSQL 16 on the
same host, Caddy for TLS, pgBackRest backups to S3), built and run as described in `lightsail/README.md` and
`lightsail/POST_CUTOVER.md`. Operations (release, monitoring, recovery) are documented in the private site repository.
The "Deploying to AWS us-east-2" section below is the original plan (RDS/ECS) and is **not** what runs.

| File | What |
|---|---|
| `store.py` | Storage: `Store` (SQLite, default) and `PostgresStore`. Chain check, retention purge. |
| `server.py` | HTTP API + admin CLI (`add-tenant`, `rotate-key`, `add-reader-key`, `revoke-reader-key`, `purge`, `serve`). |
| `engineering.py` | The verdict of one engineering candidate, from the record. |
| `client.py` | Alias for `verify.push`; use `verify push ledger.db --to URL` (key in `VERIFY_HOSTED_KEY`). |
| `schema.postgres.sql` | Postgres schema, append-only triggers, role grants. |
| `test_hosted.py` | `PYTHONPATH=src:. python3 -m unittest hosted.test_hosted -v` (from `verify/`). |

## API (all require `Authorization: Bearer <tenant key>`; keys stored only as sha256)
A tenant key reads and writes. A reader key (below) opens `GET /v1/engineering-verdicts/...` only.
- `POST /v1/events` `{"events":[...], "runs":[...], "verdicts":[...]}`: atomic batch. Server recomputes
  `sha256(prev_hash + canonical_json(row))`; `prev_hash` not equal to head returns **409** (with current head); a sent `hash` that
  does not match the recomputed one returns **400**. Same rule as `verify.core.Ledger`, so pushed local chains keep their hashes.
- `GET /v1/runs/{run_id}`: run, its events and verdict.
- `GET /v1/verdicts?since=<ISO-8601>`
- `GET /v1/export`: JSONL of events, last line `{"chain_head":...}`. Header `X-Signature: hmac-sha256=<hex>` over the exact body,
  keyed by `VERIFY_EXPORT_KEY`.
- `GET /v1/verify-chain`: `{"ok", "head", "events", "tombstoned"}`.
- `GET /v1/engineering-verdicts/{candidate sha256}` (64 lowercase hex): the document `verify engineering read` prints for the same
  record (`docs/GIT-CHANGE.md`), for the newest check of that candidate. **404** `{"error": "no verdict"}` if there is none, or if the
  newest check has not finished or not arrived completely: an older PASS does not speak for it.
  `result` is INCONCLUSIVE and `chainIntact` false when the chain is broken, when **any** event of the tenant had its payload purged,
  when the verdict row is not what this run's own `verdict_final` event says, when the claimed candidate does not have the requested
  hash, or when the record names no evidence or contract hash.
  The server **cannot** check the evidence files and the body of the contract, because it does not have them, and cannot see that the
  newest events of a ledger were never sent. `verify engineering publish` checks the first two, for every finished check in the ledger,
  before it sends. `verify push` does not, so `POST /v1/events` answers **400** to a finished check of a candidate without the header
  `X-Verify-Publish: engineering`, which only `publish` sends. A reader therefore trusts the holder of the tenant's key, as with every
  record here: the server shows that a record was not changed after it was sent, not that its evidence was true.

## Reader keys
For a product that reads verdicts and must not be able to write one.
- `python -m hosted.server add-reader-key <tenant> <name> [days, default 90]` prints the key (`vr_...`) once. A tenant has one valid key
  per name; for a change without a gap, make one with a second name.
- `python -m hosted.server revoke-reader-key <tenant> <name>` ends it at once. Rotating the tenant's key does not end its reader keys.
- Every route but the one above answers **403** and is in the tenant's access log like other requests (the log names the tenant, not
  the key). An unknown, expired or revoked key gets **401**.
- Postgres: the app role can only look these keys up. Run both commands as the owner role. An existing database gets the table from the
  last block of `schema.postgres.sql`; run only that block (the reason is written there). Until then a `vr_` key answers 503 and
  everything else works as before. `integrity_check` works with and without the table.

## Retention
`python -m hosted.server purge <tenant> <days>` (default policy 400 days; contract range 30 to 2555) writes a tombstone and
deletes the payload. Event rows and hashes stay. For tombstoned events, chain verification checks linkage (`prev_hash`)
and keeps the stored hash plus `payload_sha256`; full recompute applies to events whose payload still exists. Run purge
as the `verify_retention` DB role. The app role cannot delete anything.
After a purge the tenant's engineering verdicts are all INCONCLUSIVE, because the whole chain can no longer be recomputed. Publish the
ledger to a new tenant, or do not purge a tenant that is read this way.

## Env
- `VERIFY_EXPORT_KEY`: HMAC key (required), or `VERIFY_EXPORT_KEY_FILE`, a file that holds it. The live server reads
  the file: it gets the key from SSM Parameter Store, not from Secrets Manager (`lightsail/README.md`).
- `VERIFY_DATABASE_URL`: `postgres://...` for RDS, otherwise a SQLite path (default `hosted.db`).

## Deploying to AWS us-east-2 (original plan, not used)
Option A, ECS Fargate (recommended):
1. RDS Postgres 16 in us-east-2, private subnets, encryption at rest (KMS), automated backups, Multi-AZ when paid tiers start.
2. As the master user: create roles `verify_app` and `verify_retention`, then `psql -f hosted/schema.postgres.sql`.
3. Secrets Manager: `VERIFY_EXPORT_KEY` (32+ random bytes) and `VERIFY_DATABASE_URL` for `verify_app`.
4. `docker build -f hosted/Dockerfile -t verify-hosted .` from `verify/`, then push to ECR in us-east-2.
5. ECS service on Fargate (0.25 vCPU / 0.5 GB is enough for v0), secrets injected from Secrets Manager, behind an ALB
   with an ACM certificate (TLS only; the app speaks plain HTTP inside the VPC). Security group: ALB to task 8080, task to RDS 5432.
6. Retention: EventBridge scheduled ECS task, daily, `python -m hosted.server purge <tenant> <days>` per tenant, with
   `VERIFY_DATABASE_URL` for `verify_retention`.
7. Tenants: one-off ECS task `python -m hosted.server add-tenant <id>`; the key prints once. Send it to the customer out of band.

Option B, single EC2 + RDS: same RDS steps; run the container on a t4g.small with an IAM instance role reading the
secrets, Caddy or nginx in front for TLS, systemd to restart it. Cheaper, but one box with no rolling deploys.

## Known v0 limits
- The SQLite backend allows one writer per process (global lock). Postgres uses `SELECT ... FOR UPDATE` on the tenant row with a single connection; add `psycopg_pool` when you need real load.
- No access_log table yet (doc 03 lists it); add it before the first customer.
- No key rotation endpoint. The `tenant` table is insert-only, so rotation needs a migration-role operation.
- The Postgres backend is untested here (no database was available). The SQL mirrors the tested SQLite schema.
