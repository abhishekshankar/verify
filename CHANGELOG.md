# Changelog
## Unreleased
- `verify engineering`: checks one code change against what was authorized: exact commits, only the allowed files, the project's tests and own examples in closed containers. See `docs/GIT-CHANGE.md`
- `verify engineering publish`: sends a ledger whose verdict on one candidate is whole to the hosted ledger, and reads the verdict back. The `verify` command now starts in the new package `verify_cli`; `python -m verify` is unchanged and does not have `publish`
- Hosted: `GET /v1/engineering-verdicts/{candidate sha256}`, and reader keys (`add-reader-key`, `revoke-reader-key`) that open this route only. `POST /v1/events` takes a finished check of a candidate from `verify engineering publish` only, not from `verify push`. An existing Postgres database needs the last block of `hosted/schema.postgres.sql`
- Fixed: `verify engineering read` gave PASS for a record whose run had been pointed at a copy of the contract under another name; it now gives INCONCLUSIVE, as `publish` and the hosted route already did. It also reads the record in one view, so an entry written by someone else during the reading no longer turns a sound PASS into INCONCLUSIVE
- `verify ledger verify` accepts an export of a hosted ledger in which old events had their content erased, and lists them: their place in the chain is checked, the rest of such a line cannot be. In code: `verify_export(lines, erased=[])`; without the list such an export still fails

## 0.5.0 (2026-12-24)
- `rest`: a reader for any JSON REST API, described in the contract (`source`: url, credential, JSON Pointers). GET only, https only (http for localhost), redirects not followed, claim values percent-encoded. The operator sets the host (`JIRA_VERIFY_HOST`), and a credential goes only to the host of its own system. A field that is absent blocks unless the contract calls it optional, so a typo cannot pass a check
- `sql`: a reader for SQLite and PostgreSQL (`pip install 'verify-outcomes[postgres]'`), one read-only SELECT with bound values; two rows for one record block
- Contracts and `verify init` for Salesforce cases, Jira issues, Google Sheets cells and a SQL order. Tested against a local web server, SQLite and PostgreSQL; no live run against Salesforce, Jira or Google yet
- MCP server: `VERIFY_CONTRACTS_DIR` limits contracts to one folder. `rest` and `sql` contracts are refused without it, because the calling agent must not decide what is read
- A claim with `null` in a field the contract uses is refused: it would equal an empty field in the system and pass
- Fixed: `gt` and `lt` on two texts compared letters, so the amount `"100.00"` was `lt "20.00"` and passed. Numbers given as text are now compared as numbers, exactly (`9007199254740993` is not `9007199254740992`), and times as times
- `blocked` instead of a guess or an error: `gt` and `lt` on anything but two numbers or two times of one kind; a time with a zone against one without; `true` against `1`; two texts that are one number written differently (`"7"`, `"007"`)
- MCP server: `VERIFY_LEDGER` fixes the ledger, so the calling agent cannot choose it
- A check without `value` is refused, except for `exists`; `preconditions` and `forbidden` may be left out
## 0.4.3 (2026-11-08)
- Comparisons treat a numeric string as a number when the other side is a number (`"749.95"` == `749.95`). A correct Shopify refund claim sent with the amount as text failed live.

## 0.4.2 (2026-11-08)
- HubSpot: dedupe company associations. The v3 API lists one company twice (labelled and unlabelled), which made true claims fail. Found in the first live run on 2026-11-08; live pass, fail, not_observed and write-refused (403) now confirmed

## 0.4.1 (2026-11-07)
- CI runs the LangGraph example through a real compiled graph (`REQUIRE_LANGGRAPH=1`)

## 0.4.0 (2026-11-07)
- Claims missing a field the contract needs are rejected before any readback (`check` exits 2)
- `verify check-batch` for JSONL claim files
- `verify push`: upload a local ledger to the hosted API (`VERIFY_HOSTED_KEY`)
- Hosted: pooled Postgres connections (`VERIFY_DB_POOL`); fixed concurrent SQLite access; DSN from `VERIFY_DB_*`
- Hosted: Terraform for AWS us-east-2 (`hosted/deploy/`, validate only); Docker smoke test in CI

## 0.3.0 (2026-11-07)
- Hosted ledger: access log, key rotation, UTF8 guard; tested on Postgres in CI
- Static landing site (site/) with a manual GitHub Pages workflow
- Intercom conversation adapter and contract `conversation.closed_with_reply.intercom` (`INTERCOM_VERIFY_TOKEN`, pinned `Intercom-Version`)
- Shopify refund adapter (Admin GraphQL, pinned API version) and contract `refund.issued.shopify` (`SHOPIFY_SHOP`, `SHOPIFY_VERIFY_TOKEN`, `read_orders` only)
- `verify init intercom|shopify`; both adapters in `verify selfcheck`

## 0.2.0 (2026-11-07)
- Python API `verify.check()`
- `Blocked(retry_after=)` with capped exponential backoff
- HubSpot deal adapter and contract
- `verify init`, `verify --version`
- `verify ledger export` / `verify ledger verify` (offline tamper check)
- Docs: adapters, contracts

## 0.1.0 (2026-11-07)
- Five verdicts, hash-chained SQLite ledger, Stripe and Zendesk adapters, `check` / `validate` CLI
