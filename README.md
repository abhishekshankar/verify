# Verify

Your agent says "done". Verify checks the system of record.

AI agents and automations report success from their own logs. Verify ignores the claim, reads the
system of record back with a **separate read-only credential**, and returns one of five verdicts.
Anything it can't confirm fails closed.

![Verify demo: agent claims 3/3 refunds, Stripe confirms 1/3](docs/verify-demo.gif)

```
Agent says:      3/3 "Refund issued ✅"
Verify (Stripe test mode, independence=full):
  PASS          L2
  FAIL          L2   refund.amount 2500 ≠ 5000
  NOT_OBSERVED  L1   refund never reached Stripe
Verified success rate: 1/3   hash chain intact: True
```
Real output, Stripe test mode, 2026-11-07. The same run on Zendesk: 1/3.

## Verdicts
| Verdict | Meaning |
|---|---|
| `pass` | every postcondition observed in the system of record |
| `fail` | a postcondition observed false, or a forbidden side effect observed |
| `inapplicable` | preconditions not met; the action should never have run |
| `not_observed` | the subject record is absent after the observe window |
| `blocked` | readback impossible (auth, outage, rate limit) |

Only `pass` counts as success.

## Quick start
Python 3.10+, no dependencies.
```bash
pip install verify-outcomes          # or: pip install git+https://github.com/abhishekshankar/verify
verify --version
verify init stripe                   # writes contracts/ and an example claim
verify selfcheck        # all verdicts, tamper detection, every adapter offline
verify demo local       # SQLite stands in for Stripe + Zendesk
verify ledger demo_out/ledger.db
verify validate contracts/*.json   # reject bad contracts before any action runs
verify ledger export demo_out/ledger.db audit.jsonl && verify ledger verify audit.jsonl
```

Live adapters (test accounts only; keys come from env vars, never from code):
```bash
STRIPE_AGENT_KEY=sk_test_... STRIPE_VERIFY_KEY=rk_test_... verify demo stripe
ZENDESK_SUBDOMAIN=... ZENDESK_AGENT_OAUTH=... ZENDESK_VERIFY_TOKEN=... verify demo zendesk
```
`STRIPE_VERIFY_KEY` should be a restricted key with Charges and Refunds set to Read.
`ZENDESK_VERIFY_TOKEN` should be an OAuth token with scope `read`. `HUBSPOT_VERIFY_TOKEN` should be a private-app token with only `crm.objects.deals.read`. `INTERCOM_VERIFY_TOKEN` should be an Intercom app access token with only the Read conversations permission. `SHOPIFY_SHOP` (the `*.myshopify.com` subdomain) and `SHOPIFY_VERIFY_TOKEN` should come from a custom app with only `read_orders`. Live Stripe keys are refused.

### Any REST API or SQL database
No adapter for your system? Describe the readback in the contract: a URL and JSON paths (`"target_system": "rest"`), or one `SELECT` (`"target_system": "sql"`, SQLite and PostgreSQL). Start from a ready-made one:
```bash
verify init salesforce      # or jira, googlesheets, gmail, incidentio, rootly, sql
JIRA_VERIFY_HOST=acme.atlassian.net JIRA_VERIFY_TOKEN=me@acme.example:api-token \
  verify check contracts/issue.done.jira.json claim.jira.json
```
Details and limits: `docs/ADAPTERS.md`.

## Check one real action
Write a contract once, then check each claim the agent makes. The exit code is 0 only on `pass`, so it can gate a pipeline. A claim missing a field the contract needs is rejected (exit 2) before anything is read.
```bash
STRIPE_VERIFY_KEY=rk_test_... verify check contracts/refund.full.stripe.json claim.json --ledger verify.db
```
`claim.json` holds what the agent says it did, e.g. `{"actor": "support-agent", "charge_id": "ch_...", "refund_id": "re_...", "amount": 5000}` (see `examples/`).

Many claims at once (one JSON object per line; exit 0 only if every claim passes):
```bash
verify check-batch contracts/refund.full.stripe.json claims.jsonl --ledger verify.db
```

## After the verdict
A refund can be reversed next week. Re-checks read the record again and add to the ledger; the verdict itself is never edited.
```bash
verify recheck verify.db --days 30     # exit 1 when a pass no longer holds, or could not be read
verify report verify.db                # claimed, verified, and what holds now; each target scored on its own
verify report verify.db --rows runs-$(date +%F).jsonl   # one flat row per run, for a warehouse; never over a file that is there
```
Test the contract itself: `verify lint`, `verify try` and `verify backtest` (`docs/CONTRACTS.md`). Check what an agent did before you had Verify, from LangSmith, Braintrust, OpenInference (Phoenix), OpenAI Agents SDK or Temporal exports: `docs/TRACES.md`.

## What it notices, and what it does not
`PYTHONPATH=src python3 bench/effect_bench.py` lets an agent work in a made-up company and always say "done". The answers are known: 23 kinds of "done" that are not, and 6 that are.

| Who judges | "Not done" noticed, of 23 | Really done and recognised, of 6 |
|---|---|---|
| The agent's word | 0 | 6 |
| Its last API call gave no error | 3 | 6 |
| Verify, once | 17 | 3 (the others not yet: a slow bank, an outage, a late record) |
| Verify, with a later `recheck` | 20 | 6 |

The three it misses: an agent that did the wrong amount and says so itself (take the claim from the request, not from the agent), twice, and a customer who was told something untrue (no shipped contract reads the text). This counts kinds of mistakes chosen by us in local imitations of Stripe, Zendesk and HubSpot. It says nothing about how often they happen, and it is no accuracy figure.

## Hosted ledger (optional)
`hosted/` is an append-only, multi-tenant ledger API (SQLite or Postgres). Push a local ledger to it with
`VERIFY_HOSTED_KEY=... verify push verify.db --to https://ledger.example.com`. Re-checks are pushed as events; its list of verdicts still shows each verdict as it was given, so use `verify report` for what holds now. The legacy AWS provisioning in `hosted/deploy/` is disabled for normal applies during the migration to the existing EC2 replacement; see that directory's README before any infrastructure work.

## Use from an agent
`python -m verify.mcp_server` is an MCP server with `verify_check` and `verify_validate` (see `docs/MCP.md`). Framework examples are in `examples/`.

## How it works
1. **Contract**, written before the action: subject, preconditions, postconditions, forbidden effects, windows, scope.
2. **Claim**: the actor's "done" is recorded, never used as evidence.
3. **Readback**: an adapter reads only the fields in scope, with its own credential.
4. **Verdict**: evaluated, then written to an append-only SQLite ledger (`synchronous=FULL`) where each event hashes the one before it.

## Layout
Python API: `verify.check(contract, claim, reader)`; see `docs/ADAPTERS.md`. Contracts: `docs/CONTRACTS.md`.

`src/verify/core.py` holds evaluation, the ledger and the verify loop; `contract.py` loads and validates contracts (`contracts/*.json`); `after.py` holds re-checks and reports, `trial.py` tests contracts, `traces.py` reads other tools' exports. The adapters are `stripe.py`, `zendesk.py`, `hubspot.py` (deals), `intercom.py` (conversations), `shopify.py` (refunds, Admin GraphQL) (the last three offline-tested, live run pending) and `local.py`. `rest.py` and `sql.py` read any other system as the contract describes it (tested on local servers; no live Salesforce, Jira, Google, incident.io or Rootly run yet).

## Status
On [PyPI](https://pypi.org/project/verify-outcomes/), pre-production; `CHANGELOG.md` says which version is released. Not yet a stable API. MIT licence.
