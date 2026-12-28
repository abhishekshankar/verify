# Changelog
## 0.6.0 (unreleased)
- `verify recheck`: reads the records of earlier runs again and adds `reconfirmed`, `late_arrival`, `reversal`, `restored`, `changed`, `correction` or `recheck_blocked` to the ledger. A verdict is never edited; `verify report` shows what holds now. In code: `verify.recheck`, `verify.standing`, `verify.report`
- L4 (the effect lasts) needs `stable_for_s` and is reached only by a re-check that long after. **Contracts with `required_level: "L4"` and without `stable_for_s` are now refused**, and one readback no longer reports L4
- Contracts: several valid end states (`any_of`); `attribution` (causal, contractual, temporal); a `target` per check; `pii_fields`, kept out of the ledger; ops `absent`, `in`, `matches`, `within`
- `independence` is worked out instead of assumed: `degraded` when the agent's credential is the same one, or when the contract was first stored after the claim's `acted_at`, or the claim gives a time nobody can place. This now also holds for `verify.check` in Python. `verify register` stores a contract before the action
- `verify lint`, `verify try` and `verify backtest` test a contract: can it pass without evidence, what goes wrong without it noticing, what would it have said about past cases
- `verify traces`: claims from LangSmith, Braintrust, OpenInference (Phoenix), OpenAI Agents SDK and Temporal exports; answers that look like success and are none; claims nobody ever verified
- `bench/effect_bench.py`: which kinds of false "done" the agent's word, its API calls, Verify once and Verify with a re-check notice, on made-up cases with known answers
- **Zendesk: fixed a false `pass`.** A public comment by a customer's colleague in CC counted as an agent's reply. The reader now asks for the authors (`include=users`) and counts only agents and admins; when it cannot tell who wrote a public comment, the check blocks
- Zendesk ticket contract 1.1.0: `closed` counts as solved, because Zendesk closes solved tickets by itself after some days. A ticket that was closed because somebody merged it into another one does not pass (`ticket.merged`). Runs checked with 1.0.0 keep that contract, so a re-check of them still reports a `reversal` then
- A network error, an answer that is not JSON or one of another shape than the reader expects is `blocked` for every reader, instead of a traceback that stopped a batch. A claim whose `actor` is no text, or a line that is no claim or in another encoding, is a `bad_claim`; the batch goes on. A file that is not there, is no JSON or exists already ends with exit code 2 and one line instead of a traceback. `--raw` with a folder nobody can write to ends with exit code 2 before anything is read
- Preconditions that one readback saw hold are not asked again, neither in the next attempt nor in a re-check. Where 0.5 said `inapplicable` because the action itself had changed them, the verdict is now about the action. When the record is absent and a precondition cannot be compared, the verdict is `not_observed`; it was `blocked`
- An empty text in `subject_present` means that the record is absent, as the docs said
- Zendesk: comments that cannot be read, or are more than one page, are no longer counted as if they were all; checks on them block
- Stripe, Zendesk, HubSpot and Intercom: an id in a claim that holds anything but letters, digits, `_` and `-` is `blocked`. It went into the URL as it was, so `123?archived=true` could ask for a deleted deal
- `verify ledger`, `verify ledger export` and `verify push` on a file that does not exist end with exit code 2 instead of making an empty ledger
- A reader that returns fields but not `subject_present` gives `blocked`; it was `not_observed`. Without `subject_present`, `refund.amount` stays out of the ledger unless it is in scope
- `verify check` suggests what to look at after a verdict that is not a pass
- `--raw DIR` keeps a provider's whole answer. **The evidence hash is now that of the whole answer**, not of the fields taken from it, for every adapter and `rest`
- **A check on a field the reader did not return is now `blocked`.** Before, "must not exist" passed on a field nobody had read
- **Unknown fields in a contract are now refused**: a misspelled one was silently ignored. Free text goes in `description` or `notes`
- `rest`: every end state, or else the postconditions, must check a field of the record
- Zendesk: `ticket.last_public_reply` is not returned when the ticket has more than one page of comments, so a check on it blocks
- Fields a reader returns outside the contract's scope are no longer written to the ledger
- An absent record is `not_observed`, also when a precondition reads that record; it was `inapplicable`, which is final, and the record may just be late
- `verify ledger` also compares the tables of verdicts, runs and contracts with the chained events, which now say level, independence, actor, the contract's hash and when it was first stored; `verify report` and `verify recheck` go by the events, and each look reads the ledger as it was at one moment
- `verify push` checks the ledger first and sends nothing from one that was changed. `verify ledger export` refuses to write over the ledger itself, which destroyed it
- A contract, a claims file or a ledger that cannot be used gives one line and exit code 2, not a traceback
- Stripe, Zendesk, HubSpot, Intercom and Shopify: an answer with status 200 that does not hold the record is `blocked`, not an absent record
- Stripe: a list of refunds that could not be read is no longer counted as "no other refund"; the check on it blocks
- Stripe refund contract 1.1.0: the refund must be on the claimed charge
- `verify.verify()` in Python: a check on a field outside the contract's `scope` is `blocked`, as `verify check` already refused such a contract; it was judged
- `gt` and `lt` on two booleans are `blocked`; `true` was "more than" `false`
- Zendesk and Intercom: an answer without the list of comments or parts is not "no replies". Stripe, Zendesk, HubSpot, Intercom and Shopify: an answer about another record than the claimed one, such as the deal it was merged into, is `blocked`; HubSpot passed on it
- Shopify: amounts are compared as they are, not rounded to two decimals, so 10.004 KWD is no longer 10.00
- `subject_ref` must be text that a claim can fill in: `{id`, `{}` and `{id.x}` are refused
- `verify push` ignores a line end around `VERIFY_HOSTED_KEY`, and refuses a key with one inside; the error text of Python's HTTP client held the key
- `verify traces`: calls in a list within a list are read; they were left out without a word
- MCP server: a line that is JSON but no object, nested too deep or not UTF-8 gets an error, and so does a `contract_path` that is no file; each ended the server or made it wait for ever. It reads UTF-8 whatever the system is set to
- A claim nested more than 200 levels deep is refused
- `verify ledger`, `verify report` and `verify recheck` refuse a file that SQLite itself finds damaged: a wrong index could hide a run from them
- Zendesk: a token with a line end or another unprintable character inside is refused before anything is sent; the error text of Python's HTTP client held it
- `verify push` does not follow a redirect, which gave the key to the other host, and refuses an address with a user name, a password or a query in it
- Contracts that 0.5.0 took and this version refuses: an `id` or `target_system` that is no text, `true` as `version` or `owner`, `scope`, `preconditions` or `forbidden` that is an object and no list
- Contracts and `verify init` for Gmail (sent), incident.io and Rootly. No live run against them yet
- `git.change` contract 2 (it was never in a release as 1): `required_level` is `L3`, because one look cannot see that an effect lasts. A package with a copy of contract 1 is refused; its new copy gives another package hash, which must be authorized again. When the documents, the package or the authorization are not right, the verdict is `blocked` and names them; it was `inapplicable`. Both are INCONCLUSIVE
- **Update a hosted ledger before its clients**: a server from before 0.6 stores the checks of code changes made by 0.6, but answers INCONCLUSIVE for them. A 0.6 server reads records of both
- `verify push` shows the reason the server gives for refusing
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
