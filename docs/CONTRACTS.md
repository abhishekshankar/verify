# Writing an outcome contract

A contract says what "done" means **before** the action runs. Verify rejects a bad contract at registration (`verify validate`), never halfway through a run.

## Fields
| Field | Required | Meaning |
|---|---|---|
| `id`, `version` | yes | Stable name and semver. A changed contract gets a new version; the ledger stores the exact body and its hash. |
| `owner` | yes | Team accountable for the outcome. |
| `target_system` | yes | `stripe`, `zendesk`, `hubspot`, `intercom`, `shopify`; `rest` or `sql` with a `source`; or your own name when you pass your own reader. |
| `source` | with `rest` or `sql` | Where and how to read: see `ADAPTERS.md`. `subject_present` is then required too. |
| `subject_ref` | yes | Template for the record being checked, filled from the claim: `refund:{refund_id}`. |
| `subject_present` | no | Field that is truthy only when the record exists. Empty → `not_observed`. Default `refund.amount`. A reader that returns fields, but not this one, gives `blocked`. |
| `preconditions` | no | Checks that must hold for the action to make sense. Any false → `inapplicable`. |
| `postconditions` | yes, or `any_of` | Checks that must all hold for `pass`. |
| `any_of` | no | The valid end states, when there is more than one: `[{"name": "refunded", "checks": [...]}, {"name": "credited", "checks": [...]}]`. All checks of one state must hold; the verdict says which state it was. A state holds only `name` and `checks` (and `description`, `notes`). |
| `forbidden` | no | Side effects that must not exist. Any true → `fail`. |
| `required_level` | yes | `L1`–`L4`, the level a pass reaches. `L4` (the effect lasts) needs `stable_for_s` and is reached only by a later re-check. |
| `stable_for_s` | with `L4` | How long the effect must hold, in seconds, at most ten years. |
| `attribution` | no | What ties the record to this action: see below. |
| `pii_fields` | no | Scope fields whose values are written to the ledger and the reasons as `(hidden)`. Values in the claim are stored as they are. |
| `settle_window_s` | yes | Seconds to wait before each readback (eventual consistency). |
| `max_attempts` | yes | Readbacks before giving up on `not_observed` or `blocked`. |
| `scope` | yes | Every field the reader may return. Each check's `path` must be in scope. |

A check is `{"path": "refund.amount", "op": "eq", "value": "{amount}"}`. `value` in braces is taken from the claim, also inside a list or an object. A check may carry a `target`, one of `extraction`, `structure`, `reproduction`, `authorised_action`, `task_completion`; `verify report` scores each target on its own and says how many runs gave no score, because the record was missing or could not be read. Checks inside `any_of` and `attribution` cannot carry one. Whether the effect lasts (`durable_effect`) is scored from re-checks, so no check can claim it. Free text goes in `description` or `notes`; any other unknown field is refused, because a misspelled `pii_fields` would hide nothing.

| `op` | True when |
|---|---|
| `eq` / `ne` | observed equals / differs |
| `gt` / `lt` | observed is present and greater / less. Both must be numbers (also as text), or times of one kind. Not for version numbers: 1.9 is greater than 1.10 |
| `exists` / `absent` | observed is not null / is null |
| `in` | observed equals one of the values in the list |
| `matches` | observed text fits the pattern (a Python regular expression, found anywhere: use `^` and `$`). It cannot come from the claim |
| `within` | observed time is at most `seconds` before or after `of`: `{"seconds": 86400, "of": "{acted_at}"}`. Both times need a time zone |

## Verdict order
1. The reader found no record at all → `not_observed`.
2. A precondition is false → `inapplicable`. While the subject is absent, only preconditions on another record can say so: the record may just be late.
3. The subject is absent → `not_observed` (retried up to `max_attempts`).
4. A forbidden check is true, a postcondition is false, or no end state holds completely → `fail`.
5. Otherwise → `pass`.
A readback that can't happen raises `Blocked` → `blocked`, retried with backoff. A connection that breaks off, an answer that is not JSON, and one of another shape than the reader expects count as that too. So does a check on a field the reader did not return: "must not be there" is not shown by not looking.

## After the verdict
A verdict is never edited. `verify recheck verify.db` reads the same records again, with the contract as it was stored, and adds an event:

| Event | When |
|---|---|
| `reconfirmed` | the same answer as before |
| `late_arrival` | the record, or the effect, came later than the first look, or could first be read then |
| `reversal` | it held and does not hold now: the earlier success stays true for its time |
| `restored` | it holds again |
| `changed` | another answer that is no success, or a success that moved to another valid end state; for `stable_for_s` the time starts again |
| `correction` | the answer changed because the earlier observation was wrong, and you say so: `--run ID --correction "why"` |
| `recheck_blocked` | the record could not be read; what held before still holds, unconfirmed |

Preconditions are about the moment of the action, so they are not asked again once a readback has seen all of them hold, whatever its verdict was. A record that is not there shows nothing about itself: until it is, only fields of another record (another name before the first dot than `subject_present`) that hold something count as seen. Until then every look asks them. A run that was cut off halfway has no verdict and is not read again: `verify report` counts it under `never_verified`. When two re-checks of one run overlap, the one that finishes second reads again. The exit code is 1 when a pass, first or later, no longer holds or could not be read; a run whose system cannot be read from here is reported as `not_read` and the others go on. Run it from cron with `--days 30`, or with `--due` for contracts with `stable_for_s`: only the runs whose time has come, and those that no longer hold, until they do again.

In `verify report`, `came_late` counts runs that were no success at first and hold now, and `read_later` those whose system could not be read at first. After `blocked`, run `verify recheck`: a second `verify check` is a second claim. `durable_effect` asks whether the effect held for `stable_for_s` once: what ended after that did last, and a pass that a `correction` took back is left out, because it never held.

The hash chain covers the events, and reports are made from them. The tables of runs, verdicts and contracts next to it are for lists and lookups; `verify ledger verify.db` compares them with the events and says `intact: False` when a run was added or taken out there, or its verdict, level, independence, reason, subject, actor, owner, contract or the time the contract was first stored was changed. The report says so on the error output. When a run started is not compared, because reports and re-checks take it from the event; for runs from before 0.6 level, independence, subject, actor, the time of the contract and what the contract says are not compared either: their events do not hold them. A run of 0.4 that was killed after its last event and before its row in the table of verdicts is named as changed, because nothing tells it from a row that somebody took out. A run that was cut off before its verdict (`never_verified`) has only its claim in the events, so for it only the subject and the contract's own hash are compared, not actor, contract or times. A run from before 0.6 that was pointed at another contract is not noticed either.

Two things the chain cannot show by itself. If the last events are cut off, what is left is a whole chain; and somebody who can write to the file can make a new chain altogether. Keep the chain head that `verify ledger export` prints somewhere else, or push the ledger, and compare. A contract that no run has used yet is not compared with anything.

## What ties the record to the action
A refund may be there because the agent made it, or because a person did. `attribution` records which; it never changes the verdict.

| `method` | Shows | Needs a check that |
|---|---|---|
| `causal` | the record carries the action's own mark | compares with a claim field: `{"path": "refund.request_id", "op": "eq", "value": "{request_id}"}` |
| `contractual` | an agreement says what counts, such as "within 7 days"; write it in `assumes` | uses `within` |
| `temporal` | only that it happened soon after | uses `within` |

## How independent was the check?
`independence` is `full` unless one of these is known: the reading credential is also set as the agent's (`STRIPE_AGENT_KEY` equal to `STRIPE_VERIFY_KEY`), or the contract was first stored after the claim's `acted_at`. A re-check with the agent's credential makes the run `degraded` too: what holds now rests on it. An `acted_at` that nobody can place (no time zone, not a time, still to come) counts as after. Store it before the action with `verify register contract.json`. A contract used for the first time on old claims is therefore `degraded`: it could have been written to fit. `acted_at` is the actor's own word, and no variable for the agent's key does not prove that the agent has another one.

## Is the contract any good?
- `verify lint contract.json`: can it pass without evidence? Exit 1 when it compares with the actor's own `{status}`, never says what the record must hold (only `exists`, `ne`, `eq null`, a pattern that fits anything), also in one of several end states, or leans on an optional field that may silently go away.
- `verify try contract.json --example example.json` (`{"claim": {...}, "fields": {...}}`) or `--ledger verify.db`: takes a readback that passes and changes it: another amount, a missing attachment, a renamed customer, a withdrawn approval, a claim that is not true, a record that shows up late. It lists what still passes, the fields nothing depends on, and what is claimed and never checked. Exit 1 when a whole kind of change goes unnoticed. A change of the provider's API is not tried: the `rest` reader blocks on a field that is gone.
- `verify backtest contract.json history.jsonl`: what it would have said about past cases, one `{"claim", "fields", "source", "truth"}` per line. `fields` is what the system showed at the time; `truth` (`good` or `bad`) is a person's word and optional. False passes and false refusals are listed apart. Exit 1 on a false pass.

## Examples
- Refund: `contracts/refund.full.stripe.json`. Charge succeeded; refund succeeded for the claimed amount, on the claimed charge; never two refunds.
- Ticket solved: `contracts/ticket.solved.with_reply.zendesk.json`. Status solved, or closed as Zendesk does by itself some days later, and at least one public reply by an agent, not by somebody in CC; not auto-closed, and not closed because somebody merged it into another ticket, which Zendesk does to unsolved ones too (`closed_by_merge`). A solved ticket that is merged later is a `reversal` in a re-check: the customer's case goes on in the other one. The other ticket may get a public comment about the merge under an agent's name, and that counts as an agent's reply: the reader does not tell the two apart.
- Deal closed: `contracts/deal.closed_won.hubspot.json`. Stage `closedwon`, claimed amount, linked to the claimed company.
- Conversation closed: `contracts/conversation.closed_with_reply.intercom.json`. State `closed`, at least one admin or bot comment; not snoozed.
- Shopify refund: `contracts/refund.issued.shopify.json`. Claimed refund on the order, transactions sum to the claimed amount, all `REFUND`/`SUCCESS`; never more than one refund on the order. With the scope `read_orders` Shopify shows only orders of the last 60 days; an older one looks as if it were not there (`not_observed`). Checking those needs `read_all_orders`, which Shopify grants on request.

- Salesforce case closed: `contracts/case.closed.salesforce.json`. Jira issue in a done status: `contracts/issue.done.jira.json` ("Won't do" is a done status too; add a check on `issue.status` if it must not count). Google Sheets cell holds the claimed value: `contracts/cell.updated.googlesheets.json` (put your spreadsheet's id in place of `SPREADSHEET_ID`; `GOOGLE_VERIFY_HOST` is `sheets.googleapis.com`). SQL order paid: `contracts/order.paid.sql.json`.
- Gmail message sent: `contracts/message.sent.gmail.json` (`GMAIL_VERIFY_HOST` is `gmail.googleapis.com`; it looks in the sender's own sent mail, so it shows that the message was sent, not that it arrived). incident.io incident closed: `contracts/incident.closed.incidentio.json` (`api.incident.io`). Rootly incident resolved: `contracts/incident.resolved.rootly.json` (`api.rootly.com`).

Start one with `verify init stripe|zendesk|hubspot|intercom|shopify|salesforce|jira|googlesheets|gmail|incidentio|rootly|sql`.

## Mistakes `validate` catches
- A check path not listed in `scope`
- An unknown `op`
- Empty `postconditions` without `any_of`; an end state without checks
- An unknown field, in the contract or in a check; `durable_effect` as the target of a check
- `required_level` L4 without `stable_for_s`; an `attribution` whose checks do not show it
- `required_level` outside L1–L4
- `max_attempts` < 1, or a negative `settle_window_s`
- `subject_present` not in scope
- A `source` whose host is not `{env:SYSTEM_VERIFY_HOST}`, whose credential belongs to another system, that does not name the record with a claim field, has only optional fields, or does not cover the scope

## Mistakes it can't catch
- **Checking what the agent wrote, not the effect.** For example, checking the ticket comment instead of the ticket status. `verify lint` finds the plainest cases.
- **A reader that uses the agent's own credential** under another variable name. Mark the run `independence="degraded"`.
- **A settle window shorter than the system's real lag.** You get false `not_observed`; raise `settle_window_s`.
