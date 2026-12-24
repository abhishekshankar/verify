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
| `subject_present` | no | Field that is truthy only when the record exists. Missing → `not_observed`. Default `refund.amount`. |
| `preconditions` | no | Checks that must hold for the action to make sense. Any false → `inapplicable`. |
| `postconditions` | yes, ≥1 | Checks that must all hold for `pass`. |
| `forbidden` | no | Side effects that must not exist. Any true → `fail`. |
| `required_level` | yes | `L1`–`L4`, the level a pass reaches. |
| `settle_window_s` | yes | Seconds to wait before each readback (eventual consistency). |
| `max_attempts` | yes | Readbacks before giving up on `not_observed` or `blocked`. |
| `scope` | yes | Every field the reader may return. Each check's `path` must be in scope. |

A check is `{"path": "refund.amount", "op": "eq", "value": "{amount}"}`. `value` in braces is taken from the claim.

| `op` | True when |
|---|---|
| `eq` / `ne` | observed equals / differs |
| `gt` / `lt` | observed is present and greater / less. Both must be numbers (also as text), or times of one kind. Not for version numbers: 1.9 is greater than 1.10 |
| `exists` | observed is not null |

## Verdict order
1. A precondition is false → `inapplicable`.
2. The subject is absent → `not_observed` (retried up to `max_attempts`).
3. A forbidden check is true, or a postcondition is false → `fail`.
4. Otherwise → `pass`.
A readback that can't happen raises `Blocked` → `blocked`, retried with backoff.

## Examples
- Refund: `contracts/refund.full.stripe.json`. Charge succeeded; refund succeeded for the claimed amount; never two refunds.
- Ticket solved: `contracts/ticket.solved.with_reply.zendesk.json`. Status solved and at least one public agent reply; not auto-closed.
- Deal closed: `contracts/deal.closed_won.hubspot.json`. Stage `closedwon`, claimed amount, linked to the claimed company.
- Conversation closed: `contracts/conversation.closed_with_reply.intercom.json`. State `closed`, at least one admin or bot comment; not snoozed.
- Shopify refund: `contracts/refund.issued.shopify.json`. Claimed refund on the order, transactions sum to the claimed amount, all `REFUND`/`SUCCESS`; never more than one refund on the order.

- Salesforce case closed: `contracts/case.closed.salesforce.json`. Jira issue in a done status: `contracts/issue.done.jira.json` ("Won't do" is a done status too; add a check on `issue.status` if it must not count). Google Sheets cell holds the claimed value: `contracts/cell.updated.googlesheets.json` (put your spreadsheet's id in place of `SPREADSHEET_ID`; `GOOGLE_VERIFY_HOST` is `sheets.googleapis.com`). SQL order paid: `contracts/order.paid.sql.json`.

Start one with `verify init stripe|zendesk|hubspot|intercom|shopify|salesforce|jira|googlesheets|sql`.

## Mistakes `validate` catches
- A check path not listed in `scope`
- An unknown `op`
- Empty `postconditions`
- `required_level` outside L1–L4
- `max_attempts` < 1, or a negative `settle_window_s`
- `subject_present` not in scope
- A `source` whose host is not `{env:SYSTEM_VERIFY_HOST}`, whose credential belongs to another system, that does not name the record with a claim field, has only optional fields, or does not cover the scope

## Mistakes it can't catch
- **Checking what the agent wrote, not the effect.** For example, checking the ticket comment instead of the ticket status.
- **A reader that uses the agent's own credential.** Mark the run `independence="degraded"`.
- **A settle window shorter than the system's real lag.** You get false `not_observed`; raise `settle_window_s`.
