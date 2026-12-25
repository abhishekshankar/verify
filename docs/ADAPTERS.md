# Reading any system, and writing an adapter

Try the general readers first: they need no code.

## Any JSON REST API: `"target_system": "rest"`
```json
"subject_present": "issue.exists",
"source": {
  "url": "https://{env:JIRA_VERIFY_HOST}/rest/api/3/issue/{issue}?fields=status,labels,duedate",
  "auth": {"env": "JIRA_VERIFY_TOKEN", "scheme": "Basic"},
  "fields": {"issue.exists": "", "issue.key": "/key", "issue.status": "/fields/status/name", "issue.labels": "/fields/labels#", "issue.due": "/fields/duedate"},
  "optional": ["issue.due"]
}
```
- `url`: always `https://{env:SYSTEM_VERIFY_HOST}/path`. Whoever runs Verify sets the host, never the contract or the claim. (`http://` works for `localhost` only.)
- `{issue}` is a claim field, percent-encoded. In the path it may not hold `/`, `\` or `%`; after the `?` only letters, digits and `_ . @ + -`, and it must start with a letter, a digit or `_` (`=` only before the `@` of a message id), because a query can hold a language of its own (SOQL, JQL, `status:paid`, `-77`). Anything else gives `blocked`.
- `auth`: a variable of the same system as the host: `JIRA_VERIFY_TOKEN` goes to `JIRA_VERIFY_HOST` and nowhere else. `scheme` is `Bearer` (default) or `Basic` (the variable holds `user:token`); or name a `header`, such as `X-Api-Key`, instead.
- `fields`: every scope path with its JSON Pointer. `""` is true when there was an answer; the postconditions must check something in it. A final `#` counts a list.
- Check the record's own id too when the API gives it (`"issue.key" eq "{issue}"`), above all when you read a list: some APIs ignore a filter they do not know and answer with other records.
- `optional`: fields the API leaves out when they are empty. Any other field that is absent gives `blocked`: a misspelled path must not pass a "must not be" check. One field at least must not be optional.
- 404, 410 and an empty answer (`null`, `[]`, `{}`) mean the record is absent (`not_observed`). Some systems, Jira among them, also answer 404 when the key may not see the record. Any other status, a redirect, an answer over 2 MB or slower than 40 seconds, a key given twice, or text that is not JSON gives `blocked`.

## Any SQL database: `"target_system": "sql"`
```json
"subject_present": "order.status",
"source": {"dsn_env": "SHOP_VERIFY_DSN", "query": "SELECT status AS \"order.status\", total AS \"order.total\" FROM orders WHERE id = :order_id"}
```
- `SHOP_VERIFY_DSN` is `sqlite:///relative.db`, `sqlite:////absolute.db` or `postgresql://…` (needs `pip install 'verify-outcomes[postgres]'`).
- One `SELECT`, without comments; its column names are the scope paths. `:order_id` is a claim field, always bound. No row: `not_observed`. Two rows: `blocked`. It is stopped after 20 seconds, or after the role's own `statement_timeout`.
- A decimal with more digits than a JSON number can hold, such as an average, is kept as text. Round it in the query: `round(avg(hours), 2)`.
- When the id column holds numbers, the claims `"1"`, `" 1"` and `"01"` all find record 1.
- The connection is read-only, but a function called in a query can still act. Use a database role that can only read.

Variables named in a contract must have `VERIFY` in their name: use a credential the acting agent does not have.

## Who may write a contract
A `rest` or `sql` contract says what is read, so the agent whose work is checked must not write it. The MCP server, which that agent calls, uses these contracts only from the folder in `VERIFY_CONTRACTS_DIR`. Make that folder read-only for the agent.

## Keeping the provider's whole answer
The ledger holds the fields in scope and the hash of the whole answer. `verify check … --raw evidence/` also keeps the answer itself, in a file named after that hash that only you can read. It can hold personal data the contract never names, so it is off by default and never pushed to a hosted ledger.

## Your own reader, in Python

```python
import verify

def read_order(sor, claim):
    """Read the system of record with a READ-ONLY credential. Return (fields, raw_json)."""
    r = my_readonly_client.get(f"/orders/{claim['order_id']}")      # your HTTP call
    if r.status_code in (401, 403, 429, 500, 502, 503):
        raise verify.Blocked(f"HTTP {r.status_code}", retry_after=r.headers.get("Retry-After") and float(r.headers["Retry-After"]))
    if r.status_code == 404:
        return {}, r.text                                              # nothing at all -> not_observed
    o = r.json()
    return {"order.status": o["status"], "order.total": o["total"]}, r.text

result = verify.check("contracts/order.json", {"order_id": "o_1", "total": 4200}, read_order, ledger="verify.db")
if not result["ok"]:
    escalate(result)        # verdict is fail / inapplicable / not_observed / blocked
```

Rules for a reader:
- Return every field you looked at, `null` when it is empty. A check on a field you leave out is `blocked`.
- Use a credential the acting agent does not hold; otherwise record `independence="degraded"`.
- Fields outside the contract's `scope` are dropped.
- Raise `Blocked` for anything that stops a readback. Never guess a value; a missing field fails closed.
- `retry_after` (seconds) is honoured; otherwise backoff doubles per attempt, capped at 60 s, up to `max_attempts`.

`stripe.py` and `zendesk.py` are about 40-line reference readers.
