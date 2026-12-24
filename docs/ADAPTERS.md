# Reading any system, and writing an adapter

Try the general readers first: they need no code.

## Any JSON REST API: `"target_system": "rest"`
```json
"subject_present": "issue.exists",
"source": {
  "url": "https://{env:JIRA_VERIFY_HOST}/rest/api/3/issue/{issue}?fields=status",
  "auth": {"env": "JIRA_VERIFY_TOKEN", "scheme": "Basic"},
  "fields": {"issue.exists": "", "issue.status": "/fields/status/name", "issue.labels": "/fields/labels#"},
  "optional": ["issue.labels"]
}
```
- `url`: https. `{issue}` is a claim field, percent-encoded. `{env:NAME}` is allowed in the host only; a claim can never choose the host.
- `auth`: `scheme` is `Bearer` (default) or `Basic` (the variable holds `user:token`); or name a `header`, such as `X-Api-Key`, instead.
- `fields`: every scope path with its JSON Pointer. `""` is true when the record exists. A final `#` counts a list.
- `optional`: fields the API leaves out when they are empty. Any other field that is absent gives `blocked`: a misspelled path must not pass a "must not be" check.
- 404 and 410 mean the record is absent (`not_observed`). Some systems, Jira among them, also answer 404 when the key may not see the record. Any other status, a redirect, an answer over 2 MB or text that is not JSON gives `blocked`.

## Any SQL database: `"target_system": "sql"`
```json
"subject_present": "order.status",
"source": {"dsn_env": "SHOP_VERIFY_DSN", "query": "SELECT status AS \"order.status\", total AS \"order.total\" FROM orders WHERE id = :order_id"}
```
- `SHOP_VERIFY_DSN` is `sqlite:///relative.db`, `sqlite:////absolute.db` or `postgresql://…` (needs `pip install 'verify-outcomes[postgres]'`).
- One `SELECT`; its column names are the scope paths. `:order_id` is a claim field, always bound. No row: `not_observed`. Two rows: `blocked`.
- The connection is read-only, but a function called in a query can still act. Use a database role that can only read.

Variables named in a contract must have `VERIFY` in their name. That keeps a contract from sending away another credential, and reminds you to use one the acting agent does not have.

## Your own reader, in Python

```python
import verify

def read_order(sor, claim):
    """Read the system of record with a READ-ONLY credential. Return (fields, raw_json)."""
    r = my_readonly_client.get(f"/orders/{claim['order_id']}")      # your HTTP call
    if r.status_code in (401, 403, 429, 500, 502, 503):
        raise verify.Blocked(f"HTTP {r.status_code}", retry_after=r.headers.get("Retry-After") and float(r.headers["Retry-After"]))
    if r.status_code == 404:
        return {}, r.text                                              # subject absent -> not_observed
    o = r.json()
    return {"order.status": o["status"], "order.total": o["total"]}, r.text

result = verify.check("contracts/order.json", {"order_id": "o_1", "total": 4200}, read_order, ledger="verify.db")
if not result["ok"]:
    escalate(result)        # verdict is fail / inapplicable / not_observed / blocked
```

Rules for a reader:
- Use a credential the acting agent does not hold; otherwise record `independence="degraded"`.
- Return only fields listed in the contract's `scope`.
- Raise `Blocked` for anything that stops a readback. Never guess a value; a missing field fails closed.
- `retry_after` (seconds) is honoured; otherwise backoff doubles per attempt, capped at 60 s, up to `max_attempts`.

`stripe.py` and `zendesk.py` are about 40-line reference readers.
