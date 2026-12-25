# Claims from other tools' traces

What did the agent say it did last month, and did it happen? Export the traces, turn tool calls into claims, and check them. Nothing is fetched: Verify reads the file you exported.

```bash
verify traces langsmith runs.json                                      # the tools that were called, and answers that look wrong
verify traces langsmith runs.json --map map.json --out claims.jsonl    # one claim per call
verify check-batch contracts/refund.full.stripe.json claims.jsonl --ledger verify.db
verify traces langsmith runs.json --map map.json --ledger verify.db    # claims nobody ever verified; exit 1 if there are any
```
A verified claim counts only when it names the same call, says the same, and was checked with a contract that uses every field of your map; so map only fields the contract uses. And somebody must have been able to look: `blocked` does not count until a later re-check read the record. Exit 1 also when the map fits no call, names a tool that is not in the export, or a finished call lacks a field of the claim or an id of its own (two different calls with one id in one trace, or none): nothing found because nothing was looked at is not "all verified".

`map.json` says where a tool's call holds the fields of the claim, as JSON Pointers into `/input` and `/output`:
```json
{"tool": "refund_charge", "actor": "support-agent", "claim": {"charge_id": "/input/charge", "refund_id": "/output/id", "amount": "/input/amount"}}
```
A list of these maps several tools. A call that reported an error, or lacks a field, gives no claim; it is listed on stderr. Each claim carries the call's id and hash, and `acted_at`: its end, else its start, else "not recorded", which counts as older than your contract (`independence: degraded`). The trace is the actor's own log: it says what to check and is never evidence.

| Format | What to export | Calls taken |
|---|---|---|
| `langsmith` | runs as JSON, a list or `{"runs": [...]}`, also nested `child_runs`. A time without a zone is taken as UTC, as LangSmith's own SDK does | `run_type` is `tool` |
| `braintrust` | project logs or experiment rows as JSON | `span_attributes.type` is `tool` |
| `openinference` | OTLP JSON, or spans from Phoenix's REST API | span kind `TOOL` |
| `openai-agents` | the spans the SDK's trace processor exports | `span_data.type` is `function` |
| `temporal` | one execution's history as JSON per file or per line; JSON payloads only. The run id tells executions of one workflow apart | activities |

One JSON document, or one object per line. An answer of an API can be one page of many: a file that names a next page (`next_cursor`, `cursors.next`, `nextPageToken`) is refused, because claims on the other pages would be missed; so are `has_more: true` and a Temporal history that goes on. Fetch them all and put the answers in one JSON list, in order: then only the last one is asked whether there is more, and Verify says how many pages it joined, because it cannot see whether one in the middle is missing. The pages of one Temporal history belong in one list of events. Braintrust gives a `cursor` with every page, also the last, so Verify can only warn: fetch until nothing comes back. The formats follow each project's documentation or source. They were tested on examples made from it and, for Temporal, on one of its own sample files; not on a customer's export. Braintrust's field names could be confirmed only in part. Try your export without `--map` first: it lists the tools it found.

## Answers that look like success and are none
Without `--map`, calls recorded as done are listed when the answer says otherwise: a 4xx or 5xx or "forbidden" in it, a filled `error` or `success: false`, no answer at all, "passed" with 0 tests, or a caller that passed `success: true` itself. Calls without an end are listed too. These are word patterns: read the call before you act on one.
