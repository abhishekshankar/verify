"""Claims from the traces of other tools, so that what an agent did last month can be checked today.

  verify traces langsmith runs.json                                  which tools were called, and which answers look wrong
  verify traces langsmith runs.json --map map.json --out claims.jsonl   one claim per call, for `verify check-batch`
  verify traces langsmith runs.json --map map.json --ledger verify.db   which of those claims nobody ever verified

A trace is the actor's own log: it says what to check, and never counts as evidence. Exports only; nothing is fetched.

Field names come from each project's own documentation or source: LangSmith's run format, OpenInference attributes in OTLP JSON
or from Phoenix's REST API, the OpenAI Agents SDK's span export, Temporal's history JSON. Braintrust's were only confirmed in part.
"""
import base64, hashlib, json, re
from datetime import datetime, timezone
from .rest import ABSENT, point


def _list(doc, *keys):
    """The records of an export: a list, or one under a known key."""
    if isinstance(doc, dict): doc = next((doc[k] for k in keys if isinstance(doc.get(k), list)), [doc])
    return [d for d in doc if isinstance(d, dict)]

def _json(v):
    """A text that holds JSON, as JSON; everything else as it is."""
    if not isinstance(v, str): return v
    try: return json.loads(v)
    except ValueError: return v

def _when(v, unit=1):
    """Seconds (or a finer unit) since 1970, or an ISO text, as an ISO text. None when it is neither."""
    if isinstance(v, bool) or v in (None, "", 0, "0"): return None
    try: return datetime.fromtimestamp(float(v) / unit, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError): return v if isinstance(v, str) else None

def _call(raw, id_, trace, tool, input_, output, error, started, ended, done=None):
    done = ended is not None if done is None else done
    return {"id": str(id_), "trace": str(trace or ""), "tool": str(tool or ""), "input": input_, "output": output, "error": error if error is None or isinstance(error, str) else json.dumps(error, sort_keys=True),
            "state": "error" if error else "done" if done else "unfinished", "started_at": started, "ended_at": ended,
            "sha256": hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()}


def langsmith(doc):
    def walk(runs):
        for r in runs:
            if r.get("run_type") == "tool":
                yield _call({k: v for k, v in r.items() if k != "child_runs"}, r.get("id"), r.get("trace_id"), r.get("name"), r.get("inputs"), r.get("outputs"),
                            r.get("error") or ("status: error" if r.get("status") == "error" else None), _when(r.get("start_time")), _when(r.get("end_time")),
                            r["status"] == "success" if r.get("status") else None)
            yield from walk([c for c in r.get("child_runs") or [] if isinstance(c, dict)])
    return list(walk(_list(doc, "runs")))

def braintrust(doc):
    out = []
    for r in _list(doc, "events", "rows", "data"):
        a, m = r.get("span_attributes") or {}, r.get("metrics") or {}
        if a.get("type") == "tool":
            out.append(_call(r, r.get("span_id") or r.get("id"), r.get("root_span_id"), (r.get("metadata") or {}).get("tool_name") or a.get("name"), _json(r.get("input")), _json(r.get("output")),
                             r.get("error"), _when(m.get("start")) or r.get("created"), _when(m.get("end"))))
    return out

def _otlp_value(v):
    for k, x in v.items():
        if k in ("stringValue", "boolValue", "doubleValue"): return x
        if k == "intValue": return int(x)
        if k == "arrayValue": return [_otlp_value(y) for y in x.get("values", [])]
        if k == "kvlistValue": return {y["key"]: _otlp_value(y["value"]) for y in x.get("values", [])}

def _flat(a, prefix=""):
    """{"tool": {"name": "x"}} and {"tool.name": "x"} are the same attributes."""
    out = {}
    for k, v in a.items(): out.update(_flat(v, f"{prefix}{k}.") if isinstance(v, dict) else {f"{prefix}{k}": v})
    return out

def openinference(doc):
    out = []
    for r in _list(doc, "data", "spans", "resourceSpans"):
        if "scopeSpans" in r:                                    # OTLP JSON
            for s in (s for scope in r["scopeSpans"] for s in scope.get("spans", [])):
                a = {x["key"]: _otlp_value(x.get("value", {})) for x in s.get("attributes", [])}
                bad = (s.get("status") or {}).get("code") in (2, "STATUS_CODE_ERROR")
                if a.get("openinference.span.kind") == "TOOL":
                    out.append(_call(s, s.get("spanId"), s.get("traceId"), a.get("tool.name") or s.get("name"), _json(a.get("input.value")), _json(a.get("output.value")),
                                     (s["status"].get("message") or "status: error") if bad else None, _when(s.get("startTimeUnixNano"), 1e9), _when(s.get("endTimeUnixNano"), 1e9)))
        else:                                                    # Phoenix REST
            a, c = _flat(r.get("attributes") or {}), r.get("context") or {}
            if "TOOL" in (r.get("span_kind"), a.get("openinference.span.kind")):
                out.append(_call(r, c.get("span_id") or r.get("id"), c.get("trace_id"), a.get("tool.name") or r.get("name"), _json(a.get("input.value")), _json(a.get("output.value")),
                                 (r.get("status_message") or "status: error") if r.get("status_code") == "ERROR" else None, _when(r.get("start_time")), _when(r.get("end_time"))))
    return out

def openai_agents(doc):
    out = []
    for r in _list(doc, "data", "spans"):
        d = r.get("span_data") or {}
        if d.get("type") == "function":
            e = r.get("error")
            out.append(_call(r, r.get("id"), r.get("trace_id"), d.get("name"), _json(d.get("input")), _json(d.get("output")), (e.get("message") or json.dumps(e)) if isinstance(e, dict) else e,
                             _when(r.get("started_at")), _when(r.get("ended_at"))))
    return out

def _payloads(p):
    """What Temporal's payloads hold: one value, or a list of them. Encodings other than JSON stay as they are."""
    out = []
    for x in (p or {}).get("payloads", []):
        try: v = base64.b64decode(x.get("data", "")).decode()
        except ValueError: v = x.get("data")
        out.append(_json(v))
    return out[0] if len(out) == 1 else out or None

def temporal(doc):
    events, out = _list(doc, "events"), []
    ends = {}
    for e in events:
        for kind in ("Completed", "Failed", "TimedOut", "Canceled"):
            a = e.get(f"activityTask{kind}EventAttributes")
            if a: ends[str(a.get("scheduledEventId"))] = (kind, a, e)
    first = next((e["workflowExecutionStartedEventAttributes"] for e in events if "workflowExecutionStartedEventAttributes" in e), {})
    trace = first.get("workflowId") or first.get("firstExecutionRunId") or first.get("originalExecutionRunId")
    for e in events:
        a = e.get("activityTaskScheduledEventAttributes")
        if not a: continue
        kind, b, end = ends.get(str(e.get("eventId")), (None, {}, {}))
        error = None if kind in (None, "Completed") else (b.get("failure") or {}).get("message") or f"activity {kind}"
        out.append(_call([e, end], e.get("eventId"), trace, (a.get("activityType") or {}).get("name"), _payloads(a.get("input")), _payloads(b.get("result")), error, _when(e.get("eventTime")), _when(end.get("eventTime"))))
    return out

FORMATS = {"langsmith": langsmith, "braintrust": braintrust, "openinference": openinference, "openai-agents": openai_agents, "temporal": temporal}


def load(fmt, path):
    """The tool calls of an export: one JSON document, or one JSON object per line."""
    with open(path, encoding="utf-8") as f: text = f.read()
    try: doc = json.loads(text)
    except ValueError: doc = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(doc, list) and fmt == "openai-agents": doc = [x for d in doc for x in (_list(d, "data") if isinstance(d, dict) else [])]   # one batch per line
    if isinstance(doc, list) and fmt == "openinference": doc = [x for d in doc if isinstance(d, dict) for x in _list(d, "resourceSpans", "data")]
    return FORMATS[fmt](doc)


# ---------------- answers that look like success and are none ----------------
YES = {"success", "succeeded", "ok", "done", "completed", "complete", "passed", "pass", "safe", "true", "resolved"}
FLAGS = ("success", "ok", "passed", "safe", "verified", "completed", "done")
COUNTS = ("total", "count", "tested", "checked", "evaluated", "tests", "cases", "records")
REFUSED = re.compile(r"\b(?:HTTP\s*|status(?: code)?\s*[:=]?\s*)?(4\d\d|5\d\d)\b[^\n]{0,40}\b(?:forbidden|unauthori[sz]ed|denied|error|unavailable|not found|too many)|\b(?:forbidden|unauthori[sz]ed|permission denied|access denied)\b", re.I)

def _walk(v, depth=0):
    if isinstance(v, dict):
        for k, x in v.items():
            yield str(k).lower(), x, v
            if depth < 4: yield from _walk(x, depth + 1)
    elif isinstance(v, list) and depth < 4:
        for x in v[:50]: yield from _walk(x, depth + 1)

def _says_yes(d):
    return any((k in FLAGS and x is True) or (k in ("status", "result", "verdict", "state") and isinstance(x, str) and x.lower() in YES) for k, x in ((str(k).lower(), x) for k, x in d.items()))

def suspicious(call):
    """[(name, why)]: ways in which a call that is recorded as done says something else."""
    out, answer = [], list(_walk(call["output"]))
    if call["state"] == "unfinished": out.append(("no end", "the call has no recorded end: whatever was said about it came before it was known"))
    if call["state"] == "done":
        code = next((x for k, x, _ in answer if k in ("status", "status_code", "statuscode", "http_status", "code") and str(x).isdigit() and 400 <= int(x) <= 599), None)
        text = REFUSED.search(call["output"]) if isinstance(call["output"], str) else None
        if code or text: out.append(("refusal taken as success", f"recorded as done, but the answer says {code or text[0][:60]!r}"))
        wrong = next((k for k, x, _ in answer if (k in ("error", "errors", "exception", "failure") and x not in (None, "", [], {}, False, 0)) or (k in FLAGS and x is False)), None)
        if wrong and not code: out.append(("error swallowed", f"recorded as done, but the answer has {wrong!r}"))
        if call["output"] in (None, "", {}, []): out.append(("no answer", "recorded as done without any answer, so there is no id to look the record up by"))
    empty = next((k for k, x, d in answer if k in COUNTS and (x == 0 and x is not False or x == []) and _says_yes(d)), None)
    if empty: out.append(("nothing was checked", f"says yes with {empty} = 0: a check of nothing finds nothing wrong"))
    own = next((k for k, x, _ in _walk(call["input"]) if k in FLAGS and x is True), None)
    if own: out.append(("own word", f"the caller itself passed {own} = true"))
    return out


# ---------------- claims ----------------
def claims(calls, mapping, system):
    """mapping: {"tool": "refund_charge", "actor": "support-agent", "claim": {"refund_id": "/output/id", "amount": "/input/amount"}}
    or a list of these. Returns (claims, left_out), where left_out says why a call of that tool gave no claim."""
    out, left = [], []
    for m in mapping if isinstance(mapping, list) else [mapping]:
        if set(m) - {"tool", "actor", "claim"} or not isinstance(m.get("tool"), str) or not isinstance(m.get("claim"), dict) or not m["claim"] \
                or not all(isinstance(p, str) and p.startswith(("/input", "/output")) for p in m["claim"].values()):
            raise ValueError('a mapping has tool, claim (field -> "/input/..." or "/output/...") and perhaps actor')
        for c in calls:
            if c["tool"] != m["tool"]: continue
            values = {k: point(c, p) for k, p in m["claim"].items()}
            gone = [k for k, v in values.items() if v is ABSENT or v is None or isinstance(v, (dict, list))]
            if c["state"] == "error": left.append({"id": c["id"], "why": "the tool itself reported an error, so nothing was claimed"})
            elif gone: left.append({"id": c["id"], "why": f"no single value for {', '.join(gone)}"})
            else: out.append({"actor": m.get("actor", "unknown"), **values, **({"acted_at": c["ended_at"]} if c["ended_at"] else {}), "trace": {"system": system, "id": c["id"], "trace": c["trace"], "sha256": c["sha256"]}})
    return out, left


def never_verified(ledger, found):
    """Claims without a verdict in this ledger: "completed", and nobody looked."""
    seen = {(t["system"], t["trace"], t["id"]) for (p,) in ledger.db.execute("SELECT e.payload_json FROM event e JOIN verdict v ON v.run_id = e.run_id WHERE e.type = 'action_claimed'")
            if isinstance(t := json.loads(p).get("trace"), dict) and {"system", "trace", "id"} <= set(t)}
    return [c for c in found if (c["trace"]["system"], c["trace"]["trace"], c["trace"]["id"]) not in seen]
