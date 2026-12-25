"""Claims from the traces of other tools, so that what an agent did last month can be checked today.

  verify traces langsmith runs.json                                  which tools were called, and which answers look wrong
  verify traces langsmith runs.json --map map.json --out claims.jsonl   one claim per call, for `verify check-batch`
  verify traces langsmith runs.json --map map.json --ledger verify.db   which of those claims nobody ever verified

A trace is the actor's own log: it says what to check, and never counts as evidence. Exports only; nothing is fetched.

Field names come from each project's own documentation or source: LangSmith's run format, OpenInference attributes in OTLP JSON
or from Phoenix's REST API, the OpenAI Agents SDK's span export, Temporal's history JSON. Braintrust's were only confirmed in part.
"""
import base64, hashlib, json, re
from collections import Counter
from datetime import datetime, timezone
from .after import CHANGES
from .core import claim_fields, stored_contract
from .rest import ABSENT, point


def _unnest(doc): return [y for x in doc for y in (_unnest(x) if isinstance(x, list) else [x])] if isinstance(doc, list) else doc

def _whole(fmt, doc):
    """An answer of an API can be one page of many. In a list of pages the last one must not name a next. Returns how many do."""
    more = [bool(d.get("next_cursor") or d.get("nextPageToken") or d.get("has_more") is True or _dict(d.get("cursors")).get("next")) for d in (doc if isinstance(doc, list) else [doc]) if isinstance(d, dict)]
    if fmt == "temporal" and any(more): raise ValueError("there are more pages of this history, so claims on them would be missed. Fetch them all, and put their events in one list: {\"events\": [...]}")
    if fmt == "braintrust" and any(_dict(d).get("cursor") for d in (doc if isinstance(doc, list) else [doc])): return 1   # it is there on the last page too
    if more and more[-1]: raise ValueError("there are more pages than this one, so claims on them would be missed. Fetch them all, and put the answers in one JSON list, in their order")
    return sum(more)

def _list(doc, *keys):
    """The records of an export: a list, one under a known key, or a list of exports."""
    if isinstance(doc, dict): doc = _unnest(next((doc[k] for k in keys if isinstance(doc.get(k), list)), None)) or [doc]
    elif isinstance(doc, list): doc = [x for d in _unnest(doc) for x in (_list(d, *keys) if isinstance(d, dict) and any(isinstance(d.get(k), list) for k in keys) else [d])]
    return [d for d in doc if isinstance(d, dict)] if isinstance(doc, list) else []

def _dict(v): return v if isinstance(v, dict) else {}

def _json(v):
    """A text that holds a JSON object or list, as that. "7e12" stays the text it is: it may be an id."""
    if not isinstance(v, str) or v.strip()[:1] not in ("{", "["): return v
    try: return json.loads(v)
    except (ValueError, RecursionError): return v

def _when(v, unit=1, utc=False):
    """Seconds (or a finer unit) since 1970, or an ISO text, as an ISO text down to microseconds. utc: the format says that a
    time without a zone is UTC. None when it is neither."""
    if isinstance(v, bool) or v in (None, "", 0, "0"): return None
    try: return datetime.fromtimestamp(float(v) / unit, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError): pass
    if not isinstance(v, str): return None
    v = re.sub(r"(\.\d{6})\d+", r"\1", v.strip())
    return v + "Z" if utc and re.search(r"[T ]\d\d:\d\d(:\d\d(\.\d+)?)?$", v) else v

def _call(raw, id_, trace, tool, input_, output, error, started, ended, done=None):
    done = ended is not None if done is None else done
    return {"id": "" if id_ is None else str(id_), "trace": str(trace or ""), "tool": str(tool or ""), "input": input_, "output": output, "error": error if error is None or isinstance(error, str) else json.dumps(error, sort_keys=True),
            "state": "error" if error else "done" if done else "unfinished", "started_at": started, "ended_at": ended,
            "sha256": hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()}


def langsmith(doc):
    def walk(runs):
        for r in runs:
            if r.get("run_type") == "tool":
                yield _call({k: v for k, v in r.items() if k != "child_runs"}, r.get("id"), r.get("trace_id"), r.get("name"), r.get("inputs"), r.get("outputs"),
                            r.get("error") or ("status: error" if r.get("status") == "error" else None), _when(r.get("start_time"), utc=True), _when(r.get("end_time"), utc=True),
                            r["status"] == "success" if r.get("status") else None)
            yield from walk([c for c in r.get("child_runs") or [] if isinstance(c, dict)])
    return list(walk(_list(doc, "runs")))

def braintrust(doc):
    out = []
    for r in _list(doc, "events", "rows", "data"):
        a, m = _dict(r.get("span_attributes")), _dict(r.get("metrics"))
        if a.get("type") == "tool":
            out.append(_call(r, r.get("span_id") or r.get("id"), r.get("root_span_id"), _dict(r.get("metadata")).get("tool_name") or a.get("name"), _json(r.get("input")), _json(r.get("output")),
                             r.get("error"), _when(m.get("start")) or r.get("created"), _when(m.get("end"))))
    return out

def _otlp_value(v):
    for k, x in _dict(v).items():
        if k in ("stringValue", "boolValue", "doubleValue"): return x
        if k == "intValue": return int(x)
        if k == "arrayValue": return [_otlp_value(y) for y in _dict(x).get("values") or []]
        if k == "kvlistValue": return {y.get("key"): _otlp_value(y.get("value")) for y in _dict(x).get("values") or []}

def _flat(a, prefix=""):
    """{"tool": {"name": "x"}} and {"tool.name": "x"} are the same attributes."""
    out = {}
    for k, v in a.items(): out.update(_flat(v, f"{prefix}{k}.") if isinstance(v, dict) else {f"{prefix}{k}": v})
    return out

def openinference(doc):
    out = []
    for r in _list(doc, "data", "spans", "resourceSpans"):
        if "scopeSpans" in r:                                    # OTLP JSON
            for s in (s for scope in r["scopeSpans"] or [] for s in _dict(scope).get("spans") or []):
                a = {x.get("key"): _otlp_value(x.get("value")) for x in s.get("attributes") or []}
                bad = _dict(s.get("status")).get("code") in (2, "STATUS_CODE_ERROR")
                if a.get("openinference.span.kind") == "TOOL":
                    out.append(_call(s, s.get("spanId"), s.get("traceId"), a.get("tool.name") or s.get("name"), _json(a.get("input.value")), _json(a.get("output.value")),
                                     (s["status"].get("message") or "status: error") if bad else None, _when(s.get("startTimeUnixNano"), 1e9), _when(s.get("endTimeUnixNano"), 1e9)))
        else:                                                    # Phoenix REST
            a, c = _flat(_dict(r.get("attributes"))), _dict(r.get("context"))
            if "TOOL" in (r.get("span_kind"), a.get("openinference.span.kind")):
                out.append(_call(r, c.get("span_id") or r.get("id"), c.get("trace_id"), a.get("tool.name") or r.get("name"), _json(a.get("input.value")), _json(a.get("output.value")),
                                 (r.get("status_message") or "status: error") if r.get("status_code") == "ERROR" else None, _when(r.get("start_time")), _when(r.get("end_time"))))
    return out

def openai_agents(doc):
    out = []
    for r in _list(doc, "data", "spans"):
        d = _dict(r.get("span_data"))
        if d.get("type") == "function":
            e = r.get("error")
            out.append(_call(r, r.get("id"), r.get("trace_id"), d.get("name"), _json(d.get("input")), _json(d.get("output")), (e.get("message") or json.dumps(e)) if isinstance(e, dict) else e,
                             _when(r.get("started_at")), _when(r.get("ended_at"))))
    return out

def _payloads(p):
    """What Temporal's payloads hold: one value, or a list of them. Encodings other than JSON stay as they are."""
    out = []
    for x in p if isinstance(p, list) else _dict(p).get("payloads") or []:
        v = _dict(x).get("data")
        try:
            v = base64.b64decode(v or "").decode()
            n = json.loads(v)                                    # a payload is JSON, also when it is one number or text
            v = v if isinstance(n, float) and n in (float("inf"), float("-inf")) else n
        except (TypeError, ValueError, RecursionError): pass
        out.append(v)
    return out[0] if len(out) == 1 else out or None

def temporal(doc):
    """One history, or a list of them. The events of two histories in one list cannot be told apart, so that is refused."""
    if isinstance(doc, list) and any(isinstance(_dict(d).get("events"), list) for d in doc): return [c for d in doc for c in temporal(d)]
    events, out, ends = _list(doc, "events"), [], {}
    ids = [str(e.get("eventId")) for e in events]
    if len(set(ids)) < len(ids): raise ValueError("two events with one eventId: put each workflow's history in a file, or on a line, of its own")
    for e in events:
        for kind in ("Completed", "Failed", "TimedOut", "Canceled"):
            a = _dict(e.get(f"activityTask{kind}EventAttributes"))
            if a: ends[str(a.get("scheduledEventId"))] = (kind, a, e)
    start = next((e for e in events if e.get("workflowExecutionStartedEventAttributes")), None)
    if start is None and any(e.get("activityTaskScheduledEventAttributes") for e in events): raise ValueError("a history without its first event: nobody can tell which workflow it is of")
    first = _dict((start or {}).get("workflowExecutionStartedEventAttributes"))
    # a workflow id is used again and again: only with the run it names one execution
    trace = "/".join(str(x) for x in (first.get("workflowId"), first.get("originalExecutionRunId") or first.get("firstExecutionRunId") or _when((start or {}).get("eventTime"))) if x)
    for e in events:
        a = _dict(e.get("activityTaskScheduledEventAttributes"))
        if not a: continue
        kind, b, end = ends.get(str(e.get("eventId")), (None, {}, {}))
        error = None if kind in (None, "Completed") else _dict(b.get("failure")).get("message") or f"activity {kind}"
        out.append(_call([e, end], e.get("eventId"), trace, _dict(a.get("activityType")).get("name"), _payloads(a.get("input")), _payloads(b.get("result")), error, _when(e.get("eventTime")), _when(end.get("eventTime"))))
    return out

FORMATS = {"langsmith": langsmith, "braintrust": braintrust, "openinference": openinference, "openai-agents": openai_agents, "temporal": temporal}


def load(fmt, path, say=lambda text: None):
    """The tool calls of an export: one JSON document, or one JSON object per line. `say` gets what a person should know."""
    with open(path, encoding="utf-8-sig") as f: text = f.read()
    try: doc = json.loads(text)
    except ValueError: doc = [json.loads(line) for line in text.split("\n") if line.strip()]   # a customer's text may hold other line ends
    joined = _whole(fmt, _unnest(doc))
    if joined and fmt == "braintrust": say("this answer holds a cursor. Whether more pages follow cannot be seen from it: fetch until nothing comes back")
    elif joined: say(f"{joined} of the pages in this file name a next one. That none is missing in between, or belongs to another question, cannot be seen from them")
    try: return FORMATS[fmt](doc)
    except (AttributeError, TypeError, LookupError): raise ValueError(f"this has not the shape of a {fmt} export") from None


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
        code = next((x for k, x, _ in answer if k in ("status", "status_code", "statuscode", "http_status", "code") and re.fullmatch(r"[0-9]{3}", str(x)) and 400 <= int(x) <= 599), None)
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
    same_id = Counter((t, i) for t, i, _ in {(c["trace"], c["id"], c["sha256"]) for c in calls})   # the same record twice is one
    for m in mapping if isinstance(mapping, list) else [mapping]:
        if not isinstance(m, dict) or set(m) - {"tool", "actor", "claim"} or not isinstance(m.get("tool"), str) or not isinstance(m.get("claim"), dict) or not m["claim"] \
                or not all(isinstance(p, str) and p.startswith(("/input", "/output")) for p in m["claim"].values()):
            raise ValueError('a mapping has tool, claim (field -> "/input/..." or "/output/...") and perhaps actor')
        for c in calls:
            if c["tool"] != m["tool"]: continue
            if c["state"] != "error" and (not c["id"] or same_id[c["trace"], c["id"]] > 1):
                left.append({"id": c["id"], "claimed": c["state"] == "done", "why": "it has no id of its own, so nobody can tell whether it was looked at"}); continue
            values = {k: point(c, p) for k, p in m["claim"].items()}
            gone = [k for k, v in values.items() if v is ABSENT or v is None or isinstance(v, (dict, list))]
            if c["state"] == "error": left.append({"id": c["id"], "claimed": False, "why": "the tool itself reported an error, so nothing was claimed"})
            elif gone: left.append({"id": c["id"], "claimed": c["state"] == "done", "why": f"no single value for {', '.join(gone)}"})
            else: out.append({"actor": m.get("actor", "unknown"), **values, **({} if "acted_at" in values else {"acted_at": c["ended_at"] or c["started_at"] or "not recorded"}), "trace": {"system": system, "id": c["id"], "trace": c["trace"], "sha256": c["sha256"]}})
    return out, left


def never_verified(ledger, found):
    """Claims nobody has looked at in this ledger: "completed", and no verdict, or only "blocked" and no later look either. A
    verified claim counts only when it is about the same call, says the same, and was checked with a contract that uses each of
    these fields: the actor writes the claim, and can add this trace to one about something else."""
    seen = {}
    for p, body in ledger.db.execute(f"""SELECT e.payload_json, c.body_json FROM event e JOIN verdict v ON v.run_id = e.run_id JOIN run r ON r.run_id = e.run_id
                                      JOIN contract c ON c.id = r.contract_id AND c.version = r.contract_version WHERE e.type = 'action_claimed'
                                      AND (v.verdict != 'blocked' OR EXISTS (SELECT 1 FROM event x WHERE x.run_id = e.run_id AND x.type IN ({','.join('?' * len(CHANGES))})))""", CHANGES):
        c, used = json.loads(p), claim_fields(stored_contract(body)); t = _dict(c.get("trace")); key = tuple(t.get(k) for k in ("system", "trace", "id"))
        if all(isinstance(k, str) for k in key): seen.setdefault(key, []).append({k: v for k, v in c.items() if k in used})
    def same(a, b): return all(k in a and json.dumps(a[k]) == json.dumps(v) for k, v in b.items() if k not in ("actor", "acted_at", "trace"))
    return [f for f in found if not any(same(c, f) for c in seen.get(tuple(f["trace"][k] for k in ("system", "trace", "id")), []))]
