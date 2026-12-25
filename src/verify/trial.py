"""Is the contract any good? Three questions, all answered without touching the system of record.

  lint       does it take the actor's own word somewhere, or pass when nothing was looked at?
  try_out    starting from one readback that passes: does it notice when something is wrong?
  backtest   what would it have said about past cases?

And advice(): what to look at after a verdict that is not a pass.
"""
import json, re
from .core import Blocked, Ledger, _number, _time, checks, claim_fields, claimed, judge, read_and_judge, subject_field
from .after import interval

OWN_WORD = {"success", "succeeded", "ok", "done", "completed", "complete", "verified", "status", "result", "agent_says", "passed"}


def _weak(c):
    """Fits nearly any record that has something in the field, or one that has nothing there."""
    if c["op"] in ("exists", "absent", "ne"): return True         # an empty field is not "failed" either
    if c["op"] == "eq": return c.get("value") is None
    if c["op"] == "in": return None in c["value"]
    return c["op"] == "matches" and all(re.search(c["value"], x) for x in ("~", "\u2603 0"))


def lint(contract):
    """[(serious, text)]. Serious: the contract can pass without evidence."""
    out, groups = [], {}
    for where, c in checks(contract): groups.setdefault(where.split("[")[0], []).append((where, c))
    shown = groups.get("postconditions", []) + groups.get("any_of", [])
    for where, c in shown:
        own = sorted(n for n in claimed(c.get("value")) if n.lower() in OWN_WORD)
        if own: out.append((True, f"{where}: compares the record with {{{own[0]}}}, the actor's own word about how it went. Write the value that is wanted"))
    always = contract.get("postconditions", [])
    if not contract.get("any_of") and all(map(_weak, always)): out.append((True, "no postcondition says what the record must hold, only that something is there or is not: an empty or wrong record passes"))
    for s in contract.get("any_of", []):
        if all(map(_weak, [*always, *s["checks"]])): out.append((True, f"any_of {s['name']}: does not say what the record must hold, only that something is there or is not: an empty or wrong record passes"))
    optional = set(contract.get("source", {}).get("optional", []))
    for where, c in checks(contract):
        quiet = c["op"] in ("absent", "ne") if not where.startswith("forbidden") else c["op"] not in ("absent", "ne")
        if c["path"] in optional and quiet: out.append((True, f"{where}: {c['path']} is optional, so this is fine too when the API stops sending the field"))
    if contract["max_attempts"] == 1: out.append((False, "max_attempts is 1: a record that shows up a little late is called not_observed"))
    if not contract.get("forbidden"): out.append((False, "nothing is forbidden: doing it twice, or doing too much, is not noticed"))
    if "stable_for_s" not in contract: out.append((False, "no stable_for_s: whether the effect lasts is not asked"))
    return out


def _variants(v):
    """[(scenario, another value)] for one observed value."""
    out = [("missing attachment", None)]
    if isinstance(v, bool): return out + [("withdrawn approval", not v)]
    n = _number(v)
    if n is not None:
        for x in {n + 1, n - 1, n * 2, 0 * n, -n} - {n}: out.append(("changed amount", str(x) if isinstance(v, str) else int(x) if x == x.to_integral_value() else float(x)))
        return out
    if not isinstance(v, str): return out
    try: t = _time(v)
    except TypeError: t = None
    if t is not None: return out + [("changed date", v.replace(v[:4], str(int(v[:4]) + d).zfill(4), 1)) for d in (-2, 2)]
    return out + [("renamed customer", x) for x in {v + " (other)", v[::-1] or "x"} - {v}]


def _example(h, name):
    if not isinstance(h, dict) or not isinstance(h.get("claim"), dict) or not isinstance(h.get("fields"), dict): raise ValueError(f"{name}: needs claim and fields, each an object")


def try_out(contract, claim, fields):
    """The holdout script for a contract. Raises ValueError when the example itself does not pass."""
    _example({"claim": claim, "fields": fields}, "the example")
    missing = sorted(k for k in claim_fields(contract) if claim.get(k) is None)
    if missing: raise ValueError(f"the example's claim is missing {', '.join(missing)}")
    try: base = judge(contract, fields, claim)
    except Blocked as e: base = {"verdict": "blocked", "reasons": [str(e)]}
    if base["verdict"] != "pass": raise ValueError(f"start from an example that passes; this one is {base['verdict']}: {'; '.join(base['reasons'])}")
    found = {}
    def test(scenario, what, c, f):
        s = found.setdefault(scenario, {"tried": 0, "noticed": 0, "passes_anyway": []})
        s["tried"] += 1
        try: verdict = judge(contract, f, c)["verdict"]
        except Blocked: verdict = "blocked"
        if verdict != "pass": s["noticed"] += 1
        else: s["passes_anyway"].append(what)
        return verdict != "pass"
    noticed = set()
    for path in contract["scope"]:
        for scenario, x in _variants(fields.get(path)):
            if x is None and fields.get(path) is None: continue
            if test(scenario, f"{path} = {x!r} instead of {fields.get(path)!r}", claim, {**fields, path: x}): noticed.add(path)
    compared = set().union(*(claimed(c.get("value")) for _, c in checks(contract)))
    for name in sorted(compared):
        for scenario, x in _variants(claim[name]):
            if x is not None: test("a claim that is not true", f"the claim says {name} = {x!r}, the record belongs to {claim[name]!r}", {**claim, name: x}, fields)
    # a save whose answer timed out: the record is there a moment later, and Verify only reads, so nothing is done twice
    own = subject_field(contract).split(".")[0] + "."
    answers = iter([({p: None if p.startswith(own) else v for p, v in fields.items()}, "")])
    late = read_and_judge(Ledger(":memory:"), "try", None, claim, {**contract, "settle_window_s": 0}, lambda *_: next(answers, (fields, json.dumps(fields))))
    ok = late["verdict"] == "pass"
    found["timeout after a save"] = {"tried": 1, "noticed": int(ok), "passes_anyway": [] if ok else [f"the record that came late is called {late['verdict']}: raise max_attempts"]}
    return {"ok": all(s["noticed"] for s in found.values()), "scenarios": found, "read_but_nothing_depends_on_it": [p for p in contract["scope"] if p not in noticed],
            "claimed_but_never_checked": sorted(set(claim) - claim_fields(contract) - {"actor", "acted_at", "trace"})}


def backtest(contract, history):
    """history: dicts with claim and fields (what the system showed at the time), and optionally source and truth
    ("good" or "bad", from a person). Nothing is read, so nothing that happened later can leak in."""
    counts, findings, wrong = {}, [], {"passed_but_bad": [], "refused_but_good": []}
    need, judged = claim_fields(contract), [0, 0]
    for n, h in enumerate(history, 1):
        _example(h, f"line {n}")
        source = h.get("source") or f"line {n}"
        if h.get("truth") not in (None, "good", "bad"): raise ValueError(f"{source}: truth must be good or bad")
        missing = sorted(k for k in need if h["claim"].get(k) is None)
        try: r = {"verdict": "bad_claim", "reasons": [f"the claim is missing {', '.join(missing)}"]} if missing else judge(contract, h["fields"], h["claim"])
        except Blocked as e: r = {"verdict": "blocked", "reasons": [str(e)]}
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        if r["verdict"] != "pass": findings.append({"source": source, "verdict": r["verdict"], "reasons": r["reasons"]})
        if h.get("truth") == "bad":
            judged[0] += 1
            if r["verdict"] == "pass": wrong["passed_but_bad"].append(source)
        if h.get("truth") == "good":
            judged[1] += 1
            if r["verdict"] != "pass": wrong["refused_but_good"].append(source)
    total, good = sum(counts.values()), counts.get("pass", 0)
    return {"cases": total, "verified": {"right": good, "of": total, "range_95": interval(good, total)}, "verdicts": counts, "findings": findings,
            "against_people": {"bad_cases": judged[0], "good_cases": judged[1], **wrong} if any(judged) else None}


def advice(contract, verdict):
    """What to look at next, or None after a pass. Only reading: doing the action again is never the first step."""
    system, subject = contract["target_system"], contract["subject_ref"]
    return {
        "fail": [f"Compare the record {subject} in {system} with the claim, field by field: the reasons name what differs",
                 "Find out who changed it last, and when: a person or another automation may have acted after the claim",
                 "After it was put right, run `verify recheck`. The verdict stays, and the ledger shows that it came right later"],
        "not_observed": [f"Look for {subject} in {system} by hand, also under the ids in the claim: the action may have reached another record or account",
                         "Do not repeat the action yet. If the answer was only late, a second one is a duplicate",
                         "Run `verify recheck` later; if records usually take longer to show up, raise settle_window_s or max_attempts"],
        "inapplicable": ["The action should not have run on this record. Look at what the actor saw before it acted", f"Check that nothing was changed on {subject} all the same"],
        "blocked": [f"Nothing is known about the action. See whether the reading credential for {system} still works, and what it may read",
                    "Do not count it as done, nor as failed. Run `verify check` with the same claim again when the system can be read"],
    }.get(verdict)
