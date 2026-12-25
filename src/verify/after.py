"""What happened after the verdict.

A verdict is never edited. A re-check reads the same record again with the same contract and adds an event to the run:

  reconfirmed      the same answer as before
  late_arrival     something not seen before: the effect, or the record, came later
  reversal         something new happened: the earlier success stays true for its time, but nobody should rely on it now
  correction       a person says that the earlier observation was wrong (--correction "why")
  recheck_blocked  the record could not be read; what held before still holds, unconfirmed

What holds now is worked out from these events.
"""
import json, math
from datetime import datetime, timedelta, timezone
from .core import read_and_judge

CHANGES = ("reconfirmed", "late_arrival", "reversal", "correction")


def interval(k, n):
    """The 95% range (Wilson) of a share k of n, in percent. A share of a few cases says little: print this next to it."""
    if not n: return None
    z, p = 1.96, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(100 * max(0, (mid - half) / (1 + z * z / n))), round(100 * min(1, (mid + half) / (1 + z * z / n)))]


def standing(ledger, run_ids=None):
    """One dict per verified run, oldest first: the verdict as it was, and what holds now."""
    out = []
    events = {}
    one = next(iter(run_ids)) if run_ids is not None and len(run_ids) == 1 else None      # a re-check asks for one run: do not read the rest
    for run_id, type_, at, payload in ledger.db.execute("SELECT run_id, type, at, payload_json FROM event WHERE ? IS NULL OR run_id = ? ORDER BY seq", (one, one)):
        if type_ in CHANGES or type_ in ("verdict_final", "recheck_blocked", "human_ack"): events.setdefault(run_id, []).append((type_, at, json.loads(payload)))
    rows = ledger.db.execute("""SELECT v.run_id, v.verdict, v.level_reached, v.independence, v.reasons_json, r.contract_id, r.contract_version, r.subject_ref, r.actor, r.started_at, c.body_json
                                FROM verdict v JOIN run r ON r.run_id = v.run_id JOIN contract c ON c.id = r.contract_id AND c.version = r.contract_version ORDER BY v.final_event_seq""").fetchall()
    for run_id, verdict, level, independence, reasons, cid, version, subject, actor, started, body in rows:
        if run_ids is not None and run_id not in run_ids: continue
        contract, now, since, last, why, history, blocked, acks, final = json.loads(body), verdict, None, None, json.loads(reasons), [], None, [], {}
        for type_, at, p in events.get(run_id, []):
            if type_ == "verdict_final": since, final = at, p
            elif type_ == "human_ack": acks.append({"at": at, **p})
            elif type_ == "recheck_blocked": blocked = at
            else:
                if p["now"] != now: since = at
                now, last, why, blocked = p["now"], at, p["reasons"], None
                history.append({"type": type_, "at": at, "was": p["was"], "now": p["now"], **({"correction": p["correction"]} if "correction" in p else {})})
        stable = contract.get("stable_for_s")
        held = (datetime.fromisoformat(last) - datetime.fromisoformat(since)).total_seconds() if last and since else 0
        sustained = None if stable is None else now == "pass" and held >= stable
        out.append({"run_id": run_id, "contract": cid, "version": version, "subject": subject, "actor": actor, "started_at": started, "independence": independence,
                    "verdict": verdict, "level": "L4" if sustained and contract["required_level"] == "L4" else level if now == "pass" == verdict else "L2" if now in ("pass", "fail") else level,
                    "now": now, "holds": now == "pass", "suspended": verdict == "pass" != now, "reasons": why, "sustained": sustained,
                    "sustained_due": (datetime.fromisoformat(since) + timedelta(seconds=stable)).isoformat() if stable is not None and now == "pass" and not sustained else None,
                    "last_recheck_at": last, "recheck_blocked_at": blocked, "changes": [h for h in history if h["type"] != "reconfirmed"], "rechecks": len(history),
                    "end_state": final.get("end_state"), "attribution": final.get("attribution"), "contract_before_action": final.get("contract_before_action"), "targets": final.get("targets", {}), "acks": acks})
    return out


def due(ledger, at=None):
    """The runs whose effect should have lasted long enough by now, and nobody has looked."""
    at = at or datetime.now(timezone.utc)
    return [s["run_id"] for s in standing(ledger) if s["sustained_due"] and datetime.fromisoformat(s["sustained_due"]) <= at]


def recheck(ledger, run_id, reader, sor_path=None, correction=None, raw_dir=None):
    """Read the record of one run again. Returns {type, was, now, reasons}. The verdict itself stays as it is."""
    before = standing(ledger, {run_id})
    if not before: raise ValueError(f"no verdict for run {run_id}")
    was = before[0]["now"]
    if was == "inapplicable": raise ValueError(f"run {run_id} was inapplicable: the action should not have run, so there is no effect to look for again")
    body = ledger.db.execute("SELECT c.body_json FROM contract c JOIN run r ON c.id = r.contract_id AND c.version = r.contract_version WHERE r.run_id = ?", (run_id,)).fetchone()[0]
    claim = ledger.db.execute("SELECT payload_json FROM event WHERE run_id = ? AND type = 'action_claimed' ORDER BY seq LIMIT 1", (run_id,)).fetchone()[0]
    r = read_and_judge(ledger, run_id, sor_path, json.loads(claim), json.loads(body), reader, again=True, raw_dir=raw_dir)
    now = r["verdict"]
    if now == "blocked":
        ledger.event(run_id, "recheck_blocked", {"was": was, "reasons": r["reasons"]})
        return {"type": "recheck_blocked", "was": was, "now": was, "reasons": r["reasons"]}
    earlier = {before[0]["verdict"], *(x for h in before[0]["changes"] for x in (h["was"], h["now"]))}
    if now == was: kind = "reconfirmed"
    elif correction: kind = "correction"
    elif not earlier & {"pass", "fail"} or (now == "pass" and "pass" not in earlier): kind = "late_arrival"
    else: kind = "reversal"
    ledger.event(run_id, kind, {"was": was, "now": now, "reasons": r["reasons"], **({"correction": correction} if kind == "correction" else {})})
    return {"type": kind, "was": was, "now": now, "reasons": r["reasons"]}


def acknowledge(ledger, run_id, by, note=""):
    """A person says that they looked at it. Shown next to the verdict; it changes nothing."""
    if not ledger.db.execute("SELECT 1 FROM verdict WHERE run_id = ?", (run_id,)).fetchone(): raise ValueError(f"no verdict for run {run_id}")
    ledger.event(run_id, "human_ack", {"by": by, "note": note})


def report(ledger):
    """Claimed against verified, never as one number: each target has its own score, with the number of cases next to it."""
    rows = standing(ledger)
    claimed = ledger.db.execute("SELECT COUNT(*) FROM run").fetchone()[0]
    def share(k, n): return {"right": k, "of": n, "range_95": interval(k, n)}
    passed, kept = [r for r in rows if r["verdict"] == "pass"], [r for r in rows if r["holds"]]
    timed = [r for r in rows if r["sustained"] is not None and r["verdict"] == "pass"]
    targets = {}
    for r in rows:
        for name, (k, n) in r["targets"].items():
            t = targets.setdefault(name, [0, 0]); t[0] += k; t[1] += n
    known = [r for r in timed if r["sustained"] or r["suspended"]]       # those still inside their window say nothing yet
    if known: targets["durable_effect"] = [sum(map(bool, (r["sustained"] for r in known))), len(known)]
    contracts = {}
    for r in rows:
        c = contracts.setdefault(f"{r['contract']} {r['version']}", {"runs": 0, "verdicts": {}, "holds_now": 0})
        c["runs"] += 1; c["verdicts"][r["verdict"]] = c["verdicts"].get(r["verdict"], 0) + 1; c["holds_now"] += r["holds"]
    return {"claimed": claimed, "never_verified": claimed - len(rows), "verified": share(len(passed), claimed), "holds_now": share(len(kept), claimed),
            "suspended": [{"run_id": r["run_id"], "subject": r["subject"], "now": r["now"], "reasons": r["reasons"]} for r in rows if r["suspended"]],
            "came_late": sum(r["verdict"] != "pass" and r["holds"] for r in rows), "waiting_to_be_sustained": len(timed) - len(known),
            "could_not_be_read_again": sum(r["recheck_blocked_at"] is not None for r in rows),
            "independence_degraded": sum(r["independence"] != "full" for r in rows),
            "attribution": {m: share(sum(r["attribution"]["shown"] for r in g), len(g)) for m in ("causal", "contractual", "temporal")
                            if (g := [r for r in rows if r["attribution"] and r["attribution"]["method"] == m])},
            "targets": {k: share(*v) for k, v in sorted(targets.items())}, "contracts": contracts}
