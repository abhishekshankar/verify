"""What happened after the verdict.

A verdict is never edited. A re-check reads the same record again with the same contract and adds an event to the run:

  reconfirmed      the same answer as before
  late_arrival     the record, or the effect, came later than the first look, or could first be read then
  reversal         it held and does not hold now: the earlier success stays true for its time, but nobody should rely on it
  restored         it holds again
  changed          another answer, and neither is a success; or a success that moved to another valid end state
  correction       a person says that the earlier observation was wrong (--correction "why")
  recheck_blocked  the record could not be read; what held before still holds, unconfirmed

What holds now is worked out from these events.
"""
import hashlib, json, math
from datetime import datetime, timedelta, timezone
from .core import checks, preconditions_held, read_and_judge, shared_credential, stored_contract

CHANGES = ("reconfirmed", "late_arrival", "reversal", "restored", "changed", "correction")


def interval(k, n):
    """The 95% range (Wilson) of a share k of n, in percent. A share of a few cases says little: print this next to it."""
    if not n: return None
    z, p = 1.96, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(100 * max(0, (mid - half) / (1 + z * z / n))), round(100 * min(1, (mid + half) / (1 + z * z / n)))]


def _held_then(ledger, run_id, contract):
    """Before 0.6 no event said that a readback saw the preconditions hold. What it read is still there."""
    claim, *_ = ledger.db.execute("SELECT payload_json FROM event WHERE run_id = ? AND type = 'action_claimed' ORDER BY seq LIMIT 1", (run_id,)).fetchone()
    return any(preconditions_held(contract, json.loads(p), json.loads(claim)) for p, in ledger.db.execute("SELECT payload_json FROM event WHERE run_id = ? AND type = 'readback_observed' ORDER BY seq", (run_id,)).fetchall())


def standing(ledger, run_ids=None):
    """One dict per verified run, oldest first: the verdict as it was, and what holds now."""
    with ledger.snapshot(): return _standing(ledger, run_ids)

def _standing(ledger, run_ids):
    out = []
    events = {}
    one = next(iter(run_ids)) if run_ids is not None and len(run_ids) == 1 else None      # a re-check asks for one run: do not read the rest
    for run_id, type_, at, payload in ledger.db.execute(f"SELECT run_id, type, at, payload_json FROM event {'WHERE run_id = ?' if one else ''} ORDER BY seq", (one,) if one else ()):
        if type_ in CHANGES or type_ in ("action_claimed", "verdict_final", "recheck_blocked", "human_ack"): events.setdefault(run_id, []).append((type_, at, json.loads(payload)))
    rows = ledger.db.execute(f"""SELECT v.run_id, v.verdict, v.level_reached, v.independence, v.reasons_json, r.contract_id, r.contract_version, r.subject_ref, r.actor, c.body_json
                                FROM verdict v JOIN run r ON r.run_id = v.run_id JOIN contract c ON c.id = r.contract_id AND c.version = r.contract_version {'WHERE v.run_id = ?' if one else ''} ORDER BY v.final_event_seq""", (one,) if one else ()).fetchall()
    for run_id, verdict, level, independence, reasons, cid, version, subject, actor, body in rows:
        if run_ids is not None and run_id not in run_ids: continue
        # What the events say counts, for they are chained; the table next to them is only for listing
        first = next((p for t, _, p in events.get(run_id, []) if t == "verdict_final"), {})
        started = next((at for t, at, _ in events.get(run_id, []) if t == "action_claimed"), None)
        verdict, level, independence, actor, subject, reasons = (first.get(k, v) for k, v in (("verdict", verdict), ("level", level), ("independence", independence), ("actor", actor), ("subject", subject), ("reasons", [])))
        contract, now, since, last, why, history, blocked, acks, final, state = stored_contract(body), verdict, None, None, reasons, [], None, [], {}, None
        attribution, held_before, lasted, wrong = None, verdict in ("pass", "fail"), False, False
        if not held_before and "level" not in first and contract.get("preconditions"): held_before = _held_then(ledger, run_id, contract)
        stable = contract.get("stable_for_s")
        for type_, at, p in events.get(run_id, []):
            held_before = held_before or p.get("preconditions_held", False)
            if type_ == "action_claimed": continue
            if type_ == "verdict_final": since, final, state, attribution = at, p, p.get("end_state"), p.get("attribution")
            elif type_ == "human_ack": acks.append({"at": at, **p})
            elif type_ == "recheck_blocked": blocked = at
            else:
                if p["now"] != now or p.get("end_state") != state: since = at   # in another end state the time starts again, whatever the event is called
                now, last, why, blocked, state, level = p["now"], at, p["reasons"], None, p.get("end_state"), p["level"]
                held = (datetime.fromisoformat(last) - datetime.fromisoformat(since)).total_seconds()
                wrong = now != "pass" and (wrong or type_ == "correction")     # a person said that it never held
                lasted = not wrong and (lasted or (stable is not None and now == "pass" and held >= stable))
                if p.get("independence") == "degraded": independence = "degraded"   # what holds now rests on this look too
                if "attribution" in p and (type_ != "reconfirmed" or attribution is None): attribution = p["attribution"]
                history.append({"type": type_, "at": at, "was": p["was"], "now": p["now"], **({"correction": p["correction"]} if "correction" in p else {})})
        ever = "pass" in (verdict, *(h["now"] for h in history))    # also one that only a re-check saw
        held = (datetime.fromisoformat(last) - datetime.fromisoformat(since)).total_seconds() if last and since else 0
        sustained = None if stable is None else now == "pass" and held >= stable
        out.append({"run_id": run_id, "contract": cid, "version": version, "subject": subject, "actor": actor, "started_at": started, "independence": independence,
                    "verdict": verdict, "level": "L4" if sustained and contract["required_level"] == "L4" else "L2" if level == "L4" else level,   # before 0.6 one look was called L4
                    "now": now, "holds": now == "pass", "suspended": ever and now != "pass", "reasons": why, "sustained": sustained, "lasted": None if stable is None or wrong else lasted,
                    "sustained_due": (datetime.fromisoformat(since) + timedelta(seconds=stable)).isoformat() if stable is not None and now == "pass" and not sustained else None,
                    "last_recheck_at": last, "recheck_blocked_at": blocked, "changes": [h for h in history if h["type"] != "reconfirmed"], "rechecks": len(history), "history": history,
                    "end_state": state, "attribution": attribution, "contract_before_action": final.get("contract_before_action"), "preconditions_held": held_before, "contract_sha256": final.get("contract_sha256"), "targets": final.get("targets", {}),
                    "not_scored": sorted({c["target"] for _, c in checks(contract) if "target" in c} - set(final.get("targets", {}))), "acks": acks})
    return out


def due(ledger, at=None):
    """The runs whose effect should have lasted long enough by now, and nobody has looked."""
    at = at or datetime.now(timezone.utc)
    return [s["run_id"] for s in standing(ledger) if s["sustained_due"] and datetime.fromisoformat(s["sustained_due"]) <= at]


def _kind(earlier, was, now, moved):
    """What a new answer means, given every answer before it."""
    if now == was: return "changed" if moved else "reconfirmed"
    if now == "pass": return "restored" if "pass" in earlier else "late_arrival"
    if was == "pass": return "reversal"
    return "late_arrival" if was in ("not_observed", "blocked") and now != "not_observed" and not {"pass", "fail"} & earlier else "changed"


def recheck(ledger, run_id, reader, sor_path=None, correction=None, raw_dir=None):
    """Read the record of one run again. Returns {type, was, now, reasons}. The verdict itself stays as it is."""
    stored = ledger.db.execute("SELECT c.body_json, c.body_hash FROM contract c JOIN run r ON c.id = r.contract_id AND c.version = r.contract_version WHERE r.run_id = ?", (run_id,)).fetchone()
    for _ in range(3):
        before = standing(ledger, {run_id})
        if not before: raise ValueError(f"no verdict for run {run_id}")
        was, history = before[0]["now"], before[0]["history"]
        if was == "inapplicable": raise ValueError(f"run {run_id} was inapplicable: the action should not have run, so there is no effect to look for again")
        earlier = {before[0]["verdict"], *(x for h in history for x in (h["was"], h["now"]))}
        claim = ledger.db.execute("SELECT payload_json FROM event WHERE run_id = ? AND type = 'action_claimed' ORDER BY seq LIMIT 1", (run_id,)).fetchone()[0]
        contract = stored_contract(stored[0])
        if (before[0]["contract_sha256"] or stored[1]) != hashlib.sha256(stored[0].encode()).hexdigest(): r = {"verdict": "blocked", "reasons": ["the contract in this ledger is not the one the verdict was given with"]}
        else: r = read_and_judge(ledger, run_id, sor_path, json.loads(claim), contract, reader, again=True, pre_held=before[0]["preconditions_held"], raw_dir=raw_dir)
        now = r["verdict"]
        said = {k: r[k] for k in ("end_state", "attribution", "preconditions_held") if k in r}
        if now == "blocked": kind, event = "recheck_blocked", {"was": was, "reasons": r["reasons"], **said}
        else:
            kind = _kind(earlier, was, now, now == "pass" and r.get("end_state") != before[0]["end_state"])
            if correction and kind != "reconfirmed": kind = "correction"
            event = {"was": was, "now": now, "level": r["level"], "reasons": r["reasons"], **said, **({"independence": "degraded"} if shared_credential(contract) else {}), **({"correction": correction} if correction else {})}
        own = ledger._begin_writer()                             # nobody else writes from here on
        try:
            if len(standing(ledger, {run_id})[0]["history"]) == len(history):
                ledger._append(run_id, kind, event); ledger._commit(own)
                return {"type": kind, "was": was, "now": was if now == "blocked" else now, "reasons": r["reasons"]}
            ledger._commit(own)                                  # somebody else looked meanwhile, perhaps later than we did: look again
        except BaseException:
            if own: ledger._rollback()
            raise
    reasons = ["other re-checks of this run kept coming in between"]
    ledger.event(run_id, "recheck_blocked", {"was": was, "reasons": reasons})
    return {"type": "recheck_blocked", "was": was, "now": was, "reasons": reasons}


def acknowledge(ledger, run_id, by, note=""):
    """A person says that they looked at it. Shown next to the verdict; it changes nothing."""
    if not ledger.db.execute("SELECT 1 FROM verdict WHERE run_id = ?", (run_id,)).fetchone(): raise ValueError(f"no verdict for run {run_id}")
    ledger.event(run_id, "human_ack", {"by": by, "note": note})


def report(ledger):
    """Claimed against verified, never as one number: each target has its own score, with the number of cases next to it."""
    with ledger.snapshot():
        rows = standing(ledger)
        claimed = ledger.db.execute("SELECT COUNT(DISTINCT run_id) FROM event WHERE type = 'action_claimed'").fetchone()[0]
    def share(k, n): return {"right": k, "of": n, "range_95": interval(k, n)}
    passed, kept = [r for r in rows if r["verdict"] == "pass"], [r for r in rows if r["holds"]]
    timed = [r for r in rows if r["sustained"] is not None and (r["holds"] or r["suspended"])]
    targets = {}
    for r in rows:
        for name, (k, n) in r["targets"].items():
            t = targets.setdefault(name, [0, 0]); t[0] += k; t[1] += n
    known = [r for r in timed if r["lasted"] or (r["suspended"] and r["lasted"] is not None)]   # those still inside their window say nothing yet, and one that never held did not end early
    blank = [name for r in rows for name in r["not_scored"]]            # a missing record or an outage gives no score: say how many
    if known: targets["durable_effect"] = [sum(r["lasted"] for r in known), len(known)]
    contracts = {}
    for r in rows:
        c = contracts.setdefault(f"{r['contract']} {r['version']}", {"runs": 0, "verdicts": {}, "holds_now": 0})
        c["runs"] += 1; c["verdicts"][r["verdict"]] = c["verdicts"].get(r["verdict"], 0) + 1; c["holds_now"] += r["holds"]
    return {"claimed": claimed, "never_verified": claimed - len(rows), "verified": share(len(passed), claimed), "holds_now": share(len(kept), claimed),
            "suspended": [{"run_id": r["run_id"], "subject": r["subject"], "now": r["now"], "reasons": r["reasons"]} for r in rows if r["suspended"]],
            "came_late": sum(r["verdict"] not in ("pass", "blocked") and r["holds"] for r in rows), "read_later": sum(r["verdict"] == "blocked" and r["holds"] for r in rows), "waiting_to_be_sustained": sum(r["holds"] and not r["sustained"] for r in timed),
            "could_not_be_read_again": sum(r["recheck_blocked_at"] is not None for r in rows),
            "independence_degraded": sum(r["independence"] != "full" for r in rows),
            "attribution": {m: share(sum(r["attribution"]["shown"] for r in g), len(g)) for m in ("causal", "contractual", "temporal")
                            if (g := [r for r in rows if r["attribution"] and r["attribution"]["method"] == m])},
            "targets": {k: {**share(*targets.get(k, (0, 0))), "not_scored": blank.count(k)} for k in sorted({*targets, *blank})}, "contracts": contracts}
