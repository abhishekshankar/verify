"""The verdict of one engineering candidate from the hosted record: the rules of verify.gitchange.read, as far as a server can check them.

Not on the server, so not checked by it: the evidence files (only that the record names their hashes) and the body of the contract
(only that the claim names its hash). `verify engineering publish` checks both, where they are and for every finished check, before it
sends anything. `verify push` does not, so the server does not take the end of a check of a candidate from it. That keeps a mistake out, not a lie: whoever
holds the tenant's own key writes the tenant's record, and could name evidence that never was.
A record that lost its newest events, or that never got them, looks like a shorter record: that cannot be seen here either."""
import json, re
from verify.gitchange import RESULT, VERDICT, digest

HEX = re.compile(r"[0-9a-f]{64}\Z")


def _json(text):
    """What a stored text says; None when it is gone or is no JSON."""
    try: return json.loads(text)
    except (TypeError, ValueError, RecursionError): return None


def unexamined(store, tenant, body):
    """Whether a request to store events brings the end of a check of a candidate; its claim may have come earlier. A claim alone is
    welcome from anyone: it can only end an older PASS, never make one."""
    batch = _json(body)
    events = batch.get("events") if isinstance(batch, dict) else None
    events = [e for e in (events if isinstance(events, list) else []) if isinstance(e, dict)]
    ended = {e["run_id"] for e in events if e.get("type") == "verdict_final" and isinstance(e.get("run_id"), str)}
    here = {e.get("run_id") for e in events if e.get("type") == "action_claimed" and isinstance(e.get("run_id"), str)}
    if ended - here: events += store.events(tenant)      # ponytail: the whole chain, but only when a plain push was cut inside a check
    return any(e.get("type") == "action_claimed" and e.get("run_id") in ended and isinstance(claim := _json(e.get("payload_json")), dict) and "candidateSha256" in claim for e in events)


def verdict(store, tenant, candidate):
    """The document of gitchange.read for the newest check of this candidate. None if there is none, or if that check has no verdict (yet).
    What cannot be established gives INCONCLUSIVE with chainIntact false."""
    events = store.events(tenant)      # ponytail: the whole chain on every request, as verify-chain does; keep a checked head if ledgers get long
    chain = store.verify_chain(tenant, events)
    whole = chain["ok"] and not chain["tombstoned"]      # of an erased event only its place is known, not what it said
    for e in reversed(events):
        if e["type"] != "action_claimed": continue
        claim = _json(e["payload_json"])
        if not isinstance(claim, dict): whole = False      # it could be a newer check of this candidate
        elif claim.get("candidateSha256") == candidate: break
    else: return None
    run = e["run_id"]
    row = store.q("SELECT v.verdict, v.reasons_json, v.final_event_seq, r.contract_id, r.contract_version FROM verdict v "
                  "JOIN run r ON r.tenant_id=v.tenant_id AND r.run_id=v.run_id WHERE v.tenant_id=? AND v.run_id=?", (tenant, run)).fetchone()
    final = row and next((x for x in events if x["seq"] == row[2]), None)
    if not final: return None
    v, reasons, _, cid, cver = row
    own = [x for x in events if x["run_id"] == run]
    proof = [x["evidence_hash"] for x in own if x["type"] == "readback_observed"]
    reasons = _json(reasons)
    said = isinstance(reasons, list) and all(isinstance(x, str) for x in reasons)
    try:
        intact = (whole and said and all(isinstance(claim[k], str) for k in ("packageSha256", "assignmentSha256", "revision")) and
                  [x for x in own if x["type"] in ("action_claimed", "verdict_final")] == [e, final] and
                  _json(final["payload_json"]) == {"verdict": v, "reasons": reasons} and
                  # no hash covers the run row: the contract it names must be the one that was authorized
                  (v not in RESULT or claim["assignment"]["engineering"]["tests"]["verifier"]["contract"] == f"{cid}@{cver}") and digest(claim["candidate"]) == candidate and
                  bool(HEX.match(claim["contractSha256"])) and (v == "blocked" or bool(proof) and all(HEX.match(h or "") for h in proof)))
    except (KeyError, TypeError, ValueError, RecursionError): intact = False
    c = claim.get("candidate")
    return {"schema": VERDICT, "runId": run, "contract": f"{cid}@{cver}", "contractSha256": claim.get("contractSha256"), "packageSha256": claim.get("packageSha256"),
            "assignmentSha256": claim.get("assignmentSha256"), "candidateSha256": candidate, "baseRevision": c.get("baseRevision") if isinstance(c, dict) else None,
            "revision": claim.get("revision"), "result": RESULT.get(v, "INCONCLUSIVE") if intact else "INCONCLUSIVE", "verdict": v, "reasons": reasons if said else [],
            "ledgerHead": final["hash"], "chainIntact": intact, "finishedAt": final["at"].replace("+00:00", "Z")}
