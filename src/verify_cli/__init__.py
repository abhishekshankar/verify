"""The `verify` command: everything verify.cli does, and `verify engineering publish`.

This is not in the verify package on purpose. package_sha256 covers every file there, and an authorization names that hash: a way
to send a verdict on must not change which verifier was authorized. From a source folder: python -m verify_cli engineering publish ..."""
import contextlib, http.client, itertools, json, os, re, sqlite3, sys, urllib.parse, urllib.request
from pathlib import Path

from verify import cli, gitchange, rest
from verify.push import _call, push

OLDER = "The server may still show an older verdict on this candidate."
MAX_BODY = 5 * 1024 * 1024      # what hosted/server.py takes in one request


def batch(uri_path, most=500):
    """How many events `push` may send at once so that no request is too large, wherever it starts. An upper bound: columns that
    are not sent are counted too."""
    with contextlib.closing(sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        size = lambda r: len(json.dumps(dict(r))) + 2
        runs, verdicts = ({r["run_id"]: size(r) for r in db.execute(f"SELECT * FROM {t}")} for t in ("run", "verdict"))
        sizes = [size(e) + runs.pop(e["run_id"], 0) + (verdicts.get(e["run_id"], 0) if e["type"] == "verdict_final" else 0)
                 for e in db.execute("SELECT * FROM event ORDER BY seq")]
    limit, upto = MAX_BODY - 1024, [0, *itertools.accumulate(sizes)]
    big = next((n for n, s in enumerate(sizes, 1) if s > limit), None)
    if big: raise ValueError(f"event {big} is larger than the server takes; nothing was sent")
    while any(upto[min(i + most, len(sizes))] - upto[i] > limit for i in range(len(sizes))): most //= 2
    return most


def broken(ledger):
    """The first finished check of a candidate that is not what gitchange.read calls whole, also one that a newer check replaced: a
    server that has only a part of the ledger answers from it. The hash chain itself is checked by gitchange.read."""
    with contextlib.closing(sqlite3.connect(f"{Path(ledger).resolve().as_uri()}?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT e.run_id, e.payload_json, k.body_json, k.body_hash, f.seq, f.payload_json, v.final_event_seq, v.verdict, v.reasons_json FROM event e "
                          "LEFT JOIN run r ON r.run_id=e.run_id LEFT JOIN contract k ON k.id=r.contract_id AND k.version=r.contract_version "
                          "LEFT JOIN event f ON f.run_id=e.run_id AND f.type='verdict_final' LEFT JOIN verdict v ON v.run_id=e.run_id "
                          "WHERE e.type='action_claimed' ORDER BY e.seq").fetchall()
        proofs = db.execute("SELECT run_id, evidence_hash FROM event WHERE type='readback_observed'").fetchall()
    kept = lambda h: (f := Path(ledger).resolve().parent / "evidence" / f"{h}.json").is_file() and gitchange.sha256(f.read_bytes()) == h
    for run, claim, body, body_hash, seq, final, points_to, v, reasons in rows:
        claim = json.loads(claim)
        if "candidateSha256" not in claim or seq is points_to is None: continue      # not a check of a candidate, or one that broke off
        proof = [h for r, h in proofs if r == run]
        if not (seq == points_to and body is not None and json.loads(final) == {"verdict": v, "reasons": json.loads(reasons)} and
                gitchange.sha256(body.encode()) == body_hash == claim.get("contractSha256") and all(map(kept, proof)) and (proof or v == "blocked")): return run


def publish(ledger, candidate, base, key):
    """Send the ledger, if every finished check in it is whole, and read this candidate's back. Returns (verdict or None, events sent)."""
    v = gitchange.read(ledger, candidate)      # here the evidence files and the contract are checked; the server does not have them
    if v is None: return None, 0
    if not v["chainIntact"]: raise ValueError("the record or its evidence is not complete and unchanged; nothing was sent")
    # The whole ledger goes, and the server would answer from any check in it.
    if odd := broken(ledger): raise ValueError(f"check {odd} in this ledger is not complete and unchanged; nothing was sent")
    path = urllib.parse.quote(str(Path(ledger).resolve()))      # push puts it into a URI
    size = batch(path)
    try: sent = push(path, base, key, size)["pushed"]
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as e: raise ValueError(f"the sending broke off, a part may be on the server: publish again ({e})")
    if not gitchange.same(_call(base, key, "GET", f"/v1/engineering-verdicts/{candidate}"), v): raise ValueError("the events were sent, but the server gives another verdict than this ledger")
    return v, sent


def main(argv=None):
    """usage: verify engineering publish <ledger.db> <candidate sha256> --to <url>      (key: env VERIFY_HOSTED_KEY)"""
    a = sys.argv[1:] if argv is None else argv
    if a[:2] != ["engineering", "publish"]: return cli.main(a)
    say = lambda text, code: print(text, file=sys.stderr) or code
    if len(a) != 6 or a[4] != "--to" or not re.fullmatch(r"[0-9a-f]{64}", a[3]): return say(main.__doc__, 2)
    key = os.environ.get("VERIFY_HOSTED_KEY", "")
    if not re.fullmatch(r"[!-~]+", key): return say("error: set VERIFY_HOSTED_KEY to the tenant's key, without spaces or line ends", 2)
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d{1,5})?/?|http://(localhost|127\.0\.0\.1)(:\d{1,5})?/?", a[5]):
        return say("error: --to must be https://host (http only for localhost)", 2)
    # The key goes to this host only: no redirect is followed, and no proxy sees a request that is not encrypted.
    urllib.request.install_opener(urllib.request.build_opener(rest._NoRedirect, *([urllib.request.ProxyHandler({})] if a[5].startswith("http:") else [])))
    try: v, sent = publish(a[2], a[3], a[5], key)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, sqlite3.Error, http.client.HTTPException) as e: return say(f"error: not published: {e}\n{OLDER}", 1)
    if v is None: return say("no verdict: this candidate was not checked, or its newest check broke off\n" + OLDER, 3)
    print(json.dumps(v, indent=1))
    return say(f"published: {sent} events sent, and the server gives the same verdict", 0)
