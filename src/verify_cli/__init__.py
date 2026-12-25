"""The `verify` command: everything verify.cli does, and `verify engineering publish`.

This is not in the verify package on purpose. package_sha256 covers every file there, and an authorization names that hash: a way
to send a verdict on must not change which verifier was authorized. From a source folder: python -m verify_cli engineering publish ..."""
import contextlib, http.client, itertools, json, os, re, sqlite3, sys, urllib.parse, urllib.request
from pathlib import Path

from verify import cli, gitchange, rest
from verify.push import _call, push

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


def publish(ledger, candidate, base, key):
    """Send the ledger, if every verdict in it is whole, and read this candidate's back. Returns (verdict or None, events sent)."""
    v = gitchange.read(ledger, candidate)      # here the evidence files and the contract are checked; the server does not have them
    if v is None: return None, 0
    if not v["chainIntact"]: raise ValueError("the record or its evidence is not complete and unchanged; nothing was sent")
    # The whole ledger goes, and the server would answer for every candidate in it: so each of them has to be whole.
    # ponytail: reads the chain once for each candidate; one pass if a ledger ever holds hundreds.
    with contextlib.closing(sqlite3.connect(f"{Path(ledger).resolve().as_uri()}?mode=ro", uri=True)) as db:
        others = {json.loads(p).get("candidateSha256") for p, in db.execute("SELECT payload_json FROM event WHERE type='action_claimed'")} - {candidate, None}
    for other in sorted(others):
        if (w := gitchange.read(ledger, other)) and not w["chainIntact"]:
            raise ValueError(f"another candidate in this ledger ({other}) is not complete and unchanged; nothing was sent")
    path = urllib.parse.quote(str(Path(ledger).resolve()))      # push puts it into a URI
    sent = push(path, base, key, batch(path))["pushed"]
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
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, sqlite3.Error, http.client.HTTPException) as e: return say(f"error: not published: {e}", 1)
    if v is None: return say("no verdict: this candidate was not checked, or its newest check broke off", 3)
    print(json.dumps(v, indent=1))
    return say(f"published: {sent} events sent, and the server gives the same verdict", 0)
