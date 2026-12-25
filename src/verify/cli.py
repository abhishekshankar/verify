"""usage:
  verify check <contract.json> <claim.json> [--ledger verify.db] [--raw DIR]   exit 0 only on pass
  verify check-batch <contract.json> <claims.jsonl> [--ledger verify.db] [--raw DIR]   one line per claim; exit 0 only if all pass
  verify recheck <ledger.db> [--run ID] [--days N] [--due] [--correction WHY] [--raw DIR]   read again; exit 0 only if every pass still holds
  verify report <ledger.db> [--rows out.jsonl]   claimed against verified, and what holds now
  verify ack <ledger.db> <run> --by NAME [--note TEXT]
  verify register <contract.json> [--ledger verify.db]   store the contract before the action runs
  verify lint <contract.json>...          can it pass without evidence?
  verify try <contract.json> (--example example.json | --ledger verify.db [--run ID])   what goes wrong without it noticing?
  verify backtest <contract.json> <history.jsonl>   what would it have said about past cases?
  verify traces {langsmith,braintrust,openinference,openai-agents,temporal} <export> [--map map.json] [--out claims.jsonl] [--ledger verify.db]
  verify push <ledger.db> --to <url>      upload to the hosted ledger (key: env VERIFY_HOSTED_KEY)
  verify validate <contract.json>...
  verify ledger <db>
  verify ledger export <db> [out.jsonl]     hash-chained JSONL + chain head
  verify ledger verify <export.jsonl>      check an export offline
  verify init {stripe,zendesk,hubspot,intercom,shopify,salesforce,jira,googlesheets,gmail,incidentio,rootly,sql} [dir]
  verify --version
  verify demo {local,stripe,zendesk}
  verify selfcheck
  verify engineering {hash,check,read} ...   one code change in a Git repository (see docs/GIT-CHANGE.md)
"""
import http.client, json, os, re, sqlite3, sys, urllib.error
from datetime import datetime, timedelta, timezone
from . import after, contract, hubspot, intercom, local, rest, shopify, sql, stripe, traces, trial, zendesk
from . import __version__
from .core import BadClaim, Ledger, actor_of, register, run, verify_export


def reader_for(c):
    """Pick the read-only adapter from the contract's target_system. Credentials only from env."""
    t = c["target_system"]
    if t == "stripe":
        key = stripe.test_key("STRIPE_VERIFY_KEY")
        if not key: sys.exit("Set STRIPE_VERIFY_KEY (restricted rk_test_ key, Charges+Refunds Read).")
        return stripe.make_reader(stripe.stripe_http, key)
    if t == "zendesk":
        sub, tok = os.environ.get("ZENDESK_SUBDOMAIN"), os.environ.get("ZENDESK_VERIFY_TOKEN")
        if not (sub and tok): sys.exit("Set ZENDESK_SUBDOMAIN and ZENDESK_VERIFY_TOKEN (OAuth, scope read).")
        return zendesk.make_reader(zendesk.zd_http(sub, f"Bearer {tok}"))
    if t == "hubspot":
        tok = os.environ.get("HUBSPOT_VERIFY_TOKEN")
        if not tok: sys.exit("Set HUBSPOT_VERIFY_TOKEN (private app, crm.objects.deals.read only).")
        return hubspot.make_reader(hubspot.hs_http(tok))
    if t == "intercom":
        tok = os.environ.get("INTERCOM_VERIFY_TOKEN")
        if not tok: sys.exit("Set INTERCOM_VERIFY_TOKEN (Intercom app access token, Read conversations permission only).")
        return intercom.make_reader(intercom.ic_http(tok))
    if t == "shopify":
        shop, tok = os.environ.get("SHOPIFY_SHOP"), os.environ.get("SHOPIFY_VERIFY_TOKEN")
        if not (shop and tok): sys.exit("Set SHOPIFY_SHOP (subdomain of .myshopify.com) and SHOPIFY_VERIFY_TOKEN (custom app Admin API token, read_orders scope only).")
        return shopify.make_reader(shopify.sh_http(shop, tok))
    if t == "rest": return rest.make_reader(c)
    if t == "sql": return sql.make_reader(c)
    sys.exit(f"no adapter for target_system {t!r} (have: stripe, zendesk, hubspot, intercom, shopify, rest, sql)")


def check(contract_path, claim_path, ledger_path="verify.db", raw_dir=None):
    c = contract.load(contract_path)
    try:
        with open(claim_path, encoding="utf-8") as f: claim = json.load(f)
        if not isinstance(claim, dict): raise ValueError("a claim is a JSON object")
    except (ValueError, RecursionError) as e: print(f"error: {claim_path}: {e}", file=sys.stderr); return 2
    try: r = run(Ledger(ledger_path), None, claim, c, reader_for(c), actor_of(claim), raw_dir=raw_dir)
    except BadClaim as e: print(f"error: {e}", file=sys.stderr); return 2
    nxt = trial.advice(c, r["verdict"])
    print(json.dumps({**r, "ledger": ledger_path, **({"next": nxt} if nxt else {})}, indent=1))
    return 0 if r["verdict"] == "pass" else 1


BROKE = "stopped by {}, so this look gave no answer. The others go on"   # the message itself can hold data

def cannot_keep(folder):
    """Say so before anything is read, when --raw names a folder nobody can write to."""
    try: os.makedirs(folder, mode=0o700, exist_ok=True); fine = os.access(folder, os.W_OK | os.X_OK)
    except OSError: fine = False
    if not fine: print(f"error: cannot write to {folder}", file=sys.stderr)
    return not fine

def check_batch(contract_path, claims_path, ledger_path="verify.db", reader=None, raw_dir=None):
    c = contract.load(contract_path)
    led, reader = Ledger(ledger_path), reader or reader_for(c)
    counts = {}
    with open(claims_path, encoding="utf-8-sig", errors="surrogateescape") as f:   # one line in another encoding is one bad claim
        for n, line in enumerate(f, 1):
            if not line.strip(): continue
            try:
                try: claim = json.loads(line)
                except (ValueError, RecursionError): raise BadClaim("not JSON")
                if not isinstance(claim, dict): raise BadClaim("a claim is a JSON object")
                r = run(led, None, claim, c, reader, actor_of(claim), raw_dir=raw_dir)
            except BadClaim as e: r = {"run_id": None, "verdict": "bad_claim", "level": "-", "reasons": [str(e)]}
            except sqlite3.Error: raise                          # the ledger itself: nothing after this could be written down
            except Exception as e: led._rollback(); r = {"run_id": None, "verdict": "error", "level": "-", "reasons": [BROKE.format(type(e).__name__)]}
            run_id, v, level, reasons = (r[k] for k in ("run_id", "verdict", "level", "reasons"))
            counts[v] = counts.get(v, 0) + 1
            print(json.dumps({"line": n, "run_id": run_id, "verdict": v, "level": level, "reasons": reasons}))
    total = sum(counts.values())
    print(f"# {counts.get('pass', 0)}/{total} pass  " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())), file=sys.stderr)
    return 0 if total and counts.get("pass", 0) == total else 1


def recheck(ledger_path, run_ids=None, days=None, only_due=False, correction=None, raw_dir=None, readers=None):
    led, readers = whole(Ledger(ledger_path)), {} if readers is None else readers
    rows = [r for r in after.standing(led) if r["now"] != "inapplicable"]
    if run_ids:
        unknown = set(run_ids) - {r["run_id"] for r in rows}
        if unknown: print(f"error: no run to look at again: {', '.join(sorted(unknown))}", file=sys.stderr); return 2
        rows = [r for r in rows if r["run_id"] in run_ids]
    if days is not None:
        since = (datetime.now(timezone.utc) - timedelta(days=min(days, 36500))).isoformat()
        rows = [r for r in rows if r["started_at"] is None or r["started_at"] >= since]
    if only_due:
        wanted = set(after.due(led)); rows = [r for r in rows if r["run_id"] in wanted or (r["suspended"] and r["sustained"] is not None)]   # what is gone is reported until it is back
    bad = 0
    for r in rows:
        key = (r["contract"], r["version"])
        if key not in readers:
            try: readers[key] = reader_for(json.loads(led.db.execute("SELECT body_json FROM contract WHERE id=? AND version=?", key).fetchone()[0]))
            except SystemExit as e: readers[key] = str(e.code)   # no key here, or a reader of somebody's own: the other runs still count
        if isinstance(readers[key], str): got = {"type": "not_read", "was": r["now"], "now": r["now"], "reasons": [readers[key]]}
        else:
            try: got = after.recheck(led, r["run_id"], readers[key], correction=correction, raw_dir=raw_dir)
            except sqlite3.Error: raise
            except Exception as e: led._rollback(); got = {"type": "not_read", "was": r["now"], "now": r["now"], "reasons": [BROKE.format(type(e).__name__)]}
        bad += (r["holds"] or r["suspended"] or got["was"] == "pass") and (got["now"] != "pass" or got["type"] in ("recheck_blocked", "not_read"))
        print(json.dumps({"run_id": r["run_id"], "subject": r["subject"], "verdict": r["verdict"], **got}))
        if correction and got["type"] in ("recheck_blocked", "not_read"): print("# the correction was not written down, because the record could not be read: give it again when it can be", file=sys.stderr)
    print(f"# {len(rows)} read again, {bad} of the passes no longer hold or could not be read", file=sys.stderr)
    return 1 if bad else 0


def try_contract(contract_path, example=None, ledger_path=None, run_id=None):
    c = contract.load(contract_path)
    if example:
        try:
            with open(example, encoding="utf-8") as f: e = json.load(f)
        except (ValueError, RecursionError) as x: print(f"error: {example}: not JSON ({x})", file=sys.stderr); return 2
        claim, fields = (e.get("claim"), e.get("fields")) if isinstance(e, dict) else (None, None)
    else:
        led = Ledger(ledger_path)
        rows = [r for r in after.standing(led, {run_id} if run_id else None) if r["verdict"] == "pass" and (r["contract"], r["version"]) == (c["id"], c["version"])]
        if not rows: print(f"error: no passed run of {c['id']} {c['version']} in {ledger_path}", file=sys.stderr); return 2
        if c.get("pii_fields"): print("error: this contract hides fields in the ledger; give an --example", file=sys.stderr); return 2
        def last(type_, order): return json.loads(led.db.execute(f"SELECT payload_json FROM event WHERE run_id=? AND type=? ORDER BY seq {order} LIMIT 1", (rows[-1]["run_id"], type_)).fetchone()[0])
        final = led.db.execute("SELECT MIN(seq) FROM event WHERE run_id=? AND type='verdict_final'", (rows[-1]["run_id"],)).fetchone()[0]
        claim = last("action_claimed", "ASC")
        fields = json.loads(led.db.execute("SELECT payload_json FROM event WHERE run_id=? AND type='readback_observed' AND seq<? ORDER BY seq DESC LIMIT 1", (rows[-1]["run_id"], final)).fetchone()[0])
    try: r = trial.try_out(c, claim, fields)
    except ValueError as e: print(f"error: {e}", file=sys.stderr); return 2
    print(json.dumps(r, indent=1))
    return 0 if r["ok"] else 1


def read_traces(fmt, path, map_path=None, out=None, ledger_path=None):
    try: calls = traces.load(fmt, path, lambda text: print(f"# {text}", file=sys.stderr))
    except (ValueError, RecursionError) as e: print(f"error: {path}: {e}", file=sys.stderr); return 2
    if not map_path:
        tools = {}
        for c in calls: t = tools.setdefault(c["tool"], {"calls": 0, "errors": 0}); t["calls"] += 1; t["errors"] += c["state"] == "error"
        odd = [{"id": c["id"], "tool": c["tool"], "found": [{"what": w, "why": y} for w, y in s]} for c in calls if (s := traces.suspicious(c))]
        print(json.dumps({"calls": len(calls), "tools": tools, "suspicious": odd}, indent=1))
        return 1 if odd or not calls else 0
    try:
        with open(map_path, encoding="utf-8") as f: mapping = json.load(f)
        found, left = traces.claims(calls, mapping, fmt)
    except (ValueError, RecursionError) as e: print(f"error: {e}", file=sys.stderr); return 2
    unknown = sorted({m["tool"] for m in (mapping if isinstance(mapping, list) else [mapping])} - {c["tool"] for c in calls})
    if unknown: print(f"# no call of {', '.join(unknown)} in this export: is the name right?", file=sys.stderr)
    mapped = len(found)
    if ledger_path:
        found = traces.never_verified(Ledger(ledger_path), found)
        print(f"# {len(found)} of {mapped} claims were never looked at, as far as {ledger_path} knows", file=sys.stderr)
    lines = "".join(json.dumps(c) + "\n" for c in found)
    if out:
        with open(out, "x", encoding="utf-8") as f: f.write(lines)
    else: sys.stdout.write(lines)
    for x in left: print(f"# left out {x['id']}: {x['why']}", file=sys.stderr)
    print(f"# {len(calls)} tool calls, {mapped} claims, {len(left)} left out", file=sys.stderr)
    # nothing found because nothing was looked at is not "all verified"
    return 1 if not mapped or unknown or any(x["claimed"] for x in left) or (ledger_path and found) else 0


CLAIMS = {"stripe": {"actor": "support-agent", "charge_id": "ch_...", "refund_id": "re_...", "amount": 5000},
          "zendesk": {"actor": "support-agent", "ticket": 123},
          "hubspot": {"actor": "revops-agent", "deal": "123", "amount": 4200.0, "company": "456"},
          "intercom": {"actor": "support-agent", "conversation": "123"},
          "shopify": {"actor": "support-agent", "order": "123", "refund_id": "456", "amount": 50.0}}

TEMPLATES = {**rest.TEMPLATES, "sql": sql.TEMPLATE}   # read by the general rest and sql readers


def init(system, d="."):
    if system in TEMPLATES: contract_, claim = TEMPLATES[system]
    else: contract_, claim = {"stripe": stripe, "zendesk": zendesk, "hubspot": hubspot, "intercom": intercom, "shopify": shopify}[system].CONTRACT, CLAIMS[system]
    os.makedirs(os.path.join(d, "contracts"), exist_ok=True)
    paths = [os.path.join(d, "contracts", contract_["id"] + ".json"), os.path.join(d, f"claim.{system}.json")]
    for p, body in zip(paths, (contract_, claim)):
        if os.path.exists(p): print(f"exists, kept: {p}"); continue
        with open(p, "w") as f: json.dump(body, f, indent=2); f.write("\n")
        print(f"wrote {p}")
    print(f"next: edit {paths[1]}, then  verify check {paths[0]} {paths[1]}")
    return 0


def options(a, valued, switches=()):
    """(positional, {name: value}); None when something is not known, is there twice or has no value."""
    rest_, got, i = [], {}, 0
    while i < len(a):
        name = a[i][2:] if a[i].startswith("--") else None
        if name is None: rest_.append(a[i])
        elif name in got and name != "run": return None
        elif name in switches: got[name] = True
        elif name in valued and i + 1 < len(a):
            i += 1
            if name == "run": got.setdefault("run", []).append(a[i])
            else: got[name] = a[i]
        else: return None
        i += 1
    return rest_, got


def later(a):
    """The commands that work on what is already there. None when the arguments do not fit."""
    name, n = a[0], {"recheck": 1, "report": 1, "ack": 2, "register": 1, "try": 1, "backtest": 2, "traces": 2}
    valued = {"recheck": ("run", "days", "correction", "raw"), "report": ("rows",), "ack": ("by", "note"), "register": ("ledger",), "try": ("example", "ledger", "run"), "backtest": (), "traces": ("map", "out", "ledger")}
    if name == "lint" and len(a) > 1:
        bad = 0
        for p in a[1:]:
            found = trial.lint(contract.load(p))
            print(f"{p}: " + ("ok" if not found else "".join(f"\n  {'PROBLEM' if serious else 'note'}: {text}" for serious, text in found)))
            bad += any(serious for serious, _ in found)
        return 1 if bad else 0
    parsed = options(a[1:], valued[name], ("due",) if name == "recheck" else ()) if name in n else None
    if not parsed or len(parsed[0]) != n[name]: return None
    (first, *more), o = parsed
    ledger = first if name in ("recheck", "report", "ack") else o.get("ledger") if name in ("try", "traces") else None
    if ledger and not os.path.exists(ledger): print(f"error: no ledger at {ledger}", file=sys.stderr); return 2
    if name == "recheck":
        if "days" in o and not o["days"].isdigit(): return None
        if "correction" in o and (len(o.get("run", [])) != 1 or not o["correction"].strip()): print("error: a correction is about one run and says why: --run ID --correction WHY", file=sys.stderr); return 2
        if "raw" in o and cannot_keep(o["raw"]): return 2
        return recheck(first, o.get("run"), int(o["days"]) if "days" in o else None, "due" in o, o.get("correction"), o.get("raw"))
    if name == "report":
        led = whole(Ledger(first))
        if not led.verify_chain(): print(f"# this ledger was changed after it was written: see `verify ledger {first}`", file=sys.stderr)
        if "rows" in o:
            with open(o["rows"], "x", encoding="utf-8") as f: f.writelines(json.dumps(r) + "\n" for r in after.standing(led))
        print(json.dumps(after.report(led), indent=1))
        return 0
    if name == "ack":
        if not o.get("by"): return None
        try: after.acknowledge(Ledger(first), more[0], o["by"], o.get("note", ""))
        except ValueError as e: print(f"error: {e}", file=sys.stderr); return 2
        return 0
    if name == "register":
        c = contract.load(first); led = Ledger(o.get("ledger", "verify.db")); led._begin_writer()
        try: at = register(led, c)
        except BadClaim as e: led._rollback(); print(f"error: {e}", file=sys.stderr); return 2
        led._commit(); print(f"registered {at}")
        return 0
    if name == "try":
        if ("example" in o) == ("ledger" in o) or len(o.get("run", [])) > 1 or ("run" in o and "ledger" not in o): return None
        return try_contract(first, o.get("example"), o.get("ledger"), o["run"][0] if "run" in o else None)
    if name == "backtest":
        c = contract.load(first)
        try:
            with open(more[0], encoding="utf-8") as f: history = [json.loads(line) for line in f if line.strip()]
            r = trial.backtest(c, history)
        except (ValueError, RecursionError) as e: print(f"error: {e}", file=sys.stderr); return 2
        print(json.dumps(r, indent=1))
        return 1 if not history or (r["against_people"] or {}).get("passed_but_bad") else 0
    if first not in traces.FORMATS or ("map" not in o and o): return None
    return read_traces(first, more[0], o.get("map"), o.get("out"), o.get("ledger"))


def main(argv=None):
    try: return command(sys.argv[1:] if argv is None else argv)
    except contract.BadContract as e: why = e
    except json.JSONDecodeError as e: why = f"not JSON: {e}"
    except OSError as e:
        if not e.filename: raise
        why = f"{e.filename}: {e.strerror}"
    except UnicodeDecodeError: why = "a file holds something else than UTF-8 text"
    except sqlite3.DatabaseError as e:
        if not re.search("not a database|unsupported file format|unable to open|readonly database|is locked|malformed|decode to UTF-8|no such column|has no column|columns but", str(e)): raise   # those: damaged, in use, or a database of something else
        why = "the ledger: " + str(e).split(" with text ")[0]   # what follows is a stored claim
    print(f"error: {why}", file=sys.stderr); return 2


def whole(led):
    """A page or an index of the file that says something else than the rest can hide a run from a list."""
    said = led.db.execute("PRAGMA integrity_check(1)").fetchone()[0]
    if said != "ok": raise sqlite3.DatabaseError(f"malformed: {said.splitlines()[-1]}")   # the line before it only names the database
    return led


def command(a):
    if a[:1] in (["--version"], ["-V"]): print(f"verify {__version__}"); return 0
    if a[:1] == ["init"] and len(a) in (2, 3) and (a[1] in CLAIMS or a[1] in TEMPLATES): return init(*a[1:])
    for at, old in ((2, a[:2] == ["ledger", "export"] and len(a) in (3, 4)), (1, a[:1] == ["ledger"] and len(a) == 2), (1, a[:1] == ["push"] and len(a) == 4)):
        if old and not os.path.exists(a[at]): print(f"error: no ledger at {a[at]}", file=sys.stderr); return 2
    if a[:2] == ["ledger", "export"] and len(a) in (3, 4):
        led = Ledger(a[2])                                       # first: an export that is there stays when this fails
        if len(a) == 4 and any(os.path.exists(p) and os.path.exists(a[3]) and os.path.samefile(p, a[3]) for p in (a[2], a[2] + "-wal", a[2] + "-shm")):
            print(f"error: {a[3]} is the ledger itself: name another file", file=sys.stderr); return 2
        out = open(a[3], "w") if len(a) == 4 else sys.stdout
        head = led.export(out)
        if out is not sys.stdout: out.close(); print(f"chain head {head}")
        return 0
    if a[:2] == ["ledger", "verify"] and len(a) == 3:
        erased = []
        with open(a[2], "rb") as f: ok, n, head = verify_export(f, erased)
        print(f"{n} events, chain {'intact' if ok else 'BROKEN'}" + (f", head {head}" if ok else ""))
        if ok and erased:
            print(f"{len(erased)} of them had their content erased (seq {', '.join(map(str, erased[:20]))}{', ...' if len(erased) > 20 else ''}): "
                  "their place in the chain is checked, but what else those lines say cannot be")
        return 0 if ok else 1
    if a[:1] in (["check"], ["check-batch"]):
        parsed = options(a[1:], ("ledger", "raw"))
        if parsed and len(parsed[0]) == 2:
            if "raw" in parsed[1] and cannot_keep(parsed[1]["raw"]): return 2
            return {"check": check, "check-batch": check_batch}[a[0]](*parsed[0], ledger_path=parsed[1].get("ledger", "verify.db"), raw_dir=parsed[1].get("raw"))
    if a[:1] and a[0] in ("recheck", "report", "ack", "register", "lint", "try", "backtest", "traces"):
        code = later(a)
        if code is not None: return code
    if a[:1] == ["push"] and len(a) == 4 and a[2] == "--to":
        from .push import push
        key = (os.environ.get("VERIFY_HOSTED_KEY") or "").strip()
        if not key: print("error: set VERIFY_HOSTED_KEY", file=sys.stderr); return 2
        if not (key.isascii() and key.isprintable()): print("error: VERIFY_HOSTED_KEY holds a character no key has", file=sys.stderr); return 2   # http.client would print it
        try: r = push(a[1], a[3], key)
        except urllib.error.HTTPError as e:                      # the server says why; one that repeats what it was sent must not show the key
            try: why = "".join(c for c in e.read(9999).decode(errors="replace").replace(key, "...") if c.isprintable())[:500]
            except (OSError, http.client.HTTPException): why = ""
            print(f"error: {e.url} answered {e.code} {e.reason}{why and ': ' + why}", file=sys.stderr); return 2
        except (OSError, http.client.HTTPException, RuntimeError, ValueError) as e: print(f"error: {e}", file=sys.stderr); return 2
        except (LookupError, TypeError): print(f"error: {a[3]} does not answer like a ledger", file=sys.stderr); return 2
        print(f"pushed {r['pushed']} events, head {r['head']}"); return 0
    if a[:1] == ["validate"] and len(a) > 1:
        bad = 0
        for p in a[1:]:
            errs = contract.validate(contract.read(p))
            print(f"{p}: " + ("ok" if not errs else "INVALID\n  " + "\n  ".join(errs)))
            bad += bool(errs)
        return 1 if bad else 0
    if a[:1] == ["ledger"] and len(a) == 2:
        led = whole(Ledger(a[1]))
        with led.snapshot():
            for row in led.db.execute("SELECT run_id, verdict, level_reached, independence, reasons_json FROM verdict"): print(*row, sep="  ")
            ok = led.chained(); odd = led.changed_rows() if ok else []
        ok = ok and not odd
        print("hash chain intact:", ok)
        if odd: print(f"the events are as they were written, but the list above says something else about {', '.join(map(str, odd[:20]))}{', ...' if len(odd) > 20 else ''}", file=sys.stderr)
        return 0 if ok else 1
    if a[:1] == ["engineering"]:
        from . import gitchange
        return gitchange.main(a[1:])
    if a[:2] == ["demo", "local"]: local.demo(); return 0
    if a[:2] == ["demo", "stripe"]: stripe.main(); return 0
    if a[:2] == ["demo", "zendesk"]: zendesk.main(); return 0
    if a[:1] == ["selfcheck"]: local.check(); stripe.check(); zendesk.check(); hubspot.check(); intercom.check(); shopify.check(); rest.check(); sql.check(); return 0
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(main())
