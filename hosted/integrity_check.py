"""Read-only integrity check of the hosted ledger's PostgreSQL database.

Safe to run against the live database: one REPEATABLE READ, READ ONLY transaction (PostgreSQL refuses any write
inside it), no locks beyond ordinary reads, and nothing is printed or saved except tenant ids, counts, sequence
numbers, chain head hashes and problem codes. It never selects API key hashes and never prints payload contents.

On the server, as the postgres OS user (peer authentication over the local socket):

    sudo -u postgres env PYTHONPATH=/opt/verify/current/src:/opt/verify/current \\
        /opt/verify/current/.venv/bin/python -m hosted.integrity_check --output /var/lib/postgresql/ledger-check.json

Next time, pass the previous file as --baseline. The hash chain alone cannot see a deleted tail or a history that was
rewritten with recomputed hashes; a baseline taken earlier can, for everything up to that baseline.

Exit status: 0 no problems, 1 problems found (each listed), 2 the check could not run.
"""
import argparse, json, os, sys
from datetime import datetime, timezone
from pathlib import Path
from .store import chain_hash, sha

TABLES = ("tenant", "event", "event_payload", "tombstone", "run", "verdict", "access_log", "reader_key")
APPEND_ONLY = ("event", "tombstone", "run", "verdict", "access_log")
TRIGGERS = sorted({f"{t}_{k}" for t in APPEND_ONLY for k in ("append_only", "no_truncate")} | {"event_payload_guard"})


def check(conn, baseline=None):
    """Return a report dict. `conn` is a psycopg connection in autocommit mode."""
    problems, tenants, finals, at_seq = [], {}, {}, {}
    want = {t: b["events"] for t, b in (baseline or {}).get("tenants", {}).items()}

    def bad(tenant, code, where=None): problems.append({"tenant": tenant, "code": code, "where": where})

    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        conn.execute("SET LOCAL lock_timeout = '5s'")
        if conn.execute("SHOW transaction_read_only").fetchone()[0] != "on":
            raise RuntimeError("transaction is not read-only")
        database = conn.execute("SELECT current_database()").fetchone()[0]
        tables = [t for t in TABLES if t != "reader_key" or conn.execute("SELECT to_regclass('public.reader_key')").fetchone()[0]]      # an older database
        counts = {t: conn.execute(f"SELECT count(*) FROM public.{t}").fetchone()[0] for t in tables}

        enabled = dict(conn.execute("""SELECT t.tgname, t.tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND NOT t.tgisinternal""").fetchall())
        for name in TRIGGERS:
            if enabled.get(name) in (None, "D"): bad(None, "append_only_trigger_missing_or_disabled", name)
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'verify_app'").fetchone():
            for t in tables:
                for priv in ("UPDATE", "DELETE", "TRUNCATE"):
                    if conn.execute("SELECT has_table_privilege('verify_app', %s, %s)", ("public." + t, priv)).fetchone()[0]:
                        bad(None, "app_role_can_modify", f"{priv} {t}")

        known = {r[0] for r in conn.execute("SELECT id FROM public.tenant")}
        for t in known: tenants[t] = {"events": 0, "tombstoned": 0, "head": ""}
        with conn.cursor(name="integrity_check_events") as cur:   # server-side cursor: payloads stream, never all in memory
            cur.execute("""SELECT e.tenant_id, e.seq, e.run_id, e.type, e.at, e.clock_source, p.payload_json, e.payload_sha256,
                e.evidence_hash, e.prev_hash, e.hash, t.seq IS NOT NULL FROM public.event e
                LEFT JOIN public.event_payload p ON p.tenant_id = e.tenant_id AND p.seq = e.seq
                LEFT JOIN public.tombstone t ON t.tenant_id = e.tenant_id AND t.seq = e.seq
                ORDER BY e.tenant_id, e.seq""")
            for tenant, seq, run_id, type_, at, clock, payload, psha, evh, prev_hash, h, tomb in cur:
                s = tenants.setdefault(tenant, {"events": 0, "tombstoned": 0, "head": ""})
                if seq != s["events"] + 1: bad(tenant, "seq_gap", seq)
                if prev_hash != s["head"]: bad(tenant, "prev_hash_mismatch", seq)
                if payload is not None:
                    if sha(payload) != psha: bad(tenant, "payload_sha256_mismatch", seq)
                    row = {"run_id": run_id, "type": type_, "at": at, "clock_source": clock, "payload_json": payload,
                           "evidence_hash": evh}
                    if chain_hash(prev_hash, row) != h: bad(tenant, "hash_mismatch", seq)
                    if tomb: bad(tenant, "tombstone_but_payload_present", seq)
                elif tomb: s["tombstoned"] += 1
                else: bad(tenant, "payload_missing_without_tombstone", seq)
                if type_ == "verdict_final":
                    try: v = json.loads(payload).get("verdict") if payload is not None else None
                    except (ValueError, AttributeError): v = None
                    finals[tenant, seq] = (run_id, at, v)
                s["events"], s["head"] = s["events"] + 1, h
                if want.get(tenant) == seq: at_seq[tenant] = h

        for tenant, run_id, verdict, fseq, at in conn.execute(
                "SELECT tenant_id, run_id, verdict, final_event_seq, at FROM public.verdict ORDER BY tenant_id, final_event_seq"):
            f = finals.get((tenant, fseq))
            if not f or f[:2] != (run_id, at): bad(tenant, "verdict_not_linked_to_verdict_final_event", fseq)
            elif f[2] is not None and f[2] != verdict: bad(tenant, "verdict_differs_from_chained_event", fseq)
        for table in ("event_payload", "tombstone"):
            n = conn.execute(f"""SELECT count(*) FROM public.{table} x WHERE NOT EXISTS
                (SELECT 1 FROM public.event e WHERE e.tenant_id = x.tenant_id AND e.seq = x.seq)""").fetchone()[0]
            if n: bad(None, f"{table}_rows_without_event", n)

    for t in sorted(set(tenants) - known): bad(t, "events_for_unknown_tenant")
    for t, n in sorted(want.items()):
        if tenants.get(t, {}).get("events", 0) < n: bad(t, "events_removed_since_baseline", n)
        elif n and at_seq.get(t) != baseline["tenants"][t]["head"]: bad(t, "history_changed_since_baseline", n)
    return {"ok": not problems, "checked_at": datetime.now(timezone.utc).isoformat(), "database": database,
            "counts": counts, "tenants": tenants, "problems": problems}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only hosted ledger integrity check (see module docstring).")
    ap.add_argument("--dsn", default="host=/var/run/postgresql dbname=verify user=postgres",
                    help="libpq connection string (default: local socket, database verify, user postgres)")
    ap.add_argument("--baseline", type=Path, help="report saved by an earlier run with --output")
    ap.add_argument("--output", type=Path, help="write the JSON report here (mode 0600) to use as a later baseline")
    a = ap.parse_args(argv)
    try:
        import psycopg
        baseline = json.loads(a.baseline.read_text()) if a.baseline else None
        with psycopg.connect(a.dsn, autocommit=True, connect_timeout=5, application_name="verify_integrity_check") as conn:
            report = check(conn, baseline)
    except Exception as e:   # messages can carry connection details; the class and SQLSTATE are enough to start
        state = getattr(e, "sqlstate", None)
        print(f"BLOCKED: integrity check could not run ({type(e).__name__}{' ' + state if state else ''})", file=sys.stderr)
        return 2
    for t, s in sorted(report["tenants"].items()):
        print(f"tenant {t}: events={s['events']} tombstoned={s['tombstoned']} head={s['head'] or '-'}")
    for p in report["problems"]:
        print(f"PROBLEM {p['code']} tenant={p['tenant'] or '-'} at={p['where'] if p['where'] is not None else '-'}")
    print(("OK" if report["ok"] else f"FAILED: {len(report['problems'])} problem(s)") + f" in {report['database']}: " +
          ", ".join(f"{k}={v}" for k, v in report["counts"].items()))
    if a.output:
        with os.fdopen(os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(report, f, indent=2, sort_keys=True); f.write("\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
