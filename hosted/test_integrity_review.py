"""Independent integrity review tests for the hosted ledger. Findings and results: hosted/INTEGRITY_REVIEW.md.

Run from verify/:   PYTHONPATH=src:. python3 -m unittest hosted.test_integrity_review -v
Against Postgres:   VERIFY_TEST_PG_DSN=dbname=<throwaway>_test  (same convention as test_hosted: the public schema of that
                    database is dropped and recreated for every test, so never point it at a real database).

Tamper tests edit rows the way a table owner or superuser could: on SQLite by dropping the append-only triggers, on
Postgres with session_replication_role=replica (needs a superuser on the throwaway database). Tests named
*_undetected_* pin down what the hash chain cannot see; they pass because the gap is real, not because it is fine.
"""
import contextlib, http.client, io, json, multiprocessing, os, socket, sqlite3, subprocess, sys, tempfile, threading, types
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock
import hosted.test_hosted as th            # module import, so unittest does not collect (and rerun) th.Hosted
from hosted.test_hosted import ev, KEY, PG
from hosted.store import Conflict, PostgresStore, Store, chain_hash, sha
from hosted.server import make_server
from hosted import integrity_check
from verify.core import verify_export

SECRET = "s3cr3t-payload-value"
pg_only = unittest.skipUnless(PG, "needs VERIFY_TEST_PG_DSN")


class Base(unittest.TestCase):
    setUp, tearDown, call, post = th.Hosted.setUp, th.Hosted.tearDown, th.Hosted.call, th.Hosted.post

    def chain(self, key="key-acme"): return self.call("GET", "/v1/verify-chain", key=key)[1]

    def seed(self, tenant="acme", key="key-acme", old=False, verdict="pass"):
        """5 events for run r1 (4 readbacks then verdict_final), the run row and its verdict row. old: first 2 are 500 days old."""
        then = (datetime.now(timezone.utc) - timedelta(days=500)).isoformat() if old else None
        evs, prev = [], self.chain(key)["head"]
        for i in range(4):
            evs.append(ev("r1", "readback_observed", {"i": i, "secret": SECRET}, prev, at=then if i < 2 else None))
            prev = evs[-1]["hash"]
        evs.append(ev("r1", "verdict_final", {"verdict": "pass", "reasons": []}, prev))
        runs = [{"run_id": "r1", "contract_id": "c", "contract_version": "1", "subject_ref": "s", "actor": "a",
                 "started_at": evs[0]["at"]}]
        verdicts = [{"run_id": "r1", "verdict": verdict, "level_reached": "L2", "independence": "full", "reasons_json": "[]"}]
        self.assertEqual(self.post(evs, key=key, runs=runs, verdicts=verdicts)[0], 201)
        return evs

    def tamper(self, *stmts):
        """Run SQL (str or (sql, args) with ? placeholders) as an owner bypassing append-only triggers and FKs."""
        stmts = [(s, ()) if isinstance(s, str) else s for s in stmts]
        if PG:
            import psycopg
            with psycopg.connect(PG, autocommit=True) as c:
                c.execute("SET session_replication_role = replica")
                for s, a in stmts: c.execute(s.replace("?", "%s"), a)
        else:
            db = sqlite3.connect(os.path.join(self.dir, "hosted.db"), isolation_level=None)
            for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
                db.execute(f"DROP TRIGGER {name}")
            for s, a in stmts: db.execute(s, a)
            db.close()

    def http(self, method, path, headers=None, body=None):
        c = http.client.HTTPConnection(*self.srv.server_address[:2], timeout=10)
        try:
            c.request(method, path, body=body, headers=headers or {}); r = c.getresponse(); return r.status, r.read()
        finally: c.close()

    def raw(self, request):
        """Send raw request bytes, close our write side, return (status or None, response bytes)."""
        with socket.create_connection(self.srv.server_address[:2], timeout=10) as s:
            s.sendall(request); s.shutdown(socket.SHUT_WR)
            data = b"".join(iter(lambda: s.recv(65536), b""))
        return (int(data.split()[1]) if data else None), data

    def count(self, table): return self.store.q(f"SELECT count(*) FROM {table}").fetchone()[0]


class Isolation(Base):
    def test_other_tenants_runs_look_exactly_like_missing_ones(self):
        self.seed()
        missing = self.call("GET", "/v1/runs/no-such-run", key="key-globex")
        for guess in ("r1", "r0", "r2", "R1", "r1.", "acme:r1"):
            self.assertEqual(self.call("GET", f"/v1/runs/{guess}", key="key-globex")[:2], missing[:2], guess)
        self.assertEqual(self.call("GET", "/v1/verdicts?since=", key="key-globex")[1], {"verdicts": []})
        self.assertEqual(self.chain("key-globex"), {"ok": True, "head": "", "events": 0, "tombstoned": 0})
        s, body, _ = self.call("GET", "/v1/export", key="key-globex", raw=True)
        self.assertNotIn(SECRET.encode(), body); self.assertEqual(body.count(b"\n"), 1)
        self.assertNotIn("/v1/events", json.dumps(self.call("GET", "/v1/access-log", key="key-globex")[1]))
        self.assertEqual(self.call("GET", "/v1/runs/r1")[0], 200)                       # owner still sees it

    def test_cannot_write_into_or_through_another_tenants_chain(self):
        evs = self.seed(); before = self.chain()
        s, body = self.post([ev("x", "a", {}, evs[-1]["hash"])], key="key-globex")    # extend acme's head as globex
        self.assertEqual((s, body["head"]), (409, ""))
        v = [{"run_id": "r1", "verdict": "fail", "level_reached": "L2", "independence": "full", "reasons_json": "[]"}]
        self.assertEqual(self.post([], key="key-globex", verdicts=v)[0], 400)          # acme's verdict_final is invisible
        run = [{"run_id": "r1", "contract_id": "c", "contract_version": "1", "subject_ref": "s", "actor": "mallory",
                "started_at": "x"}]
        self.assertEqual(self.post([], key="key-globex", runs=run)[0], 201)              # same id, separate namespace
        self.assertEqual(self.call("GET", "/v1/runs/r1")[1]["actor"], "a")
        self.assertEqual(self.chain(), before)


class Auth(Base):
    def test_bad_missing_and_malformed_keys_get_identical_401_and_no_access(self):
        stored = sha("key-acme")
        self.assertEqual(self.store.q("SELECT api_key_sha256 FROM tenant WHERE id='acme'").fetchone()[0], stored)
        self.assertEqual(self.store.q("SELECT count(*) FROM tenant WHERE api_key_sha256='key-acme' OR id='key-acme'")
                         .fetchone()[0], 0)                                              # plaintext key never stored
        logged = self.count("access_log")
        bad = [None, "", "Bearer", "Bearer ", "Bearer  ", "bearer key-acme", "Basic a2V5LWFjbWU=", "key-acme",
               "Bearer key-acme ", "Bearer  key-acme", "Bearer key-acm", "Bearer key-acmee", "Bearer KEY-ACME",
               "Bearer " + stored, "Bearer acme", "Bearer key-acme,key-globex", "Bearer " + "k" * 10000]
        bodies = set()
        for auth in bad:
            for method, path in (("GET", "/v1/verify-chain"), ("GET", "/v1/runs/r1"), ("GET", "/v1/export"),
                                 ("GET", "/v1/access-log"), ("POST", "/v1/events"), ("GET", "/nope")):
                h = {} if auth is None else {"Authorization": auth}
                s, b = self.http(method, path, h, b'{"events": []}' if method == "POST" else None)
                self.assertEqual(s, 401, (auth, path)); bodies.add(b)
        self.assertEqual(bodies, {b'{"error": "missing or invalid API key"}'})
        self.assertEqual(self.count("access_log"), logged)                               # unauthenticated: nothing logged
        self.assertEqual(self.chain()["events"], 0)


class Tamper(Base):
    """Every case gets its own tenant and chain, so one fixture shows what verify-chain and integrity_check each see."""

    def rewrite(self, t):
        """Change event 2's payload and recompute every later hash: what anyone with write access to the tables can do."""
        rows, stmts = self.store.events(t), []
        prev = rows[0]["hash"]
        for e in rows[1:]:
            if e["seq"] == 2: e["payload_json"] = json.dumps({"i": 1, "secret": "rewritten"})
            e["prev_hash"], e["hash"] = prev, chain_hash(prev, e); prev = e["hash"]
            stmts += [("UPDATE event_payload SET payload_json=? WHERE tenant_id=? AND seq=?", (e["payload_json"], t, e["seq"])),
                      ("UPDATE event SET payload_sha256=?, prev_hash=?, hash=? WHERE tenant_id=? AND seq=?",
                       (sha(e["payload_json"]), e["prev_hash"], e["hash"], t, e["seq"]))]
        self.tamper(*stmts)

    def swap(self, t, a, b):
        return [f"UPDATE {tbl} SET seq={s} WHERE tenant_id='{t}' AND seq={w}" for tbl in ("event", "event_payload")
                for w, s in ((a, -1), (b, a), (-1, b))]

    # name: (purge first, tamper(t) -> stmts or None, verify-chain must include, integrity codes, extra code with baseline)
    def cases(self):
        w = "WHERE tenant_id='{t}'"
        return {
            "clean": (False, lambda t: [], {"ok": True, "events": 5}, set(), None),
            "edit_event_field": (False, lambda t: [f"UPDATE event SET type='forged' {w} AND seq=3".format(t=t)],
                                 {"ok": False, "broken_at": 3}, {"hash_mismatch"}, None),
            "edit_payload": (False, lambda t: [f"UPDATE event_payload SET payload_json='{{{{}}}}' {w} AND seq=3".format(t=t)],
                             {"ok": False, "broken_at": 3}, {"payload_sha256_mismatch", "hash_mismatch"}, None),
            "edit_payload_sha256_only": (False, lambda t: [f"UPDATE event SET payload_sha256='0' {w} AND seq=3".format(t=t)],
                                         {"ok": False, "broken_at": 3}, {"payload_sha256_mismatch"}, None),
            "edit_stored_hash": (False, lambda t: [f"UPDATE event SET hash='0' {w} AND seq=3".format(t=t)],
                                 {"ok": False, "broken_at": 3}, {"hash_mismatch", "prev_hash_mismatch"}, None),
            "delete_middle_event": (False, lambda t: [f"DELETE FROM {x} {w} AND seq=3".format(t=t) for x in ("event_payload", "event")],
                                    {"ok": False, "broken_at": 4}, {"seq_gap", "prev_hash_mismatch"}, "events_removed_since_baseline"),
            "delete_payload_only": (False, lambda t: [f"DELETE FROM event_payload {w} AND seq=3".format(t=t)],
                                    {"ok": False, "broken_at": 3, "error": "payload missing without tombstone"},
                                    {"payload_missing_without_tombstone"}, None),
            "reorder_events": (False, lambda t: self.swap(t, 2, 3), {"ok": False, "broken_at": 2}, {"prev_hash_mismatch"}, None),
            "truncate_tail_undetected": (False, lambda t: [f"DELETE FROM {x} {w} AND seq>=4".format(t=t) for x in ("event_payload", "event")],
                                         {"ok": True, "events": 3}, {"verdict_not_linked_to_verdict_final_event"},
                                         "events_removed_since_baseline"),
            "recomputed_rewrite_undetected": (False, lambda t: self.rewrite(t) or [], {"ok": True, "events": 5}, set(),
                                              "history_changed_since_baseline"),
            "edit_verdict_row_undetected": (False, lambda t: [f"UPDATE verdict SET verdict='fail' {w}".format(t=t)],
                                            {"ok": True}, {"verdict_differs_from_chained_event"}, None),
            "verdict_disagrees_at_ingest": (False, lambda t: [], {"ok": True}, {"verdict_differs_from_chained_event"}, None),
            "edit_tombstoned_event_undetected": (True, lambda t: [f"UPDATE event SET type='forged' {w} AND seq=1".format(t=t)],
                                                 {"ok": True, "tombstoned": 2}, set(), None),
            "delete_tombstoned_event": (True, lambda t: [f"DELETE FROM {x} {w} AND seq=1".format(t=t) for x in ("tombstone", "event")],
                                        {"ok": False, "broken_at": 2}, {"seq_gap", "prev_hash_mismatch"}, "events_removed_since_baseline"),
            "fake_tombstone_undetected": (False, lambda t: [f"INSERT INTO tombstone VALUES ('{t}', 3, '2026-01-01', 'retention')",
                                                           f"DELETE FROM event_payload {w} AND seq=3".format(t=t)],
                                          {"ok": True, "tombstoned": 1}, set(), None),
        }

    def test_tamper_matrix(self):
        cases = self.cases()
        for t, (purge, *_rest) in cases.items():
            self.store.add_tenant(t, "key-" + t)
            self.seed(t, "key-" + t, old=purge, verdict="fail" if t.endswith("at_ingest") else "pass")   # chained: pass
            if purge: self.assertEqual(self.store.purge(t, 400), 2)
        if PG:
            import psycopg
            with psycopg.connect(PG, autocommit=True) as c: baseline = integrity_check.check(c)
            self.assertEqual([p["tenant"] for p in baseline["problems"]], ["verdict_disagrees_at_ingest"])   # before tampering
        before = {t: self.chain("key-" + t)["head"] for t in cases}
        for t, (_, fn, *_rest) in cases.items():
            stmts = fn(t)
            if stmts: self.tamper(*stmts)
        for t, (_, _, want, *_rest) in cases.items():
            with self.subTest(t, check="verify-chain"):
                got = self.chain("key-" + t)
                self.assertEqual({k: got.get(k) for k in want}, want, got)
        self.assertNotEqual(self.chain("key-recomputed_rewrite_undetected")["head"], before["recomputed_rewrite_undetected"])
        if not PG: return
        with psycopg.connect(PG, autocommit=True) as c:
            plain, with_base = integrity_check.check(c), integrity_check.check(c, baseline)
        for report, use_base in ((plain, False), (with_base, True)):
            codes = {}
            for p in report["problems"]: codes.setdefault(p["tenant"], set()).add(p["code"])
            self.assertNotIn(None, codes, report["problems"])                          # no schema/privilege problems
            for t, (*_, want_codes, base_code) in cases.items():
                with self.subTest(t, check="integrity_check", baseline=use_base):
                    self.assertEqual(codes.get(t, set()), want_codes | ({base_code} if use_base and base_code else set()))
            self.assertEqual(codes.get("acme"), None)

    @pg_only
    def test_runtime_role_cannot_modify_and_owner_is_stopped_by_triggers(self):
        import psycopg
        self.seed()
        with psycopg.connect(PG, autocommit=True) as c: c.execute("GRANT USAGE ON SCHEMA public TO verify_app")  # as restored
        for sql in ("UPDATE event SET type='x'", "DELETE FROM event", "TRUNCATE event", "UPDATE event_payload SET payload_json='{}'",
                    "DELETE FROM event_payload", "TRUNCATE event_payload", "UPDATE verdict SET verdict='fail'", "DELETE FROM run",
                    "TRUNCATE access_log", "UPDATE tenant SET id='x'", "DELETE FROM tenant", "DELETE FROM tombstone"):
            with self.subTest(sql), psycopg.connect(PG, autocommit=True) as c:
                c.execute("SET ROLE verify_app")
                with self.assertRaises(psycopg.errors.InsufficientPrivilege): c.execute(sql)
        for sql in ("UPDATE event SET type='x'", "DELETE FROM event_payload", "TRUNCATE event CASCADE", "TRUNCATE verdict",
                    "UPDATE verdict SET verdict='fail'"):
            with self.subTest(sql, role="owner"), psycopg.connect(PG, autocommit=True) as c:
                with self.assertRaises(psycopg.errors.RaiseException): c.execute(sql)
        self.assertTrue(self.chain()["ok"])

    @pg_only
    def test_owner_can_truncate_event_payload_but_the_chain_notices(self):
        """Schema gap: event_payload has a row trigger but no TRUNCATE trigger (fixing it needs a production DDL change)."""
        import psycopg
        self.seed()
        with psycopg.connect(PG, autocommit=True) as c: c.execute("TRUNCATE event_payload")
        self.assertEqual(self.chain(), {"ok": False, "broken_at": 1, "head": "", "error": "payload missing without tombstone"})


class Idempotency(Base):
    def test_identical_resubmission_is_refused_and_returns_the_head(self):
        e1 = ev("r", "a", {"n": 1}, ""); e2 = ev("r", "b", {"n": 2}, e1["hash"])
        self.assertEqual(self.post([e1, e2]), (201, {"head": e2["hash"], "seq": 2}))
        hashless = [{k: v for k, v in e.items() if k != "hash"} for e in (e1, e2)]
        for batch in ([e1, e2], [e2], hashless, hashless[1:]):
            s, body = self.post(batch)
            self.assertEqual((s, body["head"]), (409, e2["hash"]))                        # client learns it already landed
        self.assertEqual(self.chain()["events"], 2)

    def test_duplicate_run_or_verdict_rolls_back_the_whole_batch(self):
        evs = self.seed(); head = evs[-1]["hash"]
        run = {"run_id": "r1", "contract_id": "c", "contract_version": "1", "subject_ref": "s", "actor": "a", "started_at": "x"}
        vd = {"run_id": "r1", "verdict": "pass", "level_reached": "L2", "independence": "full", "reasons_json": "[]"}
        for extra in ({"runs": [run]}, {"verdicts": [vd]}):
            s, body = self.post([ev("r2", "a", {}, head)], **extra)
            self.assertEqual(s, 400); self.assertNotIn("Traceback", body["error"])
        self.assertEqual(self.chain()["events"], 5)


def _writer(target, tenant, n, out):
    """Process body for the multi-process test: n appends to one tenant, retrying on Conflict."""
    st = PostgresStore(target, pool_size=1) if PG else Store(target)
    ok = conflicts = 0; errors = []
    while ok < n and len(errors) < 5:
        head = st.head(tenant)[1]
        try: st.append(tenant, [ev(f"p{os.getpid()}-{ok}", "a", {"n": ok}, head)]); ok += 1
        except Conflict: conflicts += 1
        except Exception as e: errors.append(f"{type(e).__name__}: {e}")
    st.close(); out.put((ok, conflicts, errors))


class _Pool:
    """Stand-in for psycopg_pool.ConnectionPool when it is not installed: a fresh real connection per checkout."""
    def __init__(self, dsn, kwargs=None, **_): self.dsn, self.kw = dsn, kwargs or {}
    def getconn(self):
        import psycopg; return psycopg.connect(self.dsn, **self.kw)
    def putconn(self, c): c.close()
    @contextlib.contextmanager
    def connection(self):
        c = self.getconn()
        try: yield c
        finally: self.putconn(c)
    def close(self): pass


class Concurrency(Base):
    def test_processes_racing_on_one_tenant_keep_one_contiguous_chain(self):
        procs, n = 4, 20
        target = PG or os.path.join(self.dir, "hosted.db")
        ctx = multiprocessing.get_context("spawn"); out = ctx.Queue()
        ps = [ctx.Process(target=_writer, args=(target, "acme", n, out)) for _ in range(procs)]
        for p in ps: p.start()
        results = [out.get(timeout=120) for _ in ps]
        for p in ps: p.join(30)
        self.assertEqual([r[2] for r in results], [[]] * procs)                          # only success or clean 409
        self.assertEqual(sum(r[0] for r in results), procs * n)
        chain = self.chain()
        self.assertEqual((chain["ok"], chain["events"]), (True, procs * n))
        self.assertEqual(tuple(self.store.q("SELECT count(*), min(seq), max(seq) FROM event WHERE tenant_id='acme'")
                               .fetchone()), (procs * n, 1, procs * n))

    @pg_only
    def test_pooled_store_threads_keep_one_chain(self):
        """The production configuration: psycopg_pool, one connection per transaction, tenant row lock (FOR UPDATE)."""
        try:
            import psycopg_pool  # noqa: F401
            st = PostgresStore(PG, pool_size=4)
        except ImportError:
            with mock.patch.dict(sys.modules, {"psycopg_pool": types.SimpleNamespace(ConnectionPool=_Pool)}):
                st = PostgresStore(PG, pool_size=4)
        self.assertIsNotNone(st.pool)
        srv = make_server(st, 0, export_key=KEY); threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{srv.server_address[1]}"
        def worker(i, n=8):
            codes = []
            while codes.count(201) < n and len(codes) < 200:
                codes.append(self.post([ev(f"t{i}-{len(codes)}", "a", {"i": i}, self.chain()["head"])])[0])
                if codes[-1] not in (201, 409): break
            return codes
        try:
            import concurrent.futures as cf
            with cf.ThreadPoolExecutor(6) as ex: runs = list(ex.map(worker, range(6)))
            for codes in runs: self.assertTrue(set(codes) <= {201, 409} and codes.count(201) == 8, codes)
            chain = self.chain()
            self.assertEqual((chain["ok"], chain["events"]), (True, 48))
        finally: srv.shutdown(); srv.server_close(); st.close()

    def test_reader_never_sees_another_requests_open_transaction(self):
        st = self.store
        st.begin(); st.lock_tenant("acme")
        st.q("INSERT INTO event VALUES (?,?,?,?,?,?,?,?,?,?)", ("acme", 1, "r", "a", "t", "system", sha("{}"), None, "", "uncommitted"))
        seen = []
        t = threading.Thread(target=lambda: seen.append(st.head("acme"))); t.start(); t.join(0.5)
        st.rollback(); t.join(10)
        self.assertEqual(seen, [(0, "")])


class Inputs(Base):
    def test_malformed_bodies_get_400_json_without_tracebacks(self):
        good = ev("r", "a", {}, "")
        bodies = [b"not json", b"[]", b"null", b'"x"', b"\xff\xfe\x00", b'{"events": "x"}', b'{"events": [1]}',
                  b'{"events": [{"run_id": 1}]}', b'{"events": {"a": 1}}', b'{"runs": [{"run_id": "x"}]}', b'{"runs": [1]}',
                  b'{"verdicts": [{"run_id": "nope"}]}', b"[" * 200000, b'{"events": [' + b"{}," * 1000 + b"{}]}",
                  json.dumps({"events": [{**good, "hash": "f" * 64}]}).encode(),
                  json.dumps({"events": [ev("r", "verdict_final", {}, "")], "verdicts": [{"run_id": "r", "verdict": "maybe",
                              "level_reached": "L", "independence": "i", "reasons_json": "[]"}]}).encode()]   # CHECK constraint
        for b in bodies:
            with self.subTest(b[:40]):
                s, out = self.http("POST", "/v1/events", {"Authorization": "Bearer key-acme"}, b)
                self.assertEqual(s, 400, out); self.assertIn("error", json.loads(out))
                for leak in (b"Traceback", b'File "', b"psycopg", b"sqlite3"): self.assertNotIn(leak, out)
        self.assertEqual(self.chain(), {"ok": True, "head": "", "events": 0, "tombstoned": 0})

    def test_evidence_hash_must_be_string_or_null(self):
        """Fixed: a non-string evidence_hash was accepted, stored as text, and broke the tenant's chain forever."""
        for value in (5, 1.5, True, ["a"], {"a": 1}):
            e = ev("r", "a", {}, ""); e["evidence_hash"] = value; e["hash"] = chain_hash("", e)
            with self.subTest(value): self.assertEqual(self.post([e])[0], 400)
        e = ev("r", "a", {}, ""); e["evidence_hash"] = "ab" * 32; e["hash"] = chain_hash("", e)
        self.assertEqual(self.post([e])[0], 201)
        self.assertTrue(self.chain()["ok"])

    def test_body_size_and_framing(self):
        """Fixed: Content-Length -1 read the socket to EOF with no size cap; chunked bodies were silently dropped (201)."""
        head = b"POST /v1/events HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer key-acme\r\n"
        body = b'{"events": []}'
        self.assertEqual(self.raw(head + b"Content-Length: %d\r\n\r\n" % (5 * 1024 * 1024 + 1))[0], 413)
        for framing in (b"Content-Length: -1\r\n", b"Content-Length: abc\r\n", b"Content-Length: 1e3\r\n",
                        b"Transfer-Encoding: chunked\r\n"):
            with self.subTest(framing):
                s, out = self.raw(head + framing + b"\r\n" + body)
                self.assertEqual(s, 400, out); self.assertNotIn(b"Traceback", out)
        self.assertEqual(self.raw(head + b"Content-Length: %d\r\n\r\n" % len(body) + body)[0], 201)

    def test_client_supplied_time_is_trusted_for_retention(self):
        """Limitation: `at` is the client's claim, unvalidated; purge compares it as text, so a fresh event can be purged."""
        e1 = ev("r", "a", {"pii": SECRET}, "", at="1970-01-01T00:00:00+00:00"); e2 = ev("r", "b", {}, e1["hash"], at="not a time")
        self.assertEqual(self.post([e1, e2])[0], 201)
        self.assertEqual(self.store.purge("acme", 400), 1)
        self.assertEqual(self.chain()["tombstoned"], 1)


class Export(Base):
    def test_export_head_matches_its_events_when_a_write_lands_mid_export(self):
        """Fixed: the chain_head line and X-Chain-Head were read in later queries than the events, so a concurrent
        append made a signed export whose own head did not match its last event."""
        evs = self.seed(); real = self.store.events
        def racing(tenant):
            rows = real(tenant)
            if not racing.done:
                racing.done = True; self.store.append(tenant, [ev("late", "a", {}, rows[-1]["hash"])])
            return rows
        racing.done = False
        with mock.patch.object(self.store, "events", racing):
            s, body, h = self.call("GET", "/v1/export", raw=True)
        ok, n, head = verify_export(body.decode().splitlines())
        self.assertEqual((ok, n, head, h["X-Chain-Head"]), (True, 5, evs[-1]["hash"], evs[-1]["hash"]))

    def test_export_with_tombstones_verifies_offline(self):
        """Fixed: verify_export recomputed tombstoned events from a null payload and failed. It now names them, when asked to."""
        evs = self.seed(old=True); self.store.purge("acme", 400)
        lines, erased = self.call("GET", "/v1/export", raw=True)[1].decode().splitlines(), []
        ok, n, head = verify_export(lines, erased)
        self.assertEqual((ok, n, head, len(erased)), (True, len(evs), evs[-1]["hash"], self.chain()["tombstoned"]))
        self.assertGreater(len(erased), 0)
        self.assertFalse(verify_export(lines)[0])   # who does not ask is not told "ok"


@pg_only
class IntegrityCheckTool(Base):
    def run_cli(self, *args):
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(["src", "."])}
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return subprocess.run([sys.executable, "-m", "hosted.integrity_check", "--dsn", PG, *args], cwd=root, env=env,
                              capture_output=True, text=True, timeout=120)

    def test_a_database_from_before_reader_keys(self):
        self.seed(); out = os.path.join(self.dir, "report.json")
        self.tamper("ALTER TABLE reader_key RENAME TO reader_key_away")
        try: r = self.run_cli("--output", out)
        finally: self.tamper("ALTER TABLE reader_key_away RENAME TO reader_key")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_cli_clean_then_tampered_no_secrets_and_no_writes(self):
        self.seed(); self.seed("globex", "key-globex", old=True); self.store.purge("globex", 400)
        counts = {t: self.count(t) for t in integrity_check.TABLES}
        out = os.path.join(self.dir, "report.json")
        r = self.run_cli("--output", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr); self.assertIn("OK in", r.stdout)
        self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
        self.assertEqual({t: self.count(t) for t in integrity_check.TABLES}, counts)          # read-only: nothing added
        self.tamper("UPDATE event_payload SET payload_json='{}' WHERE tenant_id='acme' AND seq=2",
                    "DELETE FROM event_payload WHERE tenant_id='globex' AND seq=5", "DELETE FROM event WHERE tenant_id='globex' AND seq=5")
        r = self.run_cli("--baseline", out)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        for line in ("PROBLEM payload_sha256_mismatch tenant=acme at=2", "PROBLEM events_removed_since_baseline tenant=globex at=5",
                     "PROBLEM verdict_not_linked_to_verdict_final_event tenant=globex at=5"):
            self.assertIn(line, r.stdout)
        text = r.stdout + r.stderr + open(out).read()
        for secret in (SECRET, sha("key-acme"), sha("key-globex"), "key-acme"):
            self.assertNotIn(secret, text)

    def test_reports_disabled_triggers_and_widened_app_grants(self):
        import psycopg
        with psycopg.connect(PG, autocommit=True) as c:
            c.execute("ALTER TABLE event DISABLE TRIGGER event_append_only")
            c.execute("DROP TRIGGER event_payload_guard ON event_payload")
            c.execute("GRANT UPDATE ON verdict TO verify_app")
            r = integrity_check.check(c)
        self.assertEqual(sorted((p["code"], p["where"]) for p in r["problems"]),
                         [("app_role_can_modify", "UPDATE verdict"),
                          ("append_only_trigger_missing_or_disabled", "event_append_only"),
                          ("append_only_trigger_missing_or_disabled", "event_payload_guard")])

    def test_cannot_run_reports_blocked(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(integrity_check.main(["--dsn", "host=/nonexistent dbname=nope connect_timeout=1"]), 2)
        self.assertIn("BLOCKED", err.getvalue()); self.assertNotIn("nonexistent", err.getvalue())


if __name__ == "__main__": unittest.main()
