"""Run from verify/:  PYTHONPATH=src:. python3 -m unittest hosted.test_hosted -v
Against Postgres: set VERIFY_TEST_PG_DSN (a throwaway UTF8 database; its public schema is wiped per test)."""
import contextlib, hashlib, hmac, io, json, os, shutil, sqlite3, subprocess, sys, tempfile, threading, unittest, urllib.error, urllib.request
from datetime import datetime, timedelta, timezone
from unittest import mock
from hosted.store import Store, chain_hash
from hosted.server import MAX_BODY, make_server
import verify_cli
from verify import contract, gitchange
from verify.core import Blocked, Ledger, verify
from verify.push import push
push_module = sys.modules["verify.push"]

KEY = "test-export-key"
PG = os.environ.get("VERIFY_TEST_PG_DSN")

if PG:
    from hosted.store import PostgresStore
    _SQL = open(os.path.join(os.path.dirname(__file__), "schema.postgres.sql")).read()
    def Store(_path):   # noqa: F811  fresh schema per test
        import psycopg
        with psycopg.connect(PG, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
            for r in ("verify_app", "verify_retention"):
                c.execute(f"DO $$BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='{r}') THEN CREATE ROLE {r}; END IF; END$$;")
            c.execute(_SQL)
        return PostgresStore(PG)

def ev(run_id, type_, payload, prev, at=None):
    e = {"run_id": run_id, "type": type_, "at": at or datetime.now(timezone.utc).isoformat(), "clock_source": "system",
         "payload_json": json.dumps(payload, sort_keys=True), "evidence_hash": None, "prev_hash": prev}
    e["hash"] = chain_hash(prev, e); return e

class Hosted(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.dir, "hosted.db"))
        self.store.add_tenant("acme", "key-acme"); self.store.add_tenant("globex", "key-globex")
        self.srv = make_server(self.store, 0, export_key=KEY)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self): self.srv.shutdown(); self.srv.server_close(); self.store.close()

    def call(self, method, path, body=None, key="key-acme", raw=False):
        h = {"Content-Type": "application/json"}
        if key: h["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(self.base + path, method=method, headers=h,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req) as r: return r.status, (r.read() if raw else json.loads(r.read())), dict(r.headers)
        except urllib.error.HTTPError as e:
            with e: return e.code, json.loads(e.read()), None

    def post(self, events, key="key-acme", **kw): return self.call("POST", "/v1/events", {"events": events, **kw}, key)[:2]

    def test_auth_required(self):
        for k in (None, "wrong"):
            self.assertEqual(self.call("GET", "/v1/verify-chain", key=k)[0], 401)
        self.assertEqual(self.post([ev("r", "x", {}, "")], key=None)[0], 401)

    def test_access_log_and_key_rotation(self):
        self.call("GET", "/v1/verify-chain"); self.call("GET", "/v1/verdicts")
        st, body, _ = self.call("GET", "/v1/access-log")
        self.assertEqual([(r["method"], r["path"], r["status"]) for r in body["access_log"]][-2:][::-1],
                         [("GET", "/v1/verify-chain", 200), ("GET", "/v1/verdicts", 200)])
        self.assertEqual(self.call("GET", "/v1/access-log", key="key-globex")[1]["access_log"], [])   # isolated
        with self.assertRaises(Exception): self.store.q("DELETE FROM access_log")                    # append-only
        if PG: self.store.db.rollback() if not self.store.db.autocommit else None
        self.assertTrue(self.store.rotate_key("acme", "key-acme-2"))
        self.assertEqual(self.call("GET", "/v1/verify-chain")[0], 401)
        self.assertEqual(self.call("GET", "/v1/verify-chain", key="key-acme-2")[0], 200)
        self.assertFalse(self.store.rotate_key("nobody", "x"))

    def test_rechecks_are_pushed_after_the_verdict(self):
        from verify import core, recheck, standing
        path, fields = os.path.join(self.dir, "local.db"), {"r.state": "paid"}
        c = {"id": "pay", "version": "1", "owner": "o", "target_system": "x", "subject_ref": "pay:{id}", "subject_present": "r.state", "required_level": "L2",
             "postconditions": [{"path": "r.state", "op": "eq", "value": "paid"}], "settle_window_s": 0, "max_attempts": 1, "scope": ["r.state"]}
        def reader(*_): return dict(fields), json.dumps(fields)
        led = core.Ledger(path); r = core.run(led, None, {"id": "1"}, c, reader); push(path, self.base, "key-acme")
        fields["r.state"] = "reversed"; self.assertEqual(recheck(led, r["run_id"], reader)["type"], "reversal")
        self.assertGreater(push(path, self.base, "key-acme")["pushed"], 0)
        chain = self.call("GET", "/v1/verify-chain")[1]; self.assertTrue(chain["ok"], chain)
        self.assertEqual(chain["events"], led.db.execute("SELECT COUNT(*) FROM event").fetchone()[0])
        self.assertIn("reversal", [e["type"] for e in self.call("GET", f"/v1/runs/{r['run_id']}")[1]["events"]])
        self.assertTrue(standing(led)[0]["suspended"]); led.db.close()

    def test_tenant_isolation(self):
        e = ev("r1", "action_claimed", {"secret": 1}, "")
        self.assertEqual(self.post([e], runs=[{"run_id": "r1", "contract_id": "c", "contract_version": "1", "subject_ref": "s",
                                               "actor": "a", "started_at": e["at"]}])[0], 201)
        self.assertEqual(self.call("GET", "/v1/runs/r1", key="key-globex")[0], 404)
        self.assertEqual(self.call("GET", "/v1/verify-chain", key="key-globex")[1]["events"], 0)
        self.assertEqual(self.post([ev("r9", "x", {}, "")], key="key-globex")[0], 201)   # globex chain starts at "" too
        self.assertEqual(self.call("GET", "/v1/runs/r1")[0], 200)

    def test_chain_enforcement_409(self):
        e1 = ev("r", "a", {}, ""); self.assertEqual(self.post([e1])[0], 201)
        s, body = self.post([ev("r", "b", {}, "")])                      # stale prev_hash
        self.assertEqual(s, 409); self.assertEqual(body["head"], e1["hash"])
        s, _ = self.post([ev("r", "b", {}, e1["hash"]), ev("r", "c", {}, "bogus")])   # bad 2nd event -> whole batch rolled back
        self.assertEqual(s, 409); self.assertEqual(self.call("GET", "/v1/verify-chain")[1]["events"], 1)

    def test_tamper_rejected(self):
        e = ev("r", "a", {"amount": 5000}, ""); e["payload_json"] = json.dumps({"amount": 1})   # hash no longer matches
        self.assertEqual(self.post([e])[0], 400)
        self.assertEqual(self.post([ev("r", "a", {}, "")])[0], 201)
        for sql in ("UPDATE event SET type='x'", "DELETE FROM event", "UPDATE event_payload SET payload_json='{}'",
                    "DELETE FROM event_payload"):
            with self.assertRaises(Exception, msg=sql): self.store.db.execute(sql)   # sqlite3 or psycopg error
        self.assertTrue(self.call("GET", "/v1/verify-chain")[1]["ok"])

    def test_export_signature(self):
        prev = ""
        for t in ("a", "b"):
            e = ev("r", t, {"t": t}, prev); self.post([e]); prev = e["hash"]
        s, r, h = self.call("GET", "/v1/export", raw=True)
        body = r
        self.assertEqual(h["X-Signature"], "hmac-sha256=" + hmac.new(KEY.encode(), body, hashlib.sha256).hexdigest())
        lines = [json.loads(l) for l in body.decode().splitlines()]
        self.assertEqual(lines[-1]["chain_head"], prev); self.assertEqual(len(lines), 3)

    def test_purge_keeps_chain_valid(self):
        old = (datetime.now(timezone.utc) - timedelta(days=500)).isoformat()
        e1 = ev("r", "a", {"pii": "jane@x.com"}, "", at=old); e2 = ev("r", "b", {"n": 2}, e1["hash"])
        self.assertEqual(self.post([e1, e2])[0], 201)
        self.assertEqual(self.store.purge("acme", 400), 1)
        chain = self.call("GET", "/v1/verify-chain")[1]
        self.assertEqual((chain["ok"], chain["tombstoned"], chain["head"]), (True, 1, e2["hash"]))
        self.assertNotIn(b"jane@x.com", self.call("GET", "/v1/export", raw=True)[1])
        self.assertEqual(self.post([ev("r", "c", {}, e2["hash"])])[0], 201)    # chain still appendable

    def test_client_push_demo_ledger(self):
        from verify import local
        out = os.path.join(self.dir, "demo")
        with contextlib.redirect_stdout(io.StringIO()): local.demo(out)
        led = os.path.join(out, "ledger.db")
        db = sqlite3.connect(led); local_head = db.execute("SELECT hash FROM event ORDER BY seq DESC LIMIT 1").fetchone()[0]
        n = db.execute("SELECT count(*) FROM event").fetchone()[0]
        run_ids = [r[0] for r in db.execute("SELECT run_id FROM verdict")]; db.close()
        r = push(led, self.base, "key-acme", batch=4)                     # small batches exercise chunking
        self.assertEqual((r["pushed"], r["head"]), (n, local_head))
        self.assertEqual(push(led, self.base, "key-acme")["pushed"], 0)  # resume: nothing new
        chain = self.call("GET", "/v1/verify-chain")[1]
        self.assertEqual((chain["ok"], chain["events"], chain["head"]), (True, n, local_head))
        self.assertEqual(sorted(v["verdict"] for v in self.call("GET", "/v1/verdicts?since=2000")[1]["verdicts"]),
                         ["fail", "not_observed", "pass"])
        run = self.call("GET", f"/v1/runs/{run_ids[0]}")[1]
        self.assertTrue(run["events"] and run["verdict"])

    def test_concurrent_writers_keep_one_chain(self):
        """Parallel posts racing for the same head: exactly one wins each round, the chain never forks."""
        import concurrent.futures as cf
        wins = 0
        for rnd in range(5):
            head = self.call("GET", "/v1/verify-chain")[1]["head"]
            with cf.ThreadPoolExecutor(6) as ex:
                codes = list(ex.map(lambda i: self.post([ev(f"r{rnd}-{i}", "a", {"i": i}, head)])[0], range(6)))
            self.assertEqual(codes.count(201), 1, codes); wins += 1
            self.assertTrue(set(codes) <= {201, 409}, codes)
        chain = self.call("GET", "/v1/verify-chain")[1]
        self.assertEqual((chain["ok"], chain["events"]), (True, wins))

    def test_dsn_from_env_parts(self):
        from hosted.store import dsn_from_env
        self.assertEqual(dsn_from_env({"VERIFY_DATABASE_URL": "postgres://x"}), "postgres://x")
        try: import psycopg  # noqa: F401
        except ImportError: self.skipTest("psycopg not installed")
        d = dsn_from_env({"VERIFY_DB_HOST": "h", "VERIFY_DB_USER": "u", "VERIFY_DB_PASSWORD": "p w'x"})
        for part in ("host=h", "dbname=verify", "user=u", "sslmode=require", "port=5432"): self.assertIn(part, d)
        import psycopg.conninfo
        self.assertEqual(psycopg.conninfo.conninfo_to_dict(d)["password"], "p w'x")   # quoting survives

    def test_cli_push(self):
        from verify import local
        from verify.cli import main
        out = os.path.join(self.dir, "demo")
        with contextlib.redirect_stdout(io.StringIO()): local.demo(out)
        led = os.path.join(out, "ledger.db")
        with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(main(["push", led, "--to", self.base]), 2)   # no key
        os.environ["VERIFY_HOSTED_KEY"] = "key-acme"
        try:
            for want in ("pushed 1", "pushed 0 events"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf): self.assertEqual(main(["push", led, "--to", self.base]), 0)
                self.assertIn(want, buf.getvalue())
        finally: del os.environ["VERIFY_HOSTED_KEY"]


class Engineering(unittest.TestCase):
    """Reader keys, the verdict of one candidate, and `verify engineering publish`. A class of its own: lightsail/runtime_role_checks.py
    counts the tests of Hosted."""
    call, post = Hosted.call, Hosted.post
    def setUp(self): Hosted.setUp(self); self.sends(True)
    def tearDown(self): self.sends(False); push_module.OPENER = None; Hosted.tearDown(self)

    def sends(self, as_publish):
        """Whether the requests of this test are marked like those of `publish`, or are plain like those of `verify push`."""
        opener = urllib.request.build_opener(); opener.addheaders += [("X-Verify-Publish", "engineering")] * as_publish
        urllib.request.install_opener(opener); push_module.OPENER = opener

    CONTRACT = contract.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "contracts", "git.change.json"))

    def check(self, n=1, blocked=None, broken_off=False, text="", ledger="ledger.db", says=None, **facts):
        """One check of candidate n as verify.gitchange records it, without Git and containers. Returns (ledger, candidate sha256)."""
        a = {"schema": gitchange.ASSIGNMENT, "assignmentId": f"a-{n}", "objective": text,
             "engineering": {"tests": {"verifier": {"contract": f"{self.CONTRACT['id']}@{self.CONTRACT['version']}"}}}}
        c = {"schema": gitchange.CANDIDATE, "assignmentId": f"a-{n}", "assignmentSha256": gitchange.digest(a), "baseRevision": "b" * 40, "revision": f"{n:040x}"}
        claim = {"actor": "implementer", "assignment": a, "candidate": c, "assignmentSha256": gitchange.digest(a), "candidateSha256": gitchange.digest(c),
                 "revision": c["revision"], "packageSha256": "c" * 64, "contractSha256": gitchange.contract_sha256(self.CONTRACT), **(says or {})}
        good = {x["path"]: x["value"] if x["op"] == "eq" else 1 for g in ("preconditions", "postconditions") for x in self.CONTRACT[g]}
        def reader(_, claim):
            if broken_off: raise KeyboardInterrupt
            if blocked: raise Blocked(blocked)
            raw = json.dumps({"n": n, **facts}); os.makedirs(os.path.join(self.dir, "evidence"), exist_ok=True)
            with open(os.path.join(self.dir, "evidence", gitchange.sha256(raw.encode()) + ".json"), "w") as f: f.write(raw)
            return {**good, "revision_found": True, **facts}, raw
        path = os.path.join(self.dir, ledger); led = Ledger(path)
        with contextlib.closing(led.db), contextlib.suppress(KeyboardInterrupt): verify(led, None, claim, self.CONTRACT, reader, actor="implementer")
        return path, claim["candidateSha256"]

    def verdict(self, sha, key="key-acme"): return self.call("GET", f"/v1/engineering-verdicts/{sha}", key=key)[:2]

    def record(self, ledger):
        """What `push` would send, as lists that a test can change."""
        with contextlib.closing(sqlite3.connect(ledger)) as db:
            db.row_factory = sqlite3.Row
            return [[dict(r) for r in db.execute(f"SELECT * FROM {t}")] for t in ("event", "run", "verdict")]

    def forged(self, tenant, ledger, change):
        """A record that was changed before it was sent, with every hash made right again: only what it says can give it away."""
        events, runs, verdicts = self.record(ledger); change(events, runs, verdicts); prev = ""
        for e in events: e["prev_hash"] = prev; e["hash"] = prev = chain_hash(prev, e)
        self.store.add_tenant(tenant, "key-" + tenant)
        self.assertEqual(self.post(events, key="key-" + tenant, runs=runs, verdicts=verdicts)[0], 201)

    def publish(self, *a, key="key-acme"):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"VERIFY_HOSTED_KEY": key} if key else {}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if not key: os.environ.pop("VERIFY_HOSTED_KEY", None)
            code = verify_cli.main(["engineering", "publish", *a])
        return code, out.getvalue(), err.getvalue()

    # -- the verdict of a candidate --
    def test_same_document_as_the_local_read(self):
        want = {}
        for n, how in enumerate(({}, {"files_unexpected": 1}, {"blocked": "no answer " + "x" * 20000}, {"revision_found": None}, {"package_ok": False}), 1):
            ledger, sha = self.check(n, **how); want[sha] = gitchange.read(ledger, sha)
        ledger, again = self.check(2); want[again] = gitchange.read(ledger, again)      # the newest check counts
        push(ledger, self.base, "key-acme")
        self.assertEqual([d["result"] for d in want.values()], ["PASS", "PASS", "INCONCLUSIVE", "INCONCLUSIVE", "INCONCLUSIVE"])
        self.assertTrue(all(d["chainIntact"] for d in want.values()))
        self.store.add_reader_key("acme", "decisions", "vr_a")
        for sha, d in want.items():
            for key in ("key-acme", "vr_a"): self.assertEqual(self.verdict(sha, key), (200, d))
        ledger, sha = self.check(1, files_unexpected=1); push(ledger, self.base, "key-acme")
        self.assertEqual(self.verdict(sha), (200, gitchange.read(ledger, sha))); self.assertEqual(self.verdict(sha)[1]["result"], "FAIL")

    def test_no_verdict_is_404(self):
        ledger, sha = self.check(1); push(ledger, self.base, "key-acme")
        self.store.add_reader_key("globex", "decisions", "vr_g")
        none = self.verdict("0" * 64); self.assertEqual(none[0], 404)
        for key in ("key-globex", "vr_g"): self.assertEqual(self.verdict(sha, key), none)      # another tenant's looks like none
        for bad in ("", sha[:-1], sha + "0", sha.upper(), "x" * 64, sha + "/", sha + "%0a"): self.assertEqual(self.verdict(bad)[0], 404, bad)
        self.assertEqual(self.verdict(sha)[0], 200)
        self.check(1, broken_off=True); self.assertIsNone(gitchange.read(ledger, sha)); push(ledger, self.base, "key-acme")
        self.assertEqual(self.verdict(sha), none)                                               # an older PASS does not speak for a newer check

    def test_a_run_that_was_sent_in_part_has_no_verdict(self):
        ledger, sha = self.check(1); self.check(1, files_unexpected=1)
        events, runs, verdicts = self.record(ledger); half = len(events) // 2
        for e in events: e.pop("seq")
        self.assertEqual(self.post(events[:half], runs=runs[:1], verdicts=verdicts[:1])[0], 201); self.assertEqual(self.verdict(sha)[1]["result"], "PASS")
        for n in range(half, len(events)):                                                      # the second check, one event at a time
            self.assertEqual(self.post([events[n]], runs=runs[1:] if n == half else [])[0], 201)
            self.assertEqual(self.verdict(sha)[0], 404, events[n]["type"])
        self.assertEqual(self.post([], verdicts=verdicts[1:])[0], 201); self.assertEqual(self.verdict(sha)[1]["result"], "FAIL")
        self.store.add_tenant("norun", "key-norun"); self.assertEqual(self.post(events, key="key-norun", verdicts=verdicts)[0], 201)
        self.assertEqual(self.verdict(sha, "key-norun")[0], 404)

    def test_what_cannot_be_established_is_never_pass(self):
        good, sha = self.check(1); bad, _ = self.check(1, ledger="bad.db", files_unexpected=1)
        say = lambda e, **new: e.update(payload_json=json.dumps({**json.loads(e["payload_json"]), **new}, sort_keys=True))
        def drop(e, k): d = json.loads(e["payload_json"]); del d[k]; e["payload_json"] = json.dumps(d)
        def at(events, type_): return next(e for e in events if e["type"] == type_)
        def add(events, type_, payload, **k): events.append({**events[0], "type": type_, "payload_json": payload, "evidence_hash": None, **k})
        other = json.loads(self.record(self.check(2, ledger="other.db")[0])[0][0]["payload_json"])
        cases = {   # name: (ledger, change)
            "row says pass, event says fail": (bad, lambda e, r, v: v[0].update(verdict="pass")),
            "row leaves out the reasons": (bad, lambda e, r, v: (v[0].update(reasons_json="[]"))),
            "reasons are no list": (good, lambda e, r, v: (v[0].update(reasons_json="7"), say(at(e, "verdict_final"), reasons=7))),
            "reasons are not JSON": (good, lambda e, r, v: v[0].update(reasons_json="[")),
            "candidate has another hash": (good, lambda e, r, v: say(e[0], candidate=other["candidate"])),
            "candidate is missing": (good, lambda e, r, v: drop(e[0], "candidate")),
            "candidate cannot be hashed": (good, lambda e, r, v: say(e[0], candidate={"cost": 1.5})),
            "contract hash is missing": (good, lambda e, r, v: drop(e[0], "contractSha256")),
            "package hash is missing": (good, lambda e, r, v: drop(e[0], "packageSha256")),
            "no evidence was recorded": (good, lambda e, r, v: at(e, "readback_observed").update(evidence_hash=None)),
            "nothing was read back": (good, lambda e, r, v: e.remove(at(e, "readback_observed"))),
            "a second verdict in the same run": (good, lambda e, r, v: e.insert(-1, dict(at(e, "verdict_final"), payload_json='{"reasons": ["x"], "verdict": "fail"}'))),
            "claimed after another candidate's verdict": (self.dir + "/other.db", lambda e, r, v: add(e, "action_claimed", self.record(good)[0][0]["payload_json"])),
            "a newer claim nobody can read": (good, lambda e, r, v: add(e, "action_claimed", "[]", run_id="later")),
        }
        for n, (name, (ledger, change)) in enumerate(cases.items()):
            with self.subTest(name):
                self.forged(f"t{n}", ledger, change); s, d = self.verdict(sha, f"key-t{n}")
                self.assertEqual((s, d["result"], d["chainIntact"]), (200, "INCONCLUSIVE", False), d)
        self.forged("same", good, lambda *_: None); self.assertEqual(self.verdict(sha, "key-same"), (200, gitchange.read(good, sha)))

    def test_a_damaged_database_is_never_pass(self):
        ledger, sha = self.check(1); self.check(2, files_unexpected=1); events, runs, verdicts = self.record(ledger); last = [e for e in events if e["type"] == "verdict_final"]
        def unclear(tenant): s, d = self.verdict(sha, "key-" + tenant); self.assertEqual((s, d["result"], d["chainIntact"]), (200, "INCONCLUSIVE", False), tenant)
        self.forged("points", ledger, lambda e, r, v: v.clear())                               # the verdict row points to another check's event
        self.store.q("INSERT INTO verdict VALUES (?,?,?,?,?,?,?,?)", ("points", runs[0]["run_id"], "fail", "L2", "full", verdicts[1]["reasons_json"], last[1]["seq"], last[1]["at"]))
        unclear("points")
        self.forged("wrong", ledger, lambda e, r, v: v.pop(0))                                  # ... or to an event of its own that is no verdict
        self.store.q("INSERT INTO verdict VALUES (?,?,?,?,?,?,?,?)", ("wrong", runs[0]["run_id"], "pass", "L4", "full", "[]", 1, last[0]["at"]))
        unclear("wrong")
        self.forged("broken", ledger, lambda *_: None); self.assertEqual(self.verdict(sha, "key-broken")[1]["result"], "PASS")
        self.store.q("INSERT INTO event VALUES (?,?,?,?,?,?,?,?,?,?)", ("broken", len(events) + 1, "x", "x", last[0]["at"], "system", "0" * 64, None, "0" * 64, "0" * 64))
        unclear("broken")

    def test_after_a_purge_nothing_is_pass(self):
        ledger, sha = self.check(1); old = (datetime.now(timezone.utc) - timedelta(days=500)).isoformat()
        self.forged("acme2", ledger, lambda e, r, v: e.insert(0, dict(e[0], run_id="old", type="x", payload_json="{}", at=old)))
        self.assertEqual(self.verdict(sha, "key-acme2")[1]["result"], "PASS")
        self.assertEqual(self.store.purge("acme2", 400), 1)
        self.assertEqual(self.call("GET", "/v1/verify-chain", key="key-acme2")[1]["ok"], True)   # in its place, but what it said is gone
        s, d = self.verdict(sha, "key-acme2"); self.assertEqual((s, d["result"], d["chainIntact"]), (200, "INCONCLUSIVE", False))
        self.store.purge("acme2", 1, now=datetime.now(timezone.utc) + timedelta(days=9)); self.assertEqual(self.verdict(sha, "key-acme2")[0], 404)

    # -- reader keys --
    def test_a_reader_key_opens_one_route(self):
        ledger, sha = self.check(1); push(ledger, self.base, "key-acme"); path = f"/v1/engineering-verdicts/{sha}"
        self.assertTrue(self.store.add_reader_key("acme", "decisions", "vr_a"))
        run = gitchange.read(ledger, sha)["runId"]; head = self.call("GET", "/v1/verify-chain")[1]
        closed = [("GET", p) for p in ("/v1/verify-chain", "/v1/verdicts", "/v1/export", "/v1/access-log", f"/v1/runs/{run}", "/", "/v1/engineering-verdicts/", path + "/", path + "0", path[:-1], "/x" + path)]
        for method, p in [*closed, ("POST", "/v1/events"), ("POST", path)]:
            s, body, _ = self.call(method, p, {"events": [ev("r", "x", {}, head["head"])]} if method == "POST" else None, key="vr_a")
            self.assertEqual((s, list(body)), (403, ["error"]), p)
        log = [(x["method"], x["path"], x["status"]) for x in self.call("GET", "/v1/access-log")[1]["access_log"]]
        for method, p in [*closed, ("POST", "/v1/events"), ("POST", path)]: self.assertIn((method, p, 403), log)
        self.assertEqual(self.verdict(sha, "vr_a")[0], 200)
        self.assertEqual(self.call("GET", "/v1/verify-chain")[1], head)                         # nothing was written

    def test_reader_keys_end(self):
        ledger, sha = self.check(1); push(ledger, self.base, "key-acme"); add, now = self.store.add_reader_key, datetime.now(timezone.utc)
        self.assertTrue(add("acme", "decisions", "vr_a")); self.assertTrue(add("acme", "other", "vr_b")); self.assertTrue(add("globex", "decisions", "vr_g"))
        self.assertEqual([self.verdict(sha, k)[0] for k in ("vr_a", "vr_b", "vr_g", "vr_x", "vr_", "VR_a")], [200, 200, 404, 401, 401, 401])
        self.assertFalse(add("acme", "decisions", "vr_c")); self.assertEqual(self.verdict(sha, "vr_c")[0], 401)      # one valid key per name
        self.assertFalse(add("nobody", "decisions", "vr_c"))
        stored = json.dumps([list(r) for r in self.store.q("SELECT * FROM reader_key")])
        self.assertNotIn("vr_", stored); self.assertIn(hashlib.sha256(b"vr_a").hexdigest(), stored)
        self.assertTrue(self.store.revoke_reader_key("acme", "decisions")); self.assertFalse(self.store.revoke_reader_key("acme", "decisions"))
        self.assertFalse(self.store.revoke_reader_key("acme", "nobody"))
        self.assertEqual([self.verdict(sha, k)[0] for k in ("vr_a", "vr_b", "vr_g")], [401, 200, 404])
        self.assertTrue(add("acme", "decisions", "vr_d")); self.assertEqual([self.verdict(sha, k)[0] for k in ("vr_a", "vr_d")], [401, 200])
        self.assertTrue(add("acme", "late", "vr_e", now=now - timedelta(days=90, seconds=1))); self.assertEqual(self.verdict(sha, "vr_e")[0], 401)
        self.assertTrue(add("acme", "late", "vr_f", days=1, now=now - timedelta(hours=23))); self.assertEqual(self.verdict(sha, "vr_f")[0], 200)
        self.assertEqual(self.verdict(sha, "vr_e")[0], 401)                                      # the new key does not wake the old one
        for bad in (("acme", "x", "vk_a"), ("acme", "", "vr_z"), ("acme", "a b", "vr_z"), ("acme", "x", "vr_z", 0), ("acme", "x", "vr_z", -1)):
            with self.assertRaises(ValueError, msg=bad): add(*bad)
        self.store.rotate_key("acme", "key-acme-2"); self.assertEqual([self.verdict(sha, k)[0] for k in ("vr_b", "key-acme", "key-acme-2")], [200, 401, 200])

    @unittest.skipIf(PG, "the command itself is the same; here it runs on SQLite")
    def test_reader_key_commands(self):
        ledger, sha = self.check(1); push(ledger, self.base, "key-acme")
        env = dict(os.environ, VERIFY_DATABASE_URL=os.path.join(self.dir, "hosted.db"))
        run = lambda *a: subprocess.run([sys.executable, "-m", "hosted.server", *a], env=env, capture_output=True, text=True, cwd=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        made = run("add-reader-key", "acme", "decisions"); key = made.stdout.strip()
        self.assertRegex(key, r"\Avr_[\w-]{43}\Z"); self.assertEqual((made.returncode, self.verdict(sha, key)[0]), (0, 200))
        days = datetime.fromisoformat(self.store.q("SELECT expires_at FROM reader_key").fetchone()[0]) - datetime.now(timezone.utc)
        self.assertEqual(round(days.total_seconds() / 86400), 90)
        for a in (("add-reader-key", "acme", "decisions", "30"), ("add-reader-key", "nobody", "x"), ("revoke-reader-key", "acme", "x")):
            r = run(*a); self.assertEqual((r.returncode, r.stdout), (1, ""), a); self.assertTrue(r.stderr)
        self.assertEqual(run("revoke-reader-key", "acme", "decisions").returncode, 0); self.assertEqual(self.verdict(sha, key)[0], 401)

    @unittest.skipUnless(PG, "needs VERIFY_TEST_PG_DSN")
    def test_the_app_role_can_only_look_reader_keys_up(self):
        import psycopg
        self.store.add_reader_key("acme", "decisions", "vr_a")
        with psycopg.connect(PG, autocommit=True) as c:
            for role, may in (("verify_app", ["SELECT"]), ("verify_retention", [])):
                self.assertEqual([p for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE") if c.execute("SELECT has_table_privilege(%s, 'public.reader_key', %s)", (role, p)).fetchone()[0]], may)

    # -- publish --
    def test_publish(self):
        ledger, sha = self.check(1); self.check(2, files_unexpected=1); local = gitchange.read(ledger, sha)
        for sent in ("8 events", "0 events"):                                                   # safe to repeat
            code, out, err = self.publish(ledger, sha, "--to", self.base + "/")
            self.assertEqual((code, json.loads(out)), (0, local), err); self.assertIn(sent, err)
        ledger, sha = self.check(3, blocked="no answer"); self.assertEqual(self.publish(ledger, sha, "--to", self.base)[0], 0)      # any whole verdict, not only PASS

    def test_publish_sends_only_a_whole_verdict(self):
        ledger, sha = self.check(1); unsent = lambda: self.assertEqual(self.call("GET", "/v1/verify-chain")[1]["events"], 0)
        self.assertEqual(self.publish(ledger, "0" * 64, "--to", self.base)[0], 3); unsent()
        self.assertEqual(self.publish(os.path.join(self.dir, "none.db"), sha, "--to", self.base)[0], 3); unsent()
        proof = os.path.join(self.dir, "evidence"); os.rename(proof, proof + "-gone")
        code, out, err = self.publish(ledger, sha, "--to", self.base); self.assertEqual((code, out), (1, "")); self.assertIn("nothing was sent", err); unsent()
        os.rename(proof + "-gone", proof)
        for a, key in (((ledger, sha), "key-acme"), ((ledger, sha, "--to", self.base), None), ((ledger, sha, "--to", "http://ledger.example.com"), "key-acme"), ((ledger, sha, "--to", "https://me:pw@ledger.example.com"), "key-acme"),
                       ((ledger, sha, "--to", "file:///etc"), "key-acme"), ((ledger, sha, "--to", self.base), "key-acme\n"), ((ledger, sha, "--to", self.base), "key acme")):
            code, out, err = self.publish(*a, key=key); self.assertEqual((code, out), (2, ""), a); self.assertNotIn("acme", err)
        unsent()

    def test_publish_sends_nothing_when_any_finished_check_is_not_whole(self):
        def refused(ledger, sha, run):
            code, out, err = self.publish(ledger, sha, "--to", self.base); self.assertEqual((code, out), (1, "")); self.assertIn(run, err)
            self.assertEqual(self.call("GET", "/v1/verify-chain")[1]["events"], 0)
        ledger, old = self.check(2); bad = gitchange.read(ledger, old)["runId"]; (proof,) = os.listdir(os.path.join(self.dir, "evidence"))
        ledger, sha = self.check(1); at = os.path.join(self.dir, "evidence", proof); kept = open(at).read()
        with open(at, "a") as f: f.write(" ")                                                   # another candidate's evidence
        self.assertEqual((gitchange.read(ledger, old)["chainIntact"], gitchange.read(ledger, sha)["result"]), (False, "PASS")); refused(ledger, sha, bad)
        self.check(2, files_unexpected=1)                                                       # a newer check of it does not make the older one whole
        self.assertTrue(gitchange.read(ledger, old)["chainIntact"]); refused(ledger, sha, bad); refused(ledger, old, bad)
        with open(at, "w") as f: f.write(kept)
        def change(sql, *a):
            with contextlib.closing(sqlite3.connect(ledger)) as db, db: db.execute(sql, a)
        with contextlib.closing(sqlite3.connect(ledger)) as db: right, = db.execute("SELECT final_event_seq FROM verdict WHERE run_id=?", (bad,)).fetchone()
        for wrong in (right - 1, 10_000):                                                       # no hash covers this column
            change("UPDATE verdict SET final_event_seq=? WHERE run_id=?", wrong, bad); refused(ledger, sha, "not complete and unchanged")
        change("UPDATE verdict SET final_event_seq=? WHERE run_id=?", right, bad)
        self.check(3, broken_off=True); self.assertEqual(self.publish(ledger, sha, "--to", self.base)[0], 0)      # one that broke off says nothing

    def test_publish_refuses_a_check_that_contradicts_itself(self):
        named = {"schema": gitchange.ASSIGNMENT, "assignmentId": "a-2", "objective": "", "engineering": {"tests": {"verifier": {"contract": "other.contract@1"}}}}
        for n, says in enumerate(({"candidateSha256": "d" * 64}, {"assignment": named}, {"assignment": 7}, {"candidate": None})):
            name = f"odd{n}.db"; ledger, odd = self.check(2, ledger=name, says=says)
            with contextlib.closing(sqlite3.connect(ledger)) as db: run, = db.execute("SELECT run_id FROM run").fetchone()
            self.check(2, ledger=name); ledger, sha = self.check(1, ledger=name)               # newer checks hide nothing
            self.assertEqual(gitchange.read(ledger, sha)["result"], "PASS")
            code, out, err = self.publish(ledger, sha, "--to", self.base); self.assertEqual((code, out), (1, ""), says); self.assertIn(run, err)
            self.assertEqual(self.call("GET", "/v1/verify-chain")[1]["events"], 0)

    def test_nothing_is_sent_while_a_check_is_running(self):
        import fcntl
        ledger, sha = self.check(1)
        with open(ledger + ".lock", "w") as lock:                                               # as gitchange.check holds it
            fcntl.flock(lock, fcntl.LOCK_EX); code, out, err = self.publish(ledger, sha, "--to", self.base)
        self.assertEqual((code, out), (1, "")); self.assertIn("a check is running", err); self.assertEqual(self.call("GET", "/v1/verify-chain")[1]["events"], 0)
        seen = []; real = push_module._call
        def busy(*a, **k):
            with open(ledger + ".lock", "a") as other:
                with self.assertRaises(BlockingIOError): fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            seen.append(1); return real(*a, **k)
        with mock.patch.object(push_module, "_call", busy): self.assertEqual(self.publish(ledger, sha, "--to", self.base)[0], 0)
        self.assertEqual(len(seen), 2); none = os.path.join(self.dir, "none.db"); self.assertEqual(self.publish(none, sha, "--to", self.base)[0], 3)
        self.assertFalse(os.path.exists(none + ".lock"))

    def test_plain_push_brings_no_check_of_a_candidate(self):
        ledger, sha = self.check(1); shutil.rmtree(os.path.join(self.dir, "evidence")); self.sends(False)
        with self.assertRaises(urllib.error.HTTPError) as no: push(ledger, self.base, "key-acme")
        with no.exception as e: self.assertEqual(e.code, 400); self.assertIn("verify engineering publish", json.loads(e.read())["error"])
        self.assertEqual((self.call("GET", "/v1/verify-chain")[1]["events"], self.verdict(sha)[0]), (0, 404))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"VERIFY_HOSTED_KEY": "key-acme"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err): code = verify_cli.main(["push", ledger, "--to", self.base])
        self.assertEqual((code, out.getvalue()), (2, "")); self.assertIn("verify engineering publish", err.getvalue())
        for odd in ("[]", "7", "{", None): self.assertIn(self.post([{**ev("r", t, {}, ""), "payload_json": odd} for t in ("action_claimed", "verdict_final")])[0], (201, 400))
        for odd in ([], {}, 7, None, ""): self.assertEqual(self.post([{**ev("r", "action_claimed", {}, ""), "run_id": odd}, ev("r", "verdict_final", {}, "")])[0], 400, odd)
        for body in ([], {"events": 7}, {"events": [7]}): self.assertEqual(self.call("POST", "/v1/events", body)[0], 400, body)

    def test_plain_push_cannot_finish_what_publish_began(self):
        ledger, sha = self.check(1); events, runs, _ = self.record(ledger)
        self.assertEqual(self.post([{k: v for k, v in events[0].items() if k != "seq"}], runs=runs)[0], 201)      # publish broke off after the claim
        shutil.rmtree(os.path.join(self.dir, "evidence")); self.sends(False)
        with self.assertRaises(urllib.error.HTTPError) as no: push(ledger, self.base, "key-acme")
        no.exception.close(); self.assertEqual((no.exception.code, self.verdict(sha)[0]), (400, 404))

    def test_plain_push_may_say_that_a_check_broke_off(self):
        ledger, sha = self.check(1); self.assertEqual(self.publish(ledger, sha, "--to", self.base)[0], 0); self.assertEqual(self.verdict(sha)[1]["result"], "PASS")
        self.check(1, broken_off=True); self.assertEqual(self.publish(ledger, sha, "--to", self.base)[0], 3)
        push(ledger, self.base, "key-acme"); self.assertEqual(self.verdict(sha)[0], 404)        # publish left no mark behind: this was a plain push
        path = os.path.join(self.dir, "mixed.db"); self.check(2, broken_off=True, ledger="mixed.db"); led = Ledger(path)
        with contextlib.closing(led.db): verify(led, None, {"actor": "a", "revision": "f" * 40}, self.CONTRACT, lambda *_: ({}, "{}"), actor="a")
        self.assertGreater(push(path, self.base, "key-globex")["pushed"], 2)                    # other checks in the same ledger still go

    def test_the_other_commands_need_no_unix(self):
        r = subprocess.run([sys.executable, "-c", "import sys; sys.modules['fcntl'] = None; import verify_cli; sys.exit(verify_cli.main(['--version']))"], capture_output=True, text=True)
        self.assertEqual((r.returncode, bool(r.stdout)), (0, True), r.stderr)

    def test_a_sending_that_breaks_off_says_so(self):
        ledger, sha = self.check(1); self.check(1, files_unexpected=1); real = push_module._call; sent = []
        def once(base, key, method, path, body=None):
            if method == "POST" and sent: raise gone
            if method == "POST": sent.append(1)
            return real(base, key, method, path, body)
        for gone in (OSError("network gone"), json.JSONDecodeError("Expecting value", "<html>", 0)):
            with mock.patch.object(push_module, "_call", once), mock.patch.object(verify_cli, "batch", return_value=4):
                code, out, err = self.publish(ledger, sha, "--to", self.base)
            self.assertEqual((code, out), (1, "")); self.assertIn("publish again", err); self.assertIn(verify_cli.OLDER, err)
        self.assertEqual(self.publish(ledger, sha, "--to", self.base)[0], 0); self.assertEqual(self.verdict(sha)[1]["result"], "FAIL")

    def test_the_contract_must_be_the_authorized_one(self):
        ledger, sha = self.check(1)
        for n, (field, value) in enumerate((("contract_id", "other.contract"), ("contract_version", 9))):
            self.forged(f"t{n}", ledger, lambda e, runs, v: runs[0].update({field: value}))
            code, d = self.verdict(sha, f"key-t{n}"); self.assertEqual((code, d["result"], d["chainIntact"]), (200, "INCONCLUSIVE", False))

    def test_publish_fails_when_the_server_does_not_say_the_same(self):
        ledger, sha = self.check(1); d = gitchange.read(ledger, sha); self.store.add_reader_key("acme", "decisions", "vr_a")
        for key in ("wrong", "vr_a"): self.assertEqual(self.publish(ledger, sha, "--to", self.base, key=key)[:2], (1, ""))
        for other in (None, dict(d, result="FAIL"), dict(d, more=1), dict(d, chainIntact=1)):
            with mock.patch("hosted.engineering.verdict", return_value=other): self.assertEqual(self.publish(ledger, sha, "--to", self.base)[:2], (1, ""), other)
        self.post([ev("r", "x", {}, "")], key="key-globex")                                      # the tenant holds another ledger
        code, out, err = self.publish(ledger, sha, "--to", self.base, key="key-globex"); self.assertEqual((code, out), (1, "")); self.assertIn("different chain", err)
        self.assertEqual(self.publish(ledger, sha, "--to", "http://127.0.0.1:9")[:2], (1, ""))

    def test_a_key_does_not_follow_a_redirect(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        seen = []; ledger, sha = self.check(1)
        class Elsewhere(BaseHTTPRequestHandler):
            def do_GET(self): seen.append(self.path); self.send_response(302); self.send_header("Location", "/elsewhere"); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), Elsewhere); threading.Thread(target=srv.serve_forever, daemon=True).start()
        try: self.assertEqual(self.publish(ledger, sha, "--to", f"http://127.0.0.1:{srv.server_address[1]}")[0], 1); self.assertEqual(seen, ["/v1/verify-chain"])
        finally: srv.shutdown(); srv.server_close()

    def test_a_large_ledger_is_split_and_nothing_is_lost(self):
        for n in range(1, 5): ledger, sha = self.check(n, text='"' * 600_000)                  # each quote is four bytes on the way: about 10 MB in all
        for n in range(5, 9): ledger, sha = self.check(n, blocked="é" * 20_000)
        code, out, err = self.publish(ledger, sha, "--to", self.base); self.assertEqual((code, json.loads(out or "0")), (0, gitchange.read(ledger, sha)), err)
        events, _, verdicts = self.record(ledger); chain = self.call("GET", "/v1/verify-chain")[1]
        self.assertEqual((chain["ok"], chain["events"], chain["head"]), (True, len(events), events[-1]["hash"]))
        self.assertEqual(len(self.call("GET", "/v1/verdicts")[1]["verdicts"]), len(verdicts))
        self.assertEqual(verify_cli.MAX_BODY, MAX_BODY)

    def test_an_event_that_is_too_large_is_an_error_before_anything_is_sent(self):
        self.check(1); ledger, sha = self.check(2, text="x" * MAX_BODY)
        code, out, err = self.publish(ledger, sha, "--to", self.base); self.assertEqual((code, out), (1, "")); self.assertIn("event 5", err)
        self.assertEqual(self.call("GET", "/v1/verify-chain")[1]["events"], 0)

    def test_the_command_is_otherwise_the_same(self):
        for a in (["--version"], ["engineering", "read", os.path.join(self.dir, "none.db"), "0" * 64], ["engineering"]):
            with contextlib.redirect_stdout(io.StringIO()) as one: x = verify_cli.main(a)
            with contextlib.redirect_stdout(io.StringIO()) as two: y = verify_cli.cli.main(a)
            self.assertEqual((x, one.getvalue()), (y, two.getvalue()))

if __name__ == "__main__": unittest.main()
