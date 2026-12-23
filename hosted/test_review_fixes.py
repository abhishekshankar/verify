"""Regression tests for the independent review of 2026-12-23 (ledger findings m5, m6, m7).
Run from verify/:  PYTHONPATH=src:. python3 -m pytest -q hosted/test_review_fixes.py
The reconnect test needs VERIFY_TEST_PG_DSN (a throwaway UTF8 database; its public schema is wiped)."""
import json, os, socket, sqlite3, tempfile, threading, unittest, urllib.error, urllib.request
from hosted.store import Store
from hosted.server import make_server
from hosted.test_hosted import ev

PG = os.environ.get("VERIFY_TEST_PG_DSN")
KEY = "test-export-key"

def serve(st):
    srv = make_server(st, 0, export_key=KEY)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"

def call(base, method, path, body=None, key="key-acme"):
    req = urllib.request.Request(base + path, data=body, method=method, headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, e.read()

class ServerErrors(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.st = Store(os.path.join(self.dir.name, "t.db")); self.st.add_tenant("acme", "key-acme")
        self.srv, self.base = serve(self.st)
    def tearDown(self): self.srv.shutdown(); self.srv.server_close(); self.dir.cleanup()

    def test_constraint_violation_text_is_not_echoed(self):
        """m6: a duplicate run returned the database's own message, with constraint name and key values."""
        run = {"run_id": "r1", "contract_id": "c", "contract_version": "1", "subject_ref": "s", "actor": "a", "started_at": "2026-01-01T00:00:00+00:00"}
        self.assertEqual(call(self.base, "POST", "/v1/events", json.dumps({"events": [ev("r1", "a", {}, "")], "runs": [run]}).encode())[0], 201)
        head = self.st.head("acme")[1]
        s, out = call(self.base, "POST", "/v1/events", json.dumps({"events": [ev("r1", "b", {}, head)], "runs": [run]}).encode())
        self.assertEqual(s, 400, out)
        for leak in (b"UNIQUE", b"Unique", b"DETAIL", b"Key (", b"run_pkey", b"IntegrityError", b"acme"): self.assertNotIn(leak, out)

    def test_internal_failure_is_503_without_detail(self):
        """m6: database and pool errors became 400 responses carrying their internal text."""
        def boom(*a, **k): raise RuntimeError("connection to 10.0.0.5 failed: password authentication failed")
        self.st.verdicts = boom
        s, out = call(self.base, "GET", "/v1/verdicts")
        self.assertEqual(s, 503)
        self.assertNotIn(b"10.0.0.5", out); self.assertNotIn(b"password", out)

    def test_unauthenticated_request_is_refused_before_its_body_is_read(self):
        """m7: the server read up to 5 MB from an unauthenticated client before checking its key."""
        port = self.srv.server_address[1]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
            c.sendall(b"POST /v1/events HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\nContent-Length: 4000000\r\n\r\n")
            first = c.recv(200)   # no body sent: an answer here proves the server did not wait for one
        self.assertIn(b" 401 ", first)

    def test_wrong_key_with_a_body_gets_a_clean_401(self):
        """N6 (second review): refusing before reading left the body unread, so the client saw a reset, not 401."""
        s, out = call(self.base, "POST", "/v1/events", b"x" * 3_000_000, key="wrong")
        self.assertEqual(s, 401, out)

    def test_a_slow_unauthenticated_sender_is_cut_off(self):
        """Third review: the post-401 discard had only a per-read timeout, so one byte every 29 s held a thread for hours."""
        import time, hosted.server as srvmod
        old = srvmod.DRAIN_SECONDS; srvmod.DRAIN_SECONDS = 1
        try:
            with socket.create_connection(("127.0.0.1", self.srv.server_address[1]), timeout=5) as c:
                c.sendall(b"POST /v1/events HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\nContent-Length: 100000\r\n\r\n")
                self.assertIn(b" 401 ", c.recv(200))
                t0, closed = time.monotonic(), False
                while time.monotonic() - t0 < 4:
                    try: c.sendall(b"x"); time.sleep(0.3)
                    except OSError: closed = True; break
                    c.settimeout(0.01)
                    try:
                        if c.recv(100) == b"": closed = True; break
                    except socket.timeout: pass
                    except OSError: closed = True; break
                self.assertTrue(closed, "server still reading a trickled body after 4 s")
        finally: srvmod.DRAIN_SECONDS = old

    def test_objects_inside_runs_are_400(self):
        """Third review: a JSON object in a run field raised ProgrammingError, which became a 503."""
        run = {"run_id": "r1", "contract_id": {"a": 1}, "contract_version": "1", "subject_ref": "s", "actor": "a", "started_at": "2026"}
        s, out = call(self.base, "POST", "/v1/events", json.dumps({"events": [ev("r1", "a", {}, "")], "runs": [run]}).encode())
        self.assertEqual(s, 400, out)

    def test_non_string_run_id_is_400_and_extra_fields_are_ignored(self):
        """Fourth review: a numeric run_id hit the database as a type error (503); extra nested fields must stay ignored."""
        run = {"run_id": 1, "contract_id": "c", "contract_version": "1", "subject_ref": "s", "actor": "a", "started_at": "2026"}
        s, out = call(self.base, "POST", "/v1/events", json.dumps({"events": [ev("r1", "a", {}, "")], "runs": [run]}).encode())
        self.assertEqual(s, 400, out)
        run = dict(run, run_id="r1", tags=["x"], meta={"k": 1})
        s, out = call(self.base, "POST", "/v1/events", json.dumps({"events": [ev("r1", "a", {}, "")], "runs": [run]}).encode())
        self.assertEqual(s, 201, out)

    def test_sqlite_failed_commit_releases_the_lock_once(self):
        """Third review: if SQLite's COMMIT failed, the caller's ROLLBACK raised and the lock was never released."""
        st = Store(os.path.join(self.dir.name, "c.db")); real = st.q
        def q(sql, args=()):
            if sql == "COMMIT": real("ROLLBACK"); raise sqlite3.OperationalError("disk I/O error")   # SQLite already rolled back
            return real(sql, args)
        st.q = q
        with self.assertRaises(sqlite3.OperationalError): st.add_tenant("x", "k")
        st.q = real
        done = threading.Event()
        threading.Thread(target=lambda: (st.add_tenant("y", "k2"), done.set()), daemon=True).start()
        self.assertTrue(done.wait(3), "lock still held")
        self.assertIsNone(st.tenant_for_key("k")); self.assertEqual(st.tenant_for_key("k2"), "y")

@unittest.skipUnless(PG, "set VERIFY_TEST_PG_DSN")
class Reconnect(unittest.TestCase):
    def test_single_connection_store_recovers_after_the_server_drops_it(self):
        """m5: after a PostgreSQL restart the single-connection store failed every request until restarted."""
        import psycopg
        from hosted.test_hosted import Store as PgStore   # fresh schema
        st = PgStore(None)
        from hosted.store import PostgresStore
        st.close(); st = PostgresStore(PG, pool_size=1)
        st.add_tenant("acme", "key-acme")
        self.assertEqual(st.tenant_for_key("key-acme"), "acme")
        with psycopg.connect(PG, autocommit=True) as c:
            c.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
        try: st.tenant_for_key("key-acme")   # the first use may still hit the dropped connection
        except psycopg.OperationalError: pass
        self.assertEqual(st.tenant_for_key("key-acme"), "acme")
        st.append("acme", [ev("r", "a", {}, "")])   # a transaction works too, and the lock was released
        self.assertEqual(st.head("acme")[0], 1)
        st.close()

    def test_rollback_after_a_failed_commit_leaves_other_transactions_alone(self):
        """N2 (second review): after COMMIT failed, the caller's ROLLBACK ran on whatever connection the store
        held by then, another thread's open transaction, and released a lock it did not own."""
        import psycopg
        from hosted.test_hosted import Store as PgStore
        from hosted.store import PostgresStore
        PgStore(None).close(); st = PostgresStore(PG, pool_size=1)
        st.begin()
        with psycopg.connect(PG, autocommit=True) as k: k.execute("select pg_terminate_backend(%s)", (st._db.info.backend_pid,))
        with self.assertRaises(psycopg.OperationalError): st.commit()
        started, release = threading.Event(), threading.Event()
        def other():
            st.begin(); st.q("INSERT INTO tenant VALUES (?,?,?)", ("beta", "h" * 64, "2026")); started.set(); release.wait(5); st.commit()
        t = threading.Thread(target=other); t.start(); self.assertTrue(started.wait(5))
        st.rollback()   # the stray rollback from the failed commit's except clause: must do nothing
        release.set(); t.join(5)
        self.assertEqual(st.q("SELECT id FROM tenant WHERE id = 'beta'").fetchone()[0], "beta")
        st.close()

    def test_value_the_database_cannot_store_is_400(self):
        """N5 (second review): a NUL byte in a text field raised DataError, which became a 503 the client retried."""
        from hosted.test_hosted import Store as PgStore
        st = PgStore(None); st.add_tenant("acme", "key-acme"); srv, base = serve(st)
        try:
            e = ev("r\u0000x", "a", {}, "")
            s, out = call(base, "POST", "/v1/events", json.dumps({"events": [e]}).encode())
            self.assertEqual(s, 400, out)
        finally: srv.shutdown(); srv.server_close(); st.close()

if __name__ == "__main__": unittest.main()
