import io, json, os, sqlite3, tempfile, unittest
from unittest import mock

from verify.core import BadClaim, Ledger, verify, verify_export


def contract(**kw):
    c = dict(id="c1", version="1", owner="t", subject_ref="r/{id}", preconditions=[], forbidden=[],
             postconditions=[{"path": "refund.amount", "op": "exists", "value": None}],
             required_level="L2", settle_window_s=0, max_attempts=1)
    c.update(kw)
    return c


def reader(sor, claim): return {"refund.amount": 5}, "{}"


def export_lines(led):
    out = io.StringIO(); led.export(out)
    return out.getvalue().splitlines(True)


def open_ledgers(tc, n=1):
    """Ledgers in a temp dir; connections are closed before the directory is removed."""
    td = tempfile.TemporaryDirectory(); tc.addCleanup(td.cleanup)
    leds = [Ledger(os.path.join(td.name, "l.db")) for _ in range(n)]
    for led in leds: tc.addCleanup(led.db.close)
    return leds[0] if n == 1 else leds


class TestWriterReservation(unittest.TestCase):
    def setUp(self):
        self.a, self.b = open_ledgers(self, 2)
        self.b.db.execute("PRAGMA busy_timeout=50")

    def test_reservation_blocks_second_head_read(self):
        self.a.event("r", "x", {"n": 1})
        self.assertTrue(self.a._begin_writer())          # A holds the reservation, has not read head
        stmts = []; self.b.db.set_trace_callback(stmts.append)
        with self.assertRaises(sqlite3.OperationalError) as cm:  # B cannot read head/append meanwhile
            self.b.event("r", "x", {"n": "b"})
        self.b.db.set_trace_callback(None)
        self.assertIn("database is locked", str(cm.exception))
        self.assertTrue(any("BEGIN IMMEDIATE" in s for s in stmts))
        self.assertFalse(any("SELECT" in s.upper() for s in stmts))   # no head read before reservation
        self.assertFalse(self.b.db.in_transaction)       # B cleaned up its own transaction
        self.a._append("r", "x", {"n": 2}); self.a.db.commit()
        self.b.event("r", "x", {"n": 3})
        self.assertTrue(self.a.verify_chain())
        hashes = [r[0] for r in self.a.db.execute("SELECT prev_hash FROM event")]
        self.assertEqual(len(hashes), len(set(hashes)))   # no forked chain
        self.assertEqual(self.a.db.execute("SELECT COUNT(*) FROM event").fetchone()[0], 3)

    def test_error_cleans_up_own_transaction(self):
        with self.assertRaises(TypeError):
            self.a.event("r", "x", {"bad": object()})
        self.assertFalse(self.a.db.in_transaction)
        self.b.event("r", "x", {})                        # lock not left held

    def test_caller_transaction_kept(self):
        self.a.db.execute("CREATE TABLE t(x)"); self.a.db.execute("INSERT INTO t VALUES (1)")
        self.assertTrue(self.a.db.in_transaction)
        self.assertFalse(self.a._begin_writer())
        self.a.event("r", "x", {})                        # existing behavior: commits caller work
        self.assertEqual(self.b.db.execute("SELECT COUNT(*) FROM t").fetchone()[0], 1)


class TestContractConcurrency(unittest.TestCase):
    def test_changed_body_same_version_concurrent(self):
        a, b = open_ledgers(self, 2)
        seen = {}

        def racing_reader(sor, claim):
            # B attempts the same id/version with a different body while A's run is mid-readback.
            b.db.execute("CREATE TABLE IF NOT EXISTS w(x)"); b.db.commit()
            b.db.execute("INSERT INTO w VALUES (1)")        # caller work in B's open transaction
            try: verify(b, None, {"id": "1"}, contract(owner="other"), reader)
            except BadClaim as e: seen["err"] = str(e)
            seen["pending_kept"] = b.db.in_transaction
            b.db.commit()
            return reader(sor, claim)

        _, v, *_ = verify(a, None, {"id": "1"}, contract(), racing_reader)
        self.assertEqual(v, "pass")
        self.assertIn("different body", seen["err"])
        self.assertTrue(seen["pending_kept"])
        self.assertEqual(b.db.execute("SELECT COUNT(*) FROM w").fetchone()[0], 1)   # not rolled back
        self.assertEqual(a.db.execute("SELECT COUNT(*) FROM run").fetchone()[0], 1)  # no run for the loser
        self.assertEqual(a.db.execute("SELECT COUNT(*) FROM contract").fetchone()[0], 1)

    def test_valid_reuse_with_sqlite_row_factory(self):
        led = open_ledgers(self); led.db.row_factory = sqlite3.Row
        verify(led, None, {"id": "1"}, contract(), reader)
        _, v, *_ = verify(led, None, {"id": "2"}, contract(), reader)   # same body: must not be a conflict
        self.assertEqual(v, "pass")
        self.assertEqual(led.db.execute("SELECT COUNT(*) FROM contract").fetchone()[0], 1)

    def test_conflict_is_badclaim_valueerror(self):
        led = open_ledgers(self); verify(led, None, {"id": "1"}, contract(), reader)
        with self.assertRaises(ValueError) as cm: verify(led, None, {"id": "1"}, contract(owner="x"), reader)
        self.assertIsInstance(cm.exception, BadClaim)

    def test_cleanup_error_does_not_mask_original(self):
        led = open_ledgers(self)
        led.db.execute("CREATE TRIGGER boom BEFORE INSERT ON contract BEGIN SELECT RAISE(ROLLBACK,'boom'); END")
        led.db.commit()
        with self.assertRaises(sqlite3.IntegrityError) as cm:   # transaction auto-rolled back; savepoint is gone
            verify(led, None, {"id": "1"}, contract(), reader)
        self.assertIn("boom", str(cm.exception))


class TestTerminalAtomicity(unittest.TestCase):
    def test_caller_transaction_keeps_unrelated_work_on_terminal_failure(self):
        led = open_ledgers(self)
        led.db.execute("CREATE TABLE w(x)"); led.db.commit()
        led.db.execute("CREATE TRIGGER nov BEFORE INSERT ON verdict BEGIN SELECT RAISE(ABORT,'no'); END")
        led.db.commit()

        def evaluate_in_caller_txn(*a):
            led.db.execute("INSERT INTO w VALUES (1)")   # caller work open when the terminal step starts
            return {"verdict": "pass", "level": "L2", "reasons": []}
        with mock.patch("verify.core.judge", evaluate_in_caller_txn):
            with self.assertRaises(sqlite3.DatabaseError):
                verify(led, None, {"id": "1"}, contract(), reader)
        self.assertTrue(led.db.in_transaction)
        self.assertEqual(led.db.execute("SELECT COUNT(*) FROM w").fetchone()[0], 1)
        self.assertEqual(led.db.execute("SELECT COUNT(*) FROM event WHERE type='verdict_final'").fetchone()[0], 0)
        led.db.commit()
        self.assertTrue(led.verify_chain())

    def test_verdict_failure_rolls_back_final_event(self):
        led = open_ledgers(self)
        led.db.execute("CREATE TRIGGER nov BEFORE INSERT ON verdict BEGIN SELECT RAISE(ABORT,'no'); END")
        with self.assertRaises(sqlite3.DatabaseError):
            verify(led, None, {"id": "1"}, contract(), reader)
        self.assertFalse(led.db.in_transaction)
        self.assertEqual(led.db.execute("SELECT COUNT(*) FROM event WHERE type='verdict_final'").fetchone()[0], 0)
        self.assertTrue(led.verify_chain())

    def test_success_has_both(self):
        led = open_ledgers(self)
        rid, v, *_ = verify(led, None, {"id": "1"}, contract(), reader)
        seq = led.db.execute("SELECT final_event_seq FROM verdict WHERE run_id=?", (rid,)).fetchone()[0]
        self.assertEqual(led.db.execute("SELECT type FROM event WHERE seq=?", (seq,)).fetchone()[0], "verdict_final")


class TestVerifyExport(unittest.TestCase):
    def setUp(self):
        self.led = open_ledgers(self)
        for i in range(3): self.led.event("r", "x", {"i": i})
        self.lines = export_lines(self.led)

    def bad(self, lines): self.assertEqual(verify_export(lines)[0], False)

    def test_roundtrip_and_trailing_whitespace(self):
        ok, n, head = verify_export(self.lines)
        self.assertEqual((ok, n), (True, 3))
        self.assertTrue(verify_export(self.lines + ["\n", "  \r\n", "\t"])[0])
        self.assertTrue(verify_export([l.rstrip("\n") + "  \r\n" for l in self.lines])[0])

    def test_binary_roundtrip(self):
        for conv in (lambda l: l.encode(), lambda l: bytearray(l.encode())):
            bl = [conv(l) for l in self.lines]
            self.assertEqual(verify_export(bl)[:2], (True, 3))
            self.assertTrue(verify_export(bl + [conv("\n"), conv("  \r\n")])[0])
            self.assertTrue(verify_export([conv(l.rstrip("\n") + "  \r\n") for l in self.lines])[0])
            self.bad(bl[:1] + [conv("x")[:0] + b"\xff\xfe\n"] + bl[1:])      # malformed bytes
            self.bad(bl + [b"\xff"])                                              # junk bytes after head
        self.bad([b"\xff"] + [l.encode() for l in self.lines])
        self.bad([123] + self.lines)                                              # non-line type

    def test_seq_gaps_allowed(self):
        ls = list(self.lines); e = json.loads(ls[1]); e["seq"] += 10; ls[1] = json.dumps(e) + "\n"
        ls[2] = json.dumps(dict(json.loads(ls[2]), seq=e["seq"] + 5)) + "\n"
        self.assertTrue(verify_export(ls)[0])

    def test_seq_rules(self):
        for s in (0, -1, 1.5, "2", True, None):
            ls = list(self.lines); e = json.loads(ls[1]); e["seq"] = s; ls[1] = json.dumps(e) + "\n"
            self.bad(ls)
        ls = list(self.lines); ls[1], ls[2] = ls[2], ls[1]; self.bad(ls)
        ls = list(self.lines); ls[1] = ls[0]; self.bad(ls)

    def test_syntax_and_shape(self):
        L = self.lines
        self.bad(L[:1] + ["{not json\n"] + L[1:])
        self.bad(L[:1] + ["\n"] + L[1:])                      # blank line before head
        self.bad(L[:1] + ["[1]\n"] + L[1:])
        self.bad(L[:1] + ["null\n"] + L[1:])
        self.bad(L[:-1] + [L[-1] + "x\n"])                    # junk after head
        self.bad(L + ['{"chain_head": "x"}\n'])
        self.bad(L[:-1])                                      # missing head
        self.bad([])
        self.bad(L[:-1] + ['{"chain_head": 5}\n'])
        self.bad(L[:-1] + ['{"chain_head": "x", "extra": 1}\n'])
        self.bad(L[:-1] + ['{"chain_head": "x", "tenant": 5}\n'])
        self.bad(L[:-1] + ['{"chain_head": NaN}\n'])
        self.bad([b"{}"])

    def test_required_fields_and_types(self):
        for k in ("seq", "run_id", "type", "at", "clock_source", "payload_json", "evidence_hash", "prev_hash", "hash"):
            ls = list(self.lines); e = json.loads(ls[1]); del e[k]; ls[1] = json.dumps(e) + "\n"
            self.bad(ls)
        for k in ("run_id", "payload_json", "hash", "prev_hash"):
            ls = list(self.lines); e = json.loads(ls[1]); e[k] = 7; ls[1] = json.dumps(e) + "\n"
            self.bad(ls)
        ls = list(self.lines); e = json.loads(ls[1]); e["extra"] = 1; ls[1] = json.dumps(e) + "\n"
        self.bad(ls)

    def test_duplicate_keys(self):
        l = self.lines[1]
        self.bad(self.lines[:1] + [l.rstrip()[:-1] + ', "type": "x"}\n'] + self.lines[2:])
        self.bad(self.lines[:-1] + ['{"chain_head": "a", "chain_head": "b"}\n'])

    def test_tamper_and_truncation(self):
        ls = list(self.lines); e = json.loads(ls[1]); e["payload_json"] = "{}"; ls[1] = json.dumps(e) + "\n"
        self.bad(ls)
        self.bad(self.lines[:1] + self.lines[2:])             # dropped event breaks chain
        # Documented limitation: a truncated tail with a matching re-written head is internally consistent.
        head = json.loads(self.lines[1])["hash"]
        self.assertTrue(verify_export(self.lines[:2] + [json.dumps({"chain_head": head}) + "\n"])[0])
        # The hosted ledger's export carries the tenant id on the head line.
        self.assertTrue(verify_export(self.lines[:2] + [json.dumps({"chain_head": head, "tenant": "acme"}) + "\n"])[0])
        # Hosted export rows carry payload_sha256 and tombstoned_at; other extra keys stay forbidden.
        rows = [json.loads(x) for x in self.lines[:2]]
        hosted = [json.dumps({**r, "payload_sha256": None, "tombstoned_at": None}) + "\n" for r in rows]
        self.assertTrue(verify_export(hosted + [json.dumps({"chain_head": head, "tenant": "acme"}) + "\n"])[0])
        self.assertFalse(verify_export([json.dumps({**rows[0], "tombstoned_at": 5}) + "\n"] + hosted[1:] + [json.dumps({"chain_head": head}) + "\n"])[0])
        self.assertFalse(verify_export([json.dumps({**rows[0], "extra": "x"}) + "\n"] + hosted[1:] + [json.dumps({"chain_head": head}) + "\n"])[0])


class TestAtomicRegistration(unittest.TestCase):
    def count(self, led, table): return led.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def test_run_failure_leaves_no_contract_and_retry_works(self):
        led = open_ledgers(self)
        with self.assertRaises(sqlite3.IntegrityError):          # actor=None violates run.actor NOT NULL
            verify(led, None, {"id": "1"}, contract(), reader, actor=None)
        self.assertFalse(led.db.in_transaction)
        other = Ledger(led.db.execute("PRAGMA database_list").fetchone()[2]); self.addCleanup(other.db.close)
        for t in ("contract", "run", "event"): self.assertEqual(self.count(other, t), 0)   # nothing durable
        _, v, *_ = verify(led, None, {"id": "1"}, contract(owner="t"), reader, actor="a")  # corrected retry, same version
        self.assertEqual(v, "pass")
        self.assertEqual(self.count(other, "contract"), 1)
        self.assertEqual(self.count(other, "run"), 1)
        self.assertTrue(other.verify_chain())

    def test_caller_transaction_failure_keeps_pending_writes(self):
        led = open_ledgers(self)
        led.db.execute("CREATE TABLE w(x)"); led.db.commit()
        led.db.execute("INSERT INTO w VALUES (1)")
        with self.assertRaises(sqlite3.IntegrityError):
            verify(led, None, {"id": "1"}, contract(), reader, actor=None)
        self.assertTrue(led.db.in_transaction)
        self.assertEqual(self.count(led, "w"), 1)
        self.assertEqual(self.count(led, "contract"), 0)
        self.assertEqual(self.count(led, "run"), 0)
        _, v, *_ = verify(led, None, {"id": "1"}, contract(), reader, actor="a")   # success commits caller work
        self.assertEqual(v, "pass")
        led.db.rollback()
        self.assertEqual(self.count(led, "w"), 1)

    def test_failure_in_first_event_rolls_back_contract_and_run(self):
        led = open_ledgers(self)
        with self.assertRaises(TypeError):
            verify(led, None, {"id": "1", "bad": object()}, contract(), reader)
        for t in ("contract", "run", "event"): self.assertEqual(self.count(led, t), 0)


@unittest.skipUnless(hasattr(sqlite3.Connection, "autocommit"), "needs Python 3.12+ sqlite3 autocommit")
class TestNativeAutocommit(unittest.TestCase):
    def make(self):
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        path = os.path.join(td.name, "l.db")
        led = Ledger(path); led.db.close()
        led.db = sqlite3.connect(path, autocommit=True); self.addCleanup(led.db.close)
        return led, path

    def test_append_and_full_verify_persist(self):
        led, path = self.make()
        rid, v, *_ = verify(led, None, {"id": "1"}, contract(), reader)
        self.assertEqual(v, "pass")
        self.assertFalse(led.db.in_transaction)
        other = Ledger(path); self.addCleanup(other.db.close)
        self.assertEqual(other.db.execute("SELECT COUNT(*) FROM verdict").fetchone()[0], 1)
        self.assertTrue(other.verify_chain())
        ok, n, _ = verify_export(export_lines(other))
        self.assertTrue(ok); self.assertEqual(n, other.db.execute("SELECT COUNT(*) FROM event").fetchone()[0])

    def test_failure_cleanup(self):
        led, path = self.make()
        with self.assertRaises(sqlite3.IntegrityError):
            verify(led, None, {"id": "1"}, contract(), reader, actor=None)
        self.assertFalse(led.db.in_transaction)
        with self.assertRaises(TypeError):
            led.event("r", "x", {"bad": object()})
        self.assertFalse(led.db.in_transaction)
        other = Ledger(path); self.addCleanup(other.db.close)
        self.assertEqual(other.db.execute("SELECT COUNT(*) FROM contract").fetchone()[0], 0)
        _, v, *_ = verify(led, None, {"id": "1"}, contract(), reader, actor="a")
        self.assertEqual(v, "pass")


class TestDeferredFkCommitFailure(unittest.TestCase):
    def test_start_commit_failure_rolls_back_only_verification_writes(self):
        led = open_ledgers(self)
        path = led.db.execute("PRAGMA database_list").fetchone()[2]
        other = Ledger(path); self.addCleanup(other.db.close)
        led.db.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)")
        led.db.execute("CREATE TABLE child(pid INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
        led.db.commit()
        led.db.execute("PRAGMA foreign_keys=ON")
        for repair in (True, False):
            pid = 7 if repair else 8
            led.db.execute("INSERT INTO child VALUES (?)", (pid,))   # caller work violating a deferred FK
            with self.assertRaises(sqlite3.IntegrityError):
                verify(led, None, {"id": "1"}, contract(), reader)
            self.assertTrue(led.db.in_transaction)
            for t in ("contract", "run", "event"): self.assertEqual(led.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0], 0)
            self.assertEqual(led.db.execute("SELECT COUNT(*) FROM child WHERE pid=?", (pid,)).fetchone()[0], 1)
            if repair:
                led.db.execute("INSERT INTO parent VALUES (7)"); led.db.commit()
                self.assertEqual(other.db.execute("SELECT COUNT(*) FROM child").fetchone()[0], 1)
            else:
                led.db.rollback()
                self.assertEqual(other.db.execute("SELECT COUNT(*) FROM child").fetchone()[0], 1)  # earlier commit only
            for t in ("contract", "run", "event"): self.assertEqual(other.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0], 0)
        _, v, *_ = verify(led, None, {"id": "1"}, contract(), reader)
        self.assertEqual(v, "pass"); self.assertTrue(other.verify_chain())


@unittest.skipUnless(hasattr(sqlite3.Connection, "autocommit"), "needs Python 3.12+ sqlite3 autocommit")
class TestNativeCallerOwnedTransaction(unittest.TestCase):
    def setup_pair(self):
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        path = os.path.join(td.name, "l.db")
        led = Ledger(path); led.db.execute("CREATE TABLE w(x)"); led.db.commit(); led.db.close()
        led.db = sqlite3.connect(path, autocommit=True); self.addCleanup(led.db.close)
        other = Ledger(path); self.addCleanup(other.db.close)
        return led, other

    def counts(self, other):
        return tuple(other.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("w", "contract", "run", "event", "verdict"))

    def test_public_calls_preserve_caller_transaction(self):
        for finish in ("COMMIT", "ROLLBACK"):
            led, other = self.setup_pair()
            led.db.execute("BEGIN"); led.db.execute("INSERT INTO w VALUES (1)")
            led.event("r", "x", {})
            self.assertTrue(led.db.in_transaction)
            self.assertEqual(self.counts(other), (0, 0, 0, 0, 0))
            _, v, *_ = verify(led, None, {"id": "1"}, contract(), reader)
            self.assertEqual(v, "pass")
            self.assertTrue(led.db.in_transaction)
            self.assertEqual(self.counts(other), (0, 0, 0, 0, 0))   # externally invisible until caller's SQL COMMIT
            led.db.execute(finish)
            self.assertFalse(led.db.in_transaction)
            if finish == "COMMIT":
                self.assertEqual(self.counts(other), (1, 1, 1, other.db.execute("SELECT COUNT(*) FROM event").fetchone()[0], 1))
                self.assertGreater(self.counts(other)[3], 3)
                self.assertTrue(other.verify_chain())
            else:
                self.assertEqual(self.counts(other), (0, 0, 0, 0, 0))

    def test_self_owned_still_commits(self):
        led, other = self.setup_pair()
        led.event("r", "x", {})
        self.assertFalse(led.db.in_transaction)
        self.assertEqual(self.counts(other)[3], 1)


class TestErasedContent(unittest.TestCase):
    """Events whose content a hosted ledger erased: linked, never recomputed, always reported."""
    def setUp(self):
        led = open_ledgers(self)
        self.dir = tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        for i in range(4): led.event("r1", "note", {"i": i})
        self.rows = [json.loads(l) for l in export_lines(led)]
        for r in self.rows[:2]: r.update(payload_json=None, tombstoned_at="2026-12-01T00:00:00Z", payload_sha256="0" * 64)

    def check(self, rows):
        erased = []
        return verify_export([json.dumps(r) + "\n" for r in rows], erased)[0], erased

    def test_reported_and_still_linked(self):
        self.assertEqual(self.check(self.rows), (True, [1, 2]))
        self.assertFalse(verify_export([json.dumps(r) + "\n" for r in self.rows])[0])

    def test_what_still_fails(self):
        def changed(i, **over): return [{**r, **over} if k == i else r for k, r in enumerate(self.rows)]
        for name, rows in {"no tombstone": changed(0, tombstoned_at=None), "empty tombstone": changed(0, tombstoned_at=""), "hash not of the chain": changed(1, hash="a" * 64),
                           "hash no hash": changed(0, hash="x"), "link broken": changed(1, prev_hash="b" * 64), "erased event left out": self.rows[1:],
                           "content present but wrong": changed(2, payload_json="{}"), "content present, marked erased": changed(2, payload_json="{}", tombstoned_at="2026-12-01")}.items():
            with self.subTest(name): self.assertFalse(self.check(rows)[0])

    def test_the_command_says_which(self):
        path = os.path.join(self.dir.name, "e.jsonl")
        with open(path, "w") as f: f.writelines(json.dumps(r) + "\n" for r in self.rows)
        from verify import cli
        out = io.StringIO()
        with mock.patch("sys.stdout", out): self.assertEqual(cli.main(["ledger", "verify", path]), 0)
        self.assertIn("2 of them had their content erased (seq 1, 2)", out.getvalue())


class TestCliVerifyExportBytes(unittest.TestCase):
    def test_invalid_bytes_broken(self):
        from verify import cli
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        p = os.path.join(td.name, "x.jsonl")
        with open(p, "wb") as f: f.write(b'{"chain_head": "\xff\xfe"}\n')
        out = io.StringIO()
        with mock.patch("sys.stdout", out): rc = cli.main(["ledger", "verify", p])
        self.assertEqual(rc, 1)
        self.assertIn("BROKEN", out.getvalue())


if __name__ == "__main__":
    unittest.main()
