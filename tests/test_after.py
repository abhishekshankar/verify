"""0.6: what happens after the verdict, whether a contract is any good, and claims from other tools' traces. Offline."""
import base64, contextlib, enum, hashlib, io, json, os, sqlite3, sys, tempfile, threading, unittest, urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from verify import after, cli, contract, core, rest, traces, trial
from verify.core import BadClaim, Blocked, Ledger, judge, run

GOOD = {"r.found": True, "r.state": "paid", "r.amount": 50, "r.count": 1}


def make(**more):
    c = {"id": "pay", "version": "1.0.0", "owner": "ops", "target_system": "sql", "subject_ref": "pay:{id}", "subject_present": "r.found",
         "postconditions": [{"path": "r.state", "op": "eq", "value": "paid"}, {"path": "r.amount", "op": "eq", "value": "{amount}"}],
         "forbidden": [{"path": "r.count", "op": "gt", "value": 1}], "required_level": "L2", "settle_window_s": 0, "max_attempts": 1,
         "scope": ["r.found", "r.state", "r.amount", "r.count"], "source": {"dsn_env": "DB_VERIFY_DSN", "query": "SELECT * FROM pay WHERE id = :id"}}
    c.update(more)
    return c

CLAIM = {"id": "1", "amount": 50}


class World:
    """A system of record that changes between readbacks."""
    def __init__(self, fields=GOOD): self.fields, self.reads = dict(fields), 0
    def __call__(self, _sor, _claim):
        self.reads += 1
        if isinstance(self.fields, Exception): raise self.fields
        return dict(self.fields), json.dumps(self.fields, sort_keys=True)


class Clock:
    def __init__(self): self.t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    def __call__(self): return self.t.isoformat()
    def ahead(self, s): self.t += timedelta(seconds=s)


def as_before_06(led):
    """The verdicts as 0.5 wrote them: without level, independence, contract and what the preconditions said. Breaks the chain."""
    for seq, p in led.db.execute("SELECT seq, payload_json FROM event WHERE type = 'verdict_final'").fetchall():
        led.db.execute("UPDATE event SET payload_json = ? WHERE seq = ?", (json.dumps({k: v for k, v in json.loads(p).items() if k in ("verdict", "reasons")}), seq))
    led.db.commit()

def stored_as(led, body):
    """The contract 1.0.0 as an older version would have stored it, with the hash of that text."""
    text = json.dumps(body, sort_keys=True)
    led.db.execute("UPDATE contract SET body_json = ?, body_hash = ? WHERE version = '1.0.0'", (text, hashlib.sha256(text.encode()).hexdigest()))

def exported(led):
    out = io.StringIO(); led.export(out); return out.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        p = mock.patch("verify.core.now", self.clock); p.start(); self.addCleanup(p.stop)
        self.led, self.world = Ledger(":memory:"), World()

    def go(self, c=None, claim=CLAIM, **k): return run(self.led, None, claim, c or make(), self.world, **k)
    def again(self, r, **k): return after.recheck(self.led, r["run_id"], self.world, **k)
    def now(self, r): return after.standing(self.led, {r["run_id"]})[0]


class Recheck(Base):
    def test_reversal_suspends_and_leaves_the_verdict(self):
        r = self.go(); before = self.led.db.execute("SELECT * FROM verdict").fetchall()
        self.world.fields["r.state"] = "reversed"
        got = self.again(r)
        self.assertEqual((got["type"], got["was"], got["now"]), ("reversal", "pass", "fail"))
        s = self.now(r)
        self.assertEqual((s["verdict"], s["now"], s["holds"], s["suspended"]), ("pass", "fail", False, True))
        self.assertIn("reversed", s["reasons"][0])
        self.assertEqual(self.led.db.execute("SELECT * FROM verdict").fetchall(), before)
        self.assertTrue(self.led.verify_chain())
        self.world.fields["r.state"] = "paid"                       # and back again: not a late arrival, it had been there
        self.assertEqual(self.again(r)["type"], "restored")
        self.assertFalse(self.now(r)["suspended"])

    def test_the_record_disappears(self):
        r = self.go(); self.world.fields = {}
        self.assertEqual(self.again(r)["type"], "reversal"); self.assertEqual(self.now(r)["now"], "not_observed")

    def test_late_arrival(self):
        self.world.fields = {}
        r = self.go(); self.assertEqual(r["verdict"], "not_observed")
        self.world.fields = dict(GOOD)
        self.assertEqual(self.again(r)["type"], "late_arrival"); self.assertEqual(self.now(r)["level"], "L2")
        s = self.now(r); self.assertEqual((s["verdict"], s["holds"], s["suspended"]), ("not_observed", True, False))
        self.assertEqual(after.report(self.led)["came_late"], 1)

    def test_reconfirmed_and_correction(self):
        r = self.go(); self.assertEqual(self.again(r)["type"], "reconfirmed")
        self.world.fields["r.amount"] = 40
        self.assertEqual(self.again(r, correction="the export was from the wrong day")["type"], "correction")
        self.assertEqual(self.now(r)["changes"][0]["correction"], "the export was from the wrong day")

    def test_an_outage_is_not_evidence_against(self):
        r = self.go(); self.world.fields = Blocked("down")
        self.assertEqual(self.again(r)["type"], "recheck_blocked")
        s = self.now(r); self.assertTrue(s["holds"]); self.assertIsNotNone(s["recheck_blocked_at"])
        self.assertEqual(after.report(self.led)["could_not_be_read_again"], 1)
        self.world.fields = dict(GOOD); self.again(r)
        self.assertIsNone(self.now(r)["recheck_blocked_at"])

    def test_preconditions_are_not_asked_again(self):
        c = make(preconditions=[{"path": "r.count", "op": "eq", "value": 1}], forbidden=[])
        r = self.go(c); self.assertEqual(r["verdict"], "pass")
        self.world.fields["r.count"] = 2
        self.assertEqual(self.again(r)["type"], "reconfirmed")

    def test_inapplicable_is_not_looked_at_again(self):
        r = self.go(make(preconditions=[{"path": "r.count", "op": "eq", "value": 5}])); self.assertEqual(r["verdict"], "inapplicable")
        with self.assertRaises(ValueError): self.again(r)
        with self.assertRaises(ValueError): after.recheck(self.led, "nobody", self.world)

    def test_the_stored_contract_is_used(self):
        r = self.go(); self.go(make(version="2.0.0", postconditions=[{"path": "r.state", "op": "eq", "value": "other"}]))
        self.assertEqual(self.again(r)["now"], "pass")

    def test_acknowledged(self):
        r = self.go(); after.acknowledge(self.led, r["run_id"], "Ana", "called the bank")
        self.assertEqual((self.now(r)["acks"][0]["by"], self.now(r)["now"]), ("Ana", "pass"))
        with self.assertRaises(ValueError): after.acknowledge(self.led, "nobody", "Ana")


class WhatTheFirstReviewFound(Base):
    def test_preconditions_nobody_asked_yet_are_asked_later(self):
        c = make(preconditions=[{"path": "r.count", "op": "eq", "value": 1}], forbidden=[])
        for first in (Blocked("down"), {}):
            self.world.fields = first; r = self.go(c); self.world.fields = {**GOOD, "r.count": 7}
            got = self.again(r); self.assertEqual((got["type"], got["now"]), ("late_arrival", "inapplicable"))
            s = self.now(r); self.assertEqual((s["holds"], s["level"]), (False, "L0"))
        hostile = make(version="hostile", preconditions=[{"path": "r.count", "op": "eq", "value": "{n}"}], forbidden=[]); self.world.fields = dict(GOOD)
        r = self.go(hostile, {**CLAIM, "n": True}); self.assertEqual(r["verdict"], "blocked")
        self.assertEqual(self.again(r)["type"], "recheck_blocked"); self.assertFalse(self.now(r)["holds"])

    def test_an_older_look_never_overwrites_a_newer_one(self):
        r = self.go(); inner = []
        def slow(_sor, _claim):                                    # while we were reading "paid", somebody saw the reversal and wrote it down
            got = dict(self.world.fields)
            if not inner: inner.append(1); self.world.fields["r.state"] = "reversed"; self.again(r)
            return got, "{}"
        self.assertEqual(after.recheck(self.led, r["run_id"], slow)["now"], "fail")
        self.assertTrue(self.now(r)["suspended"]); self.assertTrue(self.led.verify_chain())
        def busy(_sor, _claim): self.again(r); return dict(GOOD), "{}"
        self.assertEqual(after.recheck(self.led, r["run_id"], busy)["type"], "recheck_blocked")

    def test_what_was_not_read_is_not_absent(self):
        scope = [*make()["scope"], "r.reason"]
        for c in (make(scope=scope, postconditions=[{"path": "r.reason", "op": "absent"}]), make(scope=scope, forbidden=[{"path": "r.reason", "op": "exists"}]),
                  make(scope=scope, postconditions=[], any_of=[{"name": "a", "checks": [{"path": "r.reason", "op": "absent"}]}])):
            r = self.go({**c, "version": str(id(c))}); self.assertEqual(r["verdict"], "blocked"); self.assertIn("r.reason was not read", r["reasons"][0])
        self.world.fields["r.reason"] = None; self.assertEqual(self.go({**c, "version": "x"})["verdict"], "pass")

    def test_kinds(self):
        kind = after._kind
        self.assertEqual([kind({"blocked"}, "blocked", "not_observed", False), kind({"fail"}, "fail", "not_observed", False), kind({"not_observed"}, "not_observed", "fail", False), kind({"pass", "fail"}, "fail", "pass", False),
                          kind({"fail"}, "fail", "pass", False), kind({"pass"}, "pass", "not_observed", False), kind({"pass"}, "pass", "pass", True)], ["changed", "changed", "late_arrival", "restored", "late_arrival", "reversal", "changed"])

    def test_another_end_state_starts_the_time_again(self):
        c = make(postconditions=[], stable_for_s=60, required_level="L4", any_of=[{"name": n, "checks": [{"path": "r.state", "op": "eq", "value": n}]} for n in ("paid", "credited")])
        r = self.go(c); self.clock.ahead(60); self.world.fields["r.state"] = "credited"
        self.assertEqual(self.again(r)["type"], "changed"); s = self.now(r); self.assertEqual((s["end_state"], s["holds"], s["sustained"]), ("credited", True, False))
        self.clock.ahead(60); self.again(r); self.assertEqual((self.now(r)["level"], self.now(r)["end_state"]), ("L4", "credited"))

    def test_levels_follow_what_holds_now(self):
        r = self.go(make(required_level="L3")); self.assertEqual(self.now(r)["level"], "L3")
        self.world.fields = {}; self.again(r); self.assertEqual(self.now(r)["level"], "L1")

    def test_a_correction_without_a_change_keeps_its_reason(self):
        r = self.go(); self.assertEqual(self.again(r, correction="looked wrong to me")["type"], "reconfirmed")
        self.assertIn("looked wrong to me", exported(self.led))

    def test_python_callers_as_before(self):
        self.assertEqual(core.evaluate({"postconditions": [{"path": "a", "op": "eq", "value": 1}], "required_level": "L2", "subject_present": "a"}, {"a": 1}, {})[0], "pass")
        c = make(scope=["r.state"], postconditions=[{"path": "r.state", "op": "eq", "value": "paid"}], forbidden=[]); del c["subject_present"]
        self.world.fields["refund.amount"] = 5; self.assertEqual(self.go(c)["verdict"], "pass")
        with mock.patch.dict(os.environ, {"DB_VERIFY_DSN": "x", "DB_AGENT_DSN": "x"}): self.assertEqual(self.go(make(version="shared"))["independence"], "degraded")

    def test_contracts_that_said_less_than_they_seemed(self):
        for bad in ({"pii_field": ["r.state"]}, {"anyof": []}, {"attribution": None}, {"stable_for_s": 1e12}, {"postconditions": [{"path": "r.state", "op": "eq", "value": "paid", "traget": "structure"}]},
                    {"postconditions": [{"path": "r.state", "op": "eq", "value": "paid", "target": "durable_effect"}]}): self.assertTrue(contract.validate(make(**bad)), bad)
        self.assertIn("scored from re-checks", contract.validate(make(**bad))[0])
        c = make(any_of=[{"name": "a", "checks": [{"path": "r.state", "op": "eq", "value": "paid"}]}]); del c["postconditions"]; self.assertEqual(contract.validate(c), [])
        self.assertEqual(contract.validate(make(description="why", notes=["x"])), [])
        self.assertTrue([t for s, t in trial.lint(make(postconditions=[{"path": "r.state", "op": "in", "value": ["{status}"]}])) if s])
        self.assertTrue(trial.try_out(make(max_attempts=2, postconditions=[*make()["postconditions"], {"path": "r.state", "op": "matches", "value": "^[a-z]{4}$"}]), CLAIM, GOOD)["ok"])

    def test_a_rest_end_state_must_look_at_the_record(self):
        c = json.load(open(os.path.join(ROOT, "contracts", "issue.done.jira.json"))); post = c.pop("postconditions")
        real, empty = {"name": "done", "checks": post}, {"name": "handled", "checks": [{"path": "issue.exists", "op": "eq", "value": True}]}
        self.assertEqual(contract.validate({**c, "any_of": [real]}), []); self.assertTrue(contract.validate({**c, "any_of": [real, empty]}))
        self.assertEqual(contract.validate({**c, "postconditions": post, "any_of": [real, empty]}), [])

    def test_gmail_ids_hold_an_equals_sign(self):
        url = json.load(open(os.path.join(ROOT, "contracts", "message.sent.gmail.json")))["source"]["url"]; env = {"GMAIL_VERIFY_HOST": "gmail.googleapis.com"}
        self.assertIn("rfc822msgid:CAHk-%3Dwg%40mail.gmail.com%20in:sent", rest.fill(url, {"message_id": "CAHk-=wg@mail.gmail.com"}, env))
        for m in ("a=b", "a@b=c", "x@y&q=1", "a =b@c"):
            with self.assertRaises(Blocked): rest.fill(url, {"message_id": m}, env)

    def test_a_half_written_answer_is_not_kept(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("verify.core.os.replace", side_effect=OSError("disk full")), self.assertRaises(OSError): core.keep(d, "answer")
            self.assertFalse([n for n in os.listdir(d) if n.endswith(".json")]); core.keep(d, "answer"); core.keep(d, "answer")
            (name,) = [n for n in os.listdir(d) if n.endswith(".json")]; self.assertEqual(open(os.path.join(d, name)).read(), "answer")


class Lasting(Base):
    C = dict(required_level="L4", stable_for_s=3600)

    def test_one_readback_never_reaches_l4(self):
        r = self.go(make(**self.C)); self.assertEqual((r["verdict"], r["level"]), ("pass", "L2"))
        self.assertEqual(self.now(r)["sustained"], False); self.assertEqual(after.due(self.led, self.clock.t), [])

    def test_sustained_after_the_window(self):
        r = self.go(make(**self.C)); self.clock.ahead(1800); self.again(r)
        self.assertEqual(self.now(r)["level"], "L2")
        self.clock.ahead(1800); self.assertEqual(after.due(self.led, self.clock.t), [r["run_id"]])
        self.again(r); s = self.now(r); self.assertEqual((s["sustained"], s["level"]), (True, "L4"))
        self.assertEqual(after.due(self.led, self.clock.t), [])
        self.assertEqual(after.report(self.led)["targets"]["durable_effect"]["right"], 1)

    def test_a_reversal_starts_the_window_again(self):
        r = self.go(make(**self.C)); self.clock.ahead(1800)
        self.world.fields["r.state"] = "open"; self.again(r); self.clock.ahead(10)
        self.world.fields["r.state"] = "paid"; self.again(r); self.clock.ahead(1800); self.again(r)
        self.assertFalse(self.now(r)["sustained"])
        self.clock.ahead(1800); self.again(r); self.assertTrue(self.now(r)["sustained"])

    def test_waiting_ones_are_not_counted_as_wrong(self):
        self.go(make(**self.C)); rep = after.report(self.led)
        self.assertEqual(rep["waiting_to_be_sustained"], 1); self.assertNotIn("durable_effect", rep["targets"])


class EndStates(unittest.TestCase):
    C = make(postconditions=[], any_of=[{"name": "paid", "checks": [{"path": "r.state", "op": "eq", "value": "paid"}, {"path": "r.amount", "op": "eq", "value": "{amount}"}]},
                                        {"name": "waived", "checks": [{"path": "r.state", "op": "eq", "value": "waived"}, {"path": "r.amount", "op": "eq", "value": 0}]}])
    def test_one_whole_state(self):
        self.assertEqual(contract.validate(self.C), [])
        self.assertEqual(judge(self.C, GOOD, CLAIM)["end_state"], "paid")
        self.assertEqual(judge(self.C, {**GOOD, "r.state": "waived", "r.amount": 0}, CLAIM)["end_state"], "waived")
        r = judge(self.C, {**GOOD, "r.state": "waived"}, CLAIM)            # half of one and half of the other
        self.assertEqual(r["verdict"], "fail"); self.assertEqual(len(r["reasons"]), 2); self.assertNotIn("end_state", r)
    def test_what_cannot_be_compared_is_blocked_not_failed(self):
        with self.assertRaises(Blocked): judge({**self.C, "any_of": [{"name": "a", "checks": [{"path": "r.amount", "op": "gt", "value": 5}]}]}, {**GOOD, "r.amount": "soon"}, CLAIM)
        both = {**self.C, "any_of": [{"name": "a", "checks": [{"path": "r.state", "op": "gt", "value": 5}]}, *self.C["any_of"]]}
        self.assertEqual(judge(both, GOOD, CLAIM)["end_state"], "paid")     # another state holds completely
    def test_forbidden_still_counts(self): self.assertEqual(judge(self.C, {**GOOD, "r.count": 2}, CLAIM)["verdict"], "fail")
    def test_bad_contracts(self):
        for bad in ([{"name": "a", "checks": []}], [{"checks": [{"path": "r.state", "op": "exists"}]}], "paid", [{"name": "a", "checks": [{"path": "r.nope", "op": "exists"}]}],
                    [{"name": "a", "checks": [{"path": "r.state", "op": "exists"}]}] * 2):
            self.assertTrue(contract.validate({**self.C, "any_of": bad}), bad)
        self.assertTrue(contract.validate(make(postconditions=[])))


class Checks(unittest.TestCase):
    def one(self, op, got, value=None): return core.OPS[op](got, value)
    def test_new_ops(self):
        self.assertTrue(self.one("absent", None)); self.assertFalse(self.one("absent", 0))
        self.assertTrue(self.one("in", "a", ["b", "a"])); self.assertFalse(self.one("in", "c", ["b", "a"]))
        self.assertTrue(self.one("matches", "INV-12", r"^INV-\d+$")); self.assertFalse(self.one("matches", None, "x"))
        with self.assertRaises(TypeError): self.one("matches", 12, r"\d")
        w = {"seconds": 60, "of": "2026-01-01T00:00:00Z"}
        self.assertTrue(self.one("within", "2026-01-01T00:01:00Z", w)); self.assertTrue(self.one("within", "2025-12-31T23:59:00Z", w))
        self.assertFalse(self.one("within", "2026-01-01T00:01:01Z", w)); self.assertFalse(self.one("within", None, w))
        for of in (w["of"], "2026-01-01T00:00:00"):                                         # no time zone: nobody knows when that was
            with self.assertRaises(TypeError): self.one("within", "2026-01-01T00:00:00", {"seconds": 60, "of": of})
        self.assertTrue(self.one("in", "7", ["007", "7"]))
        with self.assertRaises(TypeError): self.one("in", "7", ["007", "8"])                 # one number written two ways: a person has to say
    def test_claim_values_inside_a_value(self):
        c = make(postconditions=[{"path": "r.state", "op": "in", "value": ["{want}", "closed"]}, {"path": "r.amount", "op": "within", "value": {"seconds": 60, "of": "{acted_at}"}}])
        claim = {"id": "1", "want": "paid", "acted_at": "2026-01-01T00:00:00Z"}
        self.assertEqual(judge(c, {**GOOD, "r.amount": "2026-01-01T00:00:30Z"}, claim)["verdict"], "pass")
        self.assertEqual(judge(c, {**GOOD, "r.amount": "2026-01-01T00:02:00Z"}, claim)["verdict"], "fail")
        self.assertEqual(judge(c, {**GOOD, "r.amount": "2026-01-01T00:00:30Z", "r.state": "open"}, claim)["verdict"], "fail")
    def test_no_record_at_all_is_missing_not_inapplicable(self):
        self.assertEqual(judge(make(preconditions=[{"path": "r.count", "op": "eq", "value": 1}]), {}, CLAIM)["verdict"], "not_observed")
    def test_values_are_checked(self):
        def errs(op, v): return contract.validate(make(postconditions=[{"path": "r.state", "op": op, "value": v}]))
        for op, v in (("in", []), ("in", "paid"), ("matches", "("), ("matches", "{pattern}"), ("matches", ""), ("within", {"seconds": -1, "of": "x"}), ("within", {"seconds": 5}), ("within", 5)): self.assertTrue(errs(op, v), (op, v))
        for op, v in (("in", ["paid"]), ("matches", "^p"), ("within", {"seconds": 5, "of": "{at}"})): self.assertEqual(errs(op, v), [], (op, v))
        self.assertEqual(contract.validate(make(postconditions=[{"path": "r.state", "op": "absent"}])), [])
    def test_claim_fields_are_found_inside(self):
        c = make(postconditions=[{"path": "r.state", "op": "in", "value": ["{a}", "x"]}, {"path": "r.state", "op": "within", "value": {"seconds": 1, "of": "{b}"}}],
                 any_of=[{"name": "s", "checks": [{"path": "r.amount", "op": "eq", "value": "{c}"}]}], attribution={"method": "causal", "checks": [{"path": "r.amount", "op": "eq", "value": "{d}"}]})
        self.assertEqual(core.claim_fields(c), {"id", "a", "b", "c", "d"})
    def test_levels_and_targets(self):
        self.assertTrue(contract.validate(make(required_level="L4"))); self.assertEqual(contract.validate(make(required_level="L4", stable_for_s=60)), [])
        for v in (0, -1, "60", True): self.assertTrue(contract.validate(make(stable_for_s=v)), v)
        self.assertTrue(contract.validate(make(postconditions=[{"path": "r.state", "op": "exists", "target": "vibes"}])))


class WhatTheSecondReviewFound(Base):
    PRE = [{"path": "c.state", "op": "eq", "value": "paid"}]         # of the charge, another record than the refund
    def refunded(self, **k): return make(preconditions=self.PRE, scope=[*make()["scope"], "c.state"], postconditions=[{"path": "r.amount", "op": "eq", "value": "{amount}"}], forbidden=[], subject_present="r.amount", **k)

    def test_a_correction_to_another_end_state_starts_the_time_again(self):
        c = make(postconditions=[], stable_for_s=1000, required_level="L4", any_of=[{"name": n, "checks": [{"path": "r.state", "op": "eq", "value": n}]} for n in ("paid", "credited")])
        r = self.go(c); self.clock.ahead(2000); self.world.fields["r.state"] = "credited"
        self.assertEqual(self.again(r, correction="we misread")["type"], "correction")
        s = self.now(r); self.assertEqual((s["level"], s["sustained"], s["end_state"]), ("L2", False, "credited"))

    def test_a_look_with_the_agents_credential_counts_as_one(self):
        self.world.fields = {}; r = self.go(); self.assertEqual(self.now(r)["independence"], "full"); self.world.fields = dict(GOOD)
        with mock.patch.dict(os.environ, {"DB_VERIFY_DSN": "x", "DB_AGENT_DSN": "x"}): self.assertEqual(self.again(r)["type"], "late_arrival")
        self.assertEqual((self.now(r)["holds"], self.now(r)["independence"], after.report(self.led)["independence_degraded"]), (True, "degraded", 1))

    def test_a_call_without_a_usable_end_is_not_newer_than_the_contract(self):
        for end, start in ((None, "2025-01-01T00:00:00"), (1735689600000, "2025-01-01T00:00:00"), (None, None), (1735689600000, 1735689600000)):
            old = [{**EXPORTS["langsmith"][0]["child_runs"][0], "end_time": end, "start_time": start}]
            (c,), _ = traces.claims(traces.langsmith(old), {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}, "langsmith")
            self.assertEqual(run(Ledger(":memory:"), None, c, make(), World())["independence"], "degraded", (end, start))

    def test_preconditions_that_held_once_are_not_asked_again(self):
        before, done = {**GOOD, "c.state": "paid", "r.amount": None}, {**GOOD, "c.state": "refunded"}
        self.world.fields = before; r = self.go(self.refunded()); self.assertEqual(r["verdict"], "not_observed")
        self.world.fields = Blocked("down"); self.again(r)
        self.world.fields = done; self.assertEqual((self.again(r)["type"], self.now(r)["holds"]), ("late_arrival", True))
        answers = iter([before, done]); two = run(self.led, None, CLAIM, self.refunded(version="2", max_attempts=2), lambda *_: (next(answers), "{}")); self.assertEqual(two["verdict"], "pass")
        # seen only by a re-check that could not say more
        self.world.fields = Blocked("down"); r = self.go(self.refunded(version="3"))
        self.world.fields = {**before, "r.amount": True}; self.assertEqual(self.again(r)["type"], "recheck_blocked"); self.world.fields = done; self.assertEqual(self.again(r)["now"], "pass")
        # a precondition that could not be compared, or was not read, has not been seen to hold
        for state in ({"c.state": 5, "r.amount": None, "r.found": True}, {"r.amount": None}):
            c = self.refunded(version=str(state)); c["preconditions"] = [{"path": "c.state", "op": "gt", "value": "paid"}]; self.world.fields = state; r = self.go(c)
            self.assertFalse(self.now(r)["preconditions_held"], state)

    def test_scores_of_preconditions_stay(self):
        c = self.refunded(max_attempts=2); c["preconditions"] = [{**self.PRE[0], "target": "authorised_action"}]
        answers = iter([{**GOOD, "c.state": "paid", "r.amount": None}, {**GOOD, "c.state": "refunded"}])
        self.assertEqual(run(self.led, None, CLAIM, c, lambda *_: (next(answers), "{}"))["targets"], {"authorised_action": [1, 1]})

    def test_a_source_of_somebodys_own(self):
        for source in ({"auth": "token"}, {"dsn_env": 5}, "erp", None):
            self.assertEqual(self.go(make(version=str(source), target_system="my_erp", source=source))["verdict"], "pass")

    def test_a_connection_that_breaks_is_an_outage(self):
        import http.client
        for e in (TimeoutError("db.internal"), http.client.RemoteDisconnected("db.internal"), http.client.IncompleteRead(b""), json.JSONDecodeError("x", "<html>", 0)):
            self.world.fields = e; r = self.go(); self.assertEqual(r["verdict"], "blocked"); self.assertNotIn("internal", str(r)); self.assertIn(type(e).__name__, r["reasons"][0])
            self.assertEqual(self.again(r)["type"], "recheck_blocked")
        self.world.fields = ZeroDivisionError()                      # a mistake in a reader stays one
        with self.assertRaises(ZeroDivisionError): self.go()

    def test_who_did_it_is_asked_of_a_late_record_too(self):
        c = make(scope=[*make()["scope"], "r.request"], attribution=WhoDidIt.A); claim = {**CLAIM, "request": "q1"}
        self.world.fields = {}; r = self.go(c, claim); self.assertIsNone(self.now(r)["attribution"])
        self.world.fields = {**GOOD, "r.request": "somebody else"}; self.again(r)
        self.assertFalse(self.now(r)["attribution"]["shown"]); self.assertEqual(after.report(self.led)["attribution"]["causal"]["of"], 1)
        self.world.fields["r.request"] = "q1"; r = self.go(c, claim); self.world.fields["r.request"] = None; self.again(r)
        self.assertTrue(self.now(r)["attribution"]["shown"])         # it was seen; that the mark is gone now does not undo that

    def test_levels_of_a_late_pass(self):
        for level in ("L1", "L3"):
            self.world.fields = {}; r = self.go(make(version=level, required_level=level)); self.world.fields = dict(GOOD); self.again(r); self.assertEqual(self.now(r)["level"], level)

    def test_kinds_after_a_pass(self):
        self.assertEqual(after._kind({"pass", "not_observed"}, "not_observed", "fail", False), "changed")

    def test_a_missing_record_gives_no_score_and_says_so(self):
        c = make(postconditions=[{"path": "r.state", "op": "eq", "value": "paid", "target": "task_completion"}]); self.go(c); self.world.fields = {}
        for _ in range(3): self.go(c)
        t = after.report(self.led)["targets"]["task_completion"]; self.assertEqual((t["right"], t["of"], t["not_scored"]), (1, 1, 3))
        self.led = Ledger(":memory:"); self.go(c); t = after.report(self.led)["targets"]["task_completion"]; self.assertEqual((t["of"], t["not_scored"]), (0, 1))       # also when there is no score at all
        for more in ({"postconditions": [], "any_of": [{"name": "a", "checks": c["postconditions"]}]}, {"attribution": {**WhoDidIt.A, "checks": [{**WhoDidIt.A["checks"][0], "target": "extraction"}]}, "scope": [*make()["scope"], "r.request"]}):
            self.assertIn("a target cannot be scored here", contract.validate(make(**more))[0])

    def test_the_subject(self):
        c = make(scope=["r.state"], postconditions=[{"path": "r.state", "op": "eq", "value": "paid"}], forbidden=[]); del c["subject_present"]
        self.world.fields = {"r.state": "paid", "refund.amount": 4711}; self.assertEqual(self.go(c)["verdict"], "pass"); self.assertNotIn("4711", exported(self.led))
        self.world.fields = {"r.state": "paid"}; r = self.go(c); self.assertEqual(r["verdict"], "blocked"); self.assertIn("refund.amount was not read", r["reasons"][0])

    def test_tuples_as_before(self): self.assertEqual(contract.validate(make(postconditions=tuple(make()["postconditions"]), forbidden=())), [])

    def test_exports_that_try_to_stop_the_audit(self):
        deep = "[" * 100_000
        self.assertEqual(traces._json(deep), deep); self.assertEqual(traces._payloads([{"data": base64.b64encode(deep.encode()).decode()}]), deep)
        tool = {"key": "openinference.span.kind", "value": {"stringValue": "TOOL"}}
        doc = {"resourceSpans": [{"scopeSpans": None}, {"scopeSpans": [None, {"spans": None}, {"spans": [{"attributes": None}, {"spanId": "a", "attributes": [tool, {"key": "x", "value": None}, {"key": "y", "value": {"arrayValue": None}}, {"key": "z", "value": {"kvlistValue": {"values": None}}}]}]}]}]}
        self.assertEqual([c["id"] for c in traces.openinference(doc)], ["a"])

    def test_two_executions_of_one_workflow(self):
        def history(more, at=None): return {"events": [{"eventId": "1", "eventTime": at, "workflowExecutionStartedEventAttributes": {"workflowId": "t", **more}}, *EXPORTS["temporal"]["events"][1:]]}
        for a, b in ((history({"originalExecutionRunId": "x", "firstExecutionRunId": "f"}), history({"originalExecutionRunId": "y", "firstExecutionRunId": "f"})), (history({}, "2026-01-01T00:00:00Z"), history({}, "2026-01-02T00:00:00Z"))):
            led = Ledger(":memory:"); one, two = ([traces.claims(traces.temporal(h), {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}, "temporal")[0][0]] for h in (a, b))
            run(led, None, one[0], make(), World()); self.assertEqual((traces.never_verified(led, one), len(traces.never_verified(led, two))), ([], 1))

    def test_blocked_is_not_looked_at(self):
        found, _ = traces.claims(traces.langsmith(EXPORTS["langsmith"]), {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}, "langsmith")
        self.world.fields = Blocked("down"); r = self.go(claim=found[0]); self.assertEqual(len(traces.never_verified(self.led, found)), 1)
        self.again(r); self.assertEqual(len(traces.never_verified(self.led, found)), 1); self.world.fields = {}; self.again(r); self.assertEqual(traces.never_verified(self.led, found), [])

    def test_weak_contracts(self):
        def serious(**k): return [t for s, t in trial.lint(make(**k)) if s]
        state = lambda *checks: [{"name": "a", "checks": [{"path": "r.state", **x} for x in checks]}, {"name": "b", "checks": self.PRE}]
        for x in ({"op": "exists"}, {"op": "ne", "value": None}, {"op": "ne", "value": "failed"}, {"op": "matches", "value": ".*"}, {"op": "matches", "value": "."}, {"op": "eq", "value": None}, {"op": "in", "value": [None, "done"]}):
            self.assertTrue(serious(postconditions=[{"path": "r.state", **x}]), x); self.assertTrue(serious(postconditions=[], any_of=state(x)), x); self.assertFalse(serious(any_of=state(x)), x)
        self.assertFalse(serious(postconditions=[{"path": "r.state", "op": "matches", "value": "^paid"}])); self.assertFalse(serious(postconditions=[], any_of=state({"op": "in", "value": ["open", "paid"]})))
        for e in ({"claim": CLAIM}, {"claim": CLAIM, "fields": []}, 5, {"claim": {"id": "1"}, "fields": GOOD}):
            if isinstance(e, dict):
                with self.assertRaises(ValueError): trial.try_out(make(), e.get("claim"), e.get("fields"))
            if e != {"claim": {"id": "1"}, "fields": GOOD}:
                with self.assertRaises(ValueError): trial.backtest(make(), [e])


class WhatTheThirdReviewFound(Base):
    def test_a_record_that_is_not_there_holds_no_precondition(self):
        from verify import zendesk
        c = make(preconditions=[{"path": "r.company", "op": "ne", "value": "999", "target": "authorised_action"}], scope=[*make()["scope"], "r.company"], max_attempts=2)
        gone, bad = {**{k: None for k in GOOD}, "r.company": None}, {**GOOD, "r.company": "999"}
        answers = iter([gone, bad]); self.assertEqual(run(self.led, None, CLAIM, c, lambda *_: (next(answers), "{}"))["verdict"], "inapplicable")
        c["version"], c["max_attempts"] = "2", 1; self.world.fields = gone; r = self.go(c); self.assertEqual(r["verdict"], "not_observed"); self.world.fields = bad
        self.assertEqual((self.again(r)["now"], self.now(r)["holds"]), ("inapplicable", False))
        # a reader that says False and 0 about a ticket that is not there
        t = make(id="t", preconditions=[{"path": "r.auto", "op": "eq", "value": False}, {"path": "r.count", "op": "lt", "value": 5}], forbidden=[], scope=[*make()["scope"], "r.auto"])
        self.world.fields = {"r.found": False, "r.auto": False, "r.count": 0, "r.state": None, "r.amount": None}; r = self.go(t); self.world.fields = {**GOOD, "r.auto": True}; self.assertEqual(self.again(r)["now"], "inapplicable")

    def test_ledgers_from_before(self):
        for was, level in ((GOOD, "L4"), ({**GOOD, "r.state": "open"}, "L2")):
            c = make(version=level, preconditions=[{"path": "r.count", "op": "eq", "value": 1}], forbidden=[]); self.world.fields = dict(was); r = self.go(c)
            p = json.loads(self.led.db.execute("SELECT payload_json FROM event WHERE run_id = ? AND type = 'verdict_final'", (r["run_id"],)).fetchone()[0]); self.assertTrue(p.pop("preconditions_held"))
            self.led.db.execute("UPDATE event SET payload_json = ? WHERE run_id = ? AND type = 'verdict_final'", (json.dumps(p), r["run_id"])); self.led.db.execute("UPDATE verdict SET level_reached = ? WHERE run_id = ?", (level, r["run_id"]))
            self.assertEqual(self.now(r)["level"], "L2")                                                       # one look never showed that it lasts
            self.world.fields = {**was, "r.count": 2}; self.assertEqual(self.again(r)["type"], "reconfirmed", level)

    def test_end_states_hold_nothing_that_is_ignored(self):
        state = {"name": "refunded", "checks": make()["postconditions"]}
        self.assertEqual(contract.validate(make(postconditions=[], any_of=[{**state, "notes": "x"}])), []); self.assertIn("goes in forbidden", contract.validate(make(postconditions=[], any_of=[{**state, "forbidden": make()["forbidden"]}]))[0])

    def test_a_check_of_something_else_is_no_check_of_this(self):
        found, _ = traces.claims(traces.langsmith(EXPORTS["langsmith"]), {**MAP, "claim": {"refund_id": "/output/id", "amount": "/input/amount"}}, "langsmith")
        other = make(id="ticket", postconditions=[{"path": "r.state", "op": "eq", "value": "paid"}])
        self.assertEqual(self.go(other, {**found[0], "id": "a ticket that is really solved"})["verdict"], "pass"); self.assertEqual(len(traces.never_verified(self.led, found)), 1)

    def test_a_reader_with_misspelled_names_has_not_read_nothing(self):
        r = self.go(); self.world.fields = {"r_found": True, "r_state": "paid"}; self.assertEqual(self.again(r)["type"], "recheck_blocked"); self.assertEqual(self.go()["verdict"], "blocked")
        self.assertEqual(trial.backtest(make(), [{"claim": CLAIM, "fields": self.world.fields}])["verdicts"], {"blocked": 1})

    def test_a_wait_without_end(self):
        for v in (float("inf"), float("nan"), -1, "1"): self.assertTrue(contract.validate(make(settle_window_s=v)), v)

    def test_an_empty_subject(self):
        for v in ("", 0, [], False, None): self.world.fields["r.found"] = v; self.assertEqual(self.go()["verdict"], "not_observed", v)

    def test_what_cannot_be_compared_goes_before_a_fail(self):
        self.world.fields.update({"r.state": "open", "r.count": "many"}); self.assertEqual(self.go(make(preconditions=[{"path": "r.count", "op": "gt", "value": 0}], forbidden=[]))["verdict"], "blocked")

    def test_zendesk_comments(self):
        from verify import zendesk
        ticket, told = {"ticket": {"id": 5, "status": "solved", "requester_id": 1, "tags": []}}, {"public": True, "author_id": 2, "body": "refund sent"}
        people = [{"id": 1, "role": "end-user"}, {"id": 2, "role": "agent"}]
        def read(st, sc, comments): return zendesk.make_reader(lambda _m, path: (sc, {"users": people, **comments}) if "comments" in path else (st, ticket if st == 200 else {}))(None, {"ticket": 5})[0]
        self.assertEqual(read(200, 200, {"comments": [told]})["ticket.last_public_reply"], "refund sent"); self.assertIsNone(read(200, 200, {"comments": []})["ticket.last_public_reply"])
        for more in ({"next_page": "x"}, {"meta": {"has_more": True}}):
            part = read(200, 200, {"comments": [told], **more}); self.assertNotIn("ticket.last_public_reply", part); self.assertNotIn("ticket.public_agent_replies", part)
        gone = read(200, 404, {}); self.assertNotIn("ticket.last_public_reply", gone); self.assertNotIn("ticket.public_agent_replies", gone); self.assertFalse(read(404, 404, {})["ticket.exists"])


class WhatTheFourthReviewFound(Base):
    def test_an_absent_record_says_nothing_whatever_its_fields_hold(self):
        def two(first, then, **k):
            answers = iter([first, then]); c = make(version=json.dumps([first, k], sort_keys=True), max_attempts=2, forbidden=[], scope=None, **k); del c["scope"]
            return run(self.led, None, CLAIM, c, lambda *_: (next(answers), "{}"))["verdict"]
        open_, pre = {**GOOD, "r.disputed": 1}, [{"path": "r.disputed", "op": "ne", "value": 1}]
        for nothing in (0, False, "", "none", None): self.assertEqual(two({"r.found": None, "r.disputed": nothing}, open_, preconditions=pre), "inapplicable", nothing)
        self.assertEqual(two({"r.found": None, "disputed": 0}, {**GOOD, "disputed": 1}, preconditions=[{**pre[0], "path": "disputed"}]), "inapplicable")        # nobody can tell whose field that is
        self.assertEqual(two({"found": None, "c.disputed": 0}, {**GOOD, "found": 1, "c.disputed": 1}, preconditions=[{**pre[0], "path": "c.disputed"}], subject_present="found"), "inapplicable")
        self.assertEqual(two({"r.found": None, "c.disputed": None}, {**GOOD, "c.disputed": 1}, preconditions=[{**pre[0], "path": "c.disputed"}]), "inapplicable")  # that one is not there either
        self.assertEqual(two({"r.found": None, "c.disputed": 0}, {**GOOD, "c.disputed": 1}, preconditions=[{**pre[0], "path": "c.disputed"}]), "pass")

    def test_an_id_that_is_none(self):
        from verify import hubspot, intercom, stripe, zendesk
        asked = []
        def http(*a): asked.append(a); return 404, {}
        readers = [(hubspot.make_reader(http), "deal"), (intercom.make_reader(http), "conversation"), (zendesk.make_reader(http), "ticket"), (stripe.make_reader(http, "k"), "refund_id"), (stripe.make_reader(http, "k"), "charge_id")]
        for odd in ("123?archived=true", "1/../2", "..", "", "re_3Nf\u2026", "1&x=2", "1%2F2", True, None, ["1"], "x" * 201, "1\n"):
            for reader, key in readers:
                with self.assertRaises(Blocked, msg=(key, odd)): reader(None, {"refund_id": "re_1", "charge_id": "ch_1", key: odd})
        self.assertFalse([a for a in asked if "re_1" not in str(a)])
        for reader, key in readers: reader(None, {"refund_id": "re_1", "charge_id": "ch_1", key: 12})

    def test_when_to_come_back(self):
        from verify.core import wait_for
        self.assertEqual([wait_for({"Retry-After": v}) for v in ("5", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT", "-1", "nan", "inf", "", None)] + [wait_for({})], [5, 1.5] + [None] * 7)

    def test_whatever_stripe_or_a_proxy_says_no_with(self):
        import urllib.error
        from verify import stripe
        for body, said in ((b'{"error": {"message": "No such charge"}}', "No such charge"), (b'{"error": "x"}', "no reason given"), (b"<html>", "no reason given"), (b"[]", "no reason given"), (b"null", "no reason given")):
            with mock.patch("urllib.request.urlopen", side_effect=urllib.error.HTTPError("u", 403, "no", {}, io.BytesIO(body))), self.assertRaises(Blocked) as e: stripe.stripe_http("k", "GET", "/charges/ch_1")
            self.assertEqual(str(e.exception), f"stripe HTTP 403: {said}")

    def test_a_value_no_url_can_hold_is_an_outage(self):
        self.world.fields = UnicodeEncodeError("ascii", "\u2026", 0, 1, "x"); self.assertEqual(self.go()["verdict"], "blocked")
        self.world.fields = BadClaim("no such currency")
        with self.assertRaises(BadClaim): self.go()

    def test_attribution_in_an_old_contract_can_be_anything(self):
        r = self.go(); body = json.loads(self.led.db.execute("SELECT body_json FROM contract").fetchone()[0]); self.led.db.execute("UPDATE contract SET body_json = ?", (json.dumps({**body, "attribution": "by the agent"}),))
        self.assertTrue(self.now(r)["holds"]); after.report(self.led)

    def test_one_run_is_found_without_reading_the_ledger(self):
        plan = str(self.led.db.execute("EXPLAIN QUERY PLAN SELECT * FROM event WHERE run_id = ?", ("x",)).fetchall()); self.assertIn("event_run", plan)
        a, b = self.go(), self.go(); self.assertEqual([s["run_id"] for s in after.standing(self.led, {a["run_id"]})], [a["run_id"]]); self.assertEqual(len(after.standing(self.led, {a["run_id"], b["run_id"]})), 2); self.assertEqual(after.standing(self.led, set()), [])

    def test_calls_without_an_id_of_their_own(self):
        run_ = EXPORTS["langsmith"][0]["child_runs"][0]; claim = {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}
        def left(*runs): out, gone = traces.claims(traces.langsmith(list(runs)), claim, "langsmith"); return len(out), [x["claimed"] for x in gone]
        self.assertEqual(left(run_), (1, [])); self.assertEqual(left(run_, run_), (2, []))                                  # exported twice
        self.assertEqual(left({**run_, "id": None}), (0, [True])); self.assertEqual(left(run_, {**run_, "name2": "x"}), (0, [True, True])); self.assertEqual(left(run_, {**run_, "trace_id": "t9"}), (2, []))
        events = EXPORTS["temporal"]["events"]
        with self.assertRaises(ValueError): traces.temporal({"events": [e for e in events if not e.get("workflowExecutionStartedEventAttributes")]})

    def test_lint_knows_what_an_empty_field_does(self):
        def said(op, value, group="postconditions"): return any("is optional" in t for _, t in trial.lint({**make(source={**make()["source"], "optional": ["r.x"]}), group: [{"path": "r.x", "op": op, "value": value}]}))
        self.assertEqual([said("absent", None), said("ne", "failed"), said("eq", None), said("in", [None, "a"]), said("eq", "a"), said("ne", None), said("in", ["a"]), said("gt", 5)], [True] * 4 + [False] * 4)
        self.assertEqual([said("eq", "failed", "forbidden"), said("in", ["a"], "forbidden"), said("absent", None, "forbidden"), said("ne", "a", "forbidden")], [True, True, False, False])


class WhatTheFifthReviewFound(Base):
    def test_who_answered_in_zendesk(self):
        from verify import zendesk
        c = contract.load(os.path.join(ROOT, "contracts/ticket.solved.with_reply.zendesk.json")); self.assertEqual({k: c[k] for k in zendesk.CONTRACT}, zendesk.CONTRACT)
        people, asked = [{"id": 1, "role": "end-user"}, {"id": 2, "role": "agent"}, {"id": 3, "role": "end-user"}, {"id": 4, "role": "admin"}, {"id": 5}], []
        def said(*authors, status="solved", users=people, public=True):
            def http(_m, path):
                asked.append(path)
                if "comments" not in path: return 200, {"ticket": {"id": 7, "status": status, "requester_id": 1, "tags": []}}
                return 200, {"comments": [{"public": public, "author_id": a, "body": f"from {a}"} for a in (1, *authors)], **({} if users is None else {"users": users})}
            read = zendesk.make_reader(http)
            return run(Ledger(":memory:"), None, {"ticket": 7}, {**c, "settle_window_s": 0, "max_attempts": 1}, read)["verdict"], read(None, {"ticket": 7})[0].get("ticket.last_public_reply", "not read")
        self.assertEqual(said(3), ("fail", None))                # a colleague in CC asks what is going on
        self.assertEqual([said(2), said(4), said(3, 2, 3)], [("pass", "from 2"), ("pass", "from 4"), ("pass", "from 2")]); self.assertEqual([said(2, public=False), said()], [("fail", None)] * 2)
        for who in (5, -1, None): self.assertEqual(said(2, who), ("blocked", "not read"), who)
        self.assertEqual(said(2, users=None), ("blocked", "not read")); self.assertIn("/tickets/7/comments.json?include=users", asked)
        self.assertEqual([said(2, status=s)[0] for s in ("closed", "open", "pending")], ["pass", "fail", "fail"])

    def test_a_late_record_is_not_called_inapplicable(self):
        c = make(preconditions=[{"path": "r.company", "op": "eq", "value": "77"}], scope=[*make()["scope"], "r.company"])
        self.world.fields = {**dict.fromkeys(GOOD), "r.found": None, "r.company": None}; r = self.go(c); self.assertEqual(r["verdict"], "not_observed")
        self.world.fields = {**GOOD, "r.company": "77"}; self.assertEqual(self.again(r)["type"], "late_arrival")
        self.world.fields = {**GOOD, "r.company": "78"}; self.assertEqual(self.go(c)["verdict"], "inapplicable")
        other = make(version="2", preconditions=[{"path": "c.state", "op": "eq", "value": "paid"}], scope=[*make()["scope"], "c.state"])
        self.world.fields = {**dict.fromkeys(GOOD), "c.state": "open"}; self.assertEqual(self.go(other)["verdict"], "inapplicable")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root may write anywhere")
    def test_an_old_ledger_that_may_only_be_read(self):
        with tempfile.TemporaryDirectory() as d:
            p, out = os.path.join(d, "old.db"), os.path.join(d, "audit.jsonl")
            led = Ledger(p); run(led, None, CLAIM, make(), self.world); led.db.execute("DROP INDEX event_run"); led.db.commit(); led.db.close(); os.chmod(p, 0o444)
            def quiet(*a):
                with contextlib.redirect_stdout(io.StringIO()): return cli.main(list(a))
            self.assertEqual([quiet("ledger", p), quiet("report", p), quiet("ledger", "export", p, out)], [0, 0, 0])
            with open(out) as f: before = f.read()
            with mock.patch("verify.cli.Ledger", side_effect=sqlite3.OperationalError("no")), self.assertRaises(sqlite3.OperationalError): quiet("ledger", "export", p, out)
            with open(out) as f: self.assertEqual(f.read(), before)

    def test_free_text_under_names_that_mean_something_now(self):
        for k, v in (("attribution", "request id"), ("attribution", {"by": "agent"}), ("attribution", {"method": "causal"}), ("attribution", {"checks": []}), ("attribution", {"method": 3, "checks": []}), ("attribution", ["method", "checks"]), ("attribution", "method of checks"), ("any_of", "either"), ("any_of", ["a"]), ("any_of", [{"checks": []}]), ("any_of", [{"name": "a"}]),
                     ("stable_for_s", "a day"), ("stable_for_s", True), ("pii_fields", {"a": 1}), ("pii_fields", 3)):
            led = Ledger(":memory:"); r = run(led, None, CLAIM, make(), self.world); as_before_06(led); body = json.loads(led.db.execute("SELECT body_json FROM contract").fetchone()[0])
            stored_as(led, {**body, k: v}); self.assertEqual(after.recheck(led, r["run_id"], self.world)["type"], "reconfirmed", (k, v)); after.report(led)
            self.assertEqual(traces.never_verified(led, []), []); self.assertNotIn(k, core.stored_contract(json.dumps({**body, k: v})))
        kept = core.stored_contract(json.dumps(make(any_of=[{"name": "a", "checks": []}], stable_for_s=5, pii_fields=["r.x"], attribution={"method": "causal", "checks": []})))
        self.assertLessEqual({"any_of", "stable_for_s", "pii_fields", "attribution"}, set(kept))


class WhatTheSixthReviewFound(Base):
    def test_a_ticket_that_was_only_merged(self):
        from verify import zendesk
        c = {**zendesk.CONTRACT, "settle_window_s": 0, "max_attempts": 1}
        def said(tags, **more):
            def http(_m, path):
                if "comments" in path: return 200, {"comments": [{"public": True, "author_id": 2, "body": "We are looking into it"}], "users": [{"id": 2, "role": "agent"}]}
                return 200, {"ticket": {"id": 7, "status": "closed", "requester_id": 1, **({} if tags is None else {"tags": tags})}}
            return run(Ledger(":memory:"), None, {"ticket": 7}, c, zendesk.make_reader(http))["verdict"]
        self.assertEqual([said(["closed_by_merge"]), said(["vip"]), said([]), said(["auto_closed_no_reply"]), said(None)], ["fail", "pass", "pass", "fail", "blocked"])

    def test_a_refund_list_nobody_could_read(self):
        from verify import stripe
        def read(status, answer):
            def http(_k, _m, path):
                if "refunds?" in path: return status, answer
                return 200, {"id": path.split("/")[-1], "status": "succeeded", "amount": 50, "charge": "ch_1", "amount_refunded": 50}
            return run(Ledger(":memory:"), None, {"charge_id": "ch_1", "refund_id": "re_1", "amount": 50}, {**stripe.CONTRACT, "settle_window_s": 0, "max_attempts": 1}, stripe.make_reader(http, "k"))["verdict"]
        self.assertEqual([read(200, {"data": [{}]}), read(200, {"data": [{}, {}]}), read(404, {"data": []}), read(200, {}), read(200, {"data": None}), read(200, {"data": "x"})], ["pass", "fail", *["blocked"] * 4])

    def test_one_page_is_not_the_whole_export(self):
        run_ = {"runs": [{"id": "1", "run_type": "tool", "name": "pay", "status": "success"}]}
        def load(doc):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "x.json"), "w") as f: json.dump(doc, f)
                return len(traces.load("langsmith", os.path.join(d, "x.json")))
        for more in ({"cursors": {"next": "abc"}}, {"next_cursor": "abc"}, {"nextPageToken": "abc"}):
            with self.assertRaisesRegex(ValueError, "more pages"): load({**run_, **more})
            with self.assertRaisesRegex(ValueError, "more pages"): load([{**run_, **more}, {**run_, **more}])
            last = {k: {"next": None} if isinstance(v, dict) else None for k, v in more.items()}
            self.assertEqual([load({**run_, **last}), load([{**run_, **more}, {**run_, **last}])], [1, 2])
        self.assertEqual([load(run_), load(run_["runs"]), load({**run_, "cursors": None})], [1, 1, 1])

    def test_a_run_of_before_06_whose_preconditions_held(self):
        c = make(preconditions=[{"path": "c.open", "op": "eq", "value": True}], scope=[*make()["scope"], "c.open"])
        for first, held in (({**dict.fromkeys(GOOD), "c.open": True}, True), ({}, False)):
            self.led, self.world.fields = Ledger(":memory:"), first; r = self.go(c); self.assertEqual(r["verdict"], "not_observed"); as_before_06(self.led)
            self.assertEqual(self.now(r)["preconditions_held"], held)
            self.world.fields = {**GOOD, "c.open": False}                                                            # the action itself closed it
            self.assertEqual(self.again(r)["now"], "pass" if held else "inapplicable")

    def test_odd_contracts_of_before_06(self):
        for more in ({"target": ["a"]}, {"target": 3}, {"target": "my own"}, {"stable_for_s": 1e20}, {"stable_for_s": 0}, {"stable_for_s": -1},
                     {"any_of": [{"name": "a", "checks": ["target"]}]}, {"attribution": {"method": ["x"], "checks": [{"path": "r.state", "op": "eq", "value": "paid"}]}}, {"attribution": {"method": "causal", "checks": [{"path": "r.state", "op": "is"}]}}):
            led = Ledger(":memory:"); r = run(led, None, CLAIM, make(), self.world); run(led, None, CLAIM, make(version="2", postconditions=[{**make()["postconditions"][0], "target": "structure"}]), self.world); as_before_06(led)
            body = make()
            if "target" in more: body["postconditions"][0].update(more)
            else: body.update(more)
            stored_as(led, body)
            self.assertEqual(after.recheck(led, r["run_id"], self.world)["type"], "reconfirmed", more)
            s, got = after.standing(led, {r["run_id"]})[0], after.report(led); self.assertEqual((s["sustained"], s["lasted"], got["claimed"], s["not_scored"]), (None, None, 2, []), more)
            self.assertNotIn("durable_effect", got["targets"])

    def test_an_outage_is_not_a_second_claim(self):
        self.world.fields = Blocked("down"); r = self.go()
        self.assertTrue(any("verify recheck" in x for x in trial.advice(make(), "blocked")))
        self.assertEqual(after.report(self.led)["read_later"], 0)
        self.world.fields = GOOD; self.again(r); got = after.report(self.led)
        self.assertEqual([got["claimed"], got["holds_now"]["right"], got["came_late"], got["read_later"]], [1, 1, 0, 1])

    def test_what_lasted_and_what_never_held(self):
        c, day = make(required_level="L4", stable_for_s=30 * 86400), 86400
        def score(*looks):
            """(day, the record is good, correction) -> [durable_effect, of how many, still waiting]"""
            self.led, self.world.fields = Ledger(":memory:"), dict(GOOD); r, at = self.go(c), 0
            for when, good, why in looks:
                self.clock.ahead((when - at) * day); at = when; self.world.fields = {**GOOD, "r.state": "paid" if good else "open"}; self.again(r, correction=why)
            got = after.report(self.led); d = got["targets"].get("durable_effect", {"right": 0, "of": 0}); return [d["right"], d["of"], got["waiting_to_be_sustained"]]
        self.assertEqual(score((30, True, None)), [1, 1, 0]); self.assertEqual(score((30, True, None), (90, False, None)), [1, 1, 0])     # it lasted as long as it had to
        self.assertEqual(score((1, False, None)), [0, 1, 0]); self.assertEqual(score((1, True, None)), [0, 0, 1])
        self.assertEqual(score((1, False, "it was never paid")), [0, 0, 0]); self.assertEqual(score((30, True, None), (31, False, "wrong account")), [0, 0, 0])
        self.assertEqual(score((1, False, "typo"), (2, False, None)), [0, 0, 0]); self.assertEqual(score((1, False, "typo"), (2, True, None), (3, False, None)), [0, 1, 0])
        self.assertEqual(score((1, False, None), (2, True, None), (32, True, None)), [1, 1, 0])

    def test_tables_next_to_the_chain(self):
        def changed(sql):
            led = Ledger(":memory:"); self.world.fields = {**GOOD, "r.state": "open"}; r = run(led, None, CLAIM, make(), self.world, independence="degraded"); run(led, None, {**CLAIM, "id": "2"}, make(), self.world)
            self.assertTrue(led.verify_chain()); led.db.execute(sql); led.db.commit(); return led, r["run_id"]
        for sql in ("UPDATE verdict SET verdict = 'pass'", "UPDATE verdict SET level_reached = 'L4'", "UPDATE verdict SET independence = 'full'", "UPDATE verdict SET reasons_json = '[]'", "UPDATE run SET subject_ref = 'pay:9'",
                    "UPDATE contract SET body_json = replace(body_json, '\"paid\"', '\"open\"')", "DELETE FROM verdict", "DELETE FROM run", "DELETE FROM contract", "INSERT INTO verdict SELECT 'made-up', 'pass', 'L2', 'full', '[]', 1"):
            led, rid = changed(sql); self.assertTrue(led.chained(), sql); self.assertFalse(led.verify_chain(), sql); self.assertTrue(led.changed_rows())
        led, rid = changed("UPDATE verdict SET verdict = 'pass', level_reached = 'L4', independence = 'full', reasons_json = '[]'")
        s = after.standing(led, {rid})[0]; self.assertEqual((s["verdict"], s["now"], s["level"], s["independence"], len(s["reasons"])), ("fail", "fail", "L2", "degraded", 1)); self.assertEqual(after.report(led)["verified"]["right"], 0)
        led, rid = changed("UPDATE contract SET body_json = replace(body_json, '\"paid\"', '\"open\"')"); reads = self.world.reads
        got = after.recheck(led, rid, self.world); self.assertEqual((got["type"], self.world.reads), ("recheck_blocked", reads)); self.assertIn("not the one the verdict was given with", got["reasons"][0])
        led, rid = changed("SELECT 1"); as_before_06(led); led.db.execute("UPDATE verdict SET level_reached = 'L3'"); self.assertEqual(led.changed_rows(), []); self.assertFalse(led.verify_chain())     # 0.5 did not write that down; and this test edits the events
        led.db.execute("UPDATE verdict SET verdict = 'pass'"); self.assertEqual(len(led.changed_rows()), 2)


class WhatTheSeventhReviewFound(Base):
    def ledger(self):
        """A pass, a fail and a claim whose check was cut off, in a file."""
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); led = Ledger(os.path.join(d.name, "v.db")); self.addCleanup(led.db.close)
        run(led, None, CLAIM, make(), self.world, actor="bot"); self.world.fields = {**GOOD, "r.state": "open"}; run(led, None, {**CLAIM, "id": "2"}, make(), self.world)
        with self.assertRaises(KeyboardInterrupt): run(led, None, {**CLAIM, "id": "cut"}, make(), mock.Mock(side_effect=KeyboardInterrupt))
        self.assertTrue(led.verify_chain()); return led

    def test_every_table_is_compared(self):
        cut = "run_id NOT IN (SELECT run_id FROM verdict)"
        for sql in (f"DELETE FROM run WHERE {cut}", f"UPDATE run SET subject_ref = 'pay:9' WHERE {cut}", "UPDATE run SET actor = 'somebody'", "INSERT INTO run SELECT 'made-up', contract_id, contract_version, subject_ref, actor, started_at FROM run LIMIT 1",
                    "INSERT INTO run SELECT 'deadbeef', contract_id, contract_version, subject_ref, actor, started_at FROM run LIMIT 1",
                    "UPDATE contract SET registered_at = '2001-01-01T00:00:00+00:00'", "UPDATE contract SET owner = 'somebody'", "UPDATE contract SET body_hash = 'x'", "UPDATE contract SET body_json = '{'",
                    "UPDATE verdict SET final_event_seq = 1", "UPDATE verdict SET reasons_json = 'no JSON'", "DELETE FROM verdict"):
            led = self.ledger(); before = after.report(led); led.db.execute(sql); led.db.commit(); self.assertFalse(led.verify_chain(), sql); self.assertTrue(led.chained())
            if "body_json" not in sql: got = after.report(led); self.assertEqual(got["claimed"], 3, sql)
            if "reasons_json" in sql or "seq" in sql: self.assertEqual(got, before)
        # a verdict for the claim whose check was cut off
        led = self.ledger(); led.db.execute(f"INSERT INTO verdict SELECT (SELECT run_id FROM run WHERE {cut}), verdict, level_reached, independence, reasons_json, final_event_seq FROM verdict LIMIT 1"); led.db.commit()
        self.assertFalse(led.verify_chain())
        # what it was about comes from the event
        led = self.ledger(); led.db.execute("UPDATE run SET subject_ref = 'pay:999'"); led.db.commit()
        self.assertEqual([s["subject"] for s in after.standing(led)], ["pay:1", "pay:2"])
        # when it was claimed comes from the event too
        led = self.ledger(); led.db.execute("UPDATE run SET started_at = '2001-01-01T00:00:00+00:00'"); led.db.commit()
        self.assertTrue(all(s["started_at"] > "2026" for s in after.standing(led)))

    def test_an_older_run_with_a_changed_contract(self):
        r = self.go(); as_before_06(self.led); self.led.db.execute("UPDATE contract SET body_json = replace(body_json, 'paid', 'open')"); self.assertEqual(self.led.changed_rows(), [r["run_id"]])
        self.assertEqual(self.again(r)["type"], "recheck_blocked")

    def test_claims_of_python_callers(self):
        class S(str, enum.Enum): X = "abc"
        for id_ in (("a", 1), ["a", 1], S.X, {1: 2}, 1e16, True, 7): self.assertEqual((self.go(claim={**CLAIM, "id": id_})["verdict"], self.led.changed_rows()), ("pass", []), id_)
        self.go(make(version=2, owner=7)); self.go(actor=5); self.assertEqual(self.led.changed_rows(), [])
        self.assertEqual(contract.validate(make(version=2, owner=7)), []); self.assertEqual(len(self.go()["run_id"]), 16)

    def test_somebody_else_writes_meanwhile(self):
        led = self.ledger(); path = led.db.execute("PRAGMA database_list").fetchone()[2]; self.world.fields = dict(GOOD); real, looks = Ledger.chained, []
        def between(self_):                                       # a whole run comes in after the events were read and before the tables are
            ok = real(self_); t = threading.Thread(target=lambda: run(Ledger(path), None, CLAIM, make(), self.world)); t.start(); t.join(); looks.append(ok); return ok
        with mock.patch.object(Ledger, "chained", between): self.assertTrue(led.verify_chain())
        with led.snapshot():
            n = after.report(led)["claimed"]; t = threading.Thread(target=lambda: run(Ledger(path), None, CLAIM, make(), self.world)); t.start(); t.join(); self.assertEqual(after.report(led)["claimed"], n)
        self.assertFalse(led.db.in_transaction); self.assertEqual((looks, after.report(led)["claimed"]), ([True], n + 1)); self.assertTrue(led.verify_chain())
        steps = []; led.db.set_trace_callback(steps.append); led.changed_rows(); after.standing(led); after.report(led)
        self.assertEqual([s for s in steps if s in ("BEGIN", "ROLLBACK")], ["BEGIN", "ROLLBACK"] * 3)
        led.db.execute("BEGIN"); led.verify_chain(); after.report(led); self.assertTrue(led.db.in_transaction)      # somebody's own transaction stays open

    def test_a_changed_ledger_is_not_pushed(self):
        from verify.push import push
        led = self.ledger(); path = led.db.execute("PRAGMA database_list").fetchone()[2]; led.db.execute("UPDATE verdict SET verdict = 'pass', reasons_json = '[]'"); led.db.commit()
        with mock.patch("verify.push._call") as call, self.assertRaisesRegex(ValueError, "Nothing was sent"): push(path, "https://x.invalid", "k")
        call.assert_not_called()

    def test_an_answer_that_holds_no_record(self):
        from verify import hubspot, intercom, shopify, stripe, zendesk
        claim = {"refund_id": "1", "charge_id": "1", "ticket": 1, "deal": "1", "conversation": "1", "order": "1"}
        for d in ({}, {"status": "maintenance"}, {"error": "try later"}):
            for reader in (stripe.make_reader(lambda *a: (200, d), "k"), zendesk.make_reader(lambda *a: (200, d)), hubspot.make_reader(lambda *a: (200, d)), intercom.make_reader(lambda *a: (200, d)), shopify.make_reader(lambda *a: d)):
                with self.assertRaises((Blocked, LookupError), msg=(reader, d)): reader(None, claim)
        for empty in ("refunds/", "charges/"):                    # one of the two answers is enough
            def http(k, method, path): return (200, {}) if empty in path else (200, {"id": "1", "status": "succeeded", "amount": 1, "charge": "1", "amount_refunded": 1, "data": []})
            with self.assertRaises(Blocked, msg=empty): stripe.make_reader(http, "k")(None, claim)


class WhatTheEighthReviewFound(Base):
    def test_an_honest_ledger_is_never_accused(self):
        for claim, c, how in (({"id": {"type": "refund", "id": "re_1"}}, {}, {}), ({"id": {"z": {"b": 1, "a": 2}, "a": 1}}, {}, {}), ({}, {}, {"actor": True}), ({}, {}, {"actor": 1e20}), ({}, {}, {"independence": True}),
                              ({}, {}, {"independence": 1}), ({}, {"version": 1.0}, {}), ({}, {"version": 1.1, "owner": 1e20}, {}), ({}, {"version": 3, "owner": 2}, {})):
            c = make(**c); self.assertEqual(contract.validate(c), [])
            self.assertEqual((self.go(c, {**CLAIM, **claim}, **how)["verdict"], self.led.changed_rows()), ("pass", []), (claim, c["version"], how))

    def test_a_subject_as_05_wrote_it(self):
        r = self.go(); as_before_06(self.led)
        for table in ("run", "event", "verdict"): self.led.db.execute(f"UPDATE {table} SET run_id = '12345678'")
        self.led.db.execute("UPDATE run SET subject_ref = 'pay:(1,)'"); self.assertEqual(self.led.changed_rows(), [])
        self.led.db.execute("DELETE FROM verdict"); self.led.db.execute("DELETE FROM event WHERE type = 'verdict_final'"); self.assertEqual(self.led.changed_rows(), [])   # cut off halfway
        for table in ("run", "event", "verdict"): self.led.db.execute(f"UPDATE {table} SET run_id = ?", (r["run_id"],))
        self.assertEqual(self.led.changed_rows(), [r["run_id"]])

    def test_a_number_as_another_sqlite_writes_it(self):
        r = self.go(make(version=1e15, owner=0.1), actor=1e20)
        for one in ("1.0e+15", "1000000000000000.0"):
            self.led.db.execute("UPDATE contract SET version = ?", (one,)); self.led.db.execute("UPDATE run SET contract_version = ?", (one,)); self.assertEqual(self.led.changed_rows(), [], one)
        for other in ("1.1e+20", "100000000000100000000"): self.led.db.execute("UPDATE run SET actor = ?", (other,)); self.assertEqual(self.led.changed_rows(), [r["run_id"]], other)
        self.led = Ledger(":memory:"); self.go(make(version=-0.0, owner=3150155366629925.0), actor=1.5); self.assertEqual(self.led.changed_rows(), [])
        self.led = Ledger(":memory:"); r = self.go(make(version=9007199254740993)); self.assertEqual(self.led.changed_rows(), [])
        for table, column in (("contract", "version"), ("run", "contract_version")): self.led.db.execute(f"UPDATE {table} SET {column} = '9007199254740992'")
        self.assertEqual(self.led.changed_rows(), [r["run_id"]])

    def test_one_odd_row_does_not_hide_another(self):
        for owner in ([1], {"a": 1}, 1e999, 10 ** 30, None):
            self.led = led = Ledger(":memory:"); a, b = self.go(), self.go(make(version="2")); led.db.execute("UPDATE contract SET body_json = ? WHERE version = '2'", (json.dumps(make(version="2", owner=owner)),))
            led.db.execute("UPDATE verdict SET verdict = 'fail' WHERE run_id = ?", (a["run_id"],)); self.assertEqual(set(led.changed_rows()), {a["run_id"], b["run_id"]}, owner)
        led.db.execute("UPDATE contract SET body_json = ? WHERE version = '2'", ("[" * 100000,)); self.assertEqual(set(led.changed_rows()), {a["run_id"], b["run_id"]})
        led.db.execute("UPDATE event SET at = CAST('x' AS BLOB) WHERE seq = 1"); self.assertFalse(led.chained())

    def test_a_subject_that_is_written_otherwise_elsewhere(self):
        r = self.go(); self.assertEqual(self.led.changed_rows(), [])
        with mock.patch("verify.core._subject", return_value="pay:1.234.567"): self.assertEqual(self.led.changed_rows(), [])   # {id:n} in another country, or a letter that this Python does not know
        self.led.db.execute("UPDATE run SET subject_ref = 'pay:2'"); self.assertEqual(self.led.changed_rows(), [r["run_id"]])
        deep = []; [deep := [deep] for _ in range(250)]
        with self.assertRaisesRegex(BadClaim, "200 levels"): self.go(claim={**CLAIM, "more": deep})
        fine = []; [fine := [fine] for _ in range(150)]; self.go(claim={**CLAIM, "more": fine})
    def test_a_level_that_is_a_number(self):
        led = Ledger(":memory:"); core.verify(led, None, CLAIM, make(required_level=2), self.world); self.assertEqual(led.changed_rows(), [])

    def test_a_contract_loosened_or_renamed_afterwards(self):
        for body, sql in (({"postconditions": make()["postconditions"][:1]}, None), ({}, "UPDATE {} SET {}id = 'other'"), ({}, "UPDATE {} SET {}version = '9'")):
            led = self.led = Ledger(":memory:"); r = self.go(); self.assertEqual(led.changed_rows(), []); stored_as(led, make(**body))
            if sql: [led.db.execute(sql.format(*to)) for to in (("run", "contract_"), ("contract", ""))]
            self.assertEqual((led.chained(), led.changed_rows()), (True, [r["run_id"]]), (body, sql))

    def test_more_or_less_than_yes(self):
        for rec, n in ((True, False), (False, True), (True, True), (True, 0)):
            self.world.fields["r.count"] = rec
            for op in ("gt", "lt"): self.assertEqual(self.go(make(version=op, postconditions=[{"path": "r.count", "op": op, "value": "{n}"}], forbidden=[]), {**CLAIM, "n": n})["verdict"], "blocked", (rec, op, n))
        self.assertTrue(core.OPS["eq"](True, True)); self.assertFalse(core.OPS["eq"](True, False))

    def test_the_answer_is_about_another_record(self):
        from verify import hubspot, intercom, shopify, stripe, zendesk
        def one(record, **rest): return lambda *a: (200, rest["comments"] if "comments" in rest and "comments" in a[-1] else record)
        deal = lambda i: {"id": i, "properties": {"dealstage": "closedwon", "amount": "1"}}; chat = lambda i: {"id": i, "state": "closed", "conversation_parts": {"conversation_parts": []}}
        ticket = lambda i: one({"ticket": {"id": i, "status": "solved", "requester_id": 1}}, comments={"comments": []}); order = lambda i: lambda *a: {"order": {"id": f"gid://shopify/Order/{i}", "refunds": []}}
        def paid(refund, charge): return lambda _k, _m, path: (200, {"data": []}) if "?" in path else (200, {"id": refund if "refunds/" in path else charge, "status": "succeeded"})
        for reader, claim in ((lambda i: hubspot.make_reader(one(deal(i))), "deal"), (lambda i: intercom.make_reader(one(chat(i))), "conversation"), (lambda i: zendesk.make_reader(ticket(int(i))), "ticket"), (lambda i: shopify.make_reader(order(i)), "order"),
                              (lambda i: stripe.make_reader(paid(i, "1"), "k"), "refund_id"), (lambda i: stripe.make_reader(paid("1", i), "k"), "charge_id")):
            full = {"refund_id": "1", "charge_id": "1", claim: "1"}; reader("1")(None, full)
            with self.assertRaisesRegex(Blocked, "another record", msg=claim): reader("999")(None, full)

    def test_an_answer_without_its_list(self):
        from verify import intercom, zendesk
        read = zendesk.make_reader(lambda _m, path: (200, {} if "comments" in path else {"ticket": {"id": 7, "status": "solved", "requester_id": 1, "tags": []}}))
        self.assertNotIn("ticket.public_agent_replies", read(None, {"ticket": 7})[0])
        for parts in ({}, {"conversation_parts": None}, {"conversation_parts": {}}, {"conversation_parts": {"conversation_parts": None}}):
            with self.assertRaises(Blocked, msg=parts): intercom.make_reader(lambda *a: (200, {"id": "1", "state": "closed", **parts}))(None, {"conversation": "1"})

    def test_money_with_three_decimals(self):
        from verify import shopify
        def total(*amounts): return shopify.make_reader(shopify.fake_shopify({"1": [("2", [("REFUND", "SUCCESS", a) for a in amounts])]}))(None, {"order": "1", "refund_id": "2"})[0]["refund.amount"]
        self.assertEqual([total("10.004"), total("10.10", "20.20"), total("0.1", "0.2")], [10.004, 30.3, 0.3])

    def test_a_subject_nobody_can_fill_in(self):
        for ref in ("pay:{id", "pay:{}", "pay:{0}", "pay:{id.x}", "pay:{id[0]}", "pay:}"): self.assertIn("subject_ref", contract.validate(make(subject_ref=ref))[0], ref)
        for ref in ("pay:{id}", "pay", "pay:{id:>8}", "{{x}}{id}"): self.assertEqual(contract.validate(make(subject_ref=ref)), [], ref)
        with self.assertRaisesRegex(BadClaim, "subject_ref"): self.go(make(subject_ref="pay:{id:d}"))
        with self.assertRaisesRegex(BadClaim, "subject_ref"): self.go(make(subject_ref="pay:{id:c}"), {**CLAIM, "id": 10 ** 30})
        self.assertEqual(self.led.db.execute("SELECT count(*) FROM event").fetchone()[0], 0)

    def test_a_list_within_a_list(self):
        run_ = lambda i: {"id": i, "name": "t", "run_type": "tool", "inputs": {}, "outputs": {}}
        self.assertEqual([c["id"] for c in traces.FORMATS["langsmith"]([run_("1"), [run_("2"), [run_("3")]], {"runs": [run_("4")]}])], ["1", "2", "3", "4"])
        self.assertEqual([c["id"] for c in traces.FORMATS["langsmith"]({"runs": [run_("1"), [run_("2")]]})], ["1", "2"])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.json"); last, page = {"runs": [run_("1")]}, {"runs": [run_("2")], "cursors": {"next": "x"}}
            for doc, whole in (([page, last], True), ([[page, last]], True), ([last, page], False), ([[last, page]], False), ([last, [[page]]], False)):
                with open(p, "w") as f: json.dump(doc, f)
                if whole: self.assertEqual(len(traces.load("langsmith", p)), 2)
                else:
                    with self.assertRaisesRegex(ValueError, "more pages"): traces.load("langsmith", p)

    def test_odd_lines_do_not_end_the_mcp_server(self):
        from verify import mcp_server
        out = io.StringIO(); mcp_server.serve(io.StringIO("\n".join(("5", "[]", '"x"', "null", "[" * 100000, "{", '{"id": 1, "method": "ping"}')) + "\n"), out)
        said = [json.loads(x) for x in out.getvalue().splitlines()]; self.assertEqual([x.get("error", {}).get("code") for x in said], [-32600] * 4 + [-32700] * 2 + [None]); self.assertEqual(said[-1]["result"], {})
        for tool in ("verify_validate", "verify_check"):
            for path in (0, 1, None, ["x"], *(p for p in ("/dev/stdin", "/dev/fd/0") if not os.path.isfile(p)), os.path.dirname(__file__), "no such file", "\0"): self.assertIn("must be the path of a file", mcp_server.call_tool(tool, {"contract_path": path, "claim": CLAIM})[0]["error"], path)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json")
            with open(p, "w", encoding="utf-8-sig") as f: json.dump(make(target_system="stripe", scope=[*GOOD, "r.payee"], forbidden=[{"path": "r.payee", "op": "eq", "value": "{employee}"}]), f)
            self.assertEqual(mcp_server.call_tool("verify_validate", {"contract_path": p}), ({"valid": True, "errors": []}, False))
            # one claim in UTF-8 and one that is not: that one has another name in it, and must not be judged with that
            line = json.dumps({"id": 1, "method": "tools/call", "params": {"name": "verify_check", "arguments": {"contract_path": p, "claim": {**CLAIM, "employee": "M\u00fcller"}, "ledger": os.path.join(d, "l.db")}}}, ensure_ascii=False)
            for sent, setting, want in (("utf-8", "utf-8", "fail"), ("utf-8", "cp1252", "fail"), ("latin-1", "utf-8", None)):
                out = io.StringIO(); mcp_server.serve(io.TextIOWrapper(io.BytesIO(line.encode(sent) + b"\n"), encoding=setting), out, lambda c: World({**GOOD, "r.payee": "M\u00fcller"}))
                got = json.loads(out.getvalue())["result"]["structuredContent"]; self.assertEqual(got.get("verdict"), want, (sent, setting, got))
                if want is None: self.assertIn("not valid Unicode", got["error"])
        said = [mcp_server.handle({"id": i, "method": "ping"}) for i in ([[1]], {"a": 1}, "x", 1.5)]; self.assertEqual([x.get("error", {}).get("code") for x in said], [-32600, -32600, None, None])
        out = io.StringIO(); mcp_server.serve(io.TextIOWrapper(io.BytesIO(b'{"id": 1, "method": "\xff"}\n{"id": 2, "method": "ping"}\n' + b'{"id": ' + b"9" * 5000 + b'}\n{"id": 3, "method": "ping"}\n'), encoding="utf-8"), out)
        self.assertEqual([json.loads(x)["id"] for x in out.getvalue().splitlines()], [1, 2, None, 3])


class AgainstTheDocs(unittest.TestCase):
    """What docs/CONTRACTS.md promises, written a second time as a small model, and random looks at one record compared with it."""
    READ = {"A": {"r.found": True, "r.state": "A", "c.pre": 1}, "B": {"r.found": True, "r.state": "B", "c.pre": 1}, "fail": {"r.found": True, "r.state": "open", "c.pre": 1}, "nothing": {}, "down": Blocked("down"),
            "A, too late": {"r.found": True, "r.state": "A", "c.pre": 0}, "missing": {"r.found": None, "r.state": None, "c.pre": 1}, "missing, too late": {"r.found": None, "r.state": None, "c.pre": 0}}
    C = {"id": "pay", "version": "1", "owner": "o", "target_system": "x", "subject_ref": "pay:{id}", "subject_present": "r.found", "scope": ["r.found", "r.state", "c.pre"], "required_level": "L4", "settle_window_s": 0, "max_attempts": 1,
         "preconditions": [{"path": "c.pre", "op": "eq", "value": 1}], "any_of": [{"name": n, "checks": [{"path": "r.state", "op": "eq", "value": n}]} for n in ("A", "B")]}

    def model(self, seen, held):
        if seen == "down": return "blocked", None, held
        if seen == "nothing": return "not_observed", None, held
        if not held and seen.endswith("too late"): return "inapplicable", None, held
        if seen.startswith("missing"): return "not_observed", None, True
        return ("pass", seen[0], True) if seen[0] in "AB" else ("fail", None, True)

    def test_random_looks(self):
        import random
        for seed in range(150):
            rnd, clock, world = random.Random(seed), Clock(), World(); stable = rnd.choice([50, 100, 300]); path = []
            def look(): path.append(rnd.choice(list(self.READ))); world.fields = self.READ[path[-1]]; return path[-1]
            with mock.patch("verify.core.now", clock):
                led = Ledger(":memory:"); seen = look(); r = run(led, None, {"id": "1"}, {**self.C, "stable_for_s": stable}, world)
                now, end, held = self.model(seen, False); first, since, last, ever = now, clock.t, None, now == "pass"; self.assertEqual(r["verdict"], now, path)
                while now != "inapplicable" and len(path) < 9:
                    clock.ahead(rnd.choice([10, 49, 50, 51, 100, 300])); after.recheck(led, r["run_id"], world if look() else None, correction=rnd.choice([None, None, "why"]))
                    v, e, held = self.model(path[-1], held)
                    if v != "blocked":
                        if (v, e) != (now, end): since = clock.t
                        now, end, last = v, e, clock.t; ever = ever or v == "pass"
                    s = after.standing(led)[0]; lasted = now == "pass" and last is not None and (last - since).total_seconds() >= stable
                    self.assertEqual((s["verdict"], s["now"], s["end_state"], s["suspended"], s["sustained"], s["level"] == "L4"), (first, now, end, ever and now != "pass", lasted, lasted), path)
                    self.assertEqual(after.due(led, clock.t) != [], now == "pass" and not lasted and (clock.t - since).total_seconds() >= stable, path)
                self.assertTrue(led.verify_chain())


class WhoDidIt(Base):
    A = {"method": "causal", "checks": [{"path": "r.request", "op": "eq", "value": "{request}"}]}
    def c(self, **k): return make(scope=["r.found", "r.state", "r.amount", "r.count", "r.request", "r.at"], **k)
    def test_shown_and_not_shown(self):
        self.world.fields["r.request"] = "q1"
        r = self.go(self.c(attribution=self.A), {**CLAIM, "request": "q1"}); self.assertEqual(r["attribution"], {"method": "causal", "shown": True})
        r = self.go(self.c(attribution=self.A), {**CLAIM, "request": "q2"})
        self.assertEqual((r["verdict"], r["attribution"]["shown"]), ("pass", False)); self.assertTrue(r["attribution"]["why"])
        self.assertEqual(after.report(self.led)["attribution"]["causal"]["right"], 1)
    def test_not_asked_after_a_fail(self):
        self.world.fields["r.state"] = "open"
        self.assertNotIn("attribution", self.go(self.c(attribution=self.A), {**CLAIM, "request": "q1"}))
    def test_what_each_method_needs(self):
        bad = [{"method": "causal", "checks": [{"path": "r.state", "op": "eq", "value": "paid"}]}, {"method": "temporal", "checks": [{"path": "r.at", "op": "exists"}]},
               {"method": "luck", "checks": self.A["checks"]}, {"method": "causal", "checks": []}, {**self.A, "extra": 1}]
        for a in bad: self.assertTrue(contract.validate(self.c(attribution=a)), a)
        near = {"path": "r.at", "op": "within", "value": {"seconds": 60, "of": "{acted_at}"}}
        for a in (self.A, {"method": "temporal", "checks": [near]}, {"method": "contractual", "checks": [near], "assumes": "the contract says 1 day"}): self.assertEqual(contract.validate(self.c(attribution=a)), [], a)


class Independent(Base):
    def test_contract_written_after_the_action(self):
        r = self.go(claim={**CLAIM, "acted_at": "2025-12-31T00:00:00Z"}); self.assertEqual(r["independence"], "degraded")
        self.assertEqual(self.now(r)["contract_before_action"], False)
        for at in ("2026-01-02T00:00:00Z", "2026-01-01T00:00:00", "2025-01-01T00:00:00.123456789Z", "yesterday", 5):                  # still to come, or a time nobody can place
            r = self.go(claim={**CLAIM, "acted_at": at}); self.assertEqual((r["independence"], self.now(r)["contract_before_action"]), ("degraded", False), at)
        self.clock.ahead(172800)
        r = self.go(claim={**CLAIM, "acted_at": "2026-01-02T00:00:00Z"}); self.assertEqual((r["independence"], self.now(r)["contract_before_action"]), ("full", True))
        r = self.go(); self.assertEqual((r["independence"], self.now(r)["contract_before_action"]), ("full", None))      # not said: listed as unknown
    def test_shared_credential(self):
        c = json.load(open(os.path.join(ROOT, "contracts", "refund.full.stripe.json")))
        self.assertEqual(core.shared_credential(c, {"STRIPE_VERIFY_KEY": "a", "STRIPE_AGENT_KEY": "a"}), True)
        self.assertEqual(core.shared_credential(c, {"STRIPE_VERIFY_KEY": "a", "STRIPE_AGENT_KEY": "b"}), False)
        self.assertEqual(core.shared_credential(c, {"STRIPE_VERIFY_KEY": "a", "OTHER_AGENT_KEY": "a"}), False)
        self.assertEqual(core.shared_credential({"target_system": "rest", "source": {"auth": {"env": "GMAIL_VERIFY_TOKEN"}}}, {"GMAIL_VERIFY_TOKEN": "x", "GMAIL_AGENT_TOKEN": "x"}), True)


class Kept(Base):
    def test_hidden_fields_stay_out_of_the_ledger(self):
        self.world.fields.update({"r.state": "Ana Ruiz"})
        c = make(pii_fields=["r.state"]); r = self.go(c); self.assertEqual(r["verdict"], "fail")
        everything = exported(self.led); self.assertNotIn("Ana Ruiz", everything); self.assertIn("(hidden)", everything)
        self.again(r); self.assertNotIn("Ana Ruiz", exported(self.led))
        self.assertTrue(contract.validate(make(pii_fields=["r.other"])))
    def test_only_what_the_contract_names(self):
        self.world.fields["r.secret"] = "s3cret"; r = self.go()
        self.assertNotIn("s3cret", exported(self.led))
    def test_the_whole_answer_on_request(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "raw"); r = self.go(raw_dir=raw); self.again(r, raw_dir=raw)
            (name,) = os.listdir(raw); body = open(os.path.join(raw, name)).read()
            self.assertEqual(json.loads(body), GOOD); self.assertEqual(name, hashlib.sha256(body.encode()).hexdigest() + ".json")
            self.assertEqual(os.stat(os.path.join(raw, name)).st_mode & 0o77, 0)
            self.assertIn(name[:-5], exported(self.led))


class Report(Base):
    def test_never_one_number(self):
        c = make(postconditions=[{"path": "r.state", "op": "eq", "value": "paid", "target": "task_completion"}, {"path": "r.amount", "op": "eq", "value": "{amount}", "target": "extraction"}])
        self.go(c); self.go(c, {"id": "2", "amount": 60}); bad = self.go(c, {"id": "3", "amount": 50}); self.world.fields["r.state"] = "open"; self.again(bad)
        r = after.report(self.led)
        self.assertEqual((r["claimed"], r["verified"]["right"], r["holds_now"]["right"], len(r["suspended"])), (3, 2, 1, 1))
        self.assertEqual((r["targets"]["task_completion"]["right"], r["targets"]["extraction"]["right"], r["targets"]["extraction"]["of"]), (3, 2, 3))
        self.assertEqual(after.interval(0, 0), None); self.assertEqual(after.interval(5, 5), [57, 100]); self.assertEqual(after.interval(0, 5), [0, 43])
    def test_an_abandoned_run_counts_as_claimed(self):
        with self.assertRaises(ZeroDivisionError): run(self.led, None, CLAIM, make(), lambda *_: 1 / 0)
        r = after.report(self.led); self.assertEqual((r["claimed"], r["never_verified"], r["verified"]["of"]), (1, 1, 1))


class IsItAnyGood(unittest.TestCase):
    def test_lint(self):
        serious = lambda c: [t for s, t in trial.lint(c) if s]
        self.assertEqual(serious(make()), [])
        self.assertTrue(serious(make(postconditions=[{"path": "r.state", "op": "eq", "value": "{status}"}])))
        self.assertTrue(serious(make(postconditions=[{"path": "r.state", "op": "exists"}])))
        self.assertTrue(serious(make(source={"optional": ["r.count"]}))); self.assertFalse(serious(make(source={"optional": ["r.state"]})))
    def test_a_good_contract(self):
        r = trial.try_out(make(max_attempts=2), CLAIM, GOOD); self.assertTrue(r["ok"], r)
        self.assertEqual((r["read_but_nothing_depends_on_it"], r["claimed_but_never_checked"]), ([], []))
        self.assertIn("a claim that is not true", r["scenarios"])
    def test_holes(self):
        weak = make(postconditions=[{"path": "r.state", "op": "eq", "value": "paid"}], max_attempts=2)
        r = trial.try_out(weak, {**CLAIM, "note": "x"}, GOOD)
        self.assertEqual(r["read_but_nothing_depends_on_it"], ["r.amount"]); self.assertEqual(r["claimed_but_never_checked"], ["amount", "note"])
        self.assertIn("r.amount = 51 instead of 50", r["scenarios"]["changed amount"]["passes_anyway"])
        self.assertFalse(trial.try_out(make(), CLAIM, GOOD)["ok"])        # one attempt: a late record is called missing
        with self.assertRaises(ValueError): trial.try_out(weak, CLAIM, {**GOOD, "r.state": "open"})
    def test_backtest(self):
        h = [{"claim": CLAIM, "fields": GOOD, "source": "a", "truth": "good"}, {"claim": CLAIM, "fields": {**GOOD, "r.state": "open"}, "source": "b", "truth": "good"},
             {"claim": CLAIM, "fields": GOOD, "source": "c", "truth": "bad"}, {"claim": {"id": "4"}, "fields": GOOD, "source": "d"}, {"claim": CLAIM, "fields": {}, "source": "e"}, {"claim": CLAIM, "fields": {**GOOD, "r.count": "many"}}]
        r = trial.backtest(make(), h)
        self.assertEqual(r["verdicts"], {"pass": 2, "fail": 1, "bad_claim": 1, "not_observed": 1, "blocked": 1})
        self.assertEqual((r["against_people"]["passed_but_bad"], r["against_people"]["refused_but_good"], r["against_people"]["bad_cases"], r["against_people"]["good_cases"]), (["c"], ["b"], 1, 2))
        self.assertEqual([f["source"] for f in r["findings"]], ["b", "d", "e", "line 6"])
        self.assertIsNone(trial.backtest(make(), h[3:])["against_people"])
        with self.assertRaises(ValueError): trial.backtest(make(), [{"claim": CLAIM, "fields": GOOD, "truth": "yes"}])
    def test_advice(self):
        for v in ("fail", "not_observed", "inapplicable", "blocked"): self.assertTrue(trial.advice(make(), v))
        self.assertIsNone(trial.advice(make(), "pass"))


def b64(v): return base64.b64encode(json.dumps(v).encode()).decode()

EXPORTS = {
    "langsmith": [{"id": "s1", "trace_id": "t", "run_type": "chain", "name": "agent", "child_runs": [
        {"id": "a", "trace_id": "t", "run_type": "tool", "name": "refund", "inputs": {"amount": 5}, "outputs": {"id": "re_1"}, "status": "success", "start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-01T00:00:01Z"},
        {"id": "b", "trace_id": "t", "run_type": "tool", "name": "refund", "inputs": {"amount": 6}, "outputs": None, "status": "error", "error": "boom", "end_time": "2026-01-01T00:00:01Z"},
        {"id": "c", "trace_id": "t", "run_type": "tool", "name": "refund", "inputs": {"amount": 7}, "status": "pending"}]}],
    "braintrust": {"events": [{"span_id": s, "root_span_id": "t", "span_attributes": {"type": "tool", "name": "refund"}, "input": {"amount": a}, "output": o, "error": e, "metrics": m} for s, a, o, e, m in (
        ("a", 5, {"id": "re_1"}, None, {"start": 1767225600, "end": 1767225601}), ("b", 6, None, {"message": "boom"}, {"end": 1767225601}), ("c", 7, None, None, {}))] + [{"span_id": "x", "span_attributes": {"type": "llm"}}]},
    "openinference": {"resourceSpans": [{"scopeSpans": [{"spans": [
        {"traceId": "t", "spanId": s, "name": "refund", "startTimeUnixNano": "1767225600000000000", **({"endTimeUnixNano": "1767225601000000000"} if s != "c" else {}), "status": st,
         "attributes": [{"key": "openinference.span.kind", "value": {"stringValue": "TOOL"}}, {"key": "input.value", "value": {"stringValue": json.dumps({"amount": a})}}] + ([{"key": "output.value", "value": {"stringValue": '{"id": "re_1"}'}}] if s == "a" else [])}
        for s, a, st in (("a", 5, {}), ("b", 6, {"code": 2, "message": "boom"}), ("c", 7, {}))]}]}]},
    "openai-agents": {"data": [{"id": s, "trace_id": "t", "started_at": "2026-01-01T00:00:00Z", "ended_at": end, "error": err, "span_data": {"type": "function", "name": "refund", "input": json.dumps({"amount": a}), "output": o}}
        for s, a, o, err, end in (("a", 5, '{"id": "re_1"}', None, "2026-01-01T00:00:01Z"), ("b", 6, None, {"message": "boom", "data": None}, "2026-01-01T00:00:01Z"), ("c", 7, None, None, None))] + [{"id": "g", "span_data": {"type": "generation"}}]},
    "temporal": {"events": [{"eventId": "1", "workflowExecutionStartedEventAttributes": {"workflowId": "t"}}] + [
        {"eventId": s, "eventTime": "2026-01-01T00:00:00Z", "activityTaskScheduledEventAttributes": {"activityType": {"name": "refund"}, "input": {"payloads": [{"data": b64({"amount": a})}]}}} for s, a in (("a", 5), ("b", 6), ("c", 7))] + [
        {"eventId": "9", "eventTime": "2026-01-01T00:00:01Z", "activityTaskCompletedEventAttributes": {"scheduledEventId": "a", "result": {"payloads": [{"data": b64({"id": "re_1"})}]}}},
        {"eventId": "10", "eventTime": "2026-01-01T00:00:01Z", "activityTaskFailedEventAttributes": {"scheduledEventId": "b", "failure": {"message": "boom"}}}]},
}
MAP = {"tool": "refund", "actor": "bot", "claim": {"refund_id": "/output/id", "amount": "/input/amount"}}


class Traces(unittest.TestCase):
    def test_every_format_gives_the_same_calls(self):
        for fmt, doc in EXPORTS.items():
            with self.subTest(fmt):
                calls = traces.FORMATS[fmt](doc)
                self.assertEqual([(c["id"], c["trace"], c["tool"], c["input"], c["state"]) for c in calls], [("a", "t", "refund", {"amount": 5}, "done"), ("b", "t", "refund", {"amount": 6}, "error"), ("c", "t", "refund", {"amount": 7}, "unfinished")])
                self.assertEqual((calls[0]["output"], calls[1]["error"].count("boom")), ({"id": "re_1"}, 1))
                self.assertTrue(calls[0]["ended_at"].startswith("2026-01-01T00:00:01")); self.assertIsNone(calls[2]["ended_at"])
                found, left = traces.claims(calls, MAP, fmt)
                self.assertEqual([(c["refund_id"], c["amount"], c["actor"], c["trace"]["id"]) for c in found], [("re_1", 5, "bot", "a")]); self.assertEqual([x["id"] for x in left], ["b", "c"])
                self.assertEqual(calls[0]["sha256"], traces.FORMATS[fmt](json.loads(json.dumps(doc)))[0]["sha256"])
    def test_phoenix(self):
        for attrs in ({"tool.name": "refund", "input.value": '{"amount": 5}', "output.value": "ok"}, {"tool": {"name": "refund"}, "input": {"value": '{"amount": 5}'}, "output": {"value": "ok"}}):
            (c,) = traces.openinference({"data": [{"name": "x", "span_kind": "TOOL", "context": {"trace_id": "t", "span_id": "a"}, "status_code": "OK", "end_time": "2026-01-01T00:00:01Z", "attributes": attrs}, {"span_kind": "LLM", "attributes": {}}]})
            self.assertEqual((c["tool"], c["input"], c["output"], c["state"]), ("refund", {"amount": 5}, "ok", "done"))
    def test_answers_that_are_no_success(self):
        def names(output, state="done", input_=None): return [n for n, _ in traces.suspicious({"id": "a", "input": input_, "output": output, "state": state})]
        self.assertEqual(names({"id": "re_1", "status": "succeeded", "failed": 0}), [])
        for out in ({"status_code": 403}, "HTTP 403 Forbidden", {"result": {"status": 500}}): self.assertEqual(names(out), ["refusal taken as success"], out)
        for out in ({"error": "nope"}, {"success": False}, {"data": {"errors": ["x"]}}): self.assertEqual(names(out), ["error swallowed"], out)
        for out in (None, "", {}, []): self.assertEqual(names(out), ["no answer"], out)
        self.assertEqual(names({"passed": True, "total": 0}), ["nothing was checked"]); self.assertEqual(names({"total": 0, "items": []}), [])
        self.assertEqual(names({"id": 1}, input_={"verified": True}), ["own word"]); self.assertEqual(names({"id": 1}, "unfinished"), ["no end"])
        self.assertEqual(names({"error": None, "count": 3, "order": 404}), [])
    def test_odd_exports(self):
        from datetime import datetime as dt
        self.assertEqual(traces._when("2025-01-01T00:00:00.123456", utc=True), "2025-01-01T00:00:00.123456Z"); self.assertEqual(traces._when("2025-01-01T00:00:00.123456789Z"), "2025-01-01T00:00:00.123456Z")
        self.assertEqual(traces._when("2025-01-01T00:00:00+02:00", utc=True), "2025-01-01T00:00:00+02:00"); self.assertEqual(traces._when("2025-01-01T00:00:00"), "2025-01-01T00:00:00")
        old = [{**EXPORTS["langsmith"][0]["child_runs"][0], "end_time": "2025-01-01T00:00:00.123456"}]
        (c,), _ = traces.claims(traces.langsmith(old), {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}, "langsmith")
        self.assertEqual(run(Ledger(":memory:"), None, c, make(), World())["independence"], "degraded")
        self.assertEqual(traces._json("7e1234567"), "7e1234567"); self.assertEqual(traces._payloads({"payloads": [{"data": base64.b64encode(b"7e1234567").decode()}]}), "7e1234567")
        self.assertEqual(traces._payloads([{"data": b64("x")}, {"data": b64(3)}]), ["x", 3])
        (c, *_), _ = traces.claims(traces.langsmith(EXPORTS["langsmith"]), {**MAP, "claim": {"acted_at": "/input/amount", "id": "/output/id"}}, "langsmith"); self.assertEqual(c["acted_at"], 5)
        for fmt, doc in EXPORTS.items():
            for wrong in (None, [None], "x", {}, [[]], {"runs": None}): traces.FORMATS[fmt](wrong)
            if isinstance(doc, dict): self.assertEqual(len(traces.FORMATS[fmt]([doc, doc])), 6, fmt)                # one export a line
        self.assertEqual(len(traces.langsmith([{"runs": EXPORTS["langsmith"]}] * 2)), 6)
        traces.braintrust([{"span_attributes": {"type": "tool"}, "metadata": "text", "metrics": "text"}])
        with self.assertRaises(ValueError): traces.temporal(EXPORTS["temporal"]["events"] * 2)                      # two histories in one list
        self.assertEqual(traces.suspicious({"id": "a", "input": None, "output": {"code": "²"}, "state": "done"}), [])
    def test_a_failed_call_is_no_claim(self):
        found, left = traces.claims(traces.langsmith(EXPORTS["langsmith"]), {"tool": "refund", "claim": {"amount": "/input/amount"}}, "langsmith")
        self.assertEqual([c["amount"] for c in found], [5, 7]); self.assertEqual([x["id"] for x in left], ["b"])
    def test_bad_mappings(self):
        for m in ({"tool": "x"}, {"tool": "x", "claim": {}}, {"tool": "x", "claim": {"a": "output/id"}}, {**MAP, "extra": 1}):
            with self.assertRaises(ValueError): traces.claims([], m, "langsmith")
    def test_never_verified(self):
        led = Ledger(":memory:"); found, _ = traces.claims(traces.langsmith(EXPORTS["langsmith"]), {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}, "langsmith")
        self.assertEqual(traces.never_verified(led, found), found)
        run(led, None, found[0], make(), World()); self.assertEqual(traces.never_verified(led, found), [])
        self.assertEqual(len(traces.never_verified(led, [{**found[0], "trace": {**found[0]["trace"], "trace": "other"}}])), 1)
        self.assertEqual(len(traces.never_verified(led, [{**found[0], "amount": 6}])), 1)                           # the same call, and another claim was checked
        run(led, None, {**found[0], "trace": {"system": []}}, make(), World()); self.assertEqual(traces.never_verified(led, found), [])


class Agents(unittest.TestCase):
    def test_a_shared_credential_shows_over_mcp_too(self):
        from verify import mcp_server
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"STRIPE_VERIFY_KEY": "rk_test_a", "STRIPE_AGENT_KEY": "rk_test_a", "VERIFY_LEDGER": os.path.join(d, "l.db")}):
            os.environ.pop("VERIFY_CONTRACTS_DIR", None)
            got, bad = mcp_server.call_tool("verify_check", {"contract_path": os.path.join(ROOT, "contracts", "refund.full.stripe.json"), "claim": {"charge_id": "c", "refund_id": "r", "amount": 5}},
                                            lambda c: lambda *_: ({"refund.amount": 4, "refund.status": "succeeded"}, "{}"))
        self.assertFalse(bad); self.assertEqual(got["independence"], "degraded")


class CommandLine(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.d = t.name; self.world = World()
        p = mock.patch("verify.cli.reader_for", lambda c: self.world); p.start(); self.addCleanup(p.stop)
        self.c, self.claim, self.led = self.put("c.json", make(max_attempts=2)), self.put("claim.json", CLAIM), os.path.join(self.d, "l.db")
    def put(self, name, v, lines=False):
        p = os.path.join(self.d, name)
        with open(p, "w") as f: f.write("".join(json.dumps(x) + "\n" for x in v) if lines else json.dumps(v))
        return p
    def cli(self, *a):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err): code = cli.main(list(a))
        return code, out.getvalue(), err.getvalue()

    def test_from_claim_to_reversal(self):
        code, out, _ = self.cli("check", self.c, self.claim, "--ledger", self.led); self.assertEqual(code, 0); rid = json.loads(out)["run_id"]; self.assertNotIn("next", json.loads(out))
        self.assertEqual(self.cli("recheck", self.led)[0], 0)
        self.assertEqual(self.cli("try", self.c, "--ledger", self.led)[0], 0)
        self.world.fields["r.state"] = "open"
        code, out, _ = self.cli("recheck", self.led, "--run", rid); self.assertEqual((code, json.loads(out)["type"]), (1, "reversal"))
        self.assertEqual(self.cli("ack", self.led, rid, "--by", "Ana")[0], 0)
        rows = os.path.join(self.d, "rows.jsonl"); code, out, _ = self.cli("report", self.led, "--rows", rows)
        self.assertEqual((code, json.loads(out)["holds_now"]["right"]), (0, 0)); self.assertTrue(json.loads(open(rows).read())["suspended"])
        code, _, err = self.cli("report", self.led, "--rows", rows); self.assertEqual(code, 2); self.assertIn("rows.jsonl: File exists", err)      # never over an existing file
        code, out, _ = self.cli("check", self.c, self.claim, "--ledger", self.led); self.assertEqual(code, 1); self.assertTrue(json.loads(out)["next"])
        self.assertEqual(self.cli("ledger", self.led)[0], 0)
    def test_files_that_cannot_be_used(self):
        def put(name, raw):
            p = os.path.join(self.d, name)
            with open(p, "wb") as f: f.write(raw)
            return p
        for raw in (b"[]", b"{", b"\xff", b"3"): code, _, err = self.cli("check", self.c, put("bad.json", raw), "--ledger", self.led); self.assertEqual((code, "Traceback" in err, "bad.json" in err), (2, False, True), raw)
        for a in (("check", self.c, "nowhere.json"), ("check", "nowhere.json", self.claim), ("check", put("c2.json", b"{"), self.claim), ("check", put("c3.json", b"{}"), self.claim), ("validate", "nowhere.json"), ("traces", "langsmith", put("t.json", b"[]"), "--map", put("m.json", b"{"))):
            code, _, err = self.cli(*a, *(("--ledger", self.led) if a[0] == "check" else ())); self.assertEqual((code, err[:6]), (2, "error:"), a)
        lines = put("claims.jsonl", b"\xef\xbb\xbf" + b"".join([json.dumps(CLAIM).encode() + b"\n", b'{"id": "caf\xe9", "amount": 50}\n', json.dumps(CLAIM).encode() + b"\n"]))
        code, out, _ = self.cli("check-batch", self.c, lines, "--ledger", self.led); self.assertEqual((code, [json.loads(x)["verdict"] for x in out.splitlines()]), (1, ["pass", "bad_claim", "pass"]))
    def test_a_changed_table_shows(self):
        self.cli("check", self.c, self.claim, "--ledger", self.led); code, out, err = self.cli("ledger", self.led); self.assertEqual((code, err), (0, "")); self.assertIn("intact: True", out)
        led = Ledger(self.led); led.db.execute("UPDATE verdict SET verdict = 'fail'"); led.db.commit(); led.db.close()
        code, out, err = self.cli("ledger", self.led); self.assertEqual(code, 1); self.assertIn("intact: False", out); self.assertIn("the list above says something else", err)
        led = Ledger(self.led); led.db.execute("UPDATE event SET payload_json = 'x'"); led.db.commit(); led.db.close()
        code, out, err = self.cli("ledger", self.led); self.assertEqual((code, err), (1, "")); self.assertIn("intact: False", out)
    def test_an_outage_is_reported(self):
        self.cli("check", self.c, self.claim, "--ledger", self.led); self.world.fields = Blocked("down")
        with mock.patch("verify.core.time.sleep"): self.assertEqual(self.cli("recheck", self.led)[0], 1)
    def test_a_pass_that_came_late_and_went_is_reported(self):
        self.world.fields = {}
        with mock.patch("verify.core.time.sleep"): self.cli("check", self.c, self.claim, "--ledger", self.led)
        self.world.fields = dict(GOOD); self.assertEqual(self.cli("recheck", self.led)[0], 0)
        self.world.fields["r.state"] = "open"
        for _ in range(2): self.assertEqual(self.cli("recheck", self.led)[0], 1)                     # and not only the first time
        self.assertEqual(len(after.report(Ledger(self.led))["suspended"]), 1)
    def test_one_correction_is_about_one_run(self):
        for _ in range(2): self.cli("check", self.c, self.claim, "--ledger", self.led)
        a, b = [r["run_id"] for r in after.standing(Ledger(self.led))]
        self.assertEqual(self.cli("recheck", self.led, "--run", a, "--run", b, "--correction", "why")[0], 2)
        self.assertEqual(self.cli("recheck", self.led, "--run", a, "--correction", "why")[0], 0)
    def test_one_unreadable_system_does_not_stop_the_others(self):
        own = self.put("own.json", make(id="own", target_system="my_erp", max_attempts=2)); self.cli("check", own, self.claim, "--ledger", self.led); self.cli("check", self.c, self.claim, "--ledger", self.led)
        def pick(c):
            if c["id"] == "own": sys.exit("no reader for my_erp")
            return self.world
        with mock.patch("verify.cli.reader_for", pick): code, out, _ = self.cli("recheck", self.led)
        self.assertEqual((code, [json.loads(x)["type"] for x in out.splitlines()]), (1, ["not_read", "reconfirmed"]))
    def test_wrong_arguments(self):
        self.cli("check", self.c, self.claim, "--ledger", self.led)
        for a in (("recheck", self.led + ".no"), ("recheck", self.led, "--run", "nobody"), ("recheck", self.led, "--correction", "why"), ("recheck", self.led, "--run", "a", "--run", "b", "--correction", "why"), ("try", self.c, "--ledger", self.led + ".no"), ("report", self.led + ".no"), ("ack", self.led, "nobody", "--by", "x")): self.assertEqual(self.cli(*a)[0], 2, a)
        self.assertFalse(os.path.exists(self.led + ".no"))
        for a in (("recheck", self.led, "--days", "x"), ("recheck", self.led, "--hurry"), ("ack", self.led, "x"), ("try", self.c), ("traces", "nothing", self.c), ("check", self.c, self.claim, "--ledger")): self.assertNotEqual(self.cli(*a)[0], 0, a)
    def test_days_and_due(self):
        self.cli("check", self.c, self.claim, "--ledger", self.led)
        self.assertIn("# 0 read again", self.cli("recheck", self.led, "--due")[2]); self.assertIn("# 1 read again", self.cli("recheck", self.led, "--days", "1")[2])
    def test_due_stays_red_until_it_is_back(self):
        c = self.put("d.json", make(stable_for_s=1)); self.cli("check", c, self.claim, "--ledger", self.led); self.world.fields["r.state"] = "open"
        later = datetime.now(timezone.utc) + timedelta(seconds=5)
        with mock.patch("verify.core.now", lambda: later.isoformat()), mock.patch("verify.after.due", lambda led, at=None, due=after.due: due(led, later)):
            for _ in range(3): code, out, _e = self.cli("recheck", self.led, "--due"); self.assertEqual((code, json.loads(out)["now"]), (1, "fail"))
            self.world.fields["r.state"] = "paid"; self.assertEqual(self.cli("recheck", self.led, "--due")[0], 0)
    def test_an_answer_of_another_shape_does_not_stop_the_others(self):
        p, answer = self.put("b.jsonl", [CLAIM, {**CLAIM, "id": "2"}, {**CLAIM, "id": "3"}], True), {}
        def world(_s, claim):
            if claim["id"] == answer.get("odd"): return None.get("secret-host")
            return dict(GOOD), "{}"
        self.world = world; answer["odd"] = "2"; code, out, _ = self.cli("check-batch", self.c, p, "--ledger", self.led)
        self.assertEqual((code, [json.loads(x)["verdict"] for x in out.splitlines()]), (1, ["pass", "blocked", "pass"])); self.assertIn("AttributeError", out); self.assertNotIn("secret", out)
        answer["odd"] = "1"; code, out, _ = self.cli("recheck", self.led); self.assertEqual((code, [json.loads(x)["type"] for x in out.splitlines()]), (1, ["recheck_blocked", "late_arrival", "reconfirmed"]))
        self.assertEqual(json.loads(self.cli("report", self.led)[1])["could_not_be_read_again"], 1)
    def test_a_mistake_in_a_reader_does_not_stop_the_others(self):
        p, right = self.put("b.jsonl", [CLAIM, {**CLAIM, "id": "2"}, {**CLAIM, "id": "3"}], True), []
        def world(_s, claim): return (dict(GOOD), "{}") if right or claim["id"] != "2" else 1 / 0
        self.world = world; code, out, _ = self.cli("check-batch", self.c, p, "--ledger", self.led); self.assertEqual((code, [json.loads(x)["verdict"] for x in out.splitlines()]), (1, ["pass", "error", "pass"])); self.assertIn("ZeroDivisionError", out)
        self.world = lambda *_: 1 / 0; code, out, _ = self.cli("recheck", self.led); self.assertEqual((code, [json.loads(x)["type"] for x in out.splitlines()]), (1, ["not_read"] * 2))
        with mock.patch("verify.cli.run", side_effect=sqlite3.OperationalError("disk full")), self.assertRaises(sqlite3.OperationalError): self.cli("check-batch", self.c, p, "--ledger", self.led)
    def test_a_folder_nobody_can_write_to(self):
        p = self.put("b.jsonl", [CLAIM], True); self.cli("check", self.c, self.claim, "--ledger", self.led); runs = self.cli("ledger", self.led)[1]
        for a in (("check", self.c, self.claim, "--ledger", self.led), ("check-batch", self.c, p, "--ledger", self.led), ("recheck", self.led)):
            code, _, err = self.cli(*a, "--raw", self.c); self.assertEqual(code, 2, a); self.assertIn("cannot write to", err)
        with mock.patch("os.access", return_value=False): self.assertEqual(self.cli("check", self.c, self.claim, "--ledger", self.led, "--raw", self.d)[0], 2)
        self.assertEqual(self.cli("ledger", self.led)[1], runs)
    def test_register_first(self):
        self.assertEqual(self.cli("register", self.c, "--ledger", self.led)[0], 0); self.assertEqual(self.cli("register", self.c, "--ledger", self.led)[0], 0)
        self.assertEqual(self.cli("register", self.put("d.json", make()), "--ledger", self.led)[0], 2)           # same version, another body
        later = self.put("k.json", {**CLAIM, "acted_at": datetime.now(timezone.utc).isoformat()})
        self.assertEqual(json.loads(self.cli("check", self.c, later, "--ledger", self.led)[1])["independence"], "full")
    def test_one_bad_line_does_not_stop_a_batch(self):
        p = os.path.join(self.d, "batch.jsonl")
        with open(p, "w") as f: f.write("\n".join([*(json.dumps({**CLAIM, "actor": a}) for a in (None, ["x"], "")), "{", "[1]", "[" * 100_000, json.dumps(CLAIM)]))
        code, out, _ = self.cli("check-batch", self.c, p, "--ledger", self.led); self.assertEqual((code, [json.loads(x)["verdict"] for x in out.splitlines()]), (1, ["bad_claim"] * 6 + ["pass"]))
        self.assertEqual(self.cli("check", self.c, self.put("a.json", {**CLAIM, "actor": None}), "--ledger", self.led)[0], 2)
    def test_no_ledger_is_made_by_looking_at_one(self):
        for a in (("ledger", self.led), ("ledger", "export", self.led), ("push", self.led, "--to", "https://x.invalid")): self.assertEqual(self.cli(*a)[0], 2, a); self.assertFalse(os.path.exists(self.led))
    def test_no_tracebacks(self):
        self.cli("check", self.c, self.claim, "--ledger", self.led); self.assertEqual(self.cli("recheck", self.led, "--days", "9" * 30)[0], 0)
        bad = os.path.join(self.d, "bad.json")
        with open(bad, "w") as f: f.write("{")
        for a in (("try", self.c, "--example", bad), ("try", self.c, "--example", self.put("e1.json", {"claim": CLAIM})), ("try", self.c, "--example", self.put("e2.json", [1])), ("backtest", self.c, bad), ("backtest", self.c, self.put("e3.jsonl", [{"claim": CLAIM}], True)),
                  ("traces", "langsmith", bad), ("traces", "temporal", self.put("two.json", EXPORTS["temporal"]["events"] * 2))): self.assertEqual(self.cli(*a)[0], 2, a)
    def test_a_map_that_fits_nothing_is_not_all_verified(self):
        p = self.put("t.jsonl", EXPORTS["langsmith"], True); Ledger(self.led); right = {**MAP, "claim": {"amount": "/input/amount"}}; self.world.fields["r.amount"] = 5
        for m in ({**right, "tool": "refnud"}, {**right, "claim": {"amount": "/input/amuont"}}, [right, {**right, "tool": "refnud"}]):
            f = self.put("m.json", m); self.assertEqual(self.cli("traces", "langsmith", p, "--map", f)[0], 1 if m != {**right} else 0, m); self.assertEqual(self.cli("traces", "langsmith", p, "--map", f, "--ledger", self.led)[0], 1, m)
        self.assertIn("no call of refnud", self.cli("traces", "langsmith", p, "--map", f)[2])
        # one call was done and gave no value: nobody can say it was verified
        half = [{**EXPORTS["langsmith"][0], "child_runs": [EXPORTS["langsmith"][0]["child_runs"][0], {**EXPORTS["langsmith"][0]["child_runs"][0], "id": "z", "outputs": {}}]}]
        self.assertEqual(self.cli("traces", "langsmith", self.put("h.jsonl", half, True), "--map", self.put("m2.json", {**MAP, "claim": {"id": "/output/id"}}))[0], 1)
        p, m, out = self.put("h.jsonl", half, True), self.put("m2.json", {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}), os.path.join(self.d, "o.jsonl")
        self.cli("traces", "langsmith", p, "--map", m, "--out", out); self.assertEqual(self.cli("check-batch", self.c, out, "--ledger", self.led)[0], 0); self.assertEqual(self.cli("traces", "langsmith", p, "--map", m, "--ledger", self.led)[0], 1)
    def test_backtest_lint_try(self):
        self.assertEqual(self.cli("lint", self.c)[0], 0); self.assertEqual(self.cli("lint", self.c, self.put("w.json", make(postconditions=[{"path": "r.state", "op": "exists"}])))[0], 1)
        good = {"claim": CLAIM, "fields": GOOD}
        self.assertEqual(self.cli("backtest", self.c, self.put("h.jsonl", [good], True))[0], 0); self.assertEqual(self.cli("backtest", self.c, self.put("e.jsonl", [], True))[0], 1)
        self.assertEqual(self.cli("backtest", self.c, self.put("b.jsonl", [{**good, "truth": "bad"}], True))[0], 1)
        self.assertEqual(self.cli("try", self.c, "--example", self.put("x.json", good))[0], 0); self.assertEqual(self.cli("try", self.c, "--example", self.put("y.json", {**good, "fields": {}}))[0], 2)
    def test_traces(self):
        p, m, out = self.put("t.jsonl", EXPORTS["langsmith"], True), self.put("m.json", {**MAP, "claim": {"id": "/output/id", "amount": "/input/amount"}}), os.path.join(self.d, "claims.jsonl")
        code, text, _ = self.cli("traces", "langsmith", p); self.assertEqual((code, json.loads(text)["tools"]["refund"]), (1, {"calls": 3, "errors": 1}))
        self.assertEqual(self.cli("traces", "langsmith", p, "--map", m, "--out", out)[0], 0)
        self.assertEqual(self.cli("traces", "langsmith", p, "--map", m, "--ledger", self.led)[0], 2); self.assertFalse(os.path.exists(self.led))      # a mistyped path makes no new ledger
        Ledger(self.led); self.assertEqual(self.cli("traces", "langsmith", p, "--map", m, "--ledger", self.led)[0], 1)
        self.world.fields["r.amount"] = 5
        self.assertEqual(self.cli("check-batch", self.c, out, "--ledger", self.led)[0], 0); self.assertEqual(self.cli("traces", "langsmith", p, "--map", m, "--ledger", self.led)[0], 0)
        self.assertEqual(self.cli("traces", "langsmith", self.put("n.json", []))[0], 1)
    def test_a_page_that_is_missing(self):
        run_ = EXPORTS["langsmith"][0]; page = lambda n: {"runs": [run_], "cursors": {"next": n}}
        for doc, code in ([page("x")], 2), ([page(None), page("x")], 2), ([page("x"), page(None)], 1), ([{"object": "list", "data": [], "has_more": True}], 2), ([page(None)], 1):
            got = self.cli("traces", "langsmith", self.put("p.json", doc)); self.assertEqual((got[0], "name a next one" in got[2]), (code, code == 1 and len(doc) == 2), doc)
        h = EXPORTS["temporal"]["events"]; cut = {"events": h[:4], "nextPageToken": "x"}
        for doc in (cut, [cut, {"events": h[4:]}]): got = self.cli("traces", "temporal", self.put("h.json", doc)); self.assertEqual(got[0], 2); self.assertIn("put their events in one list", got[2])
        self.assertIn("cursor", self.cli("traces", "braintrust", self.put("b.json", {**EXPORTS["braintrust"], "cursor": "x"}))[2])
    def test_line_ends_in_a_text(self):
        calls = [{**EXPORTS["langsmith"][0]["child_runs"][0], "id": str(n), "inputs": {"note": "a\u2028b\u0085c"}} for n in range(2)]; p = os.path.join(self.d, "u.jsonl")
        with open(p, "w", encoding="utf-8") as f: f.writelines(json.dumps(c, ensure_ascii=False) + "\r\n" for c in calls)
        self.assertEqual(json.loads(self.cli("traces", "langsmith", p)[1])["calls"], 2)
    def test_no_traceback_for_an_odd_file(self):
        Ledger(self.led); bad = [self.put(f"o{n}.json", v) for n, v in enumerate((5, None, [], "x", *({**make(), k: v} for k, v in (("scope", 5), ("scope", [["a"]]), ("id", ["a"]), ("version", None), ("owner", {}), ("subject_present", ["r.found"]), ("subject_ref", 5)))
                                                                                 , make(postconditions=[{"path": ["r.state"], "op": "eq", "value": 1}]), make(postconditions=[{"path": "r.state", "op": ["eq"], "value": 1}])))]
        for name, raw in (("u16", json.dumps(make()).encode("utf-16")), ("latin", '{"id": "\u00f6"}'.encode("latin-1")), ("deep", b"[" * 200000)):
            bad.append(os.path.join(self.d, name))
            with open(bad[-1], "wb") as f: f.write(raw)
        for p in bad:
            self.assertIn(self.cli("validate", p)[0], (1, 2), p)
            for a in (("lint", p), ("register", p, "--ledger", self.led)): self.assertEqual(self.cli(*a)[0], 2, a)
        self.assertEqual(self.cli("try", self.c, "--example", bad[-1])[0], 2); self.assertEqual(self.cli("backtest", self.c, bad[-1])[0], 2)
        bom = os.path.join(self.d, "bom.json")
        with open(bom, "w", encoding="utf-8-sig") as f: json.dump(make(), f)
        self.assertEqual((self.cli("validate", bom)[0], self.cli("lint", bom)[0]), (0, 0))
        t = self.put("t.jsonl", EXPORTS["langsmith"], True)
        with open(bom, "w", encoding="utf-8-sig") as f: json.dump(EXPORTS["langsmith"], f)
        self.assertEqual(self.cli("traces", "langsmith", bom)[1], self.cli("traces", "langsmith", self.put("no-bom.json", EXPORTS["langsmith"]))[1])
        for m in (5, None, [[]], ["x"]): self.assertEqual(self.cli("traces", "langsmith", t, "--map", self.put("m.json", m))[0], 2, m)
        for doc in ({"resourceSpans": [{"scopeSpans": 5}]}, {"resourceSpans": [{"scopeSpans": [{"spans": ["x"]}]}]}): self.assertEqual(self.cli("traces", "openinference", self.put("s.json", doc))[0], 2, doc)
        for no in (t, self.d):
            for a in (("ledger", no), ("report", no), ("recheck", no), ("ledger", "export", no)): self.assertEqual(self.cli(*a)[0], 2, a)
    def test_errors_nobody_foresaw_are_not_hidden(self):
        for e in (OSError("disk"), sqlite3.OperationalError("disk I/O error")):
            with mock.patch("verify.cli.command", side_effect=e), self.assertRaises(type(e)): cli.main([])
    def test_the_key_is_never_printed(self):
        self.cli("check", self.c, self.claim, "--ledger", self.led)
        for key, code in (("top-secret\n", 0), (" top-secret ", 0), ("top\nsecret", 2), ("top-secr\u00e9t", 2), ("\n", 2)):
            with mock.patch.dict(os.environ, VERIFY_HOSTED_KEY=key), mock.patch("verify.push.push", return_value={"pushed": 0, "head": ""}) as push: got = self.cli("push", self.led, "--to", "https://x.invalid")
            self.assertEqual(got[0], code, repr(key)); self.assertNotIn("secr", got[1] + got[2])
            if code: push.assert_not_called()
            else: push.assert_called_once_with(self.led, "https://x.invalid", "top-secret")
        with mock.patch.dict(os.environ, VERIFY_HOSTED_KEY="k"):
            for to in ("https://me:top-secret@x.invalid", "https://x.invalid/?key=top-secret", "https://x.invalid/#top-secret"): code, out, err = self.cli("push", self.led, "--to", to); self.assertEqual(code, 2); self.assertNotIn("secret", out + err); self.assertIn("the address alone", err)
    def test_the_key_stays_with_the_host_it_is_for(self):
        import http.server
        seen = []; self.cli("check", self.c, self.claim, "--ledger", self.led)
        class There(http.server.BaseHTTPRequestHandler):
            def do_GET(self): seen.append(self.path); self.send_response(302); self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/stolen"); self.end_headers()
            def log_message(self, *a): pass
        there = http.server.HTTPServer(("127.0.0.1", 0), There); t = threading.Thread(target=there.serve_forever, daemon=True); t.start(); self.addCleanup(there.server_close); self.addCleanup(there.shutdown)
        with mock.patch.dict(os.environ, VERIFY_HOSTED_KEY="k"): code, _, err = self.cli("push", self.led, "--to", f"http://127.0.0.1:{there.server_port}")
        self.assertEqual((code, seen), (2, ["/v1/verify-chain"])); self.assertIn("302", err)
    def test_a_zendesk_token_that_was_pasted_badly(self):
        from verify import zendesk
        for token, own, said in (("top\nsecret", "", "no token has"), ("fine", "top\nsecret", "no token has"), (" top-secret\n", "", None)):
            with mock.patch.dict(os.environ, ZENDESK_SUBDOMAIN="x", ZENDESK_AGENT_OAUTH=token, ZENDESK_VERIFY_TOKEN=own), mock.patch("verify.zendesk.zd_http") as made, mock.patch("verify.zendesk.run", side_effect=SystemExit("ran")), mock.patch("os.makedirs"):
                with self.assertRaises(SystemExit) as e: zendesk.main()
            if said: self.assertIn(said, str(e.exception)); self.assertNotIn("secret", str(e.exception)); made.assert_not_called()
            else: made.assert_called_once_with("x", "Bearer top-secret")
    def test_a_ledger_that_is_damaged_or_in_use(self):
        self.cli("check", self.c, self.claim, "--ledger", self.led); other = os.path.join(self.d, "other.db"); con = sqlite3.connect(other); con.execute("CREATE TABLE event (x)"); con.commit(); con.close()
        self.assertEqual(self.cli("ledger", other)[0], 2)
        os.remove(other); con = sqlite3.connect(self.led); con.execute("VACUUM INTO ?", (other,)); con.close()
        with open(other, "rb") as f: whole = f.read()
        with open(other + "2", "wb") as f: f.write(whole)
        con = sqlite3.connect(other + "2"); con.execute("INSERT INTO run SELECT NULL, contract_id, contract_version, subject_ref, actor, started_at FROM run"); con.commit(); con.close()
        code, _, err = self.cli("ledger", other + "2"); self.assertEqual(code, 1); self.assertIn("something else about None", err)
        self.assertIn(b"CREATE TABLE", whole); self.assertIn(b"pay:1", whole); self.assertEqual(self.cli("ledger", other)[0], 0)
        for i, damaged in enumerate((whole.replace(b"CREATE TABLE", b"CREATE TABLR"), whole.replace(b"CREATE TABLE", b"CREATE \xb8ABLE"), whole[:5000], whole.replace(b"pay:1", b"pa\xb8:1"))):
            one = os.path.join(self.d, f"damaged{i}.db")   # a name of its own: a lock on the one before it would be the reason
            with open(one, "wb") as f: f.write(damaged)
            for a in (("ledger", one), ("report", one)): code, _, err = self.cli(*a); self.assertEqual(code, 2, a); self.assertNotIn("locked", err); self.assertNotIn("pa\ufffd", err)
        from verify import cli
        led = mock.Mock(**{"db.execute.return_value.fetchone.return_value": ("*** in database main ***\nTree 4 page 29: Offset 14 out of range",)})   # one line for the user
        with self.assertRaisesRegex(sqlite3.DatabaseError, "^malformed: Tree 4 page 29: Offset 14 out of range$"): cli.whole(led)
        # an index that leaves a run out: the report reads by it, and the comparison does not
        con = sqlite3.connect(other); size, page = con.execute("PRAGMA page_size").fetchone()[0], con.execute("SELECT rootpage FROM sqlite_master WHERE name = 'sqlite_autoindex_verdict_1'").fetchone()[0]
        rid = con.execute("SELECT run_id FROM verdict").fetchone()[0].encode(); con.close(); at = whole.index(rid, (page - 1) * size, page * size); one = os.path.join(self.d, "index.db")
        with open(one, "wb") as f: f.write(whole[:at + 15] + (b"1" if whole[at + 15:at + 16] == b"0" else b"0") + whole[at + 16:])
        for a in (("ledger", one), ("report", one), ("recheck", one)): code, _, err = self.cli(*a); self.assertEqual(code, 2, a); self.assertIn("malformed", err); self.assertEqual(len(err.splitlines()), 1, err)
        for why in ("database is locked", "database disk image is malformed", "attempt to write a readonly database", "table run has no column named x", "table run has 7 columns but 6 values were supplied", "unsupported file format", "Could not decode to UTF-8 column 'verdict'"):
            with mock.patch("verify.cli.command", side_effect=sqlite3.DatabaseError(why)), contextlib.redirect_stderr(io.StringIO()) as err: self.assertEqual(cli.main([]), 2)
            self.assertIn(why, err.getvalue())
        with mock.patch("verify.cli.command", side_effect=sqlite3.DatabaseError("Could not decode to UTF-8 column 'payload_json' with text '{\"name\": \"Ana Lee\"}'")), contextlib.redirect_stderr(io.StringIO()) as err: self.assertEqual(cli.main([]), 2)
        self.assertIn("payload_json", err.getvalue()); self.assertNotIn("Ana", err.getvalue())
    def test_an_export_over_the_ledger(self):
        self.assertEqual(self.cli("check", self.c, self.put("k.json", CLAIM), "--ledger", self.led)[0], 0); link = os.path.join(self.d, "link"); os.symlink(self.led, link)
        con = sqlite3.connect(self.led); con.execute("PRAGMA journal_mode=WAL"); con.execute("BEGIN IMMEDIATE"); con.execute("CREATE TABLE IF NOT EXISTS t (x)"); con.commit(); self.assertTrue(os.path.exists(self.led + "-wal"))
        for out in (self.led, link, self.led + "-wal"): self.assertEqual(self.cli("ledger", "export", self.led, out)[0], 2, out)
        con.close()
        self.assertEqual(self.cli("ledger", self.led)[0], 0); out = os.path.join(self.d, "a.jsonl"); self.assertEqual([self.cli("ledger", "export", self.led, out)[0] for _ in "12"], [0, 0]); self.assertEqual(self.cli("ledger", "verify", out)[0], 0)
    def test_a_push_that_fails_says_why(self):
        Ledger(self.led); no = urllib.error.HTTPError("https://x.invalid/v1", 401, "Unauthorized", {}, io.BytesIO(b""))
        with mock.patch.dict(os.environ, {"VERIFY_HOSTED_KEY": "k"}):
            for e, said in ((no, "401 Unauthorized"), (urllib.error.URLError("refused"), "refused"), (TimeoutError("timed out"), "timed out"), (ValueError("no JSON"), "no JSON"), (KeyError("head"), "does not answer like a ledger")):
                with mock.patch("verify.push._call", side_effect=e): code, _, err = self.cli("push", self.led, "--to", "https://x.invalid"); self.assertEqual(code, 2); self.assertIn(said, err); self.assertNotIn("Traceback", err)
    def test_a_refused_push_passes_the_reason_on_but_not_the_key(self):
        Ledger(self.led)
        for body, said in ((b'{"error": "nothing was stored"}\x1b[2J', "nothing was stored"), (b"you sent top-secret", "you sent ..."), (b"x" * 495 + b"top-secret", "xxx")):
            no = urllib.error.HTTPError("https://x.invalid/v1", 400, "Bad Request", {}, io.BytesIO(body))
            with mock.patch.dict(os.environ, {"VERIFY_HOSTED_KEY": "top-secret"}), mock.patch("verify.push._call", side_effect=no): code, _, err = self.cli("push", self.led, "--to", "https://x.invalid")
            self.assertEqual(code, 2); self.assertIn(said, err); self.assertNotIn("top-", err); self.assertNotIn("\x1b", err); self.assertEqual(err.count("\n"), 1)
    def test_a_ledger_that_was_damaged(self):
        self.assertEqual(self.cli("check", self.c, self.put("k.json", CLAIM), "--ledger", self.led)[0], 0)
        led = Ledger(self.led)
        for sql, said in (("DELETE FROM event WHERE type = 'action_claimed'", "not_read"), ("UPDATE event SET payload_json = '{'", "not JSON")):      # it is named, not passed over
            led.db.execute(sql); led.db.commit(); code, out, err = self.cli("recheck", self.led, "--days", "1"); self.assertNotEqual(code, 0); self.assertIn(said, out + err)
    def test_a_correction_that_was_not_written_down(self):
        self.assertEqual(self.cli("check", self.c, self.put("k.json", CLAIM), "--ledger", self.led)[0], 0); rid = after.standing(Ledger(self.led))[0]["run_id"]; self.world.fields = Blocked("down")
        self.assertIn("was not written down", self.cli("recheck", self.led, "--run", rid, "--correction", "wrong account")[2])
    def test_a_report_on_a_changed_ledger_says_so(self):
        self.assertEqual(self.cli("check", self.c, self.put("k.json", CLAIM), "--ledger", self.led)[0], 0); self.assertEqual(self.cli("report", self.led)[2], "")
        led = Ledger(self.led); led.db.execute("UPDATE verdict SET verdict = 'fail'"); led.db.commit(); self.assertIn("was changed", self.cli("report", self.led)[2])


if __name__ == "__main__": unittest.main()
