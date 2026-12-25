"""Verify core: contracts -> independent readback -> 5 verdicts -> hash-chained ledger."""
import contextlib, sqlite3, json, hashlib, http.client, math, operator, os, re, time, uuid
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation

def now(): return datetime.now(timezone.utc).isoformat()

class Blocked(Exception):
    """Readback impossible (auth, outage, rate limit). retry_after: seconds the system asked us to wait."""
    def __init__(self, msg, retry_after=None):
        super().__init__(msg); self.retry_after = retry_after

# ---------------- evaluation ----------------
NUMBER = re.compile(r"\s*[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\s*", re.A)
TIME = re.compile(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d)(?::(\d\d)(?:\.(\d{1,9}))?)?(Z|[+-]\d\d(?::?\d\d)?)?)?", re.A)

def _number(v):
    """A number, or a text that is one ("749.95": money arrives as text from many APIs), exactly. Else None."""
    if isinstance(v, bool) or not isinstance(v, (int, float, str)) or (isinstance(v, str) and not NUMBER.fullmatch(v)): return None
    try: n = Decimal(v) if isinstance(v, float) and abs(v) >= 2**53 else Decimal(str(v))   # 0.1 is "0.1"; a large float is a whole number
    except InvalidOperation: return None
    return n if n.is_finite() else None

def _time(v):
    """An ISO text as a date, a time without a zone, or a moment. Else None. (Python 3.10 reads fewer forms by itself.)"""
    m = TIME.fullmatch(v) if isinstance(v, str) else None
    if not m: return None
    day, minute, second, part, zone = m.groups()
    if (part or "")[6:].strip("0"): raise TypeError             # finer than Python can hold
    if zone: zone = "+00:00" if zone == "Z" else f"{zone[:3]}:{zone[3:].strip(':') or '00'}"
    try: return datetime.fromisoformat(f"{day}T{minute}:{second or '00'}.{(part or '').ljust(6, '0')}{zone or ''}") if minute else date.fromisoformat(day)
    except ValueError: return None

def _pair(a, b, order=False):
    """Two values as numbers or as times of one kind; as they are when only equality is asked. TypeError when that
    would be a guess: a guess can become a false pass."""
    if a is None or b is None or (type(a) is type(b) is bool or type(a) is type(b) is str and a == b) and not order: return a, b
    if isinstance(a, bool) or isinstance(b, bool): raise TypeError
    x, y = _number(a), _number(b)
    if x is not None and y is not None:
        if not order and type(a) is type(b) is str:
            if x == y: raise TypeError                         # "7" and "007": one number, but perhaps two ids
            return a, b
        return x, y
    x, y = _time(a), _time(b)
    if x is not None and y is not None:
        if type(x) is not type(y) or (getattr(x, "tzinfo", None) is None) != (getattr(y, "tzinfo", None) is None): raise TypeError
        return x, y
    if order: raise TypeError                                  # letters have an order too, but not the one that is meant
    return a, b

def _op(compare, order=False): return lambda a, b: compare(*_pair(a, b, order))

def _one_of(a, b):
    """Equal to one of a list. A value that cannot be compared with one of them counts only when none is equal."""
    odd = False
    for x in b:
        try:
            if OPS["eq"](a, x): return True
        except TypeError: odd = True
    if odd: raise TypeError
    return False

def _within(a, b):
    """At most b["seconds"] before or after the moment b["of"]. Both must say their time zone."""
    if a is None: return False
    x, y = _time(a), _time(b["of"])
    if not all(isinstance(t, datetime) and t.tzinfo for t in (x, y)): raise TypeError
    return abs((x - y).total_seconds()) <= b["seconds"]

def _matches(a, b):
    if a is None: return False
    if not isinstance(a, str): raise TypeError
    return re.search(b, a) is not None

OPS = {"eq": _op(operator.eq), "ne": _op(operator.ne), "exists": lambda a, b: a is not None, "absent": lambda a, b: a is None,
       "in": _one_of, "matches": _matches, "within": _within,
       "gt": lambda a, b: a is not None and _op(operator.gt, True)(a, b), "lt": lambda a, b: a is not None and _op(operator.lt, True)(a, b)}

def resolve(v, claim):
    if isinstance(v, str) and v.startswith("{") and v.endswith("}"): return claim[v[1:-1]]
    if isinstance(v, list): return [resolve(x, claim) for x in v]
    if isinstance(v, dict): return {k: resolve(x, claim) for k, x in v.items()}
    return v

TEN_YEARS = 315360000
TARGETS = ("extraction", "structure", "reproduction", "authorised_action", "task_completion")   # and durable_effect, which only re-checks can score

def checks(contract):
    """Every check of a contract, with the name of its place."""
    for g in ("preconditions", "postconditions", "forbidden"):
        for i, c in enumerate(contract.get(g, [])): yield f"{g}[{i}]", c
    for i, state in enumerate(contract.get("any_of", [])):
        for j, c in enumerate(state["checks"]): yield f"any_of[{i}].checks[{j}]", c
    for i, c in enumerate(contract.get("attribution", {}).get("checks", [])): yield f"attribution.checks[{i}]", c

def stored_contract(body):
    """A contract as a ledger holds it. Before 0.6 anything could stand under the names that mean something now, and nobody looked at it."""
    c = json.loads(body)
    a, states, stable = c.get("attribution"), c.get("any_of"), c.get("stable_for_s")
    def fits(v): return isinstance(v, list) and all(isinstance(x, dict) and "path" in x and x.get("op") in OPS for x in v)
    if not (isinstance(a, dict) and isinstance(a.get("method"), str) and fits(a.get("checks"))): c.pop("attribution", None)
    if not (isinstance(states, list) and all(isinstance(s, dict) and isinstance(s.get("name"), str) and fits(s.get("checks")) for s in states)): c.pop("any_of", None)
    if isinstance(stable, bool) or not isinstance(stable, (int, float)) or not 0 < stable <= TEN_YEARS: c.pop("stable_for_s", None)
    if not isinstance(c.get("pii_fields"), list): c.pop("pii_fields", None)
    for _, x in checks(c):
        if not isinstance(x.get("target", ""), str) or x.get("target") not in TARGETS: x.pop("target", None)
    return c

def url_id(v):
    """An id from a claim, as one piece of a URL. The actor writes the claim: "123?archived=true" is a question of its own."""
    if isinstance(v, bool) or not isinstance(v, (str, int)) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", str(v)): raise Blocked("the claim holds an id that is none: letters, digits, _ and - only")
    return str(v)

def same_record(answered, asked):
    """A provider may answer with another record than the one asked for: the one it was merged into, say."""
    if str(answered) != str(asked): raise Blocked("the answer is about another record than the claim")

def wait_for(headers):
    """Seconds from Retry-After. It can also be a date; then nobody knows how long, and the usual wait counts."""
    v = headers.get("Retry-After") or ""
    return float(v) if re.fullmatch(r"[0-9]{1,6}(\.[0-9]+)?", v) else None

def subject_field(contract): return contract.get("subject_present", "refund.amount")

def read_subject(contract, fields):
    """Blocked when a reader returned something, but not the field that says whether the record is there."""
    if fields and subject_field(contract) not in fields: raise Blocked(f"{subject_field(contract)} was not read, so nobody knows whether the record is there (the contract's subject_present)")

def _of_subject(contract, path):
    """Is this a field of the record the contract is about? Without a dot in both names nobody can tell, so yes."""
    own = subject_field(contract).split(".")
    return len(own) == 1 or "." not in path or path.split(".")[0] == own[0]

def preconditions_held(contract, fields, claim):
    """Did this readback see every precondition hold? A field nobody read, or one that cannot be compared, does not show it, and
    neither does a record that is not there: its empty fields are not "not refunded yet"."""
    there = fields.get(subject_field(contract))
    def seen(path): return path in fields and (there or (fields[path] is not None and not _of_subject(contract, path)))
    try: return all(seen(c["path"]) and bool(OPS[c["op"]](fields[c["path"]], resolve(c.get("value"), claim))) for c in contract["preconditions"])
    except TypeError: return False

def judge(contract, fields, claim, pre_held=False):
    """Everything one readback says: verdict, level, reasons and, when the contract asks for them, the end state that was
    reached, the attribution and a score per target. pre_held: an earlier readback saw the preconditions hold. They are about
    the moment of the action, so they are not asked again. Unknown fails closed."""
    hidden, unclear, scores = set(contract.get("pii_fields", [])), [], {}
    def show(c, v): return "(hidden)" if c["path"] in hidden else repr(v)
    def run(group, good=True, score=True):
        """[(check, what is wrong with it)] for each check that could be made. good: the answer that is wanted."""
        out = []
        for c in group:
            if c["path"] not in fields:                          # "must not be there" is not shown by not looking
                unclear.append(f"{c['path']} was not read"); continue
            got, want = fields[c["path"]], resolve(c.get("value"), claim)
            try: ok = bool(OPS[c["op"]](got, want)) == good
            except TypeError:
                ok = False; unclear.append(f"{c['path']} = {show(c, got)} cannot be compared ({c['op']}) with {show(c, want)}")
            else: out.append((c, None if ok else f"{c['path']} = {show(c, got)}, expected {c['op']} {show(c, want)}" if good else f"forbidden {c['path']}={show(c, got)}"))
            if score and "target" in c:
                s = scores.setdefault(c["target"], [0, 0]); s[0] += ok; s[1] += 1
        return out
    def result(verdict, level, reasons, **more): return {"verdict": verdict, "level": level, "reasons": reasons, **({"targets": scores} if scores else {}), **more}
    def absent(): return result("not_observed", "L1", [f"{contract['subject_ref'].format(**claim)} not found in system of record"])
    read_subject(contract, fields)
    if not pre_held:
        there = fields.get(subject_field(contract))              # a record that is not there says nothing about itself: it may just be late
        pre = [c for c, wrong in run([c for c in contract.get("preconditions", []) if there or not _of_subject(contract, c["path"])]) if wrong]
        if pre: return result("inapplicable", "L0", [f"precondition {c['path']}={show(c, fields.get(c['path']))}" for c in pre])
    else:
        for c in contract.get("preconditions", []):
            if "target" in c: s = scores.setdefault(c["target"], [0, 0]); s[0] += 1; s[1] += 1
    if not fields.get(subject_field(contract)): return absent()   # also when a precondition on the record could not be asked
    if unclear: raise Blocked("; ".join(unclear))
    bad = [wrong for _, wrong in run(contract.get("forbidden", []), good=False) + run(contract.get("postconditions", [])) if wrong]
    more, states, open_, missed = {}, contract.get("any_of", []), [], []
    for state in states:                                         # the valid end states: one of them must hold completely
        before, wrong = len(unclear), [w for _, w in run(state["checks"], score=False) if w]
        doubt = unclear[before:]; del unclear[before:]
        if not wrong and not doubt: more["end_state"] = state["name"]; break
        if wrong: missed.append(f"not {state['name']}: {wrong[0]}")
        else: open_ += doubt
    else:
        if open_: unclear += open_                               # it may be in that state: nobody can say it is in none
        elif states: bad += missed
    if unclear and not bad: raise Blocked("; ".join(unclear))    # what is certainly wrong stays a fail: a claim must not hide it
    if bad: return result("fail", "L2", bad + unclear)
    if "attribution" in contract:
        mark = len(unclear)
        why = [w for _, w in run(contract["attribution"]["checks"], score=False) if w] + unclear[mark:]
        more["attribution"] = {"method": contract["attribution"]["method"], "shown": not why, **({"why": why} if why else {})}
    # L4 says that the effect lasted. One readback cannot see that: `verify recheck` reaches it (after.py)
    return result("pass", "L2" if contract["required_level"] == "L4" else contract["required_level"], [], **more)

def evaluate(contract, fields, claim):
    """Returns (verdict, level, reasons). Unknown fails closed."""
    r = judge(contract, fields, claim)
    return r["verdict"], r["level"], r["reasons"]

# ---------------- ledger (doc 03) ----------------
LEDGER_SQL = """
CREATE TABLE IF NOT EXISTS contract(id TEXT, version TEXT, body_json TEXT NOT NULL, body_hash TEXT NOT NULL,
  registered_at TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY(id, version));
CREATE TABLE IF NOT EXISTS run(run_id TEXT PRIMARY KEY, contract_id TEXT NOT NULL, contract_version TEXT NOT NULL,
  subject_ref TEXT NOT NULL, actor TEXT NOT NULL, started_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS event(seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, type TEXT NOT NULL,
  at TEXT NOT NULL, clock_source TEXT NOT NULL, payload_json TEXT NOT NULL, evidence_hash TEXT, prev_hash TEXT, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS verdict(run_id TEXT PRIMARY KEY, verdict TEXT NOT NULL
  CHECK (verdict IN ('pass','fail','inapplicable','not_observed','blocked')),
  level_reached TEXT NOT NULL, independence TEXT NOT NULL, reasons_json TEXT NOT NULL, final_event_seq INTEGER NOT NULL);
"""

class Ledger:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL"); self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(LEDGER_SQL)
        try: self.db.execute("CREATE INDEX IF NOT EXISTS event_run ON event(run_id)")
        except sqlite3.OperationalError: pass                    # an older ledger that may only be read: slower, and no reason to refuse it

    def _begin_writer(self):
        """Reserve the write lock before reading the chain head, unless a transaction is already active
        (caller's transaction keeps its existing behavior). Returns True if we opened the transaction."""
        if self.db.in_transaction: return False
        self.db.execute("BEGIN IMMEDIATE")
        return True

    def _native_autocommit(self):
        """True for Python 3.12+ connections opened with autocommit=True, where commit()/rollback() are no-ops."""
        return getattr(self.db, "autocommit", None) is True

    def _commit(self, own=True, savepoint=None):
        """Legacy modes: commit the connection (including caller work). Native autocommit: COMMIT only a
        transaction we own; a caller-owned transaction stays open and only our local savepoint is released."""
        if self._native_autocommit():
            if own:
                if self.db.in_transaction: self.db.execute("COMMIT")
            elif savepoint and self.db.in_transaction:
                self.db.execute(f"RELEASE {savepoint}")
        else:
            self.db.commit()   # also ends any active savepoint, so a failed commit can still roll it back

    def _rollback(self):
        if self.db.in_transaction:
            if self._native_autocommit(): self.db.execute("ROLLBACK")
            else: self.db.rollback()

    @contextlib.contextmanager
    def snapshot(self):
        """Everything read inside is of one moment. Another process may be writing a verdict: half of it looks like a changed ledger."""
        if self.db.in_transaction: yield; return
        self.db.execute("BEGIN")
        try: yield
        finally: self._rollback()

    def event(self, run_id, type_, payload, evidence=None):
        """Append an event and commit the connection, including any pending caller work."""
        own = self._begin_writer()
        try:
            seq = self._append(run_id, type_, payload, evidence)
            self._commit(own)
            return seq
        except BaseException:
            if own: self._rollback()
            raise

    def _append(self, run_id, type_, payload, evidence=None):
        """Read head + insert; no commit. Caller must hold a write transaction."""
        prev = (self.db.execute("SELECT hash FROM event ORDER BY seq DESC LIMIT 1").fetchone() or [""])[0]
        row = dict(run_id=run_id, type=type_, at=now(), clock_source="system", payload_json=json.dumps(payload, sort_keys=True),
                   evidence_hash=hashlib.sha256(evidence.encode()).hexdigest() if evidence else None)
        h = hashlib.sha256((prev + json.dumps(row, sort_keys=True)).encode()).hexdigest()
        cur = self.db.execute("INSERT INTO event(run_id,type,at,clock_source,payload_json,evidence_hash,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?)",
                              (*row.values(), prev, h))
        return cur.lastrowid

    EVENT_KEYS = ["run_id", "type", "at", "clock_source", "payload_json", "evidence_hash"]

    def export(self, out):
        """Write every event as JSONL, then a final line with the chain head. Returns the head hash."""
        head = ""
        for seq, *row, p, h in self.db.execute("SELECT seq,run_id,type,at,clock_source,payload_json,evidence_hash,prev_hash,hash FROM event ORDER BY seq"):
            out.write(json.dumps(dict(seq=seq, **dict(zip(self.EVENT_KEYS, row)), prev_hash=p, hash=h), sort_keys=True) + "\n")
            head = h
        out.write(json.dumps({"chain_head": head}) + "\n")
        return head

    def verify_chain(self):
        """Nothing was changed: neither the chained events nor the tables that lists are made from."""
        with self.snapshot(): return self.chained() and not self.changed_rows()

    def chained(self):
        prev = ""
        for *row, p, h in self.db.execute("SELECT run_id,type,at,clock_source,payload_json,evidence_hash,prev_hash,hash FROM event ORDER BY seq"):
            keys = ["run_id", "type", "at", "clock_source", "payload_json", "evidence_hash"]
            if p != prev or any(isinstance(v, bytes) for v in row) or h != hashlib.sha256((prev + json.dumps(dict(zip(keys, row)), sort_keys=True)).encode()).hexdigest():
                return False
            prev = h
        return True

    def changed_rows(self):
        """The chain covers the events. Lists come from tables next to it: the runs for which those say something else than the
        events, as long as the chain is whole. Events from before 0.6 do not say level, independence, contract, actor and when the contract came, so there those are not compared."""
        with self.snapshot():
            claims, final = {}, {}
            for seq, run_id, type_, p in self.db.execute("SELECT seq, run_id, type, payload_json FROM event WHERE type IN ('action_claimed', 'verdict_final') ORDER BY seq"):
                if type_ == "action_claimed": claims.setdefault(run_id, p)
                else: final[run_id] = {**json.loads(p), "seq": seq}
            listed = {r: v for r, *v in self.db.execute("SELECT run_id, verdict, level_reached, independence, reasons_json, final_event_seq FROM verdict")}
            runs = {r: v for r, *v in self.db.execute("""SELECT r.run_id, r.subject_ref, r.actor, c.body_json, c.body_hash, c.registered_at, c.owner, r.contract_id, r.contract_version FROM run r
                    LEFT JOIN contract c ON c.id = r.contract_id AND c.version = r.contract_version""")}
        def held(v, column):
            """Is this what a TEXT column makes of v? How it writes a long number differs between versions of SQLite."""
            if isinstance(v, float): return math.isclose(float(column), v, rel_tol=1e-14)
            return column == (str(int(v)) if isinstance(v, int) else v)
        def same(run_id):
            subject, actor, body, body_hash, registered, *named = runs[run_id]
            contract, sha = json.loads(body), hashlib.sha256(body.encode()).hexdigest()
            if body_hash != sha or not all(held(contract[k], v) for k, v in zip(("owner", "id", "version"), named)): return False
            if run_id not in final and run_id not in listed:   # cut off halfway: claimed, and never looked at
                return run_id in claims and (len(run_id) == 8 or subject == _subject(contract, json.loads(claims[run_id])))   # 0.5 (ids of 8 signs) wrote it from the claim as Python held it, not as the event does
            verdict, level, independence, reasons, seq = listed[run_id]
            said, row = final[run_id], {"subject": subject, "verdict": verdict, "reasons": json.loads(reasons), "seq": seq, "contract_sha256": sha, "contract_registered_at": registered}
            return all(row[k] == said[k] for k in row if k in said) and all(held(said[k], v) for k, v in (("level", level), ("independence", independence), ("actor", actor)) if k in said)
        def odd(run_id):
            try: return not same(run_id)
            except (LookupError, AttributeError, TypeError, ValueError, RecursionError): return True   # not there, or not what was written
        return [r for r in dict.fromkeys([*runs, *claims, *final, *listed]) if odd(r)]

def _no_dup_pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d: raise ValueError(f"duplicate JSON key {k!r}")
        d[k] = v
    return d

def _bad_const(c): raise ValueError(f"non-standard JSON constant {c}")

def _undo_savepoint(db, name):
    """Best-effort ROLLBACK TO + RELEASE. If SQLite already rolled the transaction back (e.g. RAISE(ROLLBACK),
    disk full), the savepoint is gone and cleanup errors must not mask the original exception."""
    try:
        db.execute(f"ROLLBACK TO {name}"); db.execute(f"RELEASE {name}")
    except sqlite3.Error:
        pass

HOSTED_EXPORT_KEYS = frozenset({"payload_sha256", "tombstoned_at"})

def verify_export(lines, erased=None):
    """Check an exported JSONL ledger offline. Returns (ok, events, head). Never raises on bad input.
    Each line may be str, bytes or bytearray (bytes are decoded by json.loads; malformed bytes fail closed).

    Fails closed on: JSON syntax errors, duplicate JSON keys, non-object lines, missing/extra/mistyped
    fields, non-positive or non-strictly-increasing seq (gaps allowed; seq is SQLite-emitted metadata and
    is not part of the hash), blank lines before the chain_head line, and anything but whitespace after it.
    Trailing whitespace (including blank lines after the chain_head line) is permitted.

    A hosted ledger can erase the content of old events (payload_json null, tombstoned_at set). Their hash cannot
    be recomputed, only its place in the chain checked: anything else in such a line may have been changed. An
    export with one fails, unless the caller passes a list as `erased`; it then gets the seq of each, to report.

    LIMITATION: this checks internal integrity only (hash links and the final head matching the last
    event). It cannot authenticate who produced the export, nor prove it is complete (e.g. a truncated
    tail or a wholly re-forged chain with a matching head). Those need independently trusted evidence,
    such as a chain_head recorded out of band."""
    prev, n, head, last_seq = "", 0, None, 0
    for line in lines:
        if not isinstance(line, (str, bytes, bytearray)): return False, n, None
        if head is not None:
            if line.strip(): return False, n, None
            continue
        try:
            e = json.loads(line, object_pairs_hook=_no_dup_pairs, parse_constant=_bad_const)
        except (ValueError, RecursionError):   # JSONDecodeError and UnicodeError are ValueErrors
            return False, n, None
        if not isinstance(e, dict): return False, n, None
        if "chain_head" in e:
            # The hosted ledger adds the exporting tenant's id; nothing else may ride along.
            if set(e) - {"tenant"} != {"chain_head"} or not isinstance(e["chain_head"], str) \
                    or not isinstance(e.get("tenant", ""), str): return False, n, None
            head = e["chain_head"]
            continue
        # Hosted ledger exports add payload_sha256 and tombstoned_at (string or null); nothing else is allowed.
        keys, base = set(e), {"seq", "prev_hash", "hash", *Ledger.EVENT_KEYS}
        if not base <= keys <= base | HOSTED_EXPORT_KEYS: return False, n, None
        if any(e.get(k) is not None and not isinstance(e[k], str) for k in HOSTED_EXPORT_KEYS): return False, n, None
        seq = e["seq"]
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= last_seq: return False, n, None
        if not all(isinstance(e[k], str) for k in ("run_id", "type", "at", "clock_source", "prev_hash", "hash")): return False, n, None
        gone = erased is not None and e["payload_json"] is None and bool(e.get("tombstoned_at"))
        if not gone and not isinstance(e["payload_json"], str): return False, n, None
        if e["evidence_hash"] is not None and not isinstance(e["evidence_hash"], str): return False, n, None
        row = {k: e[k] for k in Ledger.EVENT_KEYS}
        if e["prev_hash"] != prev: return False, n, None
        if gone:
            if not re.fullmatch(r"[0-9a-f]{64}", e["hash"]): return False, n, None
            erased.append(seq)
        elif e["hash"] != hashlib.sha256((prev + json.dumps(row, sort_keys=True)).encode()).hexdigest():
            return False, n, None
        prev, n, last_seq = e["hash"], n + 1, seq
    return head is not None and head == prev, n, head

# ---------------- Verify ----------------
def claimed(v):
    """The claim fields a check's value takes, also inside a list or an object."""
    if isinstance(v, str): return {v[1:-1]} if v.startswith("{") and v.endswith("}") else set()
    return set().union(*map(claimed, v.values() if isinstance(v, dict) else v)) if isinstance(v, (list, dict)) else set()

def _subject(contract, claim):
    try: return contract["subject_ref"].format(**claim)
    except (ValueError, LookupError, TypeError, AttributeError, OverflowError) as e: raise BadClaim(f"subject_ref does not fit this claim ({type(e).__name__})")

def claim_fields(contract):
    """Claim keys the contract needs: {placeholders} in subject_ref and in check values."""
    import string
    need = {f for _, f, _, _ in string.Formatter().parse(contract["subject_ref"]) if f}
    for _, c in checks(contract): need |= claimed(c.get("value"))
    if contract.get("target_system") not in ("rest", "sql"): return need
    source = contract["source"]                                # rest: {name} in the url; sql: :name in the query
    need |= set(re.findall(r"\{(\w+)\}", source.get("url", ""))) | set(re.findall(r"(?<![:\w]):([A-Za-z_]\w*)", source.get("query", "")))
    return need


class BadClaim(ValueError): pass


def register(ledger, contract):
    """Store the contract, best before the action runs, and return when it was first stored. In the caller's transaction."""
    body = json.dumps(contract, sort_keys=True)
    body_hash = hashlib.sha256(body.encode()).hexdigest()
    ledger.db.execute("INSERT OR IGNORE INTO contract VALUES (?,?,?,?,?,?)", (contract["id"], contract["version"], body, body_hash, now(), contract["owner"]))
    stored = ledger.db.execute("SELECT body_json, body_hash, registered_at FROM contract WHERE id=? AND version=?", (contract["id"], contract["version"])).fetchone()
    if stored is None or tuple(stored[:2]) != (body, body_hash):
        raise BadClaim(f"contract {contract['id']} version {contract['version']} is already registered with a different body")
    return stored[2]

def _before_action(registered_at, claim):
    """Was the contract there before the action? None when the claim does not say when it acted. A time nobody can read, one
    without a zone or one still to come does not show it."""
    if claim.get("acted_at") is None: return None
    try: acted = _time(claim["acted_at"])
    except TypeError: return False
    return isinstance(acted, datetime) and acted.tzinfo is not None and datetime.fromisoformat(registered_at) <= acted <= datetime.fromisoformat(now())

READ_KEYS = {"stripe": "STRIPE_VERIFY_KEY", "zendesk": "ZENDESK_VERIFY_TOKEN", "hubspot": "HUBSPOT_VERIFY_TOKEN", "intercom": "INTERCOM_VERIFY_TOKEN", "shopify": "SHOPIFY_VERIFY_TOKEN"}

def shared_credential(contract, env=os.environ):
    """Is the reading credential also set as the agent's (STRIPE_AGENT_KEY for STRIPE_VERIFY_KEY)? Only what the environment
    shows: that no such variable is set does not prove that the agent has another credential."""
    s = contract["source"] if contract.get("target_system") in ("rest", "sql") else {}   # a contract of somebody's own may say anything there
    own = READ_KEYS.get(contract.get("target_system")) or s.get("dsn_env") or (s.get("auth") or {}).get("env")
    return bool(own and env.get(own)) and any(k != own and k.startswith(own.split("VERIFY")[0]) and "AGENT" in k and v == env[own] for k, v in env.items())

def keep(folder, raw):
    """Keep a provider's whole answer, named by its hash, which the ledger holds. It can hold personal data."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, hashlib.sha256(raw.encode()).hexdigest() + ".json")
    if os.path.exists(path): return
    part = f"{path}.{uuid.uuid4().hex}.part"                     # the name with the hash only ever holds the whole answer
    with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f: f.write(raw)
    os.replace(part, path)

def read_and_judge(ledger, run_id, sor_path, claim, contract, reader, again=False, pre_held=False, raw_dir=None):
    """Read the record back, up to max_attempts times, and judge it. Every attempt is an event."""
    r, wait = {"verdict": "not_observed", "level": "L1", "reasons": []}, 0 if again else contract["settle_window_s"]
    hidden, scope = set(contract.get("pii_fields", [])), contract.get("scope")
    for attempt in range(1, contract["max_attempts"] + 1):
        time.sleep(wait)
        wait = contract["settle_window_s"]
        ledger.event(run_id, "readback_started", {"attempt": attempt, **({"again": True} if again else {})})
        try:
            fields, raw = reader(sor_path, claim)
        except Blocked as e:
            ledger.event(run_id, "readback_blocked", {"error": str(e), "retry_after": e.retry_after})
            wait = min(e.retry_after if e.retry_after is not None else max(1, wait) * 2 ** attempt, 60)   # backoff, capped
            r = {"verdict": "blocked", "level": "L0", "reasons": [str(e)]}
            continue
        except BadClaim: raise
        except (OSError, http.client.HTTPException, ValueError, LookupError, AttributeError, TypeError) as e:   # a line that breaks off, a page that is no JSON, JSON of another shape
            why = f"no usable answer from the system of record ({type(e).__name__})"   # the message itself can hold the host
            ledger.event(run_id, "readback_blocked", {"error": why, "retry_after": None})
            wait = min(max(1, wait) * 2 ** attempt, 60)
            r = {"verdict": "blocked", "level": "L0", "reasons": [why]}
            continue
        if raw_dir and raw: keep(raw_dir, raw)
        given, fields = fields, {k: v for k, v in fields.items() if scope is None or k in scope or k == subject_field(contract)}   # nothing the contract does not name is kept
        ledger.event(run_id, "readback_observed", {k: "(hidden)" if (k in hidden or (scope is not None and k not in scope)) and v is not None else v for k, v in fields.items()}, evidence=raw)
        try:
            read_subject(contract, given)                        # before the others are left out: a reader with misspelled names has not read nothing
            r = judge(contract, fields, claim, pre_held)
        except Blocked as e: r = {"verdict": "blocked", "level": "L0", "reasons": [str(e)]}
        pre_held = pre_held or (bool(contract.get("preconditions")) and preconditions_held(contract, fields, claim))   # the action itself may change them: do not ask again
        if r["verdict"] not in ("not_observed", "blocked"): break   # retry only missing evidence
    return {**r, "preconditions_held": True} if pre_held and contract.get("preconditions") else r

def verify(ledger, sor_path, claim, contract, reader, actor="support-agent", independence="full"):
    """Run one verification and return (run_id, verdict, level, reasons). See run() for all it found."""
    r = run(ledger, sor_path, claim, contract, reader, actor, independence)
    return r["run_id"], r["verdict"], r["level"], r["reasons"]

def actor_of(claim):
    """Who acted, as the claim says it. BadClaim when that is there and no text."""
    a = claim.get("actor", "unknown")
    if not isinstance(a, str) or not a: raise BadClaim("actor must be text")
    return a

def _deeper(v, levels): return levels < 0 or any(_deeper(x, levels - 1) for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else ()))

def run(ledger, sor_path, claim, contract, reader, actor="support-agent", independence="full", raw_dir=None):
    """Run one verification. Returns run_id, verdict, level, reasons, independence and what judge() adds.

    Contracts are immutable per (id, version). Re-registering the same body is a no-op; a different body
    under an existing (id, version) raises BadClaim (a ValueError subclass, kept for compatibility) before
    any run or event is written. Legacy rows whose stored body differs from the canonical json.dumps form
    count as drift: publish the change under a NEW version. Stored contracts are never retroactively
    corrected or rewritten."""
    missing = sorted(claim_fields(contract) - set(claim))
    missing += sorted(k for k in claim_fields(contract) & set(claim) if claim[k] is None)   # null would equal an empty field
    if missing: raise BadClaim(f"claim is missing {', '.join(missing)} (needed by contract {contract['id']})")   # before any ledger write
    try: json.dumps(claim, ensure_ascii=False).encode()
    except UnicodeEncodeError: raise BadClaim("claim holds text that is not valid Unicode")
    claim = json.loads(json.dumps(json.loads(json.dumps(claim)), sort_keys=True))   # as the ledger will hold it: a tuple or an enum reads otherwise
    if _deeper(claim, 200): raise BadClaim("claim is nested more than 200 levels deep")   # one version of Python writes what another cannot read
    # Contract registration, run insertion and the first event are ONE atomic unit (local DB steps only, no IO).
    # Own transaction: rollback discards everything. Caller transaction: a savepoint limits the rollback so
    # unrelated pending caller writes survive; on success the commit includes caller writes (existing behavior).
    run_id = uuid.uuid4().hex[:16]
    own = ledger._begin_writer()
    if not own: ledger.db.execute("SAVEPOINT verify_start")
    try:
        registered = register(ledger, contract); pinned = _before_action(registered, claim); subject = _subject(contract, claim)
        ledger.db.execute("INSERT INTO run VALUES (?,?,?,?,?,?)", (run_id, contract["id"], contract["version"],
                          subject, actor, now()))
        ledger._append(run_id, "action_claimed", claim)       # claim recorded, never used as evidence
        ledger._commit(own, None if own else "verify_start")   # savepoint stays active through the commit
    except BaseException:
        if own: ledger._rollback()
        else: _undo_savepoint(ledger.db, "verify_start")
        raise
    r = read_and_judge(ledger, run_id, sor_path, claim, contract, reader, raw_dir=raw_dir)
    if pinned is False or shared_credential(contract): independence = "degraded"   # whoever writes the contract after the action can write it to fit
    said = {k: r[k] for k in ("end_state", "attribution", "targets", "preconditions_held") if k in r}
    if pinned is not None: said["contract_before_action"] = pinned
    # verdict_final event and verdict row commit in ONE transaction: no event without a verdict row or vice versa.
    # If a caller transaction is active at this point, a savepoint limits rollback on terminal failure.
    own = ledger._begin_writer()
    if not own: ledger.db.execute("SAVEPOINT verify_terminal")
    try:
        seq = ledger._append(run_id, "verdict_final", {"verdict": r["verdict"], "level": r["level"], "independence": independence, "reasons": r["reasons"], "subject": subject, "actor": actor, "contract_registered_at": registered,
                                                       "contract_sha256": hashlib.sha256(json.dumps(contract, sort_keys=True).encode()).hexdigest(), **said})
        ledger.db.execute("INSERT INTO verdict VALUES (?,?,?,?,?,?)", (run_id, r["verdict"], r["level"], independence, json.dumps(r["reasons"]), seq))
        ledger._commit(own, None if own else "verify_terminal")
    except BaseException:
        if own:
            ledger._rollback()
        else:
            _undo_savepoint(ledger.db, "verify_terminal")
        raise
    return {"run_id": run_id, **r, "independence": independence}


def check(contract, claim, reader, ledger="verify.db", actor=None, independence="full", raw_dir=None):
    """Python API. contract: dict or path; claim: dict; reader(sor, claim) -> (fields, raw_json).
    Returns dict with verdict, level, reasons, run_id. Only verdict == "pass" means success.
    raw_dir: keep the provider's whole answers there; the ledger holds only their hashes."""
    from . import contract as _c
    c = _c.load(contract) if isinstance(contract, str) else contract
    if not isinstance(contract, str):
        errs = _c.validate(c)
        if errs: raise ValueError("invalid contract: " + "; ".join(errs))
    led = ledger if isinstance(ledger, Ledger) else Ledger(ledger)
    r = run(led, None, claim, c, reader, actor or actor_of(claim), independence, raw_dir)
    return {**r, "ok": r["verdict"] == "pass"}
