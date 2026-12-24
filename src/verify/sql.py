"""Verify reader for any SQL database, described in the contract. SQLite needs nothing; PostgreSQL needs psycopg
(pip install 'verify-outcomes[postgres]').

    "target_system": "sql",
    "source": {"dsn_env": "SHOP_VERIFY_DSN",
               "query": "SELECT status AS \\"order.status\\", total AS \\"order.total\\" FROM orders WHERE id = :order_id"}

One SELECT that returns one row for the record. The column names are the scope paths. :name comes from the claim and is
always bound, never pasted. No row: the record is absent. Two rows: blocked, because the contract does not say which.
The connection is read-only, but use a database role that can only read, and that the acting agent does not have.
"""
import datetime, decimal, json, math, os, re, sqlite3, time, uuid
from .core import Blocked
from .rest import ENV_NAME

TEMPLATE = ({"id": "order.paid.sql", "version": "1.0.0", "owner": "finance", "target_system": "sql", "subject_ref": "order:{order_id}", "subject_present": "order.status",
             "source": {"dsn_env": "SHOP_VERIFY_DSN", "query": 'SELECT status AS "order.status", total AS "order.total" FROM orders WHERE id = :order_id'},
             "preconditions": [], "postconditions": [{"path": "order.status", "op": "eq", "value": "paid"}, {"path": "order.total", "op": "eq", "value": "{total}"}], "forbidden": [],
             "required_level": "L2", "settle_window_s": 1.0, "max_attempts": 3, "scope": ["order.status", "order.total"]},
            {"actor": "finance-agent", "order_id": "o_1", "total": 42.5})
PARAM = re.compile(r"(?<![:\w]):([A-Za-z_]\w*)")   # :name, not ::cast
QUOTED = re.compile(r"""'(?:[^']|'')*'|"(?:[^"]|"")*"|`[^`]*`""")   # a text or a quoted name
TIMEOUT_S = 20


def problems(c):
    s = c.get("source")
    if not isinstance(s, dict): return ["source is required when target_system is sql"]
    errs = [f"source: unknown field {k!r}" for k in s if k not in ("dsn_env", "query")]
    if not ENV_NAME.match(str(s.get("dsn_env", ""))): errs.append("source.dsn_env must be an environment variable with VERIFY in its name")
    q = s.get("query")
    if not isinstance(q, str) or not re.match(r"\s*(SELECT|WITH)\b", q, re.I): errs.append("source.query must be one SELECT")
    else:
        bare = QUOTED.sub("''", q)
        if ";" in bare.rstrip().rstrip(";"): errs.append("source.query must be one statement")
        elif "--" in bare or "/*" in bare: errs.append("source.query must not hold comments: they can hide the claim field")
        elif any(map(PARAM.search, QUOTED.findall(q))): errs.append("source.query: write a text that has :name in it as a claim field, not as a literal")
        elif not PARAM.search(bare): errs.append("source.query must name the record with a claim field, such as :order_id")
    return errs


def _plain(v):
    if isinstance(v, decimal.Decimal) and v.is_finite():
        v = int(v) if v.adjusted() < 100 and v == v.to_integral_value() else float(v) if decimal.Decimal(str(float(v))) == v else str(v)   # no digit lost
    if v is None or isinstance(v, (bool, int, str)) or (isinstance(v, float) and math.isfinite(v)): return v
    if isinstance(v, datetime.time) and v.tzinfo: raise Blocked("sql: a time with a zone but no date cannot be compared")
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)): return v.isoformat()
    if isinstance(v, uuid.UUID): return str(v)
    raise Blocked(f"sql: a column holds a {type(v).__name__}, which cannot be compared")


def _sqlite(path, query, args):
    from urllib.parse import quote
    db = sqlite3.connect(f"file:{quote(path)}?mode=ro", uri=True, timeout=TIMEOUT_S)
    end = time.monotonic() + TIMEOUT_S
    db.set_progress_handler(lambda: time.monotonic() > end, 10_000)   # the timeout above is only for locks
    try:
        try: db.execute("EXPLAIN " + query)
        except sqlite3.ProgrammingError: pass   # it asks for the claim. In "SELECT 1 AS [:order_id]" the claim is only a name
        else: raise Blocked("sql: the query does not use the claim")
        cur = db.execute(query, args)
        return [d[0] for d in cur.description], cur.fetchmany(2)
    finally: db.close()


def _postgres(dsn, query, args):
    import psycopg
    with psycopg.connect(dsn, connect_timeout=TIMEOUT_S) as db:   # no options= here: it would replace the operator's own (search_path, role)
        db.read_only = True
        if db.execute("SHOW statement_timeout").fetchone()[0] == "0": db.execute(f"SET LOCAL statement_timeout = {TIMEOUT_S * 1000}")
        cur = db.execute(PARAM.sub(r"%(\1)s", query.replace("%", "%%")), args)
        return [d.name for d in cur.description], cur.fetchmany(2)


def make_reader(contract, env=os.environ):
    s, scope = contract["source"], contract["scope"]
    dsn = env.get(s["dsn_env"])
    if not dsn: raise SystemExit(f"Set {s['dsn_env']} (sqlite:///path or postgresql://…, with a role that can only read).")
    if dsn.startswith("sqlite:///"): run, where = _sqlite, dsn[len("sqlite:///"):]
    elif re.match(r"postgres(ql)?://", dsn):
        try: import psycopg  # noqa: F401
        except ImportError: raise SystemExit("PostgreSQL needs psycopg: pip install 'verify-outcomes[postgres]'")
        run, where = _postgres, dsn
    else: raise SystemExit(f"{s['dsn_env']} must start with sqlite:/// or postgresql://")
    names = set(PARAM.findall(s["query"]))

    def reader(_unused, claim):
        args = {n: claim[n] for n in names}
        if any(isinstance(v, bool) or not isinstance(v, (str, int, float)) for v in args.values()): raise Blocked("sql: a claim field in the query must be text or a number")
        try: columns, rows = run(where, s["query"], args)
        except Blocked: raise
        except Exception as e: raise Blocked(f"sql: the query failed ({type(e).__name__})")   # the message can hold data or the host
        if not rows: return {}, "no row"
        if len(rows) > 1: raise Blocked("sql: more than one row; the query must name one record")
        row = dict(zip(columns, rows[0]))
        if len(row) < len(columns) or set(scope) - set(row): raise Blocked(f"sql: the query must return each column of the scope once: {', '.join(scope)}")
        fields = {p: _plain(row[p]) for p in scope}
        return fields, json.dumps(fields, sort_keys=True)
    return reader


def check():
    import tempfile
    path = os.path.join(tempfile.mkdtemp(), "shop.db")
    with sqlite3.connect(path) as db: db.executescript("CREATE TABLE orders(id TEXT, status TEXT, total REAL); INSERT INTO orders VALUES ('o1','paid',42.5),('o2','open',7),('o2','open',8)")
    db.close()
    c = {"scope": ["order.status", "order.total"], "source": {"dsn_env": "SHOP_VERIFY_DSN", "query": 'SELECT status AS "order.status", total AS "order.total" FROM orders WHERE id = :order_id'}}
    assert problems(c) == []
    r = make_reader(c, {"SHOP_VERIFY_DSN": f"sqlite:///{path}"})
    assert r(None, {"order_id": "o1"})[0] == {"order.status": "paid", "order.total": 42.5}
    assert r(None, {"order_id": "' OR 1=1 --"}) == ({}, "no row")
    try: r(None, {"order_id": "o2"}); assert False
    except Blocked: pass
    print("sql adapter offline check: ok")
