"""The rest and sql readers against a real local web server, SQLite, and PostgreSQL when VERIFY_TEST_PG_DSN is set."""
import copy, glob, json, os, shutil, sqlite3, ssl, subprocess, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import quote, urlencode

from verify import check, cli, contract, core, mcp_server, rest, sql

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OK = {"IsClosed": True, "Status": "Closed", "Note": None, "Tags": ["a", "b"], "a/b": {"c~d": 5}}
ANSWERS = {"/case/1": (200, OK), "/case/2": (200, {**OK, "IsClosed": False}), "/case/typo": (200, {"isClosed": True, "Status": "x"}), "/case/busy": (429, {}), "/case/down": (503, {}),
           "/case/denied": (403, {}), "/case/list": (200, {**OK, "Status": ["x"]}), "/case/inf": (200, b'{"IsClosed": true, "Status": 1e999}'), "/case/html": (200, b"<html>"), "/case/big": (200, json.dumps(OK).encode() + b" " * rest.MAX_BYTES),
           "/case/error": (200, {"error": "no such case"}), "/case/null": (200, b"null"), "/case/none": (200, []), "/case/twice": (200, b'{"IsClosed": false, "IsClosed": true, "Status": "x"}'),
           "/case/deep": (200, b"[" * 200_000), "/case/wait": (429, {})}
KEY = {"SALESFORCE_VERIFY_TOKEN": "secret-token"}


class Server(BaseHTTPRequestHandler):
    seen, sent = [], 0

    def do_GET(self):
        Server.seen.append((self.path, self.headers.get("Authorization"), self.headers.get("X-Key")))
        if self.path == "/case/moved":
            self.send_response(302); self.send_header("Location", "/case/1"); self.end_headers(); return
        if self.path in ("/case/drip", "/case/endless"):      # a byte now and then; or as much as the reader takes
            self.send_response(200); self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b" " if self.path == "/case/drip" else b" " * 1_000_000); self.wfile.flush()
                    Server.sent += 1
                    if self.path == "/case/drip": time.sleep(0.1)
            except OSError: pass
            return
        status, body = ANSWERS.get(self.path, (404, {}))
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        if status == 429: self.send_header("Retry-After", "²" if self.path == "/case/wait" else "0")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        try: self.wfile.write(body)
        except OSError: pass

    def log_message(self, *a): pass


def case_contract(**source):
    c = copy.deepcopy(rest.TEMPLATES["salesforce"][0])
    c.update(settle_window_s=0, max_attempts=1)
    c["source"] = {**c["source"], "url": "http://{env:SALESFORCE_VERIFY_HOST}/case/{case}", **source}
    return c


class Rest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        cls.env = {**KEY, "SALESFORCE_VERIFY_HOST": f"127.0.0.1:{cls.server.server_port}"}
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls): cls.server.shutdown(); cls.server.server_close()

    def run_case(self, case, c=None):
        c = c or case_contract()
        with mock.patch.dict(os.environ, self.env):
            return check(c, {"case": case}, cli.reader_for(c), ledger=os.path.join(tempfile.mkdtemp(), "l.db"))

    def test_verdicts(self):
        want = {"1": "pass", "2": "fail", "999": "not_observed", "typo": "blocked", "busy": "blocked", "down": "blocked", "denied": "blocked", "list": "blocked", "inf": "blocked", "html": "blocked", "big": "blocked",
                "error": "blocked", "null": "not_observed", "none": "not_observed", "twice": "blocked", "deep": "blocked", "wait": "blocked"}
        self.assertEqual({k: self.run_case(k)["verdict"] for k in want}, want)

    def test_the_whole_answer_can_be_kept(self):
        d, c = tempfile.mkdtemp(), case_contract()
        with mock.patch.dict(os.environ, self.env): check(c, {"case": "1"}, cli.reader_for(c), ledger=os.path.join(d, "l.db"), raw_dir=os.path.join(d, "raw"))
        (name,) = os.listdir(os.path.join(d, "raw"))
        with open(os.path.join(d, "raw", name)) as f: self.assertEqual(json.load(f), ANSWERS["/case/1"][1])   # what the API sent, not what was taken from it

    def test_a_redirect_is_not_followed(self):
        Server.seen.clear()
        self.assertEqual(self.run_case("moved")["verdict"], "blocked")
        self.assertEqual([p for p, *_ in Server.seen], ["/case/moved"])

    def test_a_claim_cannot_change_the_path(self):
        Server.seen.clear()
        self.run_case("a?x=1#y z")
        self.assertEqual(Server.seen[0][0], "/case/a%3Fx%3D1%23y%20z")
        for bad in ("", ".", "..", True, ["1"], "../admin", "..\\admin", "%2e%2e", "..%2Fadmin", "a\nb", "a\x00"): self.assertEqual(self.run_case(bad)["verdict"], "blocked", bad)
        self.assertEqual(len(Server.seen), 1)

    def test_a_claim_cannot_speak_the_query_language_of_the_system(self):
        c = case_contract(url="http://{env:SALESFORCE_VERIFY_HOST}/query?q=SELECT+Status+FROM+Case+WHERE+Id='{case}'")
        Server.seen.clear()
        for bad in ("x' OR Id != '", "a b", "a&b", "a=b", "a%27", "a)", "-77", "+77", "status:paid", "1,2", "!a", "a*"): self.assertEqual(self.run_case(bad, c)["verdict"], "blocked", bad)
        self.assertEqual(Server.seen, [])
        self.run_case("500-a_b.c@d", c)
        self.assertEqual(Server.seen[0][0], "/query?q=SELECT+Status+FROM+Case+WHERE+Id='500-a_b.c%40d'")

    def test_a_null_or_broken_claim_is_refused_before_the_ledger(self):
        c = case_contract(); c["postconditions"] = [{"path": "case.status", "op": "eq", "value": "{status}"}]
        path = os.path.join(tempfile.mkdtemp(), "l.db")
        for claim in ({"case": "1", "status": None}, {"case": None, "status": "Closed"}, {"case": "1", "status": "\ud800"}, {"case": "1", "status": "Closed", "note": "\ud800"}):
            with mock.patch.dict(os.environ, self.env), self.assertRaises(core.BadClaim): check(c, claim, cli.reader_for(c), ledger=path)
        if os.path.exists(path): self.assertNotIn("INSERT INTO", "".join(sqlite3.connect(path).iterdump()).replace("INSERT INTO \"sqlite_sequence\"", ""))

    def test_a_field_that_may_be_left_out_is_empty_and_any_other_blocks(self):
        for optional, want in ((["case.status"], "pass"), ([], "blocked")):
            c = case_contract(optional=optional, fields={"case.exists": "", "case.is_closed": "/IsClosed", "case.status": "/Nope"})
            c["forbidden"] = [{"path": "case.status", "op": "eq", "value": "Reopened"}]
            self.assertEqual(self.run_case("1", c)["verdict"], want)

    def test_a_proxy_never_sees_a_request_to_this_machine(self):
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "no_proxy": "", "NO_PROXY": ""}): self.assertEqual(self.run_case("1")["verdict"], "pass")

    def test_a_slow_and_an_endless_answer_are_cut_off(self):
        with mock.patch.object(rest, "DEADLINE_S", 0.5):
            start = time.monotonic()
            self.assertEqual(self.run_case("drip")["verdict"], "blocked")
            self.assertLess(time.monotonic() - start, 5)
        with mock.patch.object(rest, "TIMEOUT_S", 0.05):
            start = time.monotonic()
            self.assertEqual(self.run_case("drip")["verdict"], "blocked")
            self.assertLess(time.monotonic() - start, 5)   # the whole answer takes 10 s
        time.sleep(0.5); Server.sent = 0
        self.assertEqual(self.run_case("endless")["verdict"], "blocked")
        self.assertLess(Server.sent, 40)   # of 100 MB

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_a_server_with_an_unknown_certificate_never_sees_the_credential(self):
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k", "-out", "c", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], cwd=d, check=True, capture_output=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        server.handle_error = lambda *a: None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{d}/c", f"{d}/k")
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        c = case_contract(url="https://{env:SALESFORCE_VERIFY_HOST}/case/{case}")
        Server.seen.clear()
        try:
            for trusted, want in ((None, "blocked"), (f"{d}/c", "pass")):
                with mock.patch.dict(os.environ, {"SSL_CERT_FILE": trusted} if trusted else {}), mock.patch.dict(self.env, {"SALESFORCE_VERIFY_HOST": f"localhost:{server.server_port}"}):
                    self.assertEqual(self.run_case("1", c)["verdict"], want)
                self.assertEqual(len(Server.seen), 1 if trusted else 0)
        finally: server.shutdown(); server.server_close()

    def test_credentials_go_in_the_right_header_and_never_in_the_ledger(self):
        for auth, want in (({"env": "SALESFORCE_VERIFY_TOKEN"}, ("Bearer secret-token", None)), ({"env": "SALESFORCE_VERIFY_TOKEN", "scheme": "Basic"}, ("Basic c2VjcmV0LXRva2Vu", None)),
                           ({"env": "SALESFORCE_VERIFY_TOKEN", "header": "X-Key"}, (None, "secret-token"))):
            Server.seen.clear()
            c, path = case_contract(auth=auth), os.path.join(tempfile.mkdtemp(), "l.db")
            with mock.patch.dict(os.environ, self.env): check(c, {"case": "1"}, cli.reader_for(c), ledger=path)
            self.assertEqual(Server.seen[0][1:], want)
            self.assertNotIn("secret", "".join(sqlite3.connect(path).iterdump()))

    def test_pointers(self):
        for p, want in (("/IsClosed", True), ("/Tags#", 2), ("/Tags/1", "b"), ("/a~1b/c~0d", 5), ("/Note", None)): self.assertEqual(rest.point(OK, p), want, p)
        for p in ("/nope", "/Tags/2", "/Tags/-1", "/Tags/01", "/Status#", "/Status/x"): self.assertIs(rest.point(OK, p), rest.ABSENT, p)

    def test_missing_host_or_key_stops_before_the_ledger(self):
        c = rest.TEMPLATES["salesforce"][0]
        with mock.patch.dict(os.environ, {"SALESFORCE_VERIFY_TOKEN": "t"}, clear=True), self.assertRaises(SystemExit): cli.reader_for(c)
        with mock.patch.dict(os.environ, {"SALESFORCE_VERIFY_TOKEN": "t", "SALESFORCE_VERIFY_HOST": "evil.example/x?"}), self.assertRaises(SystemExit): cli.reader_for(c)
        with mock.patch.dict(os.environ, {**KEY, "SALESFORCE_VERIFY_HOST": "acme.example"}), self.assertRaises(SystemExit): cli.reader_for(case_contract())   # http, to another machine

    def test_bad_contracts_are_refused(self):
        good = rest.TEMPLATES["salesforce"][0]
        self.assertEqual(contract.validate(good), [])
        host = "https://{env:SALESFORCE_VERIFY_HOST}"
        for change, why in (({"url": "https://evil.example/{case}"}, "operator sets the host"), ({"url": "https://{case}.example/"}, "operator sets the host"), ({"url": "https://{env:HOME}/{case}"}, "operator sets the host"),
                            ({"url": "https://a:b@{env:SALESFORCE_VERIFY_HOST}/{case}"}, "operator sets the host"), ({"url": host + ".evil.example/{case}"}, "operator sets the host"), ({"url": host + "/x#{case}"}, "no fragment"),
                            ({"url": host + "/{case.__class__}"}, "claim field"), ({"url": host + "/{env:X_VERIFY_HOST}/{case}"}, "claim field"), ({"url": host + "/all"}, "name the record"),
                            ({"auth": {"env": "AWS_SECRET_ACCESS_KEY"}}, "its own system"), ({"auth": {"env": "STRIPE_VERIFY_TOKEN"}}, "its own system"), ({"auth": {"env": "SALESFORCE_VERIFY_TOKEN", "scheme": "Digest"}}, "scheme"),
                            ({"auth": {"env": "SALESFORCE_VERIFY_TOKEN", "header": "Host"}}, "header name"), ({"headers": {"Authorization": "x"}}, "credentials"), ({"headers": {"host": "x"}}, "credentials"), ({"headers": {"X": "a\r\nb"}}, "headers"),
                            ({"fields": {"case.exists": ""}}, "scope differ"), ({"fields": {"case.exists": "", "case.is_closed": "", "case.status": "/Status"}}, "check a field of the record"),
                            ({"optional": ["case.is_closed", "case.status"]}, "must not be optional"), ({"optional": ["nope"]}, "optional"), ({"optional": 5}, "optional"), ({"optional": None}, "optional"), ({"method": "POST"}, "unknown field")):
            errs = contract.validate({**good, "source": {**good["source"], **change}})
            self.assertTrue(any(why in e for e in errs), (change, errs))
        self.assertTrue(contract.validate({k: v for k, v in good.items() if k != "source"}))
        self.assertTrue(contract.validate({k: v for k, v in good.items() if k != "subject_present"}))

    def test_a_claim_without_the_record_is_refused_before_the_ledger(self):
        c = {**case_contract(), "subject_ref": "case"}
        with self.assertRaises(core.BadClaim): check(c, {}, lambda *_: ({}, ""), ledger=":memory:")


class Sql(unittest.TestCase):
    ROWS = [("o1", "paid", 42.5), ("o2", "open", 7), ("twin", "paid", 1), ("twin", "paid", 1), ("nul", None, 1)]

    def verdicts(self, dsn, c=None):
        c = {**(c or sql.TEMPLATE[0]), "settle_window_s": 0, "max_attempts": 1}
        with mock.patch.dict(os.environ, {"SHOP_VERIFY_DSN": dsn}):
            r = cli.reader_for(c)
            return {i: check(c, {"order_id": i, "total": "42.50"}, r, ledger=":memory:")["verdict"] for i in ("o1", "o2", "none", "twin", "nul", "' OR '1'='1")}

    WANT = {"o1": "pass", "o2": "fail", "none": "not_observed", "twin": "blocked", "nul": "not_observed", "' OR '1'='1": "not_observed"}

    def sqlite(self):
        path = os.path.join(tempfile.mkdtemp(), "a shop?.db")
        db = sqlite3.connect(path); db.execute("CREATE TABLE orders(id TEXT, status TEXT, total REAL)"); db.executemany("INSERT INTO orders VALUES (?,?,?)", self.ROWS); db.commit(); db.close()
        return path

    def test_sqlite(self): self.assertEqual(self.verdicts(f"sqlite:///{self.sqlite()}"), self.WANT)

    def test_sqlite_is_opened_read_only_and_never_created(self):
        with self.assertRaises(sqlite3.OperationalError): sql._sqlite(self.sqlite(), "DELETE FROM orders WHERE id = :id", {"id": 1})
        gone = os.path.join(tempfile.mkdtemp(), "gone.db")
        self.assertEqual(self.verdicts(f"sqlite:///{gone}")["o1"], "blocked")
        self.assertFalse(os.path.exists(gone))

    def test_a_missing_column_blocks_and_the_error_holds_no_data(self):
        c = copy.deepcopy(sql.TEMPLATE[0]); c["source"]["query"] = 'SELECT status AS "order.status" FROM orders WHERE id = :order_id'
        self.assertEqual(self.verdicts(f"sqlite:///{self.sqlite()}", c)["o1"], "blocked")
        r = sql.make_reader({**c, "source": {**c["source"], "query": "SELECT x FROM secret_table WHERE id = :order_id"}}, {"SHOP_VERIFY_DSN": f"sqlite:///{self.sqlite()}"})
        with self.assertRaises(core.Blocked) as e: r(None, {"order_id": "1"})
        self.assertNotIn("secret_table", str(e.exception))

    def test_a_claim_field_in_the_query_must_be_text_or_a_number(self):
        r = sql.make_reader(sql.TEMPLATE[0], {"SHOP_VERIFY_DSN": f"sqlite:///{self.sqlite()}"})
        for bad in (True, None, ["o1"], {"a": 1}):
            with self.assertRaises(core.Blocked): r(None, {"order_id": bad})

    def test_a_claim_that_is_only_a_name_in_the_query_blocks(self):
        c = {**sql.TEMPLATE[0], "source": {**sql.TEMPLATE[0]["source"], "query": "SELECT status AS \"order.status\", total AS \"order.total\", 1 AS [:order_id] FROM orders WHERE id = 'o1'"}}
        self.assertEqual(set(self.verdicts(f"sqlite:///{self.sqlite()}", c).values()), {"blocked"})
        self.assertEqual(contract.validate({**c, "source": {**c["source"], "query": "SELECT 1 FROM orders WHERE id = ANY(ARRAY[:order_id, 'a]b']) AND tags[1] = 'x'"}}), [])   # PostgreSQL

    def test_a_query_without_end_is_stopped(self):
        start = time.monotonic()
        with mock.patch.object(sql, "TIMEOUT_S", 0.3), self.assertRaises(sqlite3.OperationalError):
            sql._sqlite(self.sqlite(), "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n WHERE :id = 1", {"id": 1})
        self.assertLess(time.monotonic() - start, 10)

    def test_values_keep_their_digits_and_their_moment(self):
        from datetime import datetime, time as clock, timedelta, timezone
        from decimal import Decimal
        self.assertEqual([sql._plain(Decimal(x)) for x in ("42.50", "7.00", "12345678901234567.89", "1e5000")], [42.5, 7, "12345678901234567.89", "1E+5000"])
        west = timezone(timedelta(hours=-5))
        self.assertEqual(sql._plain(datetime(9999, 12, 31, 23, 59, 59, tzinfo=west)), "9999-12-31T23:59:59-05:00")
        with self.assertRaises(core.Blocked): sql._plain(clock(10, tzinfo=west))

    def test_bad_contracts_are_refused(self):
        good = sql.TEMPLATE[0]
        fine = "SELECT status AS \"order.status\", total AS \"order.total\" FROM orders WHERE status <> 'void;--' AND id = :order_id AND status <> 'it''s'"
        self.assertEqual(contract.validate({**good, "source": {**good["source"], "query": fine}}), [])
        self.assertEqual(contract.validate(good), [])
        for change, why in (({"query": "DELETE FROM orders WHERE id = :order_id"}, "SELECT"), ({"query": "SELECT 1 WHERE :a = 1; DROP TABLE x"}, "one statement"), ({"query": "SELECT 1"}, "claim field"), ({"query": "SELECT ':x' WHERE :a = 1"}, "literal"), ({"query": "SELECT 1 -- :order_id"}, "comments"), ({"query": "SELECT 1 /* :order_id */"}, "comments"), ({"query": "SELECT \":order_id\" FROM orders"}, "literal"), ({"query": "SELECT 1 AS `:order_id`"}, "literal"), ({"dsn_env": "DATABASE_URL"}, "VERIFY in its name"), ({"dsn": "x"}, "unknown field")):
            errs = contract.validate({**good, "source": {**good["source"], **change}})
            self.assertTrue(any(why in e for e in errs), (change, errs))

    @unittest.skipUnless(os.environ.get("VERIFY_TEST_PG_DSN"), "needs VERIFY_TEST_PG_DSN")
    def test_postgres(self):
        import psycopg
        dsn = "postgresql:///?" + urlencode(psycopg.conninfo.conninfo_to_dict(os.environ["VERIFY_TEST_PG_DSN"]), quote_via=quote)
        with psycopg.connect(dsn, autocommit=True) as db:
            db.execute("DROP TABLE IF EXISTS orders"); db.execute("CREATE TABLE orders(id text, status text, total numeric(10,2), at timestamptz DEFAULT now())")
            for r in self.ROWS: db.execute("INSERT INTO orders VALUES (%s,%s,%s)", r)
            self.assertEqual(self.verdicts(dsn), self.WANT)
            c = copy.deepcopy(sql.TEMPLATE[0]); c["source"]["query"] = """SELECT status AS "order.status", total::numeric AS "order.total" FROM orders WHERE id = :order_id AND status LIKE 'pai%'"""
            self.assertEqual(self.verdicts(dsn, c)["o1"], "pass")
            for q in ("DELETE FROM orders", "WITH x AS (DELETE FROM orders RETURNING 1) SELECT 1"):
                with self.assertRaises(psycopg.errors.ReadOnlySqlTransaction): sql._postgres(dsn, q, {})
            self.assertEqual(db.execute("SELECT count(*) FROM orders").fetchone()[0], len(self.ROWS))
            start = time.monotonic()
            with mock.patch.object(sql, "TIMEOUT_S", 1), self.assertRaises(psycopg.errors.QueryCanceled): sql._postgres(dsn, "SELECT pg_sleep(30)", {})
            self.assertLess(time.monotonic() - start, 10)
            url = lambda options: "postgresql:///?" + urlencode({**psycopg.conninfo.conninfo_to_dict(dsn), "options": options}, quote_via=quote)
            with self.assertRaises(psycopg.errors.QueryCanceled): sql._postgres(url("-c statement_timeout=300"), "SELECT pg_sleep(8)", {})   # a stricter limit of the operator stays
            c = {**sql.TEMPLATE[0], "scope": ["avg"], "subject_present": "avg", "postconditions": [{"path": "avg", "op": "lt", "value": "4"}], "source": {**sql.TEMPLATE[0]["source"], "query": "SELECT avg(x) AS avg FROM (VALUES (30), (30), (40)) v(x) WHERE :order_id <> ''"}}
            self.assertEqual(self.verdicts(dsn, c)["o1"], "fail")   # 33.3333333333333333 is not under 4
            # the operator's own options stay: here the search_path that says which orders table is meant
            db.execute("DROP SCHEMA IF EXISTS verify_other CASCADE"); db.execute("CREATE SCHEMA verify_other"); db.execute("CREATE TABLE verify_other.orders(id text, status text, total numeric)")
            self.assertEqual(self.verdicts(url("-c search_path=verify_other"))["o1"], "not_observed")
            db.execute("DROP SCHEMA verify_other CASCADE"); db.execute("DROP TABLE orders")


class Core(unittest.TestCase):
    def test_numbers_and_times_are_compared_as_such_or_not_at_all(self):
        def op(name, a, b):
            try: return core.OPS[name](a, b)
            except TypeError: return "block"
        late, early = "2026-12-24T19:00:00", "2026-12-24T15:00:00"
        for name, a, b, want in (("eq", 9007199254740993, "9007199254740992", False), ("eq", 749.95, "749.95", True), ("eq", "7", 7, True), ("eq", 1, "x", False), ("eq", "1_000", 1000, False), ("eq", float("nan"), 1, False),
                                 # two texts: letters would put 33 before 4
                                 ("lt", "33.3333333333333333", "4", False), ("lt", "100.00", "20.00", False), ("gt", "33.3333333333333333", "4", True), ("gt", "b", "a", "block"), ("gt", "many", 5, "block"),
                                 ("eq", "007", "007", True), ("eq", "007", "7", "block"), ("ne", "100.0", "100.00", "block"), ("eq", "7", "8", False),
                                 # times: as moments, as times without a zone, or as dates; never mixed
                                 ("eq", "2026-01-01T00:00:00Z", "2026-01-01T02:00:00+02:00", True), ("eq", "2026-01-01T00:00:00.000+0000", "2026-01-01 00:00Z", True), ("eq", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00", "block"),
                                 ("gt", late, "2026-12-24 20:00:00", False), ("gt", late + "Z", early, "block"), ("ne", late + "Z", late, "block"), ("lt", late + ".000+0000", "2026-12-24T23:00:00Z", True), ("gt", late, "2026-12-24", "block"),
                                 ("gt", "2026-01-02", "2026-01-01", True), ("gt", "10:00:00+05:30", "09:00:00+00:00", "block"), ("gt", "9999-12-31T23:59:59-05:00", late + "Z", True), ("eq", "2026-13-01T00:00", "2026-13-01T00:00", True),
                                 ("gt", late + ".5Z", late + ".25Z", True), ("eq", late + ".5Z", late + "Z", False), ("gt", float("inf"), 5, "block"),
                                 ("eq", late + ".1234567Z", late + ".1234567Z", True), ("ne", late + ".1234567Z", late + ".1234567+00:00", "block"), ("eq", late + ".1000000Z", late + ".1Z", True),
                                 ("eq", 2.0**60, 2**60, True), ("eq", 2.0**60, 1152921504606847000, False), ("eq", 0.1, "0.1", True),
                                 ("eq", True, 1, "block"), ("ne", False, 0, "block"), ("eq", True, True, True), ("eq", None, "x", False), ("gt", None, 5, False), ("gt", 5, None, "block")): self.assertEqual(op(name, a, b), want, (name, a, b))

    def test_a_check_needs_a_value_except_exists(self):
        c = {**sql.TEMPLATE[0], "postconditions": [{"path": "order.total", "op": "exists"}], "settle_window_s": 0, "max_attempts": 1}
        self.assertEqual(contract.validate(c), [])
        self.assertEqual(check(c, {"order_id": "1"}, lambda *_: ({"order.status": "paid", "order.total": 1}, ""), ledger=":memory:")["verdict"], "pass")
        self.assertIn("postconditions[0]: value is missing", contract.validate({**c, "postconditions": [{"path": "order.total", "op": "eq"}]}))

    def test_a_comparison_that_makes_no_sense_blocks(self):
        c = {**sql.TEMPLATE[0], "settle_window_s": 0, "max_attempts": 1, "postconditions": [{"path": "order.total", "op": "gt", "value": 5}]}
        r = check(c, {"order_id": "1", "total": 1}, lambda *_: ({"order.status": "paid", "order.total": "many"}, ""), ledger=":memory:")
        self.assertEqual((r["verdict"], r["reasons"]), ("blocked", ["order.total = 'many' cannot be compared (gt) with 5"]))

    def test_a_claim_cannot_blur_what_is_certainly_wrong(self):
        with open(os.path.join(ROOT, "contracts", "refund.full.stripe.json")) as f: c = json.load(f)
        fields = {**dict.fromkeys(c["scope"]), "refund.amount": 5000, "refund.status": "succeeded", "charge.refund_count": 2}
        for pre in c["preconditions"]: fields[pre["path"]] = pre["value"]
        claim = {**dict.fromkeys(core.claim_fields(c), "x"), "amount": True}
        verdict, _, reasons = core.evaluate(c, fields, claim)
        self.assertEqual(verdict, "fail"); self.assertIn("forbidden charge.refund_count=2", reasons); self.assertTrue(any("cannot be compared" in r for r in reasons), reasons)

    def test_a_value_that_cannot_be_compared_is_read_again(self):
        c = {**sql.TEMPLATE[0], "settle_window_s": 0, "max_attempts": 3, "postconditions": [{"path": "order.total", "op": "gt", "value": 5}]}
        reads = iter(["pending", 7])
        self.assertEqual(check(c, {"order_id": "1", "total": 1}, lambda *_: ({"order.status": "paid", "order.total": next(reads)}, ""), ledger=":memory:")["verdict"], "pass")

    def test_a_contract_with_a_source_of_its_own_still_works(self):
        c = {**sql.TEMPLATE[0], "target_system": "mine", "source": "our warehouse", "settle_window_s": 0, "max_attempts": 1, "postconditions": [{"path": "order.status", "op": "eq", "value": "paid"}]}
        del c["preconditions"], c["forbidden"]
        self.assertEqual(contract.validate(c), [])
        self.assertEqual(check(c, {"order_id": "1"}, lambda *_: ({"order.status": "paid"}, ""), ledger=":memory:")["verdict"], "pass")


class Mcp(unittest.TestCase):
    """The agent whose work is checked can call this server, so it must not choose what is read."""
    def call(self, path, **env):
        with mock.patch.dict(os.environ, env): return mcp_server.call_tool("verify_check", {"contract_path": path, "claim": {"order_id": "o1", "total": 42.5}, "ledger": ":memory:"})

    def test_general_contracts_are_used_only_from_the_operators_folder(self):
        home, other = tempfile.mkdtemp(), tempfile.mkdtemp()
        c = {**sql.TEMPLATE[0], "settle_window_s": 0, "max_attempts": 1}
        for d in (home, other):
            with open(os.path.join(d, "c.json"), "w") as f: json.dump(c, f)
        os.symlink(os.path.join(other, "c.json"), os.path.join(home, "link.json"))
        dsn = {"SHOP_VERIFY_DSN": f"sqlite:///{Sql.sqlite(Sql())}"}
        good, bad = os.path.join(home, "c.json"), os.path.join(other, "c.json")
        self.assertIn("VERIFY_CONTRACTS_DIR", self.call(good, **dsn)[0]["error"])
        self.assertEqual(self.call(good, VERIFY_CONTRACTS_DIR=home, **dsn)[0]["verdict"], "pass")
        for p in (bad, os.path.join(home, "link.json"), os.path.join(home, "..", os.path.basename(other), "c.json")): self.assertEqual(self.call(p, VERIFY_CONTRACTS_DIR=home, **dsn), ({"error": "the contract is not in VERIFY_CONTRACTS_DIR"}, True))


    def test_the_operator_can_fix_the_ledger(self):
        home = tempfile.mkdtemp(); path, shop, own = os.path.join(home, "c.json"), Sql.sqlite(Sql()), os.path.join(home, "own.db")
        with open(path, "w") as f: json.dump({**sql.TEMPLATE[0], "settle_window_s": 0, "max_attempts": 1}, f)
        env = {"SHOP_VERIFY_DSN": f"sqlite:///{shop}", "VERIFY_CONTRACTS_DIR": home, "VERIFY_LEDGER": own}
        with mock.patch.dict(os.environ, env): r, _ = mcp_server.call_tool("verify_check", {"contract_path": path, "claim": {"order_id": "o1", "total": 42.5}, "ledger": shop})
        self.assertEqual(r["verdict"], "pass")
        count = lambda p: sqlite3.connect(p).execute("SELECT count(*) FROM sqlite_master WHERE name = 'verdict'").fetchone()[0]
        self.assertEqual([count(shop), count(own)], [0, 1])


class Shipped(unittest.TestCase):
    def test_init_writes_what_contracts_holds(self):
        for system in cli.TEMPLATES:
            d = tempfile.mkdtemp()
            with mock.patch("builtins.print"): self.assertEqual(cli.main(["init", system, d]), 0)
            (path,) = glob.glob(os.path.join(d, "contracts", "*.json"))
            with open(path) as a, open(os.path.join(ROOT, "contracts", os.path.basename(path))) as b: self.assertEqual(json.load(a), json.load(b))
            contract.load(path)
            with open(os.path.join(d, f"claim.{system}.json")) as f: self.assertEqual(core.claim_fields(contract.load(path)) - set(json.load(f)), set())


if __name__ == "__main__": unittest.main()
