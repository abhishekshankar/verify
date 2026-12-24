"""The rest and sql readers against a real local web server, SQLite, and PostgreSQL when VERIFY_TEST_PG_DSN is set."""
import copy, glob, json, os, sqlite3, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from verify import check, cli, contract, core, rest, sql

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OK = {"IsClosed": True, "Status": "Closed", "Note": None, "Tags": ["a", "b"], "a/b": {"c~d": 5}}
ANSWERS = {"/case/1": (200, OK), "/case/2": (200, {**OK, "IsClosed": False}), "/case/typo": (200, {"isClosed": True, "Status": "x"}), "/case/busy": (429, {}), "/case/down": (503, {}),
           "/case/denied": (403, {}), "/case/list": (200, {**OK, "Status": ["x"]}), "/case/inf": (200, b'{"IsClosed": true, "Status": 1e999}'), "/case/html": (200, b"<html>"), "/case/big": (200, b" " * (rest.MAX_BYTES + 1))}


class Server(BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        Server.seen.append((self.path, self.headers.get("Authorization"), self.headers.get("X-Key")))
        if self.path == "/case/moved":
            self.send_response(302); self.send_header("Location", "/case/1"); self.end_headers(); return
        status, body = ANSWERS.get(self.path, (404, {}))
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        if status == 429: self.send_header("Retry-After", "0")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        try: self.wfile.write(body)
        except OSError: pass

    def log_message(self, *a): pass


def case_contract(port, **source):
    c = copy.deepcopy(rest.TEMPLATES["salesforce"][0])
    c.update(settle_window_s=0, max_attempts=1)
    c["source"] = {**c["source"], "url": f"http://127.0.0.1:{port}/case/{{case}}", **source}
    return c


class Rest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Server)
        cls.port = cls.server.server_port
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls): cls.server.shutdown(); cls.server.server_close()

    def run_case(self, case, c=None):
        c = c or case_contract(self.port)
        with mock.patch.dict(os.environ, {"SALESFORCE_VERIFY_TOKEN": "secret-token"}):
            return check(c, {"case": case}, cli.reader_for(c), ledger=os.path.join(tempfile.mkdtemp(), "l.db"))

    def test_verdicts(self):
        want = {"1": "pass", "2": "fail", "999": "not_observed", "typo": "blocked", "busy": "blocked", "down": "blocked", "denied": "blocked", "list": "blocked", "inf": "blocked", "html": "blocked", "big": "blocked"}
        self.assertEqual({k: self.run_case(k)["verdict"] for k in want}, want)

    def test_a_redirect_is_not_followed(self):
        Server.seen.clear()
        self.assertEqual(self.run_case("moved")["verdict"], "blocked")
        self.assertEqual([p for p, *_ in Server.seen], ["/case/moved"])

    def test_a_claim_cannot_change_the_path(self):
        Server.seen.clear()
        self.run_case("../admin?x=1#y")
        self.assertEqual(Server.seen[0][0], "/case/..%2Fadmin%3Fx%3D1%23y")
        for bad in ("", ".", "..", None, True, ["1"]): self.assertEqual(self.run_case(bad)["verdict"], "blocked", bad)
        self.assertEqual(len(Server.seen), 1)

    def test_credentials_go_in_the_right_header_and_never_in_the_ledger(self):
        for auth, want in (({"env": "SALESFORCE_VERIFY_TOKEN"}, ("Bearer secret-token", None)), ({"env": "SALESFORCE_VERIFY_TOKEN", "scheme": "Basic"}, ("Basic c2VjcmV0LXRva2Vu", None)),
                           ({"env": "SALESFORCE_VERIFY_TOKEN", "header": "X-Key"}, (None, "secret-token"))):
            Server.seen.clear()
            c, path = case_contract(self.port, auth=auth), os.path.join(tempfile.mkdtemp(), "l.db")
            with mock.patch.dict(os.environ, {"SALESFORCE_VERIFY_TOKEN": "secret-token"}): check(c, {"case": "1"}, cli.reader_for(c), ledger=path)
            self.assertEqual(Server.seen[0][1:], want)
            self.assertNotIn("secret", "".join(sqlite3.connect(path).iterdump()))

    def test_pointers(self):
        for p, want in (("/IsClosed", True), ("/Tags#", 2), ("/Tags/1", "b"), ("/a~1b/c~0d", 5), ("/Note", None)): self.assertEqual(rest.point(OK, p), want, p)
        for p in ("/nope", "/Tags/2", "/Tags/-1", "/Tags/01", "/Status#", "/Status/x"): self.assertIs(rest.point(OK, p), rest.ABSENT, p)

    def test_missing_host_or_key_stops_before_the_ledger(self):
        c = rest.TEMPLATES["salesforce"][0]
        with mock.patch.dict(os.environ, {"SALESFORCE_VERIFY_TOKEN": "t"}, clear=True), self.assertRaises(SystemExit): cli.reader_for(c)
        with mock.patch.dict(os.environ, {"SALESFORCE_VERIFY_TOKEN": "t", "SALESFORCE_VERIFY_HOST": "evil.example/x?"}), self.assertRaises(SystemExit): cli.reader_for(c)

    def test_bad_contracts_are_refused(self):
        good = rest.TEMPLATES["salesforce"][0]
        self.assertEqual(contract.validate(good), [])
        for change, why in (({"url": "http://x.example/{case}"}, "https"), ({"url": "https://{case}.example/"}, "host"), ({"url": "https://a:b@x.example/{case}"}, "credentials"), ({"url": "https://x.example/{case.__class__}"}, "claim field"),
                            ({"auth": {"env": "AWS_SECRET_ACCESS_KEY"}}, "VERIFY in its name"), ({"url": "https://{env:HOME}/{case}"}, "VERIFY in its name"), ({"headers": {"Authorization": "x"}}, "credentials"),
                            ({"headers": {"X": "a\r\nb"}}, "headers"), ({"fields": {"case.exists": ""}}, "scope differ"), ({"optional": ["nope"]}, "optional"), ({"method": "POST"}, "unknown field"), ({"auth": {"env": "X_VERIFY", "scheme": "Digest"}}, "scheme")):
            errs = contract.validate({**good, "source": {**good["source"], **change}})
            self.assertTrue(any(why in e for e in errs), (change, errs))
        self.assertTrue(contract.validate({k: v for k, v in good.items() if k != "source"}))
        self.assertTrue(contract.validate({k: v for k, v in good.items() if k != "subject_present"}))

    def test_a_claim_without_the_record_is_refused_before_the_ledger(self):
        c = {**case_contract(self.port), "subject_ref": "case"}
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
        with self.assertRaises(sqlite3.OperationalError): sql._sqlite(self.sqlite(), "DELETE FROM orders", {})
        gone = os.path.join(tempfile.mkdtemp(), "gone.db")
        self.assertEqual(self.verdicts(f"sqlite:///{gone}")["o1"], "blocked")
        self.assertFalse(os.path.exists(gone))

    def test_a_missing_column_blocks_and_the_error_holds_no_data(self):
        c = copy.deepcopy(sql.TEMPLATE[0]); c["source"]["query"] = 'SELECT status AS "order.status" FROM orders WHERE id = :order_id'
        self.assertEqual(self.verdicts(f"sqlite:///{self.sqlite()}", c)["o1"], "blocked")
        r = sql.make_reader({**c, "source": {**c["source"], "query": "SELECT x FROM secret_table WHERE id = :order_id"}}, {"SHOP_VERIFY_DSN": f"sqlite:///{self.sqlite()}"})
        with self.assertRaises(core.Blocked) as e: r(None, {"order_id": "1"})
        self.assertNotIn("secret_table", str(e.exception))

    def test_bad_contracts_are_refused(self):
        good = sql.TEMPLATE[0]
        self.assertEqual(contract.validate(good), [])
        for change, why in (({"query": "DELETE FROM orders WHERE id = :order_id"}, "SELECT"), ({"query": "SELECT 1 WHERE :a = 1; DROP TABLE x"}, "one statement"), ({"query": "SELECT 1"}, "claim field"), ({"query": "SELECT ':x' WHERE :a = 1"}, "literal"), ({"dsn_env": "DATABASE_URL"}, "VERIFY in its name"), ({"dsn": "x"}, "unknown field")):
            errs = contract.validate({**good, "source": {**good["source"], **change}})
            self.assertTrue(any(why in e for e in errs), (change, errs))

    @unittest.skipUnless(os.environ.get("VERIFY_TEST_PG_DSN"), "needs VERIFY_TEST_PG_DSN")
    def test_postgres(self):
        import psycopg
        dsn = os.environ["VERIFY_TEST_PG_DSN"]
        with psycopg.connect(dsn, autocommit=True) as db:
            db.execute("DROP TABLE IF EXISTS orders"); db.execute("CREATE TABLE orders(id text, status text, total numeric(10,2), at timestamptz DEFAULT now())")
            for r in self.ROWS: db.execute("INSERT INTO orders VALUES (%s,%s,%s)", r)
            self.assertEqual(self.verdicts(dsn), self.WANT)
            c = copy.deepcopy(sql.TEMPLATE[0]); c["source"]["query"] = """SELECT status AS "order.status", total::numeric AS "order.total" FROM orders WHERE id = :order_id AND status LIKE 'pai%'"""
            self.assertEqual(self.verdicts(dsn, c)["o1"], "pass")
            for q in ("DELETE FROM orders", "WITH x AS (DELETE FROM orders RETURNING 1) SELECT 1"):
                with self.assertRaises(psycopg.errors.ReadOnlySqlTransaction): sql._postgres(dsn, q, {})
            self.assertEqual(db.execute("SELECT count(*) FROM orders").fetchone()[0], len(self.ROWS))
            db.execute("DROP TABLE orders")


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
