"""Hosted ledger HTTP API v0 (stdlib only).

Routing is a plain function `handle(store, method, path, query, headers, body) -> (status, headers, body)`,
so moving to FastAPI/Starlette later means wrapping `handle`, not rewriting it.

Env: VERIFY_EXPORT_KEY (HMAC key for signed exports, required), VERIFY_DATABASE_URL (postgres://... or sqlite path).
Admin:  python -m hosted.server add-tenant <id>       (prints a new API key once; only its sha256 is stored)
        python -m hosted.server rotate-key <id>       (new key printed once; old key stops working)
        python -m hosted.server add-reader-key <id> <name> [days, default 90]   (printed once; it can only read engineering verdicts)
        python -m hosted.server revoke-reader-key <id> <name>
        python -m hosted.server purge <id> <days>
        python -m hosted.server serve [port]
"""
import hashlib, hmac, json, os, secrets, sys, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from . import engineering
from .store import READER, Conflict, Invalid, open_store
from .config import secret

MAX_BODY = 5 * 1024 * 1024
# After answering a request whose body we will not use, read at most this much of it, for at most this long,
# so the close is clean for an honest client; a slow or huge sender is simply cut off.
DRAIN_MAX, DRAIN_SECONDS = MAX_BODY, 5
VERDICT_PATH = re.compile(r"/v1/engineering-verdicts/([0-9a-f]{64})")

def _json(status, obj): return status, {"Content-Type": "application/json"}, json.dumps(obj).encode()

def sign(key, body): return hmac.new(key.encode(), body, hashlib.sha256).hexdigest()

def export(store, tenant, key):
    events = store.events(tenant)
    head = events[-1]["hash"] if events else ""   # from the same read, so a concurrent append cannot split them
    lines = [json.dumps(e, sort_keys=True) for e in events]
    lines.append(json.dumps({"chain_head": head, "tenant": tenant}, sort_keys=True))
    body = ("\n".join(lines) + "\n").encode()
    return 200, {"Content-Type": "application/x-ndjson", "X-Signature": "hmac-sha256=" + sign(key, body),
                 "X-Chain-Head": head}, body

def authenticate(store, headers):
    """(tenant, whether this is a reader key), or None. Read again on every request, so an ended key stops at once."""
    auth = headers.get("Authorization", "")
    if not auth.startswith("Bearer ") or len(auth) <= 7: return None
    key = auth[7:]; reader = key.startswith(READER)
    tenant = store.tenant_for_reader_key(key) if reader else store.tenant_for_key(key)
    return (tenant, reader) if tenant else None

# Constraint violations and values the database cannot store (a NUL byte, an invalid encoding) are
# the client's fault: 400, so a client does not retry its own bad data. Anything else is ours
# (database down, pool exhausted): 503, and its text stays in the server log.
_CONSTRAINT = {"IntegrityError", "UniqueViolation", "CheckViolation", "ForeignKeyViolation", "NotNullViolation", "DataError"}

def handle(store, method, path, query, headers, body, export_key, who=None):
    who = who or authenticate(store, headers)
    if not who: return _json(401, {"error": "missing or invalid API key"})
    tenant, reader = who
    if reader and not (method == "GET" and VERDICT_PATH.fullmatch(path)): res = _json(403, {"error": "this key can only read engineering verdicts"})
    elif method == "POST" and path == "/v1/events" and headers.get("X-Verify-Publish") != "engineering" and engineering.unexamined(store, tenant, body):
        res = _json(400, {"error": "finished checks of an engineering candidate are sent with `verify engineering publish`, which looks at their evidence first; nothing was stored"})
    else: res = _route(store, tenant, method, path, query, body, export_key)
    store.log_access(tenant, method, path, res[0])
    return res

def _route(store, tenant, method, path, query, body, export_key):
    if method == "POST" and path == "/v1/events":
        try:
            req = json.loads(body or b"{}")
            return _json(201, store.append(tenant, req.get("events", []), req.get("runs", []), req.get("verdicts", [])))
        except Conflict as e: return _json(409, {"error": str(e), "head": store.head(tenant)[1]})
        except (Invalid, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e: return _json(400, {"error": f"invalid batch: {str(e)[:200]}"})
        except Exception as e:
            if type(e).__name__ in _CONSTRAINT or any(c.__name__ in _CONSTRAINT for c in type(e).__mro__):
                return _json(400, {"error": "rejected: duplicate run id, or a value that is not allowed or cannot be stored"})
            raise
    if method != "GET": return _json(405, {"error": "method not allowed"})
    if m := re.fullmatch(r"/v1/runs/([\w.:-]+)", path):
        r = store.run(tenant, m[1])
        return _json(200, r) if r else _json(404, {"error": "run not found"})
    if m := VERDICT_PATH.fullmatch(path):
        v = engineering.verdict(store, tenant, m[1])
        return _json(200, v) if v else _json(404, {"error": "no verdict"})
    if path == "/v1/verdicts": return _json(200, {"verdicts": store.verdicts(tenant, query.get("since", [""])[0])})
    if path == "/v1/verify-chain": return _json(200, store.verify_chain(tenant))
    if path == "/v1/export": return export(store, tenant, export_key)
    if path == "/v1/access-log": return _json(200, {"access_log": store.access_log(tenant)})
    return _json(404, {"error": "not found"})

def make_server(store, port=0, export_key=None, host="127.0.0.1"):
    key = export_key or secret("VERIFY_EXPORT_KEY")
    if not key: raise RuntimeError("VERIFY_EXPORT_KEY must be set")

    class H(BaseHTTPRequestHandler):
        timeout = 30   # a client that stops sending mid-request frees its thread after 30 s

        def _go(self, method):
            try: n = int(self.headers.get("Content-Length") or 0)
            except ValueError: n = -1
            consumed = False
            try:
                # Negative used to mean rfile.read(-1): read to EOF, no size cap. Chunked bodies used to be ignored (201).
                if n < 0 or "Transfer-Encoding" in self.headers: s, h, b = _json(400, {"error": "invalid request framing"})
                elif n > MAX_BODY: s, h, b = _json(413, {"error": "body too large"})
                elif not (who := authenticate(store, self.headers)):   # before reading any body
                    s, h, b = _json(401, {"error": "missing or invalid API key"})
                else:
                    u = urlsplit(self.path)
                    body = self.rfile.read(n); consumed = True
                    s, h, b = handle(store, method, u.path, parse_qs(u.query), self.headers, body, key, who)
            except Exception as e:   # never send internals to the client; the journal keeps them
                print(f"verify: {method} {urlsplit(self.path).path} failed: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                s, h, b = _json(503, {"error": "temporarily unavailable"})
                self.close_connection = True
            self.send_response(s)
            for k, v in {**h, "Content-Length": str(len(b))}.items(): self.send_header(k, v)
            self.end_headers(); self.wfile.write(b)
            # Answered without reading the body (bad key, or a failure before the read): drain a small one so the
            # client gets this response instead of a reset. Never more than DRAIN_MAX bytes or DRAIN_SECONDS.
            if not consumed and 0 < n <= DRAIN_MAX and "Transfer-Encoding" not in self.headers:
                self.wfile.flush(); self._discard(n)
        def _discard(self, n):   # nothing is kept; a total deadline, not a per-read one
            deadline = time.monotonic() + DRAIN_SECONDS
            try:
                while n > 0:
                    left = deadline - time.monotonic()
                    if left <= 0: break
                    self.connection.settimeout(left)
                    chunk = self.rfile.read1(min(n, 65536))
                    if not chunk: break
                    n -= len(chunk)
            except OSError: pass
            self.close_connection = True
        def do_GET(self): self._go("GET")
        def do_POST(self): self._go("POST")
        def log_message(self, *a): pass

    return ThreadingHTTPServer((host, port), H)

if __name__ == "__main__":
    cmd, args, st = (sys.argv[1:2] or ["serve"])[0], sys.argv[2:], open_store()
    if cmd == "add-tenant":
        k = "vk_" + secrets.token_urlsafe(32); st.add_tenant(args[0], k); print(k)
    elif cmd == "rotate-key":
        k = "vk_" + secrets.token_urlsafe(32)
        print(k if st.rotate_key(args[0], k) else f"no tenant {args[0]!r}")
    elif cmd == "add-reader-key":
        k = READER + secrets.token_urlsafe(32)
        if not st.add_reader_key(args[0], args[1], k, int(args[2]) if len(args) > 2 else 90): sys.exit(f"no tenant {args[0]!r}, or it already has a valid reader key {args[1]!r}")
        print(k)
    elif cmd == "revoke-reader-key":
        if not st.revoke_reader_key(args[0], args[1]): sys.exit(f"{args[0]!r} has no reader key {args[1]!r} to revoke")
        print("revoked")
    elif cmd == "purge":
        print(st.purge(args[0], int(args[1])), "payloads tombstoned")
    else:
        srv = make_server(st, int(args[0]) if args else 8080, host=os.environ.get("VERIFY_BIND", "0.0.0.0"))
        print("listening on", srv.server_address); srv.serve_forever()
