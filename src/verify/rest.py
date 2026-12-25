"""Verify reader for any JSON REST API, described in the contract. Stdlib only. GET only.

    "target_system": "rest",
    "source": {
      "url": "https://{env:JIRA_VERIFY_HOST}/rest/api/3/issue/{issue}?fields=status",
      "auth": {"env": "JIRA_VERIFY_TOKEN", "scheme": "Basic"},
      "headers": {"Accept": "application/json"},
      "fields": {"issue.exists": "", "issue.status": "/fields/status/name", "issue.labels": "/fields/labels#"},
      "optional": ["issue.labels"]
    }

url       https://{env:SYSTEM_VERIFY_HOST}/path. The host is always the operator's variable; {name} comes from the claim
auth      a variable of the same system (SYSTEM_VERIFY_...); scheme Bearer (default), Basic (it holds "user:token"), or
          none with "header": "X-Api-Key"
fields    scope path -> JSON Pointer (RFC 6901); "" is true when the record exists; a final # counts a list
optional  fields the API leaves out when they are empty. Any other field that is absent blocks: a typo must not pass

So a contract cannot choose where a request goes, and a credential goes only to the host the operator set next to it.
"""
import base64, http.client, json, math, os, re, threading, urllib.error, urllib.parse, urllib.request
from .core import Blocked

ENV_NAME = re.compile(r"[A-Z0-9_]*VERIFY[A-Z0-9_]*\Z")
HOLE = re.compile(r"\{([^{}]*)\}")
URL = re.compile(r"(https?)://\{env:([A-Z][A-Z0-9_]*_VERIFY_)HOST\}(/[^#]*)\Z")   # scheme, system, path and query
OWN_HEADERS = {"authorization", "proxy-authorization", "cookie", "host", "connection", "content-length", "transfer-encoding", "te", "upgrade", "expect"}
IN_PATH, IN_QUERY = r"[^/%\\\x00-\x1f\x7f\ud800-\udfff]+", r"\w[\w.@+-]*|\w[\w.+=-]*@[\w.-]+"   # what a claim value may hold; "=" only in a message id
MAX_BYTES = 2_000_000
TIMEOUT_S, DEADLINE_S = 20, 40   # one wait on the network; the whole answer
ABSENT = object()


def _contract(id_, owner, subject, scope_fields, post, path, auth, optional=()):
    return {"id": id_, "version": "1.0.0", "owner": owner, "target_system": "rest", "subject_ref": subject, "subject_present": next(iter(scope_fields)),
            "source": {"url": path, "auth": auth, "fields": scope_fields, **({"optional": list(optional)} if optional else {})},
            "preconditions": [], "postconditions": post, "forbidden": [], "required_level": "L2", "settle_window_s": 1.0, "max_attempts": 3, "scope": list(scope_fields)}


# Ready-made contracts for `verify init`. Built from each provider's public API reference; not run against a live account yet.
TEMPLATES = {
    # developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/dome_get_field_values.htm
    "salesforce": (_contract("case.closed.salesforce", "support", "case:{case}", {"case.exists": "", "case.is_closed": "/IsClosed", "case.status": "/Status"},
                             [{"path": "case.is_closed", "op": "eq", "value": True}],
                             "https://{env:SALESFORCE_VERIFY_HOST}/services/data/v61.0/sobjects/Case/{case}?fields=IsClosed,Status", {"env": "SALESFORCE_VERIFY_TOKEN"}),
                   {"actor": "support-agent", "case": "500..."}),
    # developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/ (token: "email:api-token")
    "jira": (_contract("issue.done.jira", "engineering", "issue:{issue}", {"issue.exists": "", "issue.key": "/key", "issue.status": "/fields/status/name", "issue.category": "/fields/status/statusCategory/key"},
                       [{"path": "issue.key", "op": "eq", "value": "{issue}"}, {"path": "issue.category", "op": "eq", "value": "done"}],
                       "https://{env:JIRA_VERIFY_HOST}/rest/api/3/issue/{issue}?fields=status", {"env": "JIRA_VERIFY_TOKEN", "scheme": "Basic"}),
             {"actor": "engineering-agent", "issue": "ENG-1"}),
    # developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/list. In the sender's own "sent" folder: that it was
    # sent, not that it was read or even arrived. The scope gmail.metadata is not enough: it refuses q.
    "gmail": (_contract("message.sent.gmail", "support", "message:{message_id}", {"message.found": "/messages/0/id", "message.count": "/resultSizeEstimate"},
                        [{"path": "message.count", "op": "gt", "value": 0}],
                        "https://{env:GMAIL_VERIFY_HOST}/gmail/v1/users/me/messages?q=rfc822msgid:{message_id}%20in:sent", {"env": "GMAIL_VERIFY_TOKEN"}, optional=["message.found"]),
              {"actor": "support-agent", "message_id": "CAF...@mail.gmail.com"}),
    # docs.incident.io/api-reference/incidents-v2/show (key scope: incidents.view)
    "incidentio": (_contract("incident.closed.incidentio", "sre", "incident:{incident}", {"incident.exists": "", "incident.id": "/incident/id", "incident.category": "/incident/incident_status/category"},
                             [{"path": "incident.id", "op": "eq", "value": "{incident}"}, {"path": "incident.category", "op": "eq", "value": "closed"}],
                             "https://{env:INCIDENTIO_VERIFY_HOST}/v2/incidents/{incident}", {"env": "INCIDENTIO_VERIFY_TOKEN"}),
                   {"actor": "sre-agent", "incident": "01FDAG4SAP5TYPT98WGR2N7W91"}),
    # docs.rootly.com/api-reference/incidents/retrieves-an-incident. The status is a free text there, so the date is checked as well.
    "rootly": (_contract("incident.resolved.rootly", "sre", "incident:{incident}", {"incident.exists": "", "incident.id": "/data/id", "incident.status": "/data/attributes/status", "incident.resolved_at": "/data/attributes/resolved_at"},
                         [{"path": "incident.id", "op": "eq", "value": "{incident}"}, {"path": "incident.status", "op": "in", "value": ["resolved", "closed"]}, {"path": "incident.resolved_at", "op": "exists"}],
                         "https://{env:ROOTLY_VERIFY_HOST}/v1/incidents/{incident}", {"env": "ROOTLY_VERIFY_TOKEN"}, optional=["incident.resolved_at"]),
               {"actor": "sre-agent", "incident": "a1b2c3d4-0000-4000-8000-000000000000"}),
    # developers.google.com/workspace/sheets/api/reference/rest/v4/spreadsheets.values/get (an empty cell has no values)
    # The contract names the spreadsheet, so a claim cannot point at another one: replace SPREADSHEET_ID.
    "googlesheets": (_contract("cell.updated.googlesheets", "operations", "cell:{cell}", {"cell.range": "/range", "cell.value": "/values/0/0"},
                               [{"path": "cell.value", "op": "eq", "value": "{value}"}],
                               "https://{env:GOOGLE_VERIFY_HOST}/v4/spreadsheets/SPREADSHEET_ID/values/{cell}?valueRenderOption=UNFORMATTED_VALUE", {"env": "GOOGLE_VERIFY_TOKEN"}, optional=["cell.value"]),
                     {"actor": "operations-agent", "cell": "Sheet1!B2", "value": "Paid"}),
}


def _header(name): return isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9-]+", name) and name.lower() not in OWN_HEADERS


def problems(c):
    """What is wrong with the contract's source; empty means nothing."""
    s = c.get("source")
    if not isinstance(s, dict): return ["source is required when target_system is rest"]
    errs = [f"source: unknown field {k!r}" for k in s if k not in ("url", "auth", "headers", "fields", "optional")]
    m = URL.match(s["url"]) if isinstance(s.get("url"), str) else None
    if not m: errs.append("source.url must be https://{env:SYSTEM_VERIFY_HOST}/path: the operator sets the host, never the contract or the claim; no fragment (#)")
    else:
        holes = HOLE.findall(m[3])
        errs += [f"source.url: {{{n}}} is not a claim field" for n in holes if not re.fullmatch(r"\w+", n)]
        if not holes: errs.append("source.url must name the record with a claim field, such as {order}")
    auth = s.get("auth") or {}
    if not isinstance(auth, dict) or set(auth) - {"env", "scheme", "header"} or (auth and "env" not in auth): errs.append("source.auth takes env, scheme and header")
    elif auth:
        if auth.get("scheme", "Bearer") not in ("Bearer", "Basic"): errs.append("source.auth.scheme must be Bearer or Basic")
        if "header" in auth and ("scheme" in auth or not _header(auth["header"])): errs.append("source.auth.header must be a header name of its own, without a scheme")
        if m and not re.fullmatch(re.escape(m[2]) + r"[A-Z0-9_]+", str(auth["env"])): errs.append(f"source.auth.env must start with {m[2]}, as the host does: a credential goes only to its own system")
    headers = s.get("headers", {})
    if not isinstance(headers, dict) or not all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9-]+", k) and v.isprintable() for k, v in headers.items()): errs.append("source.headers must map names to text")
    elif not all(map(_header, headers)): errs.append("source.headers must not set the host, the connection or credentials; use source.auth")
    fields = s.get("fields")
    def real(group): return any(fields.get(p.get("path")) for p in group)
    if not isinstance(fields, dict) or not all(isinstance(p, str) and (p == "" or p.startswith("/")) for p in fields.values()): errs.append('source.fields must map scope paths to JSON Pointers ("/a/b")')
    elif set(fields) != set(c["scope"]): errs.append(f"source.fields and scope differ: {sorted(set(fields) ^ set(c['scope']))}")
    elif not real(c.get("postconditions", [])) and not (c.get("any_of") and all(real(s["checks"]) for s in c["any_of"])):
        errs.append('postconditions, or else every end state, must check a field of the record: "" only says that there was an answer')
    optional = s.get("optional", [])
    if not isinstance(optional, list) or not all(isinstance(p, str) and p in (fields if isinstance(fields, dict) else {}) for p in optional): errs.append("source.optional must list fields that are in source.fields")
    elif isinstance(fields, dict) and not any(v and p not in optional for p, v in fields.items()): errs.append("one field with a path must not be optional: without it, any other answer looks like a record")
    return errs


def point(doc, pointer):
    """RFC 6901, plus a final # for the length of a list. ABSENT when the path does not exist."""
    count = pointer.endswith("#")
    for part in (pointer[:-1] if count else pointer).split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(doc, dict) and part in doc: doc = doc[part]
        elif isinstance(doc, list) and re.fullmatch(r"0|[1-9]\d*", part) and int(part) < len(doc): doc = doc[int(part)]
        else: return ABSENT
    if count: return len(doc) if isinstance(doc, list) else ABSENT
    return doc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None   # a redirect would take the credential to another host


def _env(name, env):
    v = env.get(name)
    if not v: raise SystemExit(f"Set {name} (a read-only credential or host the acting agent does not have).")
    return v


def fill(url, claim, env):
    scheme, system, rest = URL.match(url).groups()
    host = _env(system + "HOST", env)
    if not re.fullmatch(r"[A-Za-z0-9.-]+(:\d{1,5})?", host): raise SystemExit(f"{system}HOST must be a host name")
    if scheme == "http" and not re.fullmatch(r"(localhost|127\.0\.0\.1)(:\d+)?", host): raise SystemExit(f"{system}HOST: http is for this machine only; the contract must say https")
    path, mark, query = rest.partition("?")
    def value(allowed):
        def one(m):
            v = claim[m[1]]
            # Many servers decode %2F, some twice, before they route, and a query can hold a language of its own (SOQL, JQL): so the
            # characters that could name another record there are refused, not only encoded.
            if isinstance(v, bool) or not isinstance(v, (str, int)) or str(v) in (".", "..") or not re.fullmatch(allowed, str(v)): raise Blocked(f"claim field {m[1]} cannot be part of a URL")
            return urllib.parse.quote(str(v), safe="")
        return one
    return f"{scheme}://{host}{HOLE.sub(value(IN_PATH), path)}{mark}{HOLE.sub(value(IN_QUERY), query)}"


def _fetch(url, headers):
    req = urllib.request.Request(url, headers=headers)
    # Plain http is only for this machine; a proxy from the environment must not see that request.
    opener = urllib.request.build_opener(_NoRedirect, *([urllib.request.ProxyHandler({})] if url.startswith("http:") else []))
    try:
        with opener.open(req, timeout=TIMEOUT_S) as r: return r.status, r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        after = e.headers.get("Retry-After") or ""
        return e.code, float(after) if re.fullmatch(r"[0-9]{1,6}", after) else None
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
        raise Blocked(f"rest: unreachable ({type(getattr(e, 'reason', e)).__name__})")


def http_get(url, headers):
    """In a thread, because a timeout only limits one wait: a server that sends a byte now and then would hold us for hours."""
    out = []
    def go():
        try: out.append(_fetch(url, headers))
        except BaseException as e: out.append(e)
    t = threading.Thread(target=go, daemon=True)
    t.start(); t.join(DEADLINE_S)
    if not out: raise Blocked("rest: the answer took too long")
    if isinstance(out[0], BaseException): raise out[0]
    return out[0]


def _once(pairs):
    if len({k for k, _ in pairs}) < len(pairs): raise ValueError("a key is there twice")
    return dict(pairs)


def make_reader(contract, env=os.environ, get=http_get):
    s = contract["source"]
    auth = s.get("auth") or {}
    headers = {"Accept": "application/json", "User-Agent": "verify-outcomes", **s.get("headers", {})}
    if auth:
        key = _env(auth["env"], env)
        if "header" in auth: headers[auth["header"]] = key
        elif auth.get("scheme") == "Basic": headers["Authorization"] = "Basic " + base64.b64encode(key.encode()).decode()
        else: headers["Authorization"] = f"Bearer {key}"
    fill(s["url"], dict.fromkeys(HOLE.findall(s["url"]), "x"), env)   # a missing or wrong host is found before the ledger is written

    def reader(_unused, claim):
        status, body = get(fill(s["url"], claim, env), headers)
        if status in (404, 410): return {}, f"HTTP {status}"
        if status != 200: raise Blocked(f"rest HTTP {status}", retry_after=body if isinstance(body, float) else None)
        if len(body) > MAX_BYTES: raise Blocked("rest: the answer is too large")
        try: doc = json.loads(body, object_pairs_hook=_once)
        except (ValueError, RecursionError): raise Blocked("rest: the answer is not plain JSON")
        if doc in (None, [], {}): return {}, "empty answer"
        fields = {}
        for path, pointer in s["fields"].items():
            v = True if pointer == "" else point(doc, pointer)
            if v is ABSENT:
                if path not in s.get("optional", []): raise Blocked(f"rest: {path} is not in the answer (path {pointer})")
                v = None
            if isinstance(v, (dict, list)) or (isinstance(v, float) and not math.isfinite(v)): raise Blocked(f"rest: {path} is not a single value (path {pointer})")
            fields[path] = v
        return fields, body.decode("utf-8", "replace")
    return reader


def check():
    contract = {"scope": ["issue.exists", "issue.status", "issue.labels", "issue.note"], "postconditions": [{"path": "issue.status"}], "source": {
        "url": "https://{env:X_VERIFY_HOST}/issue/{issue}", "auth": {"env": "X_VERIFY_TOKEN"},
        "fields": {"issue.exists": "", "issue.status": "/fields/status/name", "issue.labels": "/fields/labels#", "issue.note": "/note"}, "optional": ["issue.note"]}}
    assert problems(contract) == []
    seen = []
    def get(url, headers):
        seen.append((url, headers["Authorization"]))
        return 200, b'{"fields": {"status": {"name": "Done"}, "labels": ["a", "b"]}}'
    r = make_reader(contract, {"X_VERIFY_HOST": "x.example", "X_VERIFY_TOKEN": "t"}, get)
    assert r(None, {"issue": "A 1?x"})[0] == {"issue.exists": True, "issue.status": "Done", "issue.labels": 2, "issue.note": None}
    assert seen == [("https://x.example/issue/A%201%3Fx", "Bearer t")], seen
    try: r(None, {"issue": "A/../1"}); assert False
    except Blocked: pass
    print("rest adapter offline check: ok")
