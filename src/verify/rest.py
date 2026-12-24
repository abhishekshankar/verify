"""Verify reader for any JSON REST API, described in the contract. Stdlib only. GET only.

    "target_system": "rest",
    "source": {
      "url": "https://{env:JIRA_VERIFY_HOST}/rest/api/3/issue/{issue}?fields=status",
      "auth": {"env": "JIRA_VERIFY_TOKEN", "scheme": "Basic"},
      "headers": {"Accept": "application/json"},
      "fields": {"issue.exists": "", "issue.status": "/fields/status/name", "issue.labels": "/fields/labels#"},
      "optional": ["issue.labels"]
    }

url       https; {name} comes from the claim and is percent-encoded, {env:NAME} (host only) from the environment
auth      scheme Bearer (default), Basic (the variable holds "user:token") or none with "header": "X-Api-Key"
fields    scope path -> JSON Pointer (RFC 6901); "" is true when the record exists; a final # counts a list
optional  fields the API leaves out when they are empty. Any other field that is absent blocks: a typo must not pass

Environment variables must have VERIFY in their name, so a contract can never send another credential away.
"""
import base64, http.client, json, math, os, re, urllib.error, urllib.parse, urllib.request
from .core import Blocked

ENV_NAME = re.compile(r"[A-Z0-9_]*VERIFY[A-Z0-9_]*\Z")
HOLE = re.compile(r"\{([^{}]*)\}")
MAX_BYTES = 2_000_000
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
    "jira": (_contract("issue.done.jira", "engineering", "issue:{issue}", {"issue.exists": "", "issue.status": "/fields/status/name", "issue.category": "/fields/status/statusCategory/key"},
                       [{"path": "issue.category", "op": "eq", "value": "done"}],
                       "https://{env:JIRA_VERIFY_HOST}/rest/api/3/issue/{issue}?fields=status", {"env": "JIRA_VERIFY_TOKEN", "scheme": "Basic"}),
             {"actor": "engineering-agent", "issue": "ENG-1"}),
    # developers.google.com/workspace/sheets/api/reference/rest/v4/spreadsheets.values/get (an empty cell has no values)
    "googlesheets": (_contract("cell.updated.googlesheets", "operations", "cell:{sheet}/{cell}", {"cell.readable": "", "cell.value": "/values/0/0"},
                               [{"path": "cell.value", "op": "eq", "value": "{value}"}],
                               "https://sheets.googleapis.com/v4/spreadsheets/{sheet}/values/{cell}", {"env": "GOOGLE_VERIFY_TOKEN"}, optional=["cell.value"]),
                     {"actor": "operations-agent", "sheet": "spreadsheet id", "cell": "Sheet1!B2", "value": "Paid"}),
}


def problems(c):
    """What is wrong with the contract's source; empty means nothing."""
    s = c.get("source")
    if not isinstance(s, dict): return ["source is required when target_system is rest"]
    errs = [f"source: unknown field {k!r}" for k in s if k not in ("url", "auth", "headers", "fields", "optional")]
    url = s.get("url") if isinstance(s.get("url"), str) else ""
    head, sep, rest = url.partition("://")
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    local = re.fullmatch(r"(localhost|127\.0\.0\.1)(:\d+)?", host)
    if not sep or not host or not (head == "https" or (head == "http" and local)): errs.append("source.url must be an https URL")
    if "@" in host: errs.append("source.url must not hold credentials")
    for name in HOLE.findall(host):
        if not name.startswith("env:"): errs.append(f"source.url: {{{name}}} must not choose the host; use {{env:NAME}}")
    for name in HOLE.findall(rest[len(host):]):
        if not re.fullmatch(r"\w+", name): errs.append(f"source.url: {{{name}}} is not a claim field")
    auth = s.get("auth") or {}
    if not isinstance(auth, dict) or set(auth) - {"env", "scheme", "header"} or (auth and "env" not in auth): errs.append("source.auth takes env, scheme and header")
    else:
        if auth.get("scheme", "Bearer") not in ("Bearer", "Basic"): errs.append("source.auth.scheme must be Bearer or Basic")
        if "header" in auth and ("scheme" in auth or not re.fullmatch(r"[\w-]+", str(auth["header"]))): errs.append("source.auth.header must be a header name, without a scheme")
    names = [n[4:] for n in HOLE.findall(host) if n.startswith("env:")] + ([auth["env"]] if isinstance(auth, dict) and "env" in auth else [])
    errs += [f"source: environment variable {n!r} must have VERIFY in its name" for n in names if not ENV_NAME.match(str(n))]
    headers = s.get("headers", {})
    if not isinstance(headers, dict) or not all(isinstance(v, str) and re.fullmatch(r"[\w-]+", k) and v.isprintable() for k, v in headers.items()): errs.append("source.headers must map names to text")
    elif {k.lower() for k in headers} & {"authorization", "cookie"}: errs.append("source.headers must not hold credentials; use source.auth")
    fields = s.get("fields")
    if not isinstance(fields, dict) or not all(isinstance(p, str) and (p == "" or p.startswith("/")) for p in fields.values()): errs.append('source.fields must map scope paths to JSON Pointers ("/a/b")')
    elif set(fields) != set(c["scope"]): errs.append(f"source.fields and scope differ: {sorted(set(fields) ^ set(c['scope']))}")
    if set(s.get("optional", [])) - set(fields if isinstance(fields, dict) else []): errs.append("source.optional names a field that is not in source.fields")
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
    head, _, rest = url.partition("://")
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    def from_env(m):
        v = _env(m[1][4:], env)
        if not re.fullmatch(r"[A-Za-z0-9.-]+", v): raise SystemExit(f"{m[1][4:]} must be a host name")
        return v
    def from_claim(m):
        v = claim[m[1]]
        if isinstance(v, bool) or not isinstance(v, (str, int)) or str(v) in ("", ".", ".."): raise Blocked(f"claim field {m[1]} cannot be part of a URL")
        return urllib.parse.quote(str(v), safe="")
    return f"{head}://{HOLE.sub(from_env, host)}{HOLE.sub(from_claim, rest[len(host):])}"


def http_get(url, headers):
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=20) as r:
            body = r.read(MAX_BYTES + 1)
            return r.status, body
    except urllib.error.HTTPError as e:
        after = e.headers.get("Retry-After")
        return e.code, float(after) if after and after.isdigit() else None
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
        raise Blocked(f"rest: unreachable ({type(getattr(e, 'reason', e)).__name__})")


def make_reader(contract, env=os.environ, get=http_get):
    s = contract["source"]
    auth = s.get("auth") or {}
    headers = {"Accept": "application/json", "User-Agent": "verify-outcomes", **s.get("headers", {})}
    if auth:
        key = _env(auth["env"], env)
        if "header" in auth: headers[auth["header"]] = key
        elif auth.get("scheme") == "Basic": headers["Authorization"] = "Basic " + base64.b64encode(key.encode()).decode()
        else: headers["Authorization"] = f"Bearer {key}"
    fill(s["url"], {n: "x" for n in HOLE.findall(s["url"]) if not n.startswith("env:")}, env)   # a missing host variable is found before the ledger is written

    def reader(_unused, claim):
        status, body = get(fill(s["url"], claim, env), headers)
        if status in (404, 410): return {}, f"HTTP {status}"
        if status != 200: raise Blocked(f"rest HTTP {status}", retry_after=body if isinstance(body, float) else None)
        if len(body) > MAX_BYTES: raise Blocked("rest: the answer is too large")
        try: doc = json.loads(body)
        except ValueError: raise Blocked("rest: the answer is not JSON")
        fields = {}
        for path, pointer in s["fields"].items():
            v = True if pointer == "" else point(doc, pointer)
            if v is ABSENT:
                if path not in s.get("optional", []): raise Blocked(f"rest: {path} is not in the answer (path {pointer})")
                v = None
            if isinstance(v, (dict, list)) or (isinstance(v, float) and not math.isfinite(v)): raise Blocked(f"rest: {path} is not a single value (path {pointer})")
            fields[path] = v
        return fields, json.dumps(fields, sort_keys=True)
    return reader


def check():
    contract = {"scope": ["issue.exists", "issue.status", "issue.labels", "issue.note"], "source": {
        "url": "https://{env:X_VERIFY_HOST}/issue/{issue}", "auth": {"env": "X_VERIFY_TOKEN"},
        "fields": {"issue.exists": "", "issue.status": "/fields/status/name", "issue.labels": "/fields/labels#", "issue.note": "/note"}, "optional": ["issue.note"]}}
    assert problems(contract) == []
    seen = []
    def get(url, headers):
        seen.append((url, headers["Authorization"]))
        return 200, b'{"fields": {"status": {"name": "Done"}, "labels": ["a", "b"]}}'
    r = make_reader(contract, {"X_VERIFY_HOST": "x.example", "X_VERIFY_TOKEN": "t"}, get)
    assert r(None, {"issue": "A/../1"})[0] == {"issue.exists": True, "issue.status": "Done", "issue.labels": 2, "issue.note": None}
    assert seen == [("https://x.example/issue/A%2F..%2F1", "Bearer t")], seen
    print("rest adapter offline check: ok")
