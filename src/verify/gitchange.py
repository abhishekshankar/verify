"""Read-only adapter for one code change in a Git repository.

The claim holds an assignment (what was authorized) and a candidate (what an implementer says it made). Nothing in the
candidate is believed: this module fetches the exact commits into a repository of its own, compares them, and runs the
project's tests and its own examples in closed containers. It returns facts; the contract decides.

Everything about a project is data in a *package* folder: package.json, contract.json, behaviour.json and the files the box
needs. The package, this source code and the container image together have one hash (package_sha256). The authorization names
that hash, so a changed verifier is not the authorized verifier.

Expected answers never enter a container: a container gets the questions, and the answers are compared out here.
"""
import collections, contextlib, fcntl, fnmatch, hashlib, io, json, os, random, re, shutil, subprocess, tarfile, tempfile, threading, unicodedata, uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import contract as _contract
from .core import Blocked, Ledger, verify

ASSIGNMENT, CANDIDATE, VERDICT = "codeandmatter.engineering-assignment/1", "mace.engineering-candidate/1", "verify.engineering-verdict/1"
RESULT = {"pass": "PASS", "fail": "FAIL"}                    # everything else is INCONCLUSIVE
SHA = re.compile(r"[0-9a-f]{40}\Z")
MAX_OUTPUT = 32 * 1024 * 1024
DOCKER_SECONDS = 120                                       # for each question to Docker itself, not for the code in the box
# Letters and marks that show nothing although Unicode does not call them invisible, and the sign for broken text.
BLANK = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\ufffd\U000e0100-\U000e01ef]")


def unseen(t):
    """Whether a text holds characters that a reader of the diff does not see, or that make tools call the file binary: control, format,
    private and unassigned characters, line separators, blanks other than the plain one, a carriage return on its own."""
    return bool(BLANK.search(t)) or any(c not in " \t\n" and unicodedata.category(c)[0] in "CZ" for c in t.replace("\r\n", "\n"))


# ---------------- documents ----------------
def canonical(doc):
    """The one text form that is hashed. Decimals, huge numbers and non-ASCII keys are refused, not converted."""
    def ok(v):
        if v is None or isinstance(v, (bool, str)): return True
        if isinstance(v, int): return abs(v) < 2 ** 53
        if isinstance(v, list): return all(map(ok, v))
        return isinstance(v, dict) and all(isinstance(k, str) and k.isascii() and ok(x) for k, x in v.items())
    if not ok(doc): raise ValueError("a document may hold only text, whole numbers, true, false, null, lists and objects")
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


def digest(doc): return hashlib.sha256(canonical(doc).encode()).hexdigest()
def sha256(b): return hashlib.sha256(b).hexdigest()


def package_sha256(package):
    """Hash of every file of this verifier and of the package folder. The image is named by its own hash in package.json."""
    files = {}
    for name, root in (("verify", Path(__file__).resolve().parent), ("package", Path(package).resolve())):
        for f in sorted(root.rglob("*")):
            if "__pycache__" in f.parts: continue
            if f.is_symlink(): raise ValueError(f"{f}: a link cannot be part of a verifier package")
            if f.is_file(): files[f"{name}/{f.relative_to(root).as_posix()}"] = sha256(f.read_bytes())
    return digest(files)


def says(final, v, reasons):
    """Whether this verdict event (its JSON, read) says that verdict and those reasons. Since 0.6 it says more: the level, who, the contract."""
    return isinstance(final, dict) and {k: final.get(k) for k in ("verdict", "reasons")} == {"verdict": v, "reasons": reasons}


def contract_sha256(c): return sha256(json.dumps(c, sort_keys=True).encode())      # as core.verify registers it


def load_package(package):
    p = Path(package)
    c, cfg = _contract.load(str(p / "contract.json")), json.loads((p / "package.json").read_text())
    if len({x["id"] for x in cfg["commands"]}) < len(cfg["commands"]): raise ValueError("two commands of the package have the same id")
    return cfg, c, json.loads((p / "behaviour.json").read_text()), f"{c['id']}@{c['version']}"


# ---------------- git: a repository of our own ----------------
def _run(cmd, **k):
    """A command that cannot be started, or gives no answer in time, says nothing about the code."""
    try: return subprocess.run(cmd, capture_output=True, **k)
    except subprocess.TimeoutExpired: raise Blocked(f"{cmd[0]} did not answer in time") from None
    except OSError as e: raise Blocked(f"{cmd[0]} could not be started: {e.strerror}") from None


def _git(repo, *a, data=None):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1", "LC_ALL": "C"}
    return _run(["git", "-C", str(repo), *a], input=data, env=env, timeout=300)


def _out(repo, *a):
    p = _git(repo, *a)
    if p.returncode: raise Blocked("git " + a[0] + ": " + p.stderr.decode(errors="replace").strip()[-200:])
    return p.stdout


def fetch(repo, source, commits):
    """Fetch exact commits. Returns the ones that do not exist; a source that cannot be read at all blocks."""
    _out(repo, "init", "-q", "--bare", ".")
    # The project's own .gitattributes may hide files from an archive or rewrite them. This file outranks it: the box gets what was committed.
    info = Path(repo) / "info"; info.mkdir(exist_ok=True)
    (info / "attributes").write_text("* -export-ignore -export-subst -text !eol -ident -filter !working-tree-encoding\n")
    if _git(repo, "ls-remote", source).returncode: raise Blocked("the source repository cannot be read")
    gone = []
    for c in commits:
        _git(repo, "-c", "protocol.version=2", "-c", "fetch.fsckObjects=true", "fetch", "-q", "--no-tags", "--no-write-fetch-head", source, c)
        if _git(repo, "cat-file", "-t", c).stdout.strip() != b"commit": gone.append(c)      # a tag that points to a commit is not that commit
    return gone


def changes(repo, base, commit):
    raw = _out(repo, "diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-abbrev", base, commit).split(b"\0")
    out = []
    for head, path in zip(raw[0::2], raw[1::2]):
        old, new, _, blob, status = head.decode().lstrip(":").split()
        kind = {"A": "add", "M": "modify", "D": "delete"}.get(status[0], status)
        modes = new == "100644" if kind == "add" else old == new or kind == "delete"
        out.append({"path": path.decode(errors="surrogateescape"), "change": kind, "mode_ok": modes and new not in ("120000", "160000"),
                    "sha256": sha256(_out(repo, "cat-file", "blob", blob)) if kind != "delete" and new != "160000" else None})
    return out


def text(repo, commit, path):
    p = _git(repo, "cat-file", "blob", f"{commit}:{path}")
    return None if p.returncode else p.stdout


def tree(repo, commit, drop=(), extra=None):
    """The files of one commit as a tar, without `drop`, with `extra` added."""
    src, out = tarfile.open(fileobj=io.BytesIO(_out(repo, "archive", "--format=tar", commit))), io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for m in src:
            if m.name not in drop and m.name not in (extra or {}): t.addfile(m, src.extractfile(m) if m.isfile() else None)
        for name, body in (extra or {}).items():
            m = tarfile.TarInfo(name); m.size, m.mode = len(body), 0o644
            t.addfile(m, io.BytesIO(body))
    return out.getvalue()


# ---------------- the closed box ----------------
class Box:
    """One throw-away container per run: no network, no host files, no rights, limited memory, processes and time."""
    def __init__(self, cfg, label="verify.box"):
        self.cfg, self.label = cfg, label
        found = _run(["docker", "image", "inspect", "-f", "{{.Id}}", cfg["image"]], text=True, timeout=DOCKER_SECONDS)
        if not cfg["image"].startswith("sha256:") or found.stdout.strip() != cfg["image"]:
            raise Blocked("the container image of this package is not available, or Docker is not running")
        self.sweep()

    def sweep(self):
        """Remove what a crashed run of this ledger left behind. Only containers with our own label."""
        old = _run(["docker", "ps", "-aq", "--filter", "label=" + self.label], text=True, timeout=DOCKER_SECONDS).stdout.split()
        if old: _run(["docker", "rm", "-f", *old], timeout=DOCKER_SECONDS)

    def __call__(self, tar, script):
        """Returns (exit code, output). Running out of time or output blocks: that is no answer about the code."""
        c, name = self.cfg, "verify-" + uuid.uuid4().hex[:16]
        cmd = ["docker", "run", "-i", "--rm", "--name", name, "--label", self.label, "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", "--user", "65534:65534", "--pids-limit", str(c.get("pids", 512)), "--memory", c.get("memory", "3g"),
               "--cpus", str(c.get("cpus", 2)), "--log-driver", "none", "--tmpfs", "/w:rw,exec,size=1g,mode=1777", "--tmpfs", "/tmp:rw,size=256m,mode=1777",
               "-e", "HOME=/w", "-e", "CI=1", "--entrypoint", "sh", c["image"], "-c", script]
        late = threading.Event()
        with tempfile.TemporaryFile() as given:
            given.write(tar); given.seek(0)
            try: p = subprocess.Popen(cmd, stdin=given, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            except OSError as e: raise Blocked(f"docker could not be started: {e.strerror}") from None
            clock = threading.Timer(c.get("seconds", 240), lambda: (late.set(), p.kill()))
            clock.start()
            try:
                out = p.stdout.read(MAX_OUTPUT + 1)      # never holds more than this, however much the box writes
                if len(out) <= MAX_OUTPUT: p.wait()
            finally:
                clock.cancel(); p.kill(); p.stdout.close(); p.wait()
                with contextlib.suppress(Blocked): _run(["docker", "rm", "-f", name], timeout=DOCKER_SECONDS)      # what is left, the next check sweeps
        if late.is_set(): raise Blocked("the box ran out of time")
        if len(out) > MAX_OUTPUT: raise Blocked("the box gave too much output")
        if p.returncode in (125, 126, 127, 137): raise Blocked(f"the box could not run or was stopped (exit {p.returncode})")
        return p.returncode, out


def report(raw, root, late=None):
    """Test names and results from a Vitest or Jest JSON report: a multiset, so a test that ran twice before must run twice.
    `late` is how this test runner words "out of time": that says nothing about the code, so it blocks."""
    try: d = json.loads(raw)
    except ValueError: return None
    if not isinstance(d, dict) or not isinstance(d.get("testResults"), list): return None
    got = collections.Counter()
    for f in d["testResults"]:
        name = str(f.get("name", "")).removeprefix(root)
        if f.get("status") != "passed" and not f.get("assertionResults"): got[(name, "", "failed")] += 1
        said = [str(f.get("message", "")), *(str(m) for t in f.get("assertionResults") or [] for m in t.get("failureMessages") or [])]
        if late and any(re.search(late, m) for m in said): raise Blocked(f"a test ran out of time in {name}")
        for t in f.get("assertionResults") or []: got[(name, str(t.get("fullName", "")), str(t.get("status", "")))] += 1
    return got


# ---------------- examples ----------------
def questions(behaviour, seed):
    """Fixed cases, then generated ones: random addresses around a secret marker that must never come back out."""
    q = [dict(x, absent=x.get("absent", [])) for x in behaviour["cases"]]
    r = random.Random(seed)
    for g in behaviour.get("generated", []):
        for n in range(g["count"]):
            mark = "mk" + "".join(r.choice("bcdfghjkmnpqrstvwxz") for _ in range(12))
            value = "".join(mark if x == "<MARK>" else x for x in [r.choice(g["start"]), *r.choices(g["pieces"], k=r.randint(1, 6)), "<MARK>", r.choice(g["pieces"])])
            q.append({"name": f"{g['name']} {n + 1}", "call": g["call"], "args": json.loads(json.dumps(g["args"]).replace('"<VALUE>"', json.dumps(value))),
                      "at": g["at"], "one_of": g["one_of"], "absent": [mark]})
    return q


def same(a, b): return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)      # unlike ==, this tells true from 1


def texts(v):
    """Every text in an answer, names of fields too, as it is and not as JSON writes it."""
    todo, out = [v], []
    while todo:
        x = todo.pop()
        if isinstance(x, str): out.append(x)
        elif isinstance(x, dict): todo += [*x, *x.values()]
        elif isinstance(x, list): todo += x
    return out


def judge(q, a):
    """None when the answer is right, else what is wrong."""
    if not isinstance(a, dict) or "value" not in a: return "no answer" + (": " + str(a.get("error"))[:120] if isinstance(a, dict) else "")
    if not same(a.get("args"), q["args"]) and not q.get("may_change_input"): return "changed its input"
    v = a["value"]
    for k in q.get("at", []): v = v.get(k) if isinstance(v, dict) else v[k] if isinstance(v, list) and isinstance(k, int) and k < len(v) else None
    if "expect" in q and not same(v, q["expect"]): return f"gave {json.dumps(v)[:160]}"
    if "one_of" in q and not any(same(v, x) for x in q["one_of"]): return f"gave {json.dumps(v)[:160]}"
    shown = [json.dumps([a["value"], a.get("output", "")]), *texts([a["value"], a.get("output", "")])]
    forms = lambda m: {m, json.dumps(m)[1:-1], json.dumps(m, ensure_ascii=False)[1:-1]}      # an output can be JSON itself
    return next((f"let {m!r} through" for m in q["absent"] if any(w in t for w in forms(m) for t in shown)), None)


# ---------------- the reader ----------------
def _documents(claim):
    a, c = claim["assignment"], claim["candidate"]
    e = a["engineering"]
    return (a["schema"] == ASSIGNMENT and c["schema"] == CANDIDATE and digest(a) == claim["assignmentSha256"] == c["assignmentSha256"] and
            digest(c) == claim["candidateSha256"] and c["assignmentId"] == a["assignmentId"] and c["baseRevision"] == e["baseRevision"] and
            c["revision"] == claim["revision"] and all(SHA.match(x) for x in (c["revision"], c["baseRevision"], c["tree"])))


def make_reader(package, source, box=None, evidence=None, label="verify.box"):
    """reader(sor, claim) -> (fields, raw). `source` is where the commits are fetched from; it is not trusted, because a commit
    is named by its own hash. `box` is replaced only by this module's own tests."""
    cfg, _, behaviour, name = load_package(package)

    def reader(_, claim):
        f, raw = {}, {"package": claim["packageSha256"]}
        try: look(claim, f, raw)
        except Blocked as e:      # the reason alone would not tell what was seen until then
            raw["blocked"] = str(e)
            raise Blocked(f"{e} (evidence {sha256(keep(f, raw).encode())})") from None
        return f, keep(f, raw)

    def look(claim, f, raw):
        a, c = claim["assignment"], claim["candidate"]
        f["documents_ok"] = False
        try:
            e = a["engineering"]
            v, base, rev = e["tests"]["verifier"], e["baseRevision"], c["revision"]
            f["package_ok"] = v["contract"] == name and v["packageSha256"] == claim["packageSha256"] == package_sha256(package) and e["repository"] == cfg["repository"]
            f["authorization_current"] = datetime.fromisoformat(e["limits"]["expiresAt"].replace("Z", "+00:00")) > datetime.now(timezone.utc)
            ids = {"scope", "integrity", "suite", "added-tests", "behaviour", *(x["id"] for x in cfg["commands"])}
            raw["checks_unknown"] = sorted(set(e["tests"]["required"]) - ids)
            f["checks_unknown"] = len(raw["checks_unknown"])
            [("".join((x["path"], x["change"])), x["sha256"]) for x in c["files"]], ["".join((x["path"], x["change"])) for x in e["files"]]      # texts, or a TypeError
            f["documents_ok"] = _documents(claim)
        except (KeyError, TypeError, ValueError, AttributeError): pass
        wrong = [k for k in ("documents_ok", "package_ok", "authorization_current") if not f.get(k)]
        if wrong: raise Blocked(f"{', '.join(wrong)}: not so, and the commit was not looked at")
        with tempfile.TemporaryDirectory(prefix="verify-", ignore_cleanup_errors=True) as t:
            repo = Path(t)
            gone = fetch(repo, source, [base, rev])
            if base in gone: raise Blocked("the base revision does not exist in the source repository")
            f["revision_found"] = rev not in gone
            if gone: return
            scope(repo, e, c, base, rev, f, raw)
            if not (f["base_published"] and f["parent_ok"] and f["modes_ok"] and not f["files_unexpected"] and not f["files_missing"] and f["manifest_ok"] and f["integrity_ok"]): return
            b = box or Box(cfg["box"], label)
            reach(b, repo, base, rev, f, raw)
            if not f["capabilities_added"]: run(b, repo, e, base, rev, f, raw)      # code that is out of bounds is read, never run

    def listed(files): return sorted(json.dumps([x["path"], x["change"], x["sha256"]]) for x in files)      # as text: the candidate may put anything there

    def scope(repo, e, c, base, rev, f, raw):
        pub = _run([x.format(repository=e["repository"]["name"], base=base) for x in cfg["published"]], text=True, timeout=cfg.get("publishedSeconds", 120))
        if pub.returncode: raise Blocked("cannot ask the public repository about the base revision")
        f["base_published"] = pub.stdout.strip() == base
        f["parent_ok"] = _out(repo, "rev-list", "--parents", "-n", "1", rev).decode().split()[1:] == [base]
        got = raw["changes"] = changes(repo, base, rev)
        want, have = {(x["path"], x["change"]) for x in e["files"]}, {(x["path"], x["change"]) for x in got}
        raw["unexpected"], raw["missing"] = sorted(map(list, have - want)), sorted(map(list, want - have))
        f["files_unexpected"], f["files_missing"] = len(have - want), len(want - have)
        f["modes_ok"] = all(x["mode_ok"] for x in got)
        f["manifest_ok"] = (_out(repo, "rev-parse", rev + "^{tree}").decode().strip() == c["tree"] and
                            listed(got) == listed(c["files"]))
        raw["protected_changed"] = [x["path"] for x in got if x["change"] != "add" and any(fnmatch.fnmatchcase(x["path"], p) for p in cfg["protected"])]
        built = {p: sha256(text(repo, base, p) or b"") for p in cfg["box"]["builtFrom"]}
        if built != cfg["box"]["builtFrom"]: raise Blocked("the container image was built for other package files than this base has")
        f["integrity_ok"] = not raw["protected_changed"]
        raw["diff"] = _out(repo, "diff", "--text", "--no-ext-diff", "--no-textconv", "--no-renames", base, rev).decode(errors="replace")

    def ask(file, name, body):
        """The extra files for one question to the box: a program of this package and its input. Expected answers are never among them."""
        return {"verify-box/" + file: (Path(package) / file).read_bytes(), "verify-box/" + name: json.dumps(body).encode()}

    def reach(b, repo, base, rev, f, raw):
        """What the changed files use now and did not use before: ways out, ways to notice the examiner, silenced checks, foreign imports.
        The package's own program reads the text of the files, next to the unchanged project. Nothing of the candidate is run."""
        files = [{"path": x["path"], "old": text(repo, base, x["path"]), "new": text(repo, rev, x["path"])} for x in raw["changes"] if x["change"] != "delete"]
        say = lambda t: (t or b"").decode(errors="replace")
        raw["capabilities"] = [f"{x['path']}: holds characters a reader cannot see" for x in files if unseen(say(x["new"]))]
        code, out = b(tree(repo, base, extra=ask(cfg["reach"]["file"], "files.json", [dict(x, old=say(x["old"]), new=say(x["new"])) for x in files])),
                      cfg["box"]["prepare"] + "\n" + cfg["reach"]["run"])
        try: got = json.loads(out)
        except ValueError: got = None
        if code or not isinstance(got, list) or not all(isinstance(x, str) for x in got): raise Blocked("the changed files could not be read in the box")
        raw["capabilities"] += got
        f["capabilities_added"] = len(raw["capabilities"])

    def run(b, repo, e, base, rev, f, raw):
        added = {x["path"]: text(repo, rev, x["path"]) for x in e["files"] if x["change"] == "add" and fnmatch.fnmatchcase(x["path"], cfg["added"]["match"])}
        prep, root = cfg["box"]["prepare"], cfg["suite"]["root"]
        seed = uuid.uuid4().hex
        qs = questions(behaviour, seed)
        asked = ask(cfg["harness"]["file"], "questions.json", {"module": behaviour["module"], "calls": [{"call": q["call"], "args": q["args"]} for q in qs]})
        names = " ".join("'%s'" % p for p in sorted(added))
        if any(not re.fullmatch(r"[\w./@+-]+", p) for p in added): raise Blocked("a test file has a name that cannot be run safely")
        jobs = {"suite_base": (tree(repo, base), cfg["suite"]["run"]), "suite": (tree(repo, rev, drop=added), cfg["suite"]["run"]),
                "answers": (tree(repo, rev, extra=asked), cfg["harness"]["run"]), "answers_base": (tree(repo, base, extra=asked), cfg["harness"]["run"]),
                **{"command_" + x["id"]: (tree(repo, rev), x["run"]) for x in cfg["commands"]}}
        if added:
            jobs["added"] = (tree(repo, rev), cfg["added"]["run"].replace("{files}", names))
            jobs["added_base"] = (tree(repo, base, extra=added), cfg["added"]["run"].replace("{files}", names))
        with ThreadPoolExecutor(cfg["box"].get("parallel", 2)) as pool:
            res = {k: p.result() for k, p in {k: pool.submit(b, tar, prep + "\n" + script) for k, (tar, script) in jobs.items()}.items()}
        raw["exits"] = {k: code for k, (code, _) in res.items()}
        rep = {k: report(res[k][1], root, cfg["suite"].get("late")) for k in ("suite_base", "suite", "added", "added_base") if k in res}
        raw["base_failed"] = sorted(map(list, (k for k in rep["suite_base"] or () if k[2] != "passed")))
        if not rep["suite_base"] or raw["base_failed"] or res["suite_base"][0] or res["answers_base"][0]:
            raise Blocked("the base revision does not pass its own tests in the box, or cannot be asked there")
        # A run can write a good report and still end badly, for example by an error that is thrown after the last test.
        f["ends_ok"] = not any(res[k][0] for k in ("suite", "added", "answers") if k in res)
        need, got = collections.Counter(), rep["suite"] or collections.Counter()
        for (file, test, _), n in rep["suite_base"].items(): need[(file, test)] += n
        seen, by = collections.Counter(), collections.defaultdict(list)
        for (file, test, s), n in got.items():
            seen[(file, test)] += n
            if s != "passed": by["failed" if s == "failed" else "skipped"].append([file, test, s])
        raw["required"] = [[*k, n] for k, n in sorted(need.items())]
        raw["required_missing"], raw["required_failed"], raw["required_skipped"] = [[*k, n] for k, n in sorted((need - seen).items())], by["failed"], by["skipped"]
        f["required_total"] = sum(need.values())
        f.update({k: len(raw[k]) for k in ("required_missing", "required_failed", "required_skipped")})
        A, B = rep.get("added"), rep.get("added_base")
        raw["added"], raw["added_base"] = [sorted([list(k) + [n] for k, n in (x or {}).items()]) for x in (A, B)]
        f["added_tests_ok"] = not added or bool(A) and {k[0] for k in A} == set(added) and all(s == "passed" for *_, s in A)
        f["added_tests_detect"] = not added or bool(B) and any(s == "failed" for *_, s in B)
        raw["commands"] = {x["id"]: {"exit": res["command_" + x["id"]][0], "output": res["command_" + x["id"]][1].decode(errors="replace")[-4000:]} for x in cfg["commands"]}
        f["commands_failed"] = sum(1 for x in raw["commands"].values() if x["exit"])
        ans = {}
        for k in ("answers", "answers_base"):
            try: ans[k] = json.loads(res[k][1])
            except ValueError: ans[k] = []
            if not isinstance(ans[k], list) or len(ans[k]) != len(qs): ans[k] = [None] * len(qs)
        wrong = {k: [[q["name"], q["args"], w] for q, x in zip(qs, ans[k]) if (w := judge(q, x))] for k in ans}
        raw["examples"] = {"seed": seed, "total": len(qs), "wrong": wrong["answers"][:50], "wrong_on_base": len(wrong["answers_base"])}
        f["examples_total"], f["examples_wrong"], f["examples_detect"] = len(qs), len(wrong["answers"]), bool(wrong["answers_base"])

    def keep(f, raw):
        """Keep the full evidence under its own hash; the ledger records that hash."""
        body = json.dumps({"facts": f, **raw}, sort_keys=True)
        if evidence:
            Path(evidence).mkdir(mode=0o700, parents=True, exist_ok=True)
            p = Path(evidence) / (sha256(body.encode()) + ".json")
            tmp = p.with_suffix(".tmp-" + uuid.uuid4().hex[:8])
            with open(tmp, "w") as o: o.write(body); o.flush(); os.fsync(o.fileno())
            os.replace(tmp, p)
        return body
    return reader


# ---------------- one check, and reading a verdict back ----------------
def check(package, source, assignment, candidate, ledger, box=None, actor="implementer"):
    """Verify one candidate. One check at a time per ledger, so two callers cannot race each other or overload the machine."""
    ledger = Path(ledger).resolve()
    ledger.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(ledger.with_name(ledger.name + ".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        c = load_package(package)[1]
        claim = {"actor": actor, "assignment": assignment, "candidate": candidate, "assignmentSha256": digest(assignment), "candidateSha256": digest(candidate),
                 "revision": str(candidate.get("revision", "")), "packageSha256": package_sha256(package), "contractSha256": contract_sha256(c)}
        r = make_reader(package, source, box, ledger.parent / "evidence", "verify.box=" + sha256(str(ledger).encode())[:16])
        led = Ledger(str(ledger))
        with contextlib.closing(led.db): verify(led, None, claim, c, r, actor=actor)
        return read(ledger, claim["candidateSha256"])


def read(ledger, candidate_sha256):
    """The verdict of the newest run of this candidate, from the record alone. None if there is none, or if the newest run
    never finished: an older PASS does not speak for a check that was started later and broke off. A record from which something
    was changed or taken away, or whose evidence is gone, gives no PASS and no FAIL."""
    if not Path(ledger).is_file(): return None
    with contextlib.closing(Ledger(str(ledger)).db) as db:
        led = Ledger.__new__(Ledger); led.db = db
        db.execute("BEGIN")      # one view of the record for everything read below, whatever is written meanwhile
        run = claim = None
        for rid, body in db.execute("SELECT run_id, payload_json FROM event WHERE type='action_claimed' ORDER BY seq DESC"):
            claim = json.loads(body)
            if claim.get("candidateSha256") == candidate_sha256: run = rid; break
        row = run and db.execute("SELECT v.verdict, v.reasons_json, e.hash, e.at, r.contract_id, r.contract_version, c.body_hash, e.payload_json, c.body_json, e.run_id, e.type FROM verdict v JOIN event e ON e.seq=v.final_event_seq "
                                 "JOIN run r ON r.run_id=v.run_id JOIN contract c ON c.id=r.contract_id AND c.version=r.contract_version WHERE v.run_id=?", (run,)).fetchone()
        if not row: return None
        v, reasons, head, at, cid, cver, chash, final, cbody, *own = row
        written, there = db.execute("SELECT seq FROM sqlite_sequence WHERE name='event'").fetchone()[0], db.execute("SELECT count(*), max(seq) FROM event").fetchone()
        proof = [x for x, in db.execute("SELECT evidence_hash FROM event WHERE run_id=? AND type='readback_observed'", (run,))]
        kept = lambda h: (q := Path(ledger).resolve().parent / "evidence" / f"{h}.json").is_file() and sha256(q.read_bytes()) == h
        intact = (led.verify_chain() and there == (written, written) and own == [run, "verdict_final"] and says(json.loads(final), v, json.loads(reasons)) and
                  digest(claim["candidate"]) == candidate_sha256 and sha256(cbody.encode()) == chash == claim.get("contractSha256") and
                  # no hash covers the run row: the contract it names must be the one that was authorized
                  (v not in RESULT or claim["assignment"]["engineering"]["tests"]["verifier"]["contract"] == f"{cid}@{cver}") and
                  (v == "blocked" or bool(proof) and all(map(kept, proof))))
    return {"schema": VERDICT, "runId": run, "contract": f"{cid}@{cver}", "contractSha256": chash, "packageSha256": claim["packageSha256"],
            "assignmentSha256": claim["assignmentSha256"], "candidateSha256": candidate_sha256, "baseRevision": claim["candidate"].get("baseRevision"),
            "revision": claim["revision"], "result": RESULT.get(v, "INCONCLUSIVE") if intact else "INCONCLUSIVE", "verdict": v, "reasons": json.loads(reasons),
            "ledgerHead": head, "chainIntact": bool(intact), "finishedAt": at.replace("+00:00", "Z")}


def main(a):
    """verify engineering hash <package> | check <package> <repository> <assignment.json> <candidate.json> <ledger.db> | read <ledger.db> <candidate sha256>"""
    if a[:1] == ["hash"] and len(a) == 2: print(package_sha256(a[1])); return 0
    if a[:1] == ["check"] and len(a) == 6: v = check(a[1], a[2], *(json.loads(Path(x).read_text()) for x in a[3:5]), a[5])
    elif a[:1] == ["read"] and len(a) == 3: v = read(a[1], a[2])
    else: print(main.__doc__); return 2
    if v is None: return 3
    print(json.dumps(v, indent=1))
    return 0 if a[0] == "read" or v["result"] == "PASS" else 1
