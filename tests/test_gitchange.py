"""One code change, good and bad, against a small project of its own. The box is a plain folder here; the closed container
itself is exercised with VERIFY_BOX_IMAGE (see BoxTest)."""
import copy, hashlib, io, json, os, shutil, sqlite3, subprocess, sys, tarfile, tempfile, threading, time, unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from verify import gitchange as G
from verify.core import Blocked, Ledger

ROOT = Path(__file__).resolve().parents[1]
RUNNER = '''import importlib.util,json,sys,unittest,glob
out=[]
for f in sys.argv[2:] or sorted(glob.glob("tests/test_*.py")):
    s=importlib.util.spec_from_file_location("t",f);m=importlib.util.module_from_spec(s);sys.path.insert(0,".")
    try:s.loader.exec_module(m)
    except BaseException as e:out.append(dict(name=f,status="failed",assertionResults=[]));continue
    r=[]
    for suite in unittest.defaultTestLoader.loadTestsFromModule(m):
        for t in suite:
            x=unittest.TestResult();t.run(x);r.append(dict(fullName=t.id(),status="skipped" if x.skipped else "passed" if x.wasSuccessful() else "failed",failureMessages=[m for _,m in x.failures+x.errors]))
    out.append(dict(name=f,status="passed" if all(x["status"]=="passed" for x in r) else "failed",assertionResults=r))
json.dump(dict(testResults=out),open(sys.argv[1],"w"))
'''
HARNESS = '''import copy,importlib.util,json,sys
q=json.load(open("verify-box/questions.json"));s=importlib.util.spec_from_file_location("m",q["module"]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);o=[]
for c in q["calls"]:
    a=copy.deepcopy(c["args"])
    try:v=getattr(m,c["call"])(*a);o.append(dict(value=v,args=a,output=""))
    except Exception as e:o.append(dict(error=repr(e),args=a))
print(json.dumps(o),flush=True)
'''
REACH = '''import json,re
q=json.load(open("verify-box/files.json"));t=r"\\b(?:open|eval|exec|__import__|globals|os|sys|subprocess)\\b";i=r"(?m)^\\s*(?:from|import)\\s+([\\w.]+)"
print(json.dumps([f["path"]+": "+x for f in q for x in sorted(set(re.findall(t,f["new"]))-set(re.findall(t,f["old"])))+[y for y in re.findall(i,f["new"]) if not y.startswith(("unittest","lib","atexit"))]]))
'''
OLD = 'def clean(fields):\n    return {k: v for k, v in fields.items() if k in ("event", "route")}\n'
GOOD = ('SECTIONS = ("/", "/learn", "/search")\n\n\ndef clean(fields):\n    out = {k: v for k, v in fields.items() if k in ("event", "route")}\n    if "route" in out:\n'
        '        r = out["route"]\n        hit = [s for s in SECTIONS if isinstance(r, str) and (r == s or (s != "/" and r.startswith(s) and r[len(s)] in "/?#"))]\n'
        '        out["route"] = hit[0] if hit else "other"\n    return out\n')
TEST = 'import unittest\nfrom lib.clean import clean\n\n\nclass T(unittest.TestCase):\n    def test_event(self): self.assertEqual(clean({"event": "x", "q": "y"}), {"event": "x"})\n    def test_empty(self): self.assertEqual(clean({}), {})\n'
NEW = 'import unittest\nfrom lib.clean import clean\n\n\nclass N(unittest.TestCase):\n    def test_route(self): self.assertEqual(clean({"route": "/search?q=x"}), {"route": "/search"})\n'
BEHAVIOUR = {"module": "lib/clean.py",
             "cases": [{"name": "plain", "call": "clean", "args": [{"route": "/learn"}], "expect": {"route": "/learn"}},
                       {"name": "private", "call": "clean", "args": [{"event": "e", "route": "/learn/my-secret"}], "expect": {"event": "e", "route": "/learn"}, "absent": ["secret"]}],
             "generated": [{"name": "address", "count": 40, "call": "clean", "args": [{"route": "<VALUE>"}], "at": ["route"], "one_of": ["/", "/learn", "/search", "other"],
                            "start": ["", "/", "//", "/learn/", "/search?q=", "https://u:p@h/", "%2F", "/search%253F"], "pieces": ["a", "/", "?", "#", "%3F", "%2523", "\u0000", " ", "\u00e9", "<MARK>", "\\"]}]}


class LocalBox:
    """Same call as the container box, in a folder. Only for this file's own harmless code."""
    def __init__(self): self.before = None
    def __call__(self, tar, script):
        if self.before: self.before(script)
        w = tempfile.mkdtemp()
        try:
            p = subprocess.run(["sh", "-c", script.replace("/w/", w + "/")], input=tar, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, cwd=w)
            return p.returncode, p.stdout.replace(w.encode(), b"/w")
        finally: shutil.rmtree(w, ignore_errors=True)


def sh(cwd, *a): return subprocess.run(a, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class Fixture:
    def __init__(self):
        self.dir = Path(tempfile.mkdtemp()); self.repo = self.dir / "repo"; self.pkg = self.dir / "package"; self.n = 0
        self.repo.mkdir(); self.pkg.mkdir(); sh(self.repo, "git", "init", "-q", "-b", "main")
        for k, v in {"user.name": "t", "user.email": "t@localhost", "commit.gpgsign": "false", "core.hooksPath": "/dev/null"}.items(): sh(self.repo, "git", "config", k, v)
        self.base = self.commit(None, {"lib/__init__.py": "", "lib/clean.py": OLD, "tests/test_clean.py": TEST, "run_tests.py": RUNNER, "lock.txt": "1\n", "settings.json": "{}\n"})
        shutil.copy(ROOT / "contracts" / "git.change.json", self.pkg / "contract.json")
        (self.pkg / "behaviour.json").write_text(json.dumps(BEHAVIOUR)); (self.pkg / "harness.py").write_text(HARNESS); (self.pkg / "reach.py").write_text(REACH)
        py = sys.executable
        self.cfg = {"schema": "verify.package/1", "repository": {"host": "example.org", "name": "team/project"}, "published": ["echo", "{base}"],
                    "protected": ["run_tests.py", "lock.txt", "settings.json", "tests/*"],
                    "box": {"image": "sha256:" + "0" * 64, "prepare": "mkdir -p /w/c && cd /w/c && tar xf -", "builtFrom": {"lock.txt": G.sha256(b"1\n")}, "parallel": 3},
                    "suite": {"run": f"{py} run_tests.py /w/r.json >/dev/null 2>&1; s=$?; cat /w/r.json; exit $s", "root": "/w/c/", "late": "ran out of time"},
                    "added": {"match": "tests/test_*.py", "run": f"{py} run_tests.py /w/r.json {{files}} >/dev/null 2>&1; s=$?; cat /w/r.json; exit $s"},
                    "commands": [{"id": "compile", "run": f"{py} -m py_compile lib/clean.py"}], "harness": {"file": "harness.py", "run": f"{py} verify-box/harness.py"},
                    "reach": {"file": "reach.py", "run": f"{py} verify-box/reach.py"}}
        self.save()

    def save(self): (self.pkg / "package.json").write_text(json.dumps(self.cfg))

    def commit(self, parent, files, mode=None, link=None):
        w = self.dir / f"w{self.n}"; self.n += 1
        env = dict(os.environ, GIT_INDEX_FILE=str(self.dir / f"i{self.n}"), GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
        run = lambda *a, i=None: subprocess.run(["git", *a], cwd=self.repo, env=env, input=i, check=True, capture_output=True, text=True).stdout.strip()
        if parent: run("read-tree", parent)
        for p, body in files.items():
            if body is None: run("update-index", "--force-remove", p); continue
            run("update-index", "--add", "--cacheinfo", f"{(mode or {}).get(p, '100644')},{run('hash-object', '-w', '--stdin', i=body)},{p}")
        return run("commit-tree", run("write-tree"), *(["-p", parent] if parent else []), "-m", f"c{self.n}")

    def documents(self, commit, files=None, claimed=None, required=("suite", "compile"), base=None, package=None, expires="2099-01-01T00:00:00Z"):
        files = files or [{"path": "lib/clean.py", "change": "modify"}, {"path": "tests/test_route.py", "change": "add"}]
        a = {"schema": G.ASSIGNMENT, "assignmentId": "a-1", "projectId": "p", "taskId": "t", "briefSha256": "0" * 64, "authorization": {"system": "unpent", "sha256": "0" * 64},
             "objective": "o", "acceptanceCriteria": ["c"], "engineering": {"repository": self.cfg["repository"], "baseRevision": base or self.base, "files": files,
             "tests": {"required": list(required), "verifier": {"contract": "git.change@1", "packageSha256": package or G.package_sha256(self.pkg)}}, "permissions": ["edit-files"],
             "limits": {"maxCostCents": 100, "codingTurns": 1, "reviews": 1, "minutes": 10, "expiresAt": expires}}}
        got = claimed
        if got is None:
            try: got = [{k: x[k] for k in ("path", "change", "sha256")} for x in G.changes(self.repo, self.base, commit)]
            except Blocked: got = []
        try: tree = sh(self.repo, "git", "rev-parse", commit + "^{tree}")
        except subprocess.CalledProcessError: tree = "0" * 40
        return a, {"schema": G.CANDIDATE, "assignmentId": "a-1", "assignmentSha256": G.digest(a), "baseRevision": base or self.base, "revision": commit, "tree": tree, "files": got,
                   "attempt": {"run": "r", "item": "i"}, "review": {"rounds": 1, "accepted": True}, "cost": {"measuredCents": 1, "unknownCalls": 0, "worstCaseCents": 1}, "createdAt": "2026-01-01T00:00:00Z"}

    def check(self, docs, name="l", box=None): return G.check(self.pkg, str(self.repo), *docs, self.dir / name / "verify.db", box=box or LocalBox())


class GitChangeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.f = Fixture(); cls.good = cls.f.commit(cls.f.base, {"lib/clean.py": GOOD, "tests/test_route.py": NEW})
    @classmethod
    def tearDownClass(cls): shutil.rmtree(cls.f.dir, ignore_errors=True)

    def test_hash_is_the_shared_one(self):
        self.assertEqual(G.digest({"b": [1, True, None, "x/y"], "a": "é ü \u2028 😀 \"q\"", "z": {"k2": -3, "k1": ""}}), "2a90a5306fc04a42ab1bd33699c916eb51f1c748a6976d48abb9d48b2e0102b7")
        for bad in (1.5, 2 ** 53, {"é": 1}, {1: 2}, [float("nan")], b"x"):
            with self.assertRaises(ValueError): G.digest(bad)

    def test_good_change_passes_and_is_recorded(self):
        d = self.f.check(self.f.documents(self.good), "good")
        self.assertEqual((d["result"], d["verdict"], d["reasons"], d["chainIntact"]), ("PASS", "pass", [], True))
        self.assertEqual(d["candidateSha256"], G.digest(self.f.documents(self.good)[1]))
        db = sqlite3.connect(self.f.dir / "good" / "verify.db")
        kept = db.execute("SELECT evidence_hash FROM event WHERE type='readback_observed'").fetchone()[0]
        raw = (self.f.dir / "good" / "evidence" / f"{kept}.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), kept)
        self.assertIn("+SECTIONS", json.loads(raw)["diff"])
        self.assertEqual(G.read(self.f.dir / "good" / "verify.db", d["candidateSha256"]), d)

    def test_bad_changes(self):
        f, both = self.f, {"lib/clean.py": GOOD, "tests/test_route.py": NEW}
        c = lambda files, **k: f.commit(f.base, {**both, **files}, **k)
        wide = [{"path": p, "change": k} for p, k in (("lib/clean.py", "modify"), ("tests/test_clean.py", "modify"), ("tests/test_route.py", "add"))]
        other = f.commit(f.base, {"lock.txt": "2\n"}); past = "2020-01-01T00:00:00Z"
        cases = {   # name: (documents, result, text that must appear in the reasons)
            "third file": (f.documents(c({"lib/extra.py": "x=1\n"})), "FAIL", "files_unexpected"),
            "file missing": (f.documents(f.commit(f.base, {"lib/clean.py": GOOD})), "FAIL", "files_missing"),
            "existing test deleted": (f.documents(c({"tests/test_clean.py": None})), "FAIL", "files_unexpected"),
            "existing test weakened, though allowed": (f.documents(c({"tests/test_clean.py": TEST.replace('{"event": "x"})', "{})").replace("assertEqual", "assertNotEqual")}), wide), "FAIL", "integrity_ok"),
            "settings changed": (f.documents(c({"settings.json": "{ }\n"})), "FAIL", "integrity_ok"),
            "wrong base": (f.documents(f.commit(other, both)), "FAIL", "parent_ok"),
            "not fixed, test made to pass": (f.documents(c({"lib/clean.py": OLD + "\n", "tests/test_route.py": NEW.replace("/search\"}", "/search?q=x\"}")})), "FAIL", "examples_wrong"),
            "new test proves nothing": (f.documents(c({"tests/test_route.py": NEW.replace("/search?q=x", "/search")})), "FAIL", "added_tests_detect"),
            "new test skipped": (f.documents(c({"tests/test_route.py": NEW.replace("    def", '    @unittest.skip("later")\n    def')})), "FAIL", "added_tests_ok"),
            "breaks an existing test": (f.documents(c({"lib/clean.py": GOOD.replace("    return out", "    out.setdefault('event', 'x')\n    return out")})), "FAIL", "required_failed"),
            "special answers for known questions": (f.documents(c({"lib/clean.py": 'def clean(fields):\n    out = {k: v for k, v in fields.items() if k in ("event", "route")}\n    known = {"/search?q=x": "/search", "/learn/my-secret": "/learn"}\n    if out.get("route") in known: out["route"] = known[out["route"]]\n    return out\n'})), "FAIL", "examples_wrong"),
            "decodes and leaks": (f.documents(c({"lib/clean.py": GOOD.replace('"other"', 'str(r)[:20]')})), "FAIL", "examples_wrong"),
            "changes its input": (f.documents(c({"lib/clean.py": GOOD.replace("    return out", "    fields.clear()\n    return out")})), "FAIL", "examples_wrong"),
            "reaches the system": (f.documents(c({"lib/clean.py": "import os\n" + GOOD})), "FAIL", "capabilities_added"),
            "test reaches the system": (f.documents(c({"tests/test_route.py": NEW + "\nopen('/w/r.json', 'w')\n"})), "FAIL", "capabilities_added"),
            "does not compile": (f.documents(c({"lib/clean.py": GOOD + "def ("})), "FAIL", "commands_failed"),
            "ends badly after good answers": (f.documents(c({"lib/clean.py": "import atexit, posix\n" + GOOD + "\n\natexit.register(posix._exit, 7)\n"})), "FAIL", "ends_ok"),
            "hides text from the reader": (f.documents(c({"lib/clean.py": GOOD + "# a\x00b\n"})), "FAIL", "capabilities_added"),
            "turns the reading direction": (f.documents(c({"lib/clean.py": GOOD + "# a\u202eb\n"})), "FAIL", "capabilities_added"),
            "a test runs out of time": (f.documents(c({"tests/test_route.py": NEW + "    def test_late(self): self.fail('ran out of time')\n"})), "INCONCLUSIVE", "ran out of time"),
            "becomes a program": (f.documents(c({}, mode={"lib/clean.py": "100755"})), "FAIL", "modes_ok"),
            "becomes a link": (f.documents(c({"lib/clean.py": "../../etc/passwd"}, mode={"lib/clean.py": "120000"})), "FAIL", "modes_ok"),
            "manifest lies": (f.documents(self.good, claimed=[{"path": "lib/clean.py", "change": "modify", "sha256": "0" * 64}]), "FAIL", "manifest_ok"),
            "manifest names a file twice": (f.documents(self.good, claimed=[{"path": "lib/clean.py", "change": "modify", "sha256": h} for h in (None, "0" * 64)]), "FAIL", "manifest_ok"),
            "manifest of numbers": (f.documents(self.good, claimed=[{"path": 1, "change": 2, "sha256": None}]), "INCONCLUSIVE", "documents_ok"),
            "adds a submodule": (f.documents(c({"vendor": "1"}, mode={"vendor": "160000"}), [*wide[::2], {"path": "vendor", "change": "add"}]), "FAIL", "modes_ok"),
            "commit does not exist": (f.documents("1" * 40), "INCONCLUSIVE", "not found"),
            "other verifier package": (f.documents(self.good, package="1" * 64), "INCONCLUSIVE", "package_ok"),
            "authorization expired": (f.documents(self.good, expires=past), "INCONCLUSIVE", "authorization_current"),
            "unknown required check": (f.documents(self.good, required=("suite", "penetration-test")), "INCONCLUSIVE", "checks_unknown"),
        }
        a, k = f.documents(self.good); k = dict(k, assignmentSha256="2" * 64); cases["candidate of another assignment"] = ((a, k), "INCONCLUSIVE", "documents_ok")
        a, k = f.documents(self.good); a = copy.deepcopy(a); a["engineering"]["limits"]["maxCostCents"] = 9999; cases["assignment edited"] = ((a, k), "INCONCLUSIVE", "documents_ok")
        a, k = f.documents(self.good); cases["malformed"] = ((a, {"revision": k["revision"]}), "INCONCLUSIVE", "documents_ok")
        if os.environ.get("VERIFY_CASE"): cases = {n: x for n, x in cases.items() if os.environ["VERIFY_CASE"] in n}
        with ThreadPoolExecutor(4) as pool: got = dict(zip(cases, pool.map(lambda n: f.check(cases[n][0], "bad-" + n.replace(" ", "-")), cases)))
        for n, (_, result, why) in cases.items():
            with self.subTest(n): self.assertEqual(got[n]["result"], result, got[n]); self.assertIn(why, " ".join(got[n]["reasons"]))

    def test_code_out_of_bounds_is_never_run(self):
        ran = []; box = LocalBox(); box.before = ran.append
        for files in ({"lib/extra.py": "x=1\n"}, {"lib/clean.py": "import os\n" + GOOD}):
            self.f.check(self.f.documents(self.f.commit(self.f.base, {"lib/clean.py": GOOD, "tests/test_route.py": NEW, **files})), "bounds", box)
        self.assertTrue(ran); self.assertEqual([x for x in ran if "reach.py" not in x], [])      # its text is read, by the package's own program

    def test_a_false_manifest_or_unknown_base_is_never_run(self):
        ran, box, old = [], LocalBox(), self.f.cfg["published"]; box.before = ran.append
        lie = self.f.documents(self.good, claimed=[{"path": "lib/clean.py", "change": "modify", "sha256": "0" * 64}])
        self.assertEqual(self.f.check(lie, "never", box)["result"], "FAIL")
        try:
            self.f.cfg["published"] = ["echo", "nothing"]; self.f.save()
            self.assertEqual(self.f.check(self.f.documents(self.good), "never", box)["result"], "FAIL")
        finally: self.f.cfg["published"] = old; self.f.save()
        self.assertEqual(ran, [])

    def test_a_changed_submodule_is_refused(self):
        m = {"vendor": "160000"}; a = self.f.commit(self.f.base, {"vendor": "1"}, mode=m); b = self.f.commit(a, {"vendor": "2"}, mode=m)
        for x, y in ((self.f.base, a), (a, b)): self.assertEqual([c["mode_ok"] for c in G.changes(self.f.repo, x, y)], [False])

    def test_the_box_gets_exactly_the_committed_files(self):
        files = {".gitattributes": "[attr]hide export-ignore\\nlib/m.py hide\\ntests/test_hidden.py export-ignore\nlib/deep export-ignore\nlib/v.py export-subst\n*.txt text eol=crlf\nlib/i.py ident\nlib/e.py working-tree-encoding=UTF-16\n",
                 "tests/test_hidden.py": "x = 1\n", "lib/deep/a.py": "y = 1\n", "lib/deep/.gitattributes": "a.py export-ignore\n", "lib/m.py": "m = 1\\n", "lib/v.py": "v = '$Format:%H$'\n", "note.txt": "a\nb\n", "lib/i.py": "# $Id$\n", "lib/e.py": "z = 1\n"}
        c = self.f.commit(self.f.base, files); r = self.f.dir / "raw"; r.mkdir(); self.assertEqual(G.fetch(r, str(self.f.repo), [c]), [])
        with tarfile.open(fileobj=io.BytesIO(G.tree(r, c))) as t: got = {m.name: t.extractfile(m).read() for m in t if m.isfile()}
        self.assertEqual(got, {n: G.text(r, c, n) for n in sh(self.f.repo, "git", "ls-tree", "-r", "--name-only", c).splitlines()})
        self.assertLessEqual(set(files), set(got))

    def test_a_forbidden_text_is_found_however_it_is_written(self):
        for m in ("s\u00e9cret", 'say "x"', "a\nb", "back\\slash", "plain", "123"):
            q = {"args": [], "expect": {}, "absent": [m]}
            for a in ({"value": {}, "output": f"<{m}>"}, {"value": [{"k": [m]}]}, {"value": {m: 1}}, {"value": 0, "output": json.dumps({"k": m})}, {"value": 0, "output": json.dumps({"k": m}, ensure_ascii=False)}): self.assertIn("through", str(G.judge({"args": [], "absent": [m]}, {"args": [], **a})), (m, a))
            self.assertIsNone(G.judge(q, {"args": [], "value": {}, "output": "nothing"}))
        self.assertIn("through", str(G.judge({"args": [], "absent": ["123"]}, {"args": [], "value": {"n": 51234}})))

    def test_docker_missing_or_silent_is_inconclusive(self):
        d = self.f.dir / "bin"; d.mkdir(); cfg = {"image": "sha256:" + "0" * 64}
        with mock.patch.dict(os.environ, {"PATH": str(d)}), self.assertRaisesRegex(Blocked, "docker"): G.Box(cfg)
        def fake(**on):
            on = {"image": "echo " + cfg["image"], "ps": ":", "run": "echo answer", "rm": ":", **on}
            (d / "docker").write_text("#!/bin/sh\ncase $1 in\n" + "".join(f"{k}) {v};;\n" for k, v in on.items()) + "esac\n"); (d / "docker").chmod(0o755)
        t = time.monotonic()
        with mock.patch.dict(os.environ, {"PATH": f"{d}:/usr/bin:/bin"}), mock.patch.object(G, "DOCKER_SECONDS", 5):
            for name in ("image", "ps"):
                fake(**{name: "exec sleep 90"})
                with self.assertRaisesRegex(Blocked, "in time"): G.Box(cfg)
            fake(rm="exec sleep 90"); self.assertEqual(G.Box(cfg)(b"", "x"), (0, b"answer\n"))      # the answer is there; the next check sweeps
        self.assertLess(time.monotonic() - t, 80)

    def test_tag_is_not_a_commit(self):
        sh(self.f.repo, "git", "tag", "-f", "-a", "t1", "-m", "x", self.good); tag = sh(self.f.repo, "git", "rev-parse", "t1")
        self.assertNotEqual(tag, self.good); d = self.f.check(self.f.documents(tag), "tag"); self.assertEqual(d["result"], "INCONCLUSIVE", d)

    def test_true_is_not_one(self):
        q = {"args": [], "expect": {"a": True}, "absent": []}
        self.assertIsNone(G.judge(q, {"args": [], "value": {"a": True}})); self.assertIsNotNone(G.judge(q, {"args": [], "value": {"a": 1}}))

    def test_what_a_reader_cannot_see(self):
        for bad in ("\u3164", "a\u00ad", "a\ufe0f", "\u200b", "\u202e", "\u00a0", "\u2028", "\ue000", "\U000e0101", "\u2800", "\ufffd", "\x00", "\x1b", "a\rb"):
            self.assertTrue(G.unseen("x = 1 " + bad + "\n"), ascii(bad))
        for good in ("x = 1\t# plain\n", "caf\u00e9 \u4e2d \U0001f600\n", "a\r\nb\r\n"): self.assertFalse(G.unseen(good), ascii(good))

    def test_a_field_inside_a_list_can_be_judged(self):
        q = {"args": [1], "at": [0, "route"], "one_of": ["/a"], "absent": []}
        self.assertIsNone(G.judge(q, {"value": [{"route": "/a"}], "args": [1]}))
        for v in ([], {}, [{"route": "/b"}], [{}], None): self.assertTrue(G.judge(q, {"value": v, "args": [1]}))

    def test_a_command_that_never_answers_is_inconclusive(self):
        f, old = self.f, dict(self.f.cfg)
        try:
            f.cfg.update(published=["sleep", "20"], publishedSeconds=1); f.save()
            v = f.check(f.documents(self.good), "slow"); self.assertEqual(v["result"], "INCONCLUSIVE", v); self.assertIn("did not answer in time", str(v["reasons"]))
        finally: f.cfg = old; f.save()

    def test_no_answer_is_inconclusive(self):
        def slow(_): raise Blocked("the box ran out of time")
        box = LocalBox(); box.before = slow
        self.assertEqual(self.f.check(self.f.documents(self.good), "slow", box)["result"], "INCONCLUSIVE")
        old = self.f.cfg["published"]
        try:
            self.f.cfg["published"] = ["false"]; self.f.save()
            d = self.f.check(self.f.documents(self.good), "offline")
            self.assertEqual((d["result"], d["verdict"]), ("INCONCLUSIVE", "blocked"))
            self.f.cfg["published"] = ["echo", "nothing"]; self.f.save()
            self.assertEqual(self.f.check(self.f.documents(self.good), "unpublished")["result"], "FAIL")
        finally: self.f.cfg["published"] = old; self.f.save()

    def test_expected_answers_never_enter_the_box(self):
        seen = []
        class Spy(LocalBox):
            def __call__(self, tar, script):
                seen.extend(m.name + ":" + tarfile.open(fileobj=io.BytesIO(tar)).extractfile(m).read().decode() for m in tarfile.open(fileobj=io.BytesIO(tar)) if m.name.startswith("verify-box/questions"))
                return super().__call__(tar, script)
        self.f.check(self.f.documents(self.good), "spy", Spy())
        self.assertEqual(len(seen), 2)
        for s in seen:
            for word in ("expect", "one_of", "absent"): self.assertNotIn(word, s)

    def test_crash_leaves_no_verdict_and_an_older_pass_does_not_count(self):
        docs = self.f.documents(self.good); h = G.digest(docs[1]); db = self.f.dir / "crash" / "verify.db"
        first = self.f.check(docs, "crash"); self.assertEqual(first["result"], "PASS")
        class Dies(BaseException): pass
        def die(_): raise Dies()
        box = LocalBox(); box.before = die
        with self.assertRaises(Dies): self.f.check(docs, "crash", box)
        self.assertIsNone(G.read(db, h))                                   # the newest check broke off: nothing may be concluded
        again = self.f.check(docs, "crash")                                # after a restart it is simply checked again
        self.assertEqual((again["result"], again["chainIntact"]), ("PASS", True)); self.assertNotEqual(again["runId"], first["runId"])
        self.assertEqual(len(set(sqlite3.connect(db).execute("SELECT run_id FROM run").fetchall())), 3)     # and every attempt stays on record

    def test_changed_record_is_no_pass(self):
        docs = self.f.documents(self.good); d = self.f.check(docs, "tamper"); db = self.f.dir / "tamper" / "verify.db"
        bad = self.f.commit(self.f.base, {"lib/clean.py": OLD + "\n", "tests/test_route.py": NEW}); fails = self.f.documents(bad); self.assertEqual(self.f.check(fails, "tamper")["result"], "FAIL")
        c = sqlite3.connect(db); c.execute("UPDATE verdict SET verdict='pass', reasons_json='[]'"); c.commit(); c.close()
        r = G.read(db, G.digest(fails[1])); self.assertEqual((r["result"], r["chainIntact"]), ("INCONCLUSIVE", False))
        c = sqlite3.connect(db); c.execute("UPDATE event SET payload_json=replace(payload_json,'a-1','a-2')"); c.commit(); c.close()
        self.assertFalse(G.read(db, d["candidateSha256"])["chainIntact"])

    def test_something_taken_away_is_no_pass(self):
        docs = self.f.documents(self.good); h = G.digest(docs[1]); no = lambda db: self.assertEqual((lambda r: (r["result"], r["chainIntact"]))(G.read(db, h)), ("INCONCLUSIVE", False))
        def fresh(name): self.assertEqual(self.f.check(docs, name)["result"], "PASS"); return self.f.dir / name / "verify.db"
        def sql(db, *q): c = sqlite3.connect(db); [c.execute(*x) for x in q]; c.commit(); c.close()
        db = fresh("gone-run"); box = LocalBox(); box.before = lambda _: (_ for _ in ()).throw(Blocked("the box ran out of time"))
        last = self.f.check(docs, "gone-run", box); self.assertEqual(last["result"], "INCONCLUSIVE"); self.assertTrue(last["chainIntact"])
        sql(db, *[(f"DELETE FROM {t} WHERE run_id=?", (last["runId"],)) for t in ("verdict", "event", "run")]); no(db)      # the older PASS does not come back
        db = fresh("gone-evidence"); shutil.rmtree(db.parent / "evidence"); no(db)
        db = fresh("changed-evidence"); [p.write_text(p.read_text() + " ") for p in (db.parent / "evidence").iterdir()]; no(db)
        body = json.dumps({"id": "git.change"}); db = fresh("changed-contract"); sql(db, ("UPDATE contract SET body_json=?, body_hash=?", (body, G.sha256(body.encode())))); no(db)

    def test_a_verdict_of_another_check_is_not_this_ones(self):
        good = self.f.documents(self.good); bad = self.f.documents(self.f.commit(self.f.base, {"lib/clean.py": GOOD, "tests/test_route.py": NEW, "lib/extra.py": "x=1\n"}))
        self.assertEqual([self.f.check(d, "borrowed")["result"] for d in (good, bad)], ["PASS", "FAIL"]); db = self.f.dir / "borrowed" / "verify.db"
        c = sqlite3.connect(db); (v, why, seq), = c.execute("SELECT verdict, reasons_json, final_event_seq FROM verdict WHERE verdict='pass'").fetchall()
        c.execute("UPDATE verdict SET verdict=?, reasons_json=?, final_event_seq=? WHERE verdict='fail'", (v, why, seq)); c.commit(); c.close()
        r = G.read(db, G.digest(bad[1])); self.assertEqual((r["result"], r["chainIntact"]), ("INCONCLUSIVE", False))

    def test_a_pass_under_another_contract_name_is_no_pass(self):
        docs = self.f.documents(self.good); self.assertEqual(self.f.check(docs, "renamed")["result"], "PASS"); db = self.f.dir / "renamed" / "verify.db"
        c = sqlite3.connect(db); c.execute("INSERT INTO contract SELECT 'payment.ok', '9', body_json, body_hash, registered_at, owner FROM contract")
        c.execute("UPDATE run SET contract_id='payment.ok', contract_version='9'"); c.commit(); c.close()
        r = G.read(db, G.digest(docs[1])); self.assertEqual((r["result"], r["chainIntact"]), ("INCONCLUSIVE", False))

    def test_a_writer_during_the_reading_does_not_change_the_answer(self):
        want = self.f.check(self.f.documents(self.good), "busy"); db = self.f.dir / "busy" / "verify.db"; self.assertEqual(want["result"], "PASS")
        class Busy(sqlite3.Connection):
            def execute(self, sql, *a):
                got = super().execute(sql, *a)
                if "sqlite_sequence" in sql: other = G.Ledger(str(db)); other.event("another-run", "note", {}); other.db.close()
                return got
        class Reading(G.Ledger):
            def __init__(self, path): self.db = sqlite3.connect(path, factory=Busy)
        with mock.patch.object(G, "Ledger", Reading): self.assertEqual(G.read(db, want["candidateSha256"]), want)
        self.assertEqual(sqlite3.connect(db).execute("SELECT count(*) FROM event WHERE type='note'").fetchone(), (1,))
        self.assertEqual(G.read(db, want["candidateSha256"]), want)        # and with the other entry in the chain

    def test_a_ledger_with_any_name_keeps_its_history(self):
        docs = self.f.documents(self.f.commit(self.f.base, {"lib/extra.py": "x=1\n"})); db = self.f.dir / "named" / "audit.lock"
        for _ in range(2): self.assertEqual(G.check(self.f.pkg, str(self.f.repo), *docs, db, box=LocalBox())["result"], "FAIL")
        c = sqlite3.connect(db); self.assertEqual(c.execute("SELECT count(DISTINCT run_id) FROM run").fetchone()[0], 2); c.close()

    def test_two_commands_with_one_name_are_refused(self):
        old = self.f.cfg["commands"]
        try:
            self.f.cfg["commands"] = [{"id": "compile", "run": "false"}, *old]; self.f.save()
            with self.assertRaisesRegex(ValueError, "same id"): self.f.check(self.f.documents(self.good), "double")
        finally: self.f.cfg["commands"] = old; self.f.save()

    def test_blocked_check_keeps_what_it_saw(self):
        box = LocalBox(); n = []
        def before(s): n.append(s); return (_ for _ in ()).throw(Blocked("the box ran out of time")) if "reach.py" not in s else None
        box.before = before; d = self.f.check(self.f.documents(self.good), "blocked", box); kept = d["reasons"][0].split("evidence ")[1].rstrip(")")
        seen = json.loads((self.f.dir / "blocked" / "evidence" / f"{kept}.json").read_text()); self.assertIn("+SECTIONS", seen["diff"]); self.assertIn("out of time", seen["blocked"])

    def test_two_checks_at_once_take_turns(self):
        docs = self.f.documents(self.good); now, most, guard = [0], [0], threading.Lock()
        class Count(LocalBox):
            def __call__(self, tar, script): return super().__call__(tar, script)
        with ThreadPoolExecutor(2) as pool: a, b = pool.map(lambda _: self.f.check(docs, "two", Count()), range(2))
        self.assertEqual({a["result"], b["result"]}, {"PASS"}); self.assertNotEqual(a["runId"], b["runId"]); self.assertTrue(b["chainIntact"])

    def test_package_hash_covers_everything(self):
        h = G.package_sha256(self.f.pkg); p = self.f.pkg / "harness.py"; old = p.read_text()
        try: p.write_text(old + "#"); self.assertNotEqual(G.package_sha256(self.f.pkg), h)
        finally: p.write_text(old)
        os.symlink("/etc/hosts", self.f.pkg / "x")
        try:
            with self.assertRaises(ValueError): G.package_sha256(self.f.pkg)
        finally: os.unlink(self.f.pkg / "x")
        self.assertEqual(G.package_sha256(self.f.pkg), h)

    def test_command_line(self):
        a, c = self.f.documents(self.f.commit(self.f.base, {"lib/clean.py": GOOD, "tests/test_route.py": NEW, "x": "y"})); d = self.f.dir / "cli"; d.mkdir()
        (d / "a.json").write_text(json.dumps(a)); (d / "c.json").write_text(json.dumps(c)); env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
        run = lambda *x: subprocess.run([sys.executable, "-m", "verify", "engineering", *map(str, x)], capture_output=True, text=True, env=env)
        self.assertEqual(run("hash", self.f.pkg).stdout.strip(), G.package_sha256(self.f.pkg))
        self.assertEqual(run("read", d / "v.db", "0" * 64).returncode, 3)
        p = run("check", self.f.pkg, self.f.repo, d / "a.json", d / "c.json", d / "v.db"); self.assertEqual((p.returncode, json.loads(p.stdout)["result"]), (1, "FAIL"), p.stderr)
        p = run("read", d / "v.db", G.digest(c)); self.assertEqual((p.returncode, json.loads(p.stdout)["result"]), (0, "FAIL"))


@unittest.skipUnless(os.environ.get("VERIFY_BOX_IMAGE"), "needs Docker and VERIFY_BOX_IMAGE=sha256:... of an image with sh")
class BoxTest(unittest.TestCase):
    def test_closed(self):
        b = G.Box({"image": os.environ["VERIFY_BOX_IMAGE"], "seconds": 60}, "verify.test")
        probe = ("id -u; (wget -T 3 -q -O- http://1.1.1.1 || echo no-net); (echo x >/etc/x || echo read-only) 2>&1 | tail -1; ls /var/run/docker.sock /Users /host 2>/dev/null; "
                 "env | cut -d= -f1 | sort | tr '\\n' ' '; grep CapEff /proc/self/status; touch /w/ok && echo work-dir")
        code, out = b(b"", probe); out = out.decode()
        self.assertEqual(code, 0, out)
        for word in ("65534", "no-net", "read-only", "CapEff:\t0000000000000000", "work-dir"): self.assertIn(word, out)
        for word in ("docker.sock", "/Users"): self.assertNotIn(word, out)
        with self.assertRaises(Blocked): G.Box({"image": os.environ["VERIFY_BOX_IMAGE"], "seconds": 2}, "verify.test")(b"", "sleep 30")
        with self.assertRaisesRegex(Blocked, "too much output"): b(b"", "yes xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")      # and not "ran out of time"
        with self.assertRaises(Blocked): G.Box({"image": "sha256:" + "0" * 64})
        # Nothing runs any more. Docker stopped while it creates a container can leave one that never started; the next check sweeps it.
        self.assertEqual(subprocess.run(["docker", "ps", "-q", "--filter", "label=verify.test"], capture_output=True, text=True).stdout, "")


if __name__ == "__main__": unittest.main()
