"""Regressions from the 20 project field trial: what a scan counts, and what a red baseline reports.

Fixtures are a few lines each, written for the test, in the shape of the trial case named in the test.
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from rollguard import config, plan, report, sbom
from rollguard.apply import run_apply
from rollguard.cli import main
from rollguard.net import Fetcher
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
FIX = ROOT / "tests" / "fixtures" / "cache"

LOCK = json.dumps({"name": "spa", "lockfileVersion": 3, "packages": {
    "": {"name": "spa", "dependencies": {"left-pad": "^1.3.0"}},
    "node_modules/left-pad": {"version": "1.3.0"},
    "node_modules/lodash": {"version": "4.17.15"},
    "node_modules/minimist": {"version": "1.2.0"}}})

# django-allauth shape: a Python library whose repository also carries an example single page app
# with its own package-lock.json, documentation requirements (aws/chalice had a sample app under
# docs/), test fixtures and a vendored module
FILES = {
    "requirements.txt": "flask==2.2.2\n",
    "src/app/Dockerfile": "FROM python:3.12.1-slim\n",
    "examples/react-spa/frontend/package.json": '{"name": "spa", "dependencies": {"left-pad": "^1.3.0"}}\n',
    "examples/react-spa/frontend/package-lock.json": LOCK,
    "examples/regular-django/requirements.txt": "django==4.2.16\n",
    "docs/source/samples/todo-app/code/requirements.txt": "boto3==1.28.0\n",
    "tests/fixtures/app/requirements.txt": "requests==2.0.0\n",
    "vendor/lib/go.mod": "module x\n\nrequire example.org/y v1.0.0\n",
    "frontend/node_modules/x/package.json": '{"name": "x"}\n',
}


def tree(tmp, files=FILES):
    root = Path(tmp) / "proj"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([*argv, "--offline", "--cache", str(FIX), "--no-syft", "--no-images"])
    return code, out.getvalue(), err.getvalue()


class ScanScope(unittest.TestCase):
    """Trial: 1676 components and 280 advisories for django-allauth, mostly from an example app's lock file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = tree(self.tmp.name)

    def sources(self, scope=None):
        excluded = {}
        comps = sbom.inventory(self.root, use_syft=False, scope=scope, excluded=excluded)
        return sorted({c.source for c in comps}), excluded

    def test_examples_docs_fixtures_and_vendored_code_are_left_out_by_default(self):
        srcs, excluded = self.sources()
        self.assertEqual(srcs, ["requirements.txt", "src/app/Dockerfile"])
        self.assertEqual(excluded, {
            "docs": ["docs/source/samples/todo-app/code/requirements.txt"],
            "examples": ["examples/react-spa/frontend/package-lock.json", "examples/react-spa/frontend/package.json",
                         "examples/regular-django/requirements.txt"],
            "tests/fixtures": ["tests/fixtures/app/requirements.txt"],
            "vendor": ["vendor/lib/go.mod"]})

    def test_include_brings_back_one_directory(self):
        srcs, excluded = self.sources({"include": ["examples/react-spa"]})
        self.assertIn("examples/react-spa/frontend/package-lock.json", srcs)
        self.assertNotIn("examples/regular-django/requirements.txt", srcs)
        self.assertEqual(excluded["examples"], ["examples/regular-django/requirements.txt"])
        srcs, excluded = self.sources({"include": ["examples", "docs/"]})
        self.assertIn("examples/regular-django/requirements.txt", srcs)
        self.assertIn("docs/source/samples/todo-app/code/requirements.txt", srcs)
        self.assertEqual(sorted(excluded), ["tests/fixtures", "vendor"])

    def test_default_excludes_can_be_switched_off_and_extended(self):
        srcs, excluded = self.sources({"default_excludes": False})
        self.assertEqual(excluded, {})
        self.assertEqual(len(srcs), 7)                      # everything except node_modules
        self.assertFalse(any("node_modules" in s for s in srcs))
        srcs, excluded = self.sources({"default_excludes": False, "exclude": ["src/app", "regular-django"]})
        self.assertEqual(sorted(excluded), ["examples/regular-django", "src/app"])
        self.assertNotIn("src/app/Dockerfile", srcs)

    def test_scan_counts_only_what_is_in_scope_and_says_what_it_left_out(self):
        res = run_scan(self.root, config.load(self.root), Fetcher(FIX, offline=True), use_syft=False, scan_images=False)
        self.assertEqual(sorted((c.name, c.source) for c in res.components),
                         [("flask", "requirements.txt"), ("library/python", "src/app/Dockerfile")])
        self.assertEqual(sorted(res.excluded), ["docs", "examples", "tests/fixtures", "vendor"])
        scope = [n for n in res.notes if n.startswith("scan scope:")]
        self.assertEqual(len(scope), 4)
        self.assertIn("3 manifest file(s) under examples/ were left out", "\n".join(scope))
        self.assertIn("--include examples", "\n".join(scope))

    def test_config_key(self):
        (self.root / "rollguard.json").write_text('{"scan": {"include": ["examples/react-spa"]}}', encoding="utf-8")
        res = run_scan(self.root, config.load(self.root), Fetcher(FIX, offline=True), use_syft=False, scan_images=False)
        self.assertEqual(sorted(c.name for c in res.components if c.ecosystem == "npm"), ["left-pad", "lodash", "minimist"])
        self.assertEqual(config.load(self.root)["scan"]["default_excludes"], True)

    def test_flags_and_report(self):
        out_dir = Path(self.tmp.name) / "out"
        code, out, err = run_cli("scan", str(self.root))
        self.assertIn("2 components", out)
        self.assertIn("note: scan scope: 1 manifest file(s) under vendor/", err)
        code, out, _ = run_cli("scan", str(self.root), "--include", "examples/react-spa", "--include", "vendor")
        self.assertIn("6 components", out)
        code, out, err = run_cli("scan", str(self.root), "--no-default-excludes")
        self.assertIn("9 components", out)
        self.assertNotIn("scan scope:", err)
        run_cli("report", str(self.root), "--out-dir", str(out_dir))
        md = (out_dir / "report.md").read_text(encoding="utf-8")
        self.assertIn("## Scan scope", md)
        self.assertIn("| `examples/` | not counted | `examples/react-spa/frontend/package-lock.json`", md)
        self.assertIn("--include <directory>", md)
        ev = json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(ev["scan_scope"]["excluded"]), ["docs", "examples", "tests/fixtures", "vendor"])
        self.assertEqual(ev["summary"]["components"], 2)
        run_cli("report", str(self.root), "--out-dir", str(out_dir), "--no-default-excludes")
        self.assertIn("no directory was left out", (out_dir / "report.md").read_text(encoding="utf-8"))

    def test_quickstart_lists_what_was_left_out(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            main(["quickstart", str(self.root), "--offline", "--cache", str(FIX)])
        self.assertIn("left out: examples/ (3 manifest file(s)); --include examples scans it", out.getvalue())


class OwnDemos(unittest.TestCase):
    """This repository's examples/ are scan targets themselves and must keep working."""

    def test_an_example_scanned_as_the_root_is_in_scope(self):
        excluded = {}
        comps = sbom.inventory(EX / "flask-app", use_syft=False, excluded=excluded)
        self.assertEqual(len([c for c in comps if c.ecosystem == "PyPI"]), 5)
        self.assertEqual(excluded, {})
        self.assertTrue(sbom.inventory(EX / "express-app", use_syft=False))
        self.assertTrue(sbom.inventory(EX / "docker-base", use_syft=False))

    def test_from_the_repository_root_the_demos_are_out_unless_included(self):
        excluded = {}
        comps = sbom.inventory(ROOT, use_syft=False, excluded=excluded)
        self.assertFalse([c.source for c in comps if c.source.startswith(("examples/", "tests/fixtures/", "docs/"))])
        self.assertIn("examples", excluded)
        comps = sbom.inventory(ROOT, use_syft=False, scope={"include": ["examples/flask-app"]})
        self.assertEqual(len([c for c in comps if c.source == "examples/flask-app/requirements.txt"]), 5)

    def test_path_rules(self):
        s = sbom.scope_exclusion
        self.assertEqual(s(("Dockerfile",), None), "")
        self.assertEqual(s(("examples.txt",), None), "")                       # a file, not a directory
        self.assertEqual(s(("src", "Examples", "requirements.txt"), None), "src/Examples")
        self.assertEqual(s(("tests", "requirements.txt"), None), "")           # test requirements are real dev pins
        self.assertEqual(s(("a", "third_party", "b", "go.mod"), None), "a/third_party")
        self.assertEqual(s(("docs", "requirements.txt"), {"include": ["docs"]}), "")
        self.assertEqual(s(("docs", "requirements.txt"), {"include": ["doc"]}), "docs")


class RedBaselineReport(unittest.TestCase):
    """Trial: report.md said the baseline failed but not what the failing step printed."""

    def report_for(self, script):
        with tempfile.TemporaryDirectory() as tmp:
            root = tree(tmp, {"Dockerfile": "FROM scratch\n", "check.py": script})
            cfg = config.load(root)
            cfg.update(install=False, test_command=[sys.executable, "check.py"])
            cfg["smoke"]["enabled"] = False
            res = run_scan(root, cfg, Fetcher(FIX, offline=True), use_syft=False, scan_images=False)
            applied = run_apply(root, cfg, plan.Plan(), log=lambda *_: None, use_docker=False, prefer_git=False)
            return applied, report.markdown(report.evidence(res, plan.Plan(), applied))

    def test_report_shows_the_tail_of_the_failing_baseline_output(self):
        script = ("print('collected 412 items')\nprint('x' * 4000)\n"
                  "print('E   AssertionError: baseline is red in test_login')\nraise SystemExit(1)\n")
        applied, md = self.report_for(script)
        self.assertTrue(applied.aborted)
        self.assertIn("The baseline step `tests` failed before any change was made", md)
        self.assertIn("Nothing was applied", md)
        self.assertIn("E   AssertionError: baseline is red in test_login", md)
        self.assertNotIn("collected 412 items", md)            # only the tail, the end is where the failure is
        block = md.split("The end of its output:")[1].split("```")[1]
        self.assertLessEqual(len(block), report.BASELINE_TAIL + 10)

    def test_green_baseline_has_no_failure_block(self):
        applied, md = self.report_for("print('ok')\n")
        self.assertFalse(applied.aborted)
        self.assertNotIn("failed before any change was made", md)
        self.assertIn("Baseline before any change: tests passed", md)

    def test_silent_failure_says_so(self):
        _, md = self.report_for("raise SystemExit(2)\n")
        self.assertIn("(the step produced no output)", md)


if __name__ == "__main__":
    unittest.main()
