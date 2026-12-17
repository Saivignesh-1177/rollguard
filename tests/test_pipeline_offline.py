"""End to end on the demo targets, offline, from recorded OSV/EPSS/KEV/registry data."""
import contextlib
import io
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rollguard import config, plan, report, vex
from rollguard.cli import main
from rollguard.net import Fetcher
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
FIX = ROOT / "tests" / "fixtures" / "cache"


def scan(name):
    root = EX / name
    f = Fetcher(FIX, offline=True)
    return run_scan(root, config.load(root), f, use_syft=False), f


class FlaskDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res, cls.f = scan("flask-app")
        cls.plan = plan.build_plan(cls.res, cls.f)

    def test_inventory_and_findings(self):
        self.assertEqual(len(self.res.components), 5)
        ids = {(f.package, f.id) for f in self.res.findings}
        self.assertIn(("flask", "CVE-2023-30861"), ids)
        self.assertIn(("werkzeug", "CVE-2024-34069"), ids)
        self.assertIn(("jinja2", "CVE-2024-56201"), ids)
        self.assertIn(("requests", "CVE-2023-32681"), ids)
        self.assertFalse(any("not inventoried" in n or "missing" in n for n in self.res.notes), self.res.notes)

    def test_reachability(self):
        status = {f.package: f.reach["status"] for f in self.res.findings}
        self.assertEqual(status["flask"], "imported")
        self.assertEqual(status["requests"], "imported")
        self.assertEqual(status["werkzeug"], "indirect")   # through flask's requires_dist
        self.assertEqual(status["pyjwt"], "unknown")        # a runtime pin nothing imports: not shown unused

    def test_scores_are_sorted_and_explained(self):
        scores = [f.score for f in self.res.findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        for f in self.res.findings:
            self.assertTrue(f.explanation[-1].startswith(f"Total {f.score}/100"))

    def test_plan_prefers_small_bumps_and_couples_majors(self):
        g1 = self.plan.groups[0]
        self.assertEqual(g1.risk, "low")
        targets = {c.package: c.target for c in g1.changes}
        self.assertEqual(targets["jinja2"], "3.1.6")
        self.assertTrue(all(c.bump in ("patch", "minor") for c in g1.changes))
        g2 = self.plan.groups[1]
        self.assertEqual(g2.risk, "risky")
        self.assertEqual({c.package for c in g2.changes}, {"flask", "werkzeug"})
        self.assertIn("requires werkzeug", g2.title)
        fb = {c.package: c.target for c in g2.fallback.changes}
        self.assertEqual(fb, {"flask": "2.2.5", "werkzeug": "2.3.8"})
        self.assertIn("-flask==2.2.2", g2.diff)
        self.assertIn("+flask==3.1.3", g2.diff)

    def test_a_runtime_pin_nothing_imports_is_planned_and_left_to_the_tests(self):
        # the pin sits in requirements.txt, so a library the app imports could load it; the major is its own group
        self.assertEqual(self.plan.deferred, [])
        g3 = self.plan.groups[2]
        self.assertEqual((g3.risk, g3.kind), ("risky", "deps"))
        self.assertEqual([(c.package, c.target, c.bump, c.lane) for c in g3.changes], [("pyjwt", "2.15.0", "major", "")])

    def test_a_development_only_major_nothing_imports_is_deferred(self):
        # the same pin in requirements-dev.txt can be shown unused, and the default policy defers its major
        from tests.test_dev_major import DEMO
        res = run_scan(DEMO, config.load(DEMO), self.f, use_syft=False)
        d = [x for x in plan.build_plan(res, self.f).deferred if x["package"] == "pyjwt"]
        self.assertEqual(len(d), 1)
        self.assertIn("deferred by policy", d[0]["reason"])
        na = [s for s in vex.build("flask-demo", res.findings)["statements"] if s["status"] == "not_affected"]
        self.assertEqual(len(na), 12)
        self.assertTrue(all(s["justification"] == "vulnerable_code_not_in_execute_path" for s in na))
        self.assertTrue(all("pyjwt" in s["products"][0]["subcomponents"][0]["@id"] for s in na))

    def test_vex(self):
        doc = vex.build("flask-demo", self.res.findings)
        self.assertEqual(doc["@context"], "https://openvex.dev/ns/v0.2.0")
        # nothing in the demo is shown unused, so no statement claims not_affected
        self.assertEqual([s for s in doc["statements"] if s["status"] == "not_affected"], [])
        aff = [s for s in doc["statements"] if s["status"] == "affected"]
        self.assertTrue(all("action_statement" in s for s in aff))

    def test_plan_does_not_touch_files(self):
        before = (EX / "flask-app" / "requirements.txt").read_text()
        plan.build_plan(self.res, self.f)
        self.assertEqual((EX / "flask-app" / "requirements.txt").read_text(), before)


class ExpressDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res, cls.f = scan("express-app")
        cls.plan = plan.build_plan(cls.res, cls.f)

    def test_transitive_found_with_parents(self):
        qs = [f for f in self.res.findings if f.package == "qs"]
        self.assertTrue(qs)
        self.assertEqual(qs[0].reach["status"], "indirect")
        self.assertFalse(qs[0].direct)

    def test_plan(self):
        low = self.plan.groups[0]
        self.assertEqual({c.package for c in low.changes}, {"express", "lodash"})
        self.assertIn('"express": "4.20.0"', low.diff)
        risky = [g for g in self.plan.groups if g.risk == "risky"]
        self.assertEqual(risky[0].changes[0].package, "jsonwebtoken")
        self.assertEqual(risky[0].changes[0].target, "9.0.0")
        self.assertTrue(any(d["package"] == "qs" and "transitive" in d["reason"] for d in self.plan.deferred))

    def test_override_pass_on_residual(self):
        g = plan.build_override_group(self.res, self.f, "G9")
        self.assertIsNotNone(g)
        pkgs = {c.package: c for c in g.changes}
        self.assertIn("qs", pkgs)
        self.assertEqual(pkgs["qs"].mode, "override")
        rendered = plan.render(EX / "express-app", g.changes)
        self.assertIn("overrides", json.loads(rendered["package.json"]))


class PyprojectDemo(unittest.TestCase):
    """flask-app with its pins moved from requirements.txt into pyproject.toml."""

    PYPROJECT = ('[project]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n'
                 '    "flask==2.2.2",  # web\n    "werkzeug==2.2.2",\n    "jinja2==3.1.2",\n'
                 '    "requests[socks]==2.25.1",\n    \'pyjwt==1.7.1; python_version >= "3.8"\',\n'
                 '    "click>=8",\n]\n')

    def project(self, tmp, keep_requirements=False):
        root = Path(tmp) / "app"
        shutil.copytree(EX / "flask-app", root)
        if not keep_requirements:
            (root / "requirements.txt").unlink()
        (root / "pyproject.toml").write_text(self.PYPROJECT, encoding="utf-8")
        f = Fetcher(FIX, offline=True)
        res = run_scan(root, config.load(root), f, use_syft=False)
        return res, plan.build_plan(res, f)

    def test_pinned_entries_are_planned_like_requirements(self):
        req = plan.build_plan(*scan("flask-app"))
        with tempfile.TemporaryDirectory() as tmp:
            res, p = self.project(tmp)
        targets = lambda pl: [[(c.package, c.current, c.target) for c in g.changes] for g in pl.groups]
        self.assertEqual(targets(p), targets(req))
        self.assertTrue(all(c.source == "pyproject.toml" for g in p.groups for c in g.changes))
        # only the version characters change
        for g in p.groups + [g.fallback for g in p.groups if g.fallback]:
            minus = [l[1:] for l in g.diff.splitlines() if l.startswith("-") and not l.startswith("---")]
            plus = [l[1:] for l in g.diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
            self.assertEqual(len(minus), len(plus))
            ver = re.compile(r"==[0-9][0-9.]*")
            self.assertEqual([ver.sub("==V", l) for l in minus], [ver.sub("==V", l) for l in plus])
        self.assertIn('+    "requests[socks]==2.33.0",', p.groups[0].diff)

    def test_ranged_entry_is_not_planned(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, p = self.project(tmp)
        self.assertIn("click in pyproject.toml is not pinned (>=8); cannot match it to advisories", res.notes)
        self.assertNotIn("click", [c.package for g in p.groups for c in g.changes])

    def test_same_pin_in_requirements_and_pyproject_is_one_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, p = self.project(tmp, keep_requirements=True)
            flask = [c for c in res.components if c.name.lower() == "flask"]
            self.assertEqual([(c.source, c.also_declared) for c in flask],
                             [("requirements.txt", [{"source": "pyproject.toml", "line": 5}])])
            fs = [f for f in res.findings if f.package.lower() == "flask"]
            self.assertTrue(fs)
            self.assertTrue(all(f.source == "requirements.txt" and f.also_declared == ["pyproject.toml:5"] for f in fs))
            self.assertIn("Also pinned at this version in pyproject.toml:5; a fix edits every site.", fs[0].explanation)
            g2 = next(g for g in p.groups if any(c.package == "flask" for c in g.changes))
            self.assertIn("+flask==3.1.3", g2.diff)
            self.assertIn('+    "flask==3.1.3",  # web', g2.diff)


    def test_same_pin_twice_in_one_pyproject_edits_both_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "app"
            shutil.copytree(EX / "flask-app", root)
            (root / "requirements.txt").unlink()
            (root / "pyproject.toml").write_text(
                self.PYPROJECT + '[project.optional-dependencies]\nweb = ["flask==2.2.2"]\n', encoding="utf-8")
            f = Fetcher(FIX, offline=True)
            res = run_scan(root, config.load(root), f, use_syft=False)
            flask = [c for c in res.components if c.name.lower() == "flask"]
            self.assertEqual([(c.line, c.also_declared) for c in flask],
                             [(5, [{"source": "pyproject.toml", "line": 13}])])
            p = plan.build_plan(res, f)
            g = next(g for g in p.groups if any(c.package == "flask" for c in g.changes))
            self.assertIn('+    "flask==3.1.3",  # web', g.diff)
            self.assertIn('+web = ["flask==3.1.3"]', g.diff)

    def test_a_pin_that_cannot_be_edited_is_deferred(self):
        orig = plan.edit_miss
        plan.edit_miss = lambda root, ch: "flask==2.2.2 not found on line 5" if ch.package == "flask" else orig(root, ch)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                res, p = self.project(tmp)
        finally:
            plan.edit_miss = orig
        self.assertNotIn("flask", [c.package for g in p.groups for c in g.changes])
        d = next(d for d in p.deferred if d["package"] == "flask")
        self.assertEqual(d["reason"], "the pin could not be edited in place (flask==2.2.2 not found on line 5); not planned")


class UvLockScan(unittest.TestCase):
    def test_non_registry_components_stay_in_inventory_without_advisories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "uv.lock").write_text(
                '[[package]]\nname = "requests"\nversion = "2.22.0"\n'
                'source = { git = "https://example.org/requests" }\n'
                '[[package]]\nname = "flask"\nversion = "2.2.2"\n'
                'source = { editable = "packages/flask" }\n'
                '[[package]]\nname = "local-lib"\nversion = "1.0.0"\n'
                'source = { path = "packages/local_lib-1.0.0-py3-none-any.whl" }\n'
                '[[package]]\nname = "remote-lib"\nversion = "1.0.0"\n'
                'source = { url = "https://example.org/remote_lib-1.0.0-py3-none-any.whl" }\n'
                '[[package]]\nname = "workspace-member"\nversion = "1.0.0"\n'
                'source = { virtual = "packages/workspace-member" }\n'
                '[[package]]\nname = "flask"\nversion = "2.2.2"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            advisory = {
                "id": "TEST-flask",
                "affected": [{
                    "package": {"ecosystem": "PyPI", "name": "flask"},
                    "versions": ["2.2.2"],
                }],
            }
            with patch("rollguard.osv.OSVSource.advisories", return_value={("PyPI", "flask"): [advisory]}) as lookup:
                result = run_scan(root, config.load(root), Fetcher(FIX, offline=True), use_syft=False)
            lookup.assert_called_once_with([("PyPI", "flask")])
            self.assertCountEqual(
                [(c.name, c.source_kind) for c in result.components],
                [
                    ("requests", "git"), ("flask", "editable"), ("local-lib", "path"),
                    ("remote-lib", "url"), ("workspace-member", "virtual"), ("flask", "registry"),
                ],
            )
            self.assertEqual([(f.package, f.id) for f in result.findings], [("flask", "TEST-flask")])
            self.assertCountEqual(
                [note for note in result.notes if "not checked against PyPI advisories" in note],
                [
                    "requests in uv.lock (git source) was not checked against PyPI advisories",
                    "flask in uv.lock (editable source) was not checked against PyPI advisories",
                    "local-lib in uv.lock (path source) was not checked against PyPI advisories",
                    "remote-lib in uv.lock (url source) was not checked against PyPI advisories",
                    "workspace-member in uv.lock (virtual source) was not checked against PyPI advisories",
                ],
            )


class DockerDemo(unittest.TestCase):
    def test_base_image(self):
        res, f = scan("docker-base")
        self.assertEqual(res.images["alpine:3.14.0"]["ecosystem"], "Alpine:v3.14")
        self.assertTrue(any(x.package == "busybox" for x in res.findings))
        p = plan.build_plan(res, f)
        self.assertEqual(p.groups[0].kind, "base-image")
        self.assertEqual(p.groups[0].changes[0].target, "3.14.10")
        self.assertIn("+FROM alpine:3.14.10", p.groups[0].diff)
        self.assertTrue(any("end of life" in n for n in p.notes))
        self.assertTrue(any("release line" in d["reason"] for d in p.deferred))


class Cli(unittest.TestCase):
    def test_scan_report_and_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()),                 contextlib.redirect_stderr(io.StringIO()):
            args = ["--offline", "--cache", str(FIX), "--no-syft"]
            out = Path(tmp) / "f.json"
            self.assertEqual(main(["scan", str(EX / "flask-app"), *args, "--json", str(out)]), 0)
            self.assertEqual(json.loads(out.read_text())["summary"]["components"], 5)
            self.assertEqual(main(["scan", str(EX / "flask-app"), *args, "--fail-on", "P2"]), 1)
            self.assertEqual(main(["report", str(EX / "express-app"), *args, "--out-dir", tmp]), 0)
            for name in ("report.md", "evidence.json", "vex.openvex.json", "sbom.cdx.json"):
                self.assertTrue((Path(tmp) / name).exists(), name)
            md = (Path(tmp) / "report.md").read_text(encoding="utf-8")
            self.assertIn(report.NO_EXPLOIT, md)
            self.assertIn("Planned changes (not applied)", md)


if __name__ == "__main__":
    unittest.main()
