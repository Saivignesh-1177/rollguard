"""The opt-in dev-major lane: majors of packages nothing imports, verified by the tests, rolled back on failure.

The shape: an advisory stays open because the fix is a major upgrade of a development-only package the
import scan found no path to (virtualenv, pytest, pip). A copy of the flask-app demo with pyjwt pinned
in requirements-dev.txt has it: a runtime dependency is never shown unused, so the pin has to be a dev one.
"""
import atexit
import contextlib
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rollguard import config, plan, report, verify, vex
from rollguard.apply import GroupResult, run_apply
from rollguard.cli import main
from rollguard.net import Fetcher
from rollguard.prioritize import Finding
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "cache"


def dev_copy() -> Path:
    """The flask-app demo with its unused pyjwt pin moved from requirements.txt to requirements-dev.txt."""
    root = Path(tempfile.mkdtemp()) / "flask-app"
    atexit.register(shutil.rmtree, root.parent, ignore_errors=True)
    shutil.copytree(ROOT / "examples" / "flask-app", root)
    lines = (root / "requirements.txt").read_text().splitlines(keepends=True)
    (root / "requirements.txt").write_text("".join(ln for ln in lines if "pyjwt" not in ln))
    (root / "requirements-dev.txt").write_text("".join(ln for ln in lines if "pyjwt" in ln))
    return root


DEMO = dev_copy()


def demo_plan(**policy):
    f = Fetcher(FIX, offline=True)
    cfg = config.load(DEMO)
    cfg["policy"].update(policy)
    res = run_scan(DEMO, cfg, f, use_syft=False)
    return res, plan.build_plan(res, f)


class Planning(unittest.TestCase):
    def test_off_by_default_and_the_report_says_how_to_turn_it_on(self):
        res, p = demo_plan()
        self.assertFalse(config.DEFAULTS["policy"]["dev_major"])
        self.assertEqual([g.kind for g in p.groups], ["deps", "deps"])
        self.assertIn("deferred by policy", next(d for d in p.deferred if d["package"] == "pyjwt")["reason"])
        md = report.markdown(report.evidence(res, p))
        self.assertIn("1 of these are major upgrades of packages the import scan found no path to", md)
        self.assertIn("`--dev-major` (or `policy.dev_major` in rollguard.json)", md)

    def test_on_it_is_its_own_risky_group_planned_last(self):
        res, p = demo_plan(dev_major=True)
        self.assertEqual([(g.kind, g.risk) for g in p.groups], [("deps", "low"), ("deps", "risky"), ("dev-major", "risky")])
        g = p.groups[-1]
        self.assertEqual(g.title, "dev-major upgrade pyjwt 1.7.1 -> 2.15.0")
        self.assertEqual([(c.package, c.bump, c.lane) for c in g.changes], [("pyjwt", "major", "dev-major")])
        self.assertEqual(g.verified_by, "tests")
        self.assertFalse(any(d["package"] == "pyjwt" for d in p.deferred))
        text = plan.plan_text(p)
        self.assertIn("dev-major lane: the import scan found no path from the application's code", text)
        self.assertIn("a failure rolls it back like any other group", text)
        self.assertIn("dev-major lane", report.markdown(report.evidence(res, p)))
        again = plan.load_plan(p.to_dict())            # the lane survives a round trip through plan JSON
        self.assertEqual(again.groups[-1].changes[0].lane, "dev-major")

    def test_an_imported_package_never_enters_the_lane(self):
        _, p = demo_plan(dev_major=True)
        self.assertEqual({c.lane for g in p.groups[:2] for c in g.changes}, {""})
        self.assertIn("major upgrade flask", p.groups[1].title)

    def test_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["plan", str(DEMO), "--offline", "--cache", str(FIX), "--no-syft", "--dev-major"])
        self.assertIn("[risky] dev-major upgrade pyjwt 1.7.1 -> 2.15.0", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["plan", str(DEMO), "--offline", "--cache", str(FIX), "--no-syft"])
        self.assertNotIn("dev-major", out.getvalue())


CHECK = "import sys\nsys.exit(1 if 'testtool==9' in open('requirements.txt').read() and {fail} else 0)\n"


class Applying(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()
        (self.root / "requirements.txt").write_text("testtool==7.4.3\n")
        self.cfg = config.load(self.root)
        self.cfg.update(install=False, test_command=[sys.executable, "check.py"])
        self.cfg["smoke"]["enabled"] = False
        patcher = mock.patch.object(verify.Verifier, "ensure_venv", lambda self: None)
        patcher.start()
        self.addCleanup(patcher.stop)
        ch = plan.Change(ecosystem="PyPI", package="testtool", source="requirements.txt", line=1, current="7.4.3",
                         target="9.0.3", bump="major", clears=["CVE-1"], remaining=[], reason="t", lane="dev-major")
        self.plan = plan.Plan(groups=[plan.Group(id="G1", title="dev-major upgrade testtool 7.4.3 -> 9.0.3",
                                                 risk="risky", kind="dev-major", changes=[ch])])
        self.finding = Finding(id="CVE-1", ids=["CVE-1"], cves=["CVE-1"], summary="", ecosystem="PyPI",
                               package="testtool", version="7.4.3", source="requirements.txt",
                               purl="pkg:pypi/testtool@7.4.3", direct=True, kind="package", severity={}, kev=None,
                               epss=None, reach={"status": "not-imported", "detail": "no import in 3 files"},
                               internet_facing=False)

    def apply(self, fail):
        (self.root / "check.py").write_text(CHECK.format(fail=fail))
        return run_apply(self.root, self.cfg, self.plan, log=lambda m: None, use_docker=False, prefer_git=False, write=True)

    def test_kept_when_the_tests_pass_and_vex_names_the_lane(self):
        res = self.apply(fail=False)
        self.assertEqual([g.outcome for g in res.groups], ["kept"])
        self.assertEqual([s["name"] for s in res.groups[0].verification["steps"]], ["tests"])
        self.assertEqual((self.root / "requirements.txt").read_text(), "testtool==9.0.3\n")
        [st] = vex.build("proj", [self.finding], res)["statements"]
        self.assertEqual(st["status"], "fixed")
        self.assertIn("opt-in dev-major lane", st["status_notes"])
        # install is off in this project: the note names the step that ran and claims no other
        self.assertIn("these verification steps ran and passed with the new version: tests.", st["status_notes"])
        self.assertNotIn("install", st["status_notes"])

    def test_rolled_back_when_the_tests_fail_and_vex_says_it_was_tried(self):
        res = self.apply(fail=True)
        self.assertEqual([g.outcome for g in res.groups], ["rolled-back"])
        self.assertEqual((self.root / "requirements.txt").read_text(), "testtool==7.4.3\n")
        [st] = vex.build("proj", [self.finding], res)["statements"]
        self.assertEqual(st["status"], "not_affected")
        self.assertIn("tried in the opt-in dev-major lane and rolled back (tests failed", st["impact_statement"])
        scan = SimpleNamespace(components=[], findings=[self.finding], seconds=0.0, config={"name": "proj", "scan": {}},
                               notes=[], images={}, excluded={})
        md = report.markdown(report.evidence(scan, self.plan, res))
        self.assertIn("ROLLED BACK", md)
        self.assertIn("dev-major lane: the import scan found no path", md)

    def test_a_kept_fallback_after_the_lane_rolled_back_does_not_claim_the_lane(self):
        res = self.apply(fail=True)
        res.groups.append(GroupResult(group="G2", title="fallback", risk="low", outcome="kept", changes=[dict(
            ecosystem="PyPI", package="testtool", current="7.4.3", target="7.4.4", remaining=[], lane="")]))
        [st] = vex.build("proj", [self.finding], res)["statements"]
        self.assertEqual(st["status"], "fixed")
        self.assertNotIn("dev-major lane", st.get("status_notes", ""))


if __name__ == "__main__":
    unittest.main()
