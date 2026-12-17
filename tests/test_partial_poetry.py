"""Partial fixes are reported precisely, and poetry.lock entries are upgraded with poetry when it is installed.

Trial: two advisories stayed open behind a kept same-major fallback (protobuf) and the report did
not say which, or what would clear them. Poetry is never run here: verify._run is replaced by a
fake that rewrites the lock the way `poetry update --lock` would.
"""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rollguard import config, plan, registry, report, verify
from rollguard.apply import ApplyResult, GroupResult, run_apply
from rollguard.net import Fetcher
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "cache"
VERSIONS = {"proto": ["3.20.1", "3.20.3", "4.0.0", "5.0.0"], "holder": ["1.0"]}
POETRY_LOCK = ('[[package]]\nname = "proto"\nversion = "3.20.1"\ndescription = ""\noptional = false\n\n'
               '[metadata]\nlock-version = "2.0"\n')


def advisory(n, pkg, fixed):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": f"GHSA-test-{n:04d}", "summary": "flaw", "affected": [{
        "package": {"ecosystem": "PyPI", "name": pkg}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


class Case(unittest.TestCase):
    ADV = [("proto", "3.20.3"), ("proto", "5.0.0")]
    REQUIRES = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()
        for p in (mock.patch.object(registry, "pypi_versions", lambda f, name: VERSIONS.get(name.lower())),
                  mock.patch.object(registry, "pypi_requires_specs",
                                    lambda f, name, version: dict(self.REQUIRES.get((name.lower(), version), {}))),
                  mock.patch.object(registry, "pypi_parent_graph", lambda f, comps: ({}, True)),
                  mock.patch("rollguard.osv.OSVSource.advisories", lambda s, pairs: {
                      p: [advisory(i, p[1], fx) for i, (name, fx) in enumerate(self.ADV) if name == p[1].lower()]
                      for p in pairs}),
                  mock.patch.object(verify.Verifier, "ensure_venv", lambda self: None)):
            p.start()
            self.addCleanup(p.stop)

    def plan(self, files, poetry=False, **cfg_over):
        for name, text in files.items():
            (self.root / name).write_text(text, encoding="utf-8")
        cfg = config.load(self.root)
        cfg.update(cfg_over)
        f = Fetcher(FIX, offline=True)
        res = run_scan(self.root, cfg, f, use_syft=False)
        with mock.patch.object(plan, "poetry_available", lambda: poetry):
            return res, cfg, plan.build_plan(res, f)


class PartialFixes(Case):
    def test_a_fallback_names_what_stays_open_and_the_version_that_clears_it(self):
        _, _, p = self.plan({"requirements.txt": "proto==3.20.1\n", "app.py": "import proto\n"})
        [g] = p.groups
        self.assertEqual((g.changes[0].target, g.changes[0].remaining, g.changes[0].partial), ("5.0.0", [], {}))
        fb = g.fallback.changes[0]
        self.assertEqual((fb.target, fb.remaining), ("3.20.3", ["GHSA-test-0001"]))
        self.assertEqual(fb.partial["next_version"], "5.0.0")
        self.assertEqual(fb.partial["bump"], "major")
        self.assertIn("major upgrade", fb.partial["why_not"])
        self.assertEqual(plan.partial_text(fb), "partial fix: 3.20.3 still has GHSA-test-0001; the next version that "
                         "clears it is 5.0.0 (major from 3.20.1); not chosen because it is a major upgrade, which is "
                         "planned as its own risky group or deferred by policy")

    def test_a_constraint_that_holds_the_package_back_is_named(self):
        self.REQUIRES = {("holder", "1.0"): {"proto": "<4"}}
        _, _, p = self.plan({"requirements.txt": "holder==1.0\nproto==3.20.1\n"})
        [ch] = p.groups[0].changes
        self.assertEqual((ch.target, ch.remaining, ch.partial["next_version"]), ("3.20.3", ["GHSA-test-0001"], "5.0.0"))
        self.assertIn("holder 1.0 requires proto<4", ch.partial["why_not"])
        self.assertIn("      partial fix: 3.20.3 still has GHSA-test-0001", plan.plan_text(p))
        self.assertEqual(plan.load_plan(p.to_dict()).groups[0].changes[0].partial, ch.partial)

    def test_no_published_fix_is_said_plainly(self):
        self.ADV = [("proto", "3.20.3"), ("proto", None)]
        _, _, p = self.plan({"requirements.txt": "proto==3.20.1\n"})
        [ch] = p.groups[0].changes
        self.assertEqual(ch.partial, {"next_version": "", "bump": "", "why_not": "no published version clears them yet"})
        self.assertIn("still has GHSA-test-0001; no published version clears them yet", plan.partial_text(ch))

    def test_report_lists_kept_partial_fixes_with_the_open_advisories(self):
        res, _, p = self.plan({"requirements.txt": "proto==3.20.1\n", "app.py": "import proto\n"})
        g = p.groups[0]
        done = [GroupResult(group=g.id, title=g.title, risk="risky", outcome="rolled-back", changes=[c.__dict__ for c in g.changes],
                            reason="tests failed"),
                GroupResult(group=g.fallback.id, title=g.fallback.title, risk="low", outcome="kept",
                            changes=[c.__dict__ for c in g.fallback.changes])]
        applied = ApplyResult(workspace_mode="copy", branch="", baseline={"steps": []}, groups=done, written=[], seconds=1.0)
        md = report.markdown(report.evidence(res, p, applied))
        self.assertIn("## Partial fixes", md)
        self.assertIn("| proto | 3.20.3 (from 3.20.1, G1b) | GHSA-test-0001 | 5.0.0 (major) | it is a major upgrade", md)
        self.assertIn("  - partial fix: 3.20.3 still has GHSA-test-0001; the next version that clears it is 5.0.0", md)
        self.assertLess(md.index("## Partial fixes"), md.index("## Method"))

    def test_a_full_fix_has_no_partial_section(self):
        self.ADV = [("proto", "3.20.3")]
        res, _, p = self.plan({"requirements.txt": "proto==3.20.1\n"})
        self.assertEqual(plan.partial_text(p.groups[0].changes[0]), "")
        self.assertNotIn("partial fix", plan.plan_text(p))


class PoetryLock(Case):
    ADV = [("proto", "3.20.3")]
    FILES = {"poetry.lock": POETRY_LOCK, "pyproject.toml": '[tool.poetry]\nname = "app"\n\n[tool.poetry.dependencies]\nproto = "^3.20"\n'}

    def fake_poetry(self, to="3.20.3", ok=True):
        calls = []
        real = verify._run

        def run(name, argv, cwd, timeout=900, env=None):
            if name != "relock":
                return real(name, argv, cwd, timeout, env)
            calls.append(argv)
            if ok and to:
                lock = Path(cwd) / "poetry.lock"
                lock.write_text(lock.read_text(encoding="utf-8").replace('version = "3.20.1"', f'version = "{to}"'), encoding="utf-8")
            return verify.StepResult(name, ok, 0.5, "exit 0: poetry update --lock" if ok else "exit 1: poetry update", "")
        return run, calls

    def apply(self, p, cfg, run):
        cfg.update(install=False)
        cfg["smoke"]["enabled"] = False
        with mock.patch.object(verify, "_run", run), \
                mock.patch.object(verify.shutil, "which", lambda name: "poetry" if name == "poetry" else None):
            return run_apply(self.root, cfg, p, log=lambda m: None, use_docker=False, prefer_git=False, write=True)

    def test_without_poetry_it_is_deferred_with_the_command(self):
        _, _, p = self.plan(self.FILES)
        self.assertEqual(p.groups, [])
        self.assertIn("the fix is `poetry update --lock proto`, and poetry is not installed here", p.deferred[0]["reason"])

    def test_with_poetry_the_lock_entry_is_planned_and_the_lock_is_never_edited_by_hand(self):
        _, cfg, p = self.plan(self.FILES, poetry=True)
        [g] = p.groups
        [ch] = g.changes
        self.assertEqual((ch.mode, ch.relock, ch.current, ch.target), ("lock", ["poetry.lock"], "3.20.1", "3.20.3"))
        self.assertEqual(plan.render(self.root, g.changes), {})
        self.assertEqual(g.verified_by, "none")
        self.assertIn("poetry update --lock proto", plan.plan_text(p))
        self.assertIn("applied, unverified", plan.plan_text(p))

    def test_a_major_is_left_to_the_user_because_poetry_stays_inside_the_declared_constraint(self):
        self.ADV = [("proto", "5.0.0")]
        _, _, p = self.plan(self.FILES, poetry=True)
        self.assertEqual(p.groups, [])
        self.assertIn("needs a major upgrade to 5.0.0, which `poetry update` does not make", p.deferred[0]["reason"])

    def test_a_major_with_a_same_line_improvement_plans_that_and_reports_it_as_partial(self):
        self.ADV = [("proto", "3.20.3"), ("proto", "5.0.0")]
        _, _, p = self.plan(self.FILES, poetry=True)
        [ch] = p.groups[0].changes
        self.assertEqual((ch.target, ch.remaining, ch.partial["next_version"]), ("3.20.3", ["GHSA-test-0001"], "5.0.0"))

    def test_apply_runs_poetry_update_lock_and_reports_applied_unverified(self):
        _, cfg, p = self.plan(self.FILES, poetry=True, test_command=[sys.executable, "-c", "print('ok')"])
        run, calls = self.fake_poetry()
        res = self.apply(p, cfg, run)
        self.assertEqual(calls, [["poetry", "update", "--lock", "--no-interaction", "proto"]])
        self.assertEqual(res.groups[0].outcome, "unverified")
        self.assertIn("the tests did not install from poetry.lock", res.groups[0].reason)
        self.assertEqual(res.written, [])
        self.assertIn('version = "3.20.1"', (self.root / "poetry.lock").read_text(encoding="utf-8"))

    def test_a_test_command_that_runs_poetry_makes_it_kept(self):
        _, cfg, p = self.plan(self.FILES, poetry=True, test_command=[sys.executable, "-c", "print('stands in for: poetry install && poetry run pytest')"])
        self.assertEqual(p.groups[0].verified_by, "tests")
        run, _ = self.fake_poetry(to="3.20.9")      # poetry picks the newest version the constraint allows
        res = self.apply(p, cfg, run)
        self.assertEqual(res.groups[0].outcome, "kept")
        self.assertIn("poetry.lock now has proto 3.20.9", res.groups[0].verification["steps"][0]["detail"])
        self.assertEqual(res.written, ["poetry.lock"])
        self.assertIn('version = "3.20.9"', (self.root / "poetry.lock").read_text(encoding="utf-8"))

    def test_a_lock_poetry_did_not_move_is_rolled_back(self):
        _, cfg, p = self.plan(self.FILES, poetry=True, test_command=[sys.executable, "-c", "print('ok')"])
        run, _ = self.fake_poetry(to="")
        res = self.apply(p, cfg, run)
        self.assertEqual(res.groups[0].outcome, "rolled-back")
        self.assertIn("poetry update left proto at 3.20.1 in poetry.lock, below 3.20.3", res.groups[0].reason)

    def test_a_major_poetry_picked_on_its_own_is_rolled_back(self):
        _, cfg, p = self.plan(self.FILES, poetry=True, test_command=[sys.executable, "-c", "print('ok')"])
        run, _ = self.fake_poetry(to="4.0.1")      # a loose constraint (`*`, `>=`) lets poetry jump a major
        res = self.apply(p, cfg, run)
        self.assertEqual(res.groups[0].outcome, "rolled-back")
        self.assertIn("a major upgrade the plan did not make", res.groups[0].reason)
        self.assertEqual((self.root / "poetry.lock").read_text(encoding="utf-8"), POETRY_LOCK)

    def test_a_test_file_named_after_poetry_does_not_count_as_running_poetry(self):
        self.assertFalse(plan.tests_use_poetry({"test_command": ["pytest", "tests/test_poetry.py"]}))
        self.assertTrue(plan.tests_use_poetry({"test_command": ["/usr/bin/poetry", "install"]}))
        self.assertTrue(plan.tests_use_poetry({"test_command": ["bash", "-c", "poetry sync && poetry run pytest"]}))
        # these install nothing from poetry.lock, so a new lock would be reported kept without being tested
        self.assertFalse(plan.tests_use_poetry({"test_command": ["/usr/bin/poetry", "run", "pytest"]}))
        self.assertFalse(plan.tests_use_poetry({"test_command": ["pytest", "-k", "not poetry and x"]}))

    def test_a_poetry_failure_is_rolled_back(self):
        _, cfg, p = self.plan(self.FILES, poetry=True, test_command=[sys.executable, "-c", "print('ok')"])
        run, _ = self.fake_poetry(ok=False)
        res = self.apply(p, cfg, run)
        self.assertEqual(res.groups[0].outcome, "rolled-back")
        self.assertEqual((self.root / "poetry.lock").read_text(encoding="utf-8"), POETRY_LOCK)


if __name__ == "__main__":
    unittest.main()
