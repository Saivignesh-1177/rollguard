"""plan: a fix another pin blocks is planned together with that pin, as one coupled group.

Fixtures are synthetic packages in the shapes the field trial showed: filelock held below its fix
by virtualenv's requirement, aiohttp's fixed release needing a newer yarl than the one pinned, and
urllib3 "held" by a botocore pinned in a different requirements file.
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rollguard import config, coupgrade, plan, reach, registry, verify
from rollguard.net import Fetcher
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "cache"


def advisory(n, pkg, fixed):
    return {"id": f"GHSA-test-{n:04d}", "summary": f"flaw in {pkg}", "affected": [{
        "package": {"ecosystem": "PyPI", "name": pkg},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


class World:
    """A small package index: published versions, requires_dist per version, advisories."""

    def __init__(self, versions, requires, advisories):
        self.versions, self.requires, self.adv = versions, requires, advisories

    def patches(self):
        return [
            mock.patch.object(registry, "pypi_versions", lambda f, name: self.versions.get(name.lower())),
            mock.patch.object(registry, "pypi_requires_specs",
                              lambda f, name, version: dict(self.requires.get((name.lower(), version), {}))),
            mock.patch.object(registry, "pypi_requires_env",
                              lambda f, name, version: dict(self.requires.get((name.lower(), version), {}))),
            mock.patch.object(registry, "pypi_parent_graph", lambda f, comps: ({}, True)),
            mock.patch("rollguard.osv.OSVSource.advisories",
                       lambda s, pairs: {p: [advisory(i, p[1], fx) for i, (name, fx) in enumerate(self.adv)
                                             if name == p[1].lower()] for p in pairs}),
        ]


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()

    def plan(self, world, files, **policy):
        for name, text in files.items():
            (self.root / name).write_text(text, encoding="utf-8")
        cfg = config.load(self.root)
        cfg["policy"].update(policy)
        f = Fetcher(FIX, offline=True)
        for p in world.patches():
            p.start()
            self.addCleanup(p.stop)
        res = run_scan(self.root, cfg, f, use_syft=False)
        return plan.build_plan(res, f)


HELD = World(
    versions={"locker": ["3.20.3", "3.25.0", "4.0.0"], "venvtool": ["20.36.0", "20.37.0", "21.0.0"]},
    requires={("venvtool", "20.36.0"): {"locker": "<3.21,>=3.20"}, ("venvtool", "20.37.0"): {"locker": "<4,>=3.20"},
              ("venvtool", "21.0.0"): {"locker": ">=3.20"}},
    advisories=[("locker", "3.25.0")])


class BlockedByADependent(Case):
    FILES = {"requirements-dev.txt": "locker==3.20.3\nvenvtool==20.36.0\n", "requirements.txt": "runner\n"}

    def test_the_dependent_moves_in_the_same_group_by_the_smallest_step(self):
        p = self.plan(HELD, self.FILES)
        self.assertEqual(p.deferred, [])
        [g] = p.groups
        self.assertTrue(g.coupled)
        self.assertEqual(g.risk, "low")
        self.assertEqual([(c.package, c.current, c.target) for c in g.changes],
                         [("locker", "3.20.3", "3.25.0"), ("venvtool", "20.36.0", "20.37.0")])
        self.assertIn("coupled: venvtool 20.36.0 requires locker<3.21,>=3.20", g.title)
        self.assertEqual(g.changes[0].clears, ["GHSA-test-0000"])
        self.assertIn("+locker==3.25.0\n+venvtool==20.37.0", g.diff)

    def test_without_a_release_that_fits_the_deferral_names_the_constraint(self):
        world = World(HELD.versions, {k: v for k, v in HELD.requires.items() if k[1] == "20.36.0"} | {
            ("venvtool", "20.37.0"): {"locker": "<3.21"}, ("venvtool", "21.0.0"): {"locker": "<3.21"}}, HELD.adv)
        p = self.plan(world, self.FILES)
        self.assertEqual(p.groups, [])
        [d] = p.deferred
        self.assertTrue(d["reason"].startswith("no released version clears these advisories within the constraints"))
        self.assertIn("co-upgrade not possible: venvtool 20.36.0 requires locker<3.21,>=3.20 and no newer venvtool "
                      "release accepts locker 3.25.0", d["reason"])

    def test_switched_off_keeps_the_plain_deferral(self):
        p = self.plan(HELD, self.FILES, co_upgrade=False)
        self.assertEqual(p.groups, [])
        self.assertNotIn("co-upgrade", p.deferred[0]["reason"])

    def test_the_set_is_bounded(self):
        p = self.plan(HELD, self.FILES, co_upgrade_max=1)
        self.assertEqual(p.groups, [])
        self.assertIn("more than 1 pins would have to move together (locker -> 3.25.0, venvtool -> 20.37.0)",
                      p.deferred[0]["reason"])


class MajorJumpSetsTheRisk(Case):
    WORLD = World(HELD.versions, {("venvtool", "20.36.0"): {"locker": "<3.21,>=3.20"},
                                  ("venvtool", "20.37.0"): {"locker": "<3.21"},
                                  ("venvtool", "21.0.0"): {"locker": ">=3.20"}}, HELD.adv)
    FILES = {**BlockedByADependent.FILES, "app.py": "import os\n"}

    def test_unimported_package_needing_a_major_is_deferred_by_policy_with_the_reason(self):
        # "not imported" needs known import names; these made-up packages are not installed anywhere
        with mock.patch.dict(reach.PY_IMPORT_NAMES, {"locker": ["locker"], "venvtool": ["venvtool"]}):
            p = self.plan(self.WORLD, self.FILES)
        self.assertEqual(p.groups, [])
        why = p.deferred[0]["reason"]
        self.assertIn("it needs a major upgrade (venvtool 20.36.0 -> 21.0.0 because venvtool 20.36.0 requires "
                      "locker<3.21,>=3.20)", why)
        self.assertIn("deferred by policy", why)

    def test_the_lane_takes_the_set_only_when_apply_can_test_it(self):
        # proves: with dev_major on, a set nothing tests stays deferred and says why; a set the tests judge is planned
        for can, groups in (("tests", 1), ("none", 0)):
            with self.subTest(can), mock.patch.dict(reach.PY_IMPORT_NAMES, {"locker": ["locker"], "venvtool": ["venvtool"]}), \
                    mock.patch.object(plan, "verified_by", lambda g, cfg, root: can):
                p = self.plan(self.WORLD, self.FILES, dev_major=True)
                self.assertEqual(len(p.groups), groups)
                if not groups:
                    self.assertIn("the dev-major lane is on, but nothing in apply tests this set", p.deferred[0]["reason"])

    def test_imported_package_gets_a_risky_coupled_group(self):
        p = self.plan(self.WORLD, {**self.FILES, "app.py": "import locker\n"})
        [g] = p.groups
        self.assertEqual((g.risk, g.coupled), ("risky", True))
        self.assertEqual([c.bump for c in g.changes], ["minor", "major"])

    def test_policy_off_plans_it_for_an_unimported_package_too(self):
        p = self.plan(self.WORLD, self.FILES, defer_unreachable_major=False)
        self.assertEqual([g.risk for g in p.groups], ["risky"])


class TargetNeedsANewerPin(Case):
    """Trial: aiohttp's fixed release required a newer yarl; pip refused and five pins were rolled back."""
    WORLD = World(
        versions={"webclient": ["3.7.4", "3.14.4"], "urlkit": ["1.9.3", "1.16.0", "1.17.0", "1.20.0"],
                  "plain": ["1.0.0", "1.0.1"]},
        requires={("webclient", "3.7.4"): {"urlkit": "<2.0,>=1.0"}, ("webclient", "3.14.4"): {"urlkit": "<2.0,>=1.17.0"}},
        advisories=[("webclient", "3.14.4"), ("plain", "1.0.1")])
    FILES = {"requirements.txt": "plain==1.0.0\nurlkit==1.9.3\nwebclient==3.7.4\n"}

    def test_the_needed_pin_moves_with_it_and_the_rest_of_the_low_group_stays(self):
        p = self.plan(self.WORLD, self.FILES)
        self.assertEqual(p.deferred, [])
        low, co = p.groups
        self.assertEqual([(c.package, c.target) for c in low.changes], [("plain", "1.0.1")])
        self.assertFalse(low.coupled)
        self.assertEqual([(c.package, c.current, c.target) for c in co.changes],
                         [("webclient", "3.7.4", "3.14.4"), ("urlkit", "1.9.3", "1.17.0")])
        self.assertEqual((co.risk, co.coupled), ("low", True))
        self.assertIn("coupled: webclient 3.14.4 requires urlkit<2.0,>=1.17.0", co.title)
        self.assertIn("moves with the fix it is coupled to", co.changes[1].reason)

    def test_a_companion_that_had_its_own_fix_keeps_it_as_the_fallback(self):
        world = World(self.WORLD.versions, self.WORLD.requires,
                      self.WORLD.adv + [("urlkit", "1.16.0")])
        p = self.plan(world, self.FILES)
        co = next(g for g in p.groups if g.coupled)
        self.assertEqual([(c.package, c.target) for c in co.changes], [("webclient", "3.14.4"), ("urlkit", "1.17.0")])
        self.assertIsNotNone(co.fallback)        # if the set fails, urlkit's own fix is still tried
        self.assertEqual([(c.package, c.target) for c in co.fallback.changes], [("urlkit", "1.16.0")])
        self.assertNotIn("urlkit", [c.package for g in p.groups if not g.coupled for c in g.changes])

    def test_a_pass_failing_after_it_took_a_change_out_puts_it_back(self):
        real = plan.co_upgrade

        def failing_late(p, scan, fetcher, pins, blocked, leads, low, risky):
            norm = plan.normalize_pypi

            def late(name):         # raises once webclient has been taken out of its own group
                if not any(c.package == "webclient" for chs in low.values() for c in chs):
                    raise RuntimeError("late")
                return norm(name)
            with mock.patch.object(plan, "normalize_pypi", late):
                return real(p, scan, fetcher, pins, blocked, leads, low, risky)
        with mock.patch.object(plan, "co_upgrade", failing_late):
            p = self.plan(self.WORLD, self.FILES)
        self.assertIn("co-upgrade pass failed (RuntimeError: late)", p.notes[0])
        [g] = p.groups
        self.assertEqual(sorted(c.package for c in g.changes), ["plain", "webclient"])

    def test_a_set_that_cannot_be_planned_defers_every_member(self):
        files = {**self.FILES, "uv.lock": "version = 1\n",
                 "pyproject.toml": '[project]\nname = "app"\nversion = "0"\ndependencies = ["urlkit==1.9.3"]\n'}
        with mock.patch.object(plan, "uv_available", lambda: False):
            p = self.plan(self.WORLD, files)
        self.assertEqual([c.package for g in p.groups for c in g.changes], ["plain"])
        why = {d["package"]: d["reason"] for d in p.deferred}
        self.assertIn("uv is not installed", why["urlkit"])
        self.assertEqual(why["webclient"], "moves in one set with urlkit, which could not be planned")

    def test_a_pin_that_already_fits_is_left_alone(self):
        p = self.plan(self.WORLD, {"requirements.txt": "plain==1.0.0\nurlkit==1.20.0\nwebclient==3.7.4\n"})
        [g] = p.groups
        self.assertFalse(g.coupled)
        self.assertEqual(sorted(c.package for c in g.changes), ["plain", "webclient"])


class AnotherEnvironment(Case):
    """Trial: urllib3 2.7.0 was "held" by a botocore pinned in a sample app's own requirements file."""

    def test_a_requirement_the_current_pin_already_breaks_does_not_block(self):
        world = World(versions={"urlkit": ["2.7.0", "2.7.1"], "cloudcore": ["1.30.0"]},
                      requires={("cloudcore", "1.30.0"): {"urlkit": "<1.27,>=1.25"}}, advisories=[("urlkit", "2.7.1")])
        p = self.plan(world, {"requirements-dev.txt": "urlkit==2.7.0\n", "requirements-sample.txt": "cloudcore==1.30.0\n"})
        self.assertEqual(p.deferred, [])
        [g] = p.groups
        self.assertEqual([(c.package, c.target, g.coupled) for c in g.changes], [("urlkit", "2.7.1", False)])


class Solver(unittest.TestCase):
    def solve(self, requires, versions, pins, name, target, **kw):
        with mock.patch.object(registry, "pypi_requires_env", lambda f, n, v: dict(requires.get((n, v), {}))), \
                mock.patch.object(registry, "pypi_versions", lambda f, n: versions.get(n)):
            return coupgrade.solve(None, pins, name, target, **kw)

    def test_a_chain_is_followed_until_nothing_is_violated(self):
        requires = {("b", "1.0"): {"a": "<2"}, ("b", "1.1"): {"a": "<3", "c": ">=2"}, ("c", "2.0"): {}}
        versions = {"b": ["1.0", "1.1"], "c": ["1.0", "2.0", "3.0"]}
        moves, why = self.solve(requires, versions, {"a": {"1.0"}, "b": {"1.0"}, "c": {"1.0"}}, "a", "2.0")
        self.assertEqual({n: m.target for n, m in moves.items()}, {"a": "2.0", "b": "1.1", "c": "2.0"})
        self.assertEqual(moves["c"].why, "b 1.1 requires c>=2")
        self.assertEqual(why, "")

    def test_two_moves_that_contradict_each_other_are_refused_with_the_constraint(self):
        requires = {("b", "1.0"): {"a": "<2"}, ("b", "1.1"): {"a": ">=2", "c": "<1"}}
        moves, why = self.solve(requires, {"b": ["1.0", "1.1"], "c": ["1.0"]}, {"a": {"1.0"}, "b": {"1.0"}, "c": {"1.0"}},
                                "a", "2.0")
        self.assertIsNone(moves)
        self.assertEqual(why, "b 1.1 requires c<1 and no release of c newer than the pin satisfies it")

    def test_nothing_moves_that_no_rule_forces(self):
        moves, _ = self.solve({("b", "1.0"): {"a": ">=1"}}, {"b": ["1.0", "9.0"]}, {"a": {"1.0"}, "b": {"1.0"}}, "a", "2.0")
        self.assertEqual(list(moves), ["a"])

    def test_config_constraints_bound_a_companion(self):
        requires = {("b", "1.0"): {"a": "<2"}, ("b", "2.0"): {}}
        moves, why = self.solve(requires, {"b": ["1.0", "2.0"]}, {"a": {"1.0"}, "b": {"1.0"}}, "a", "2.0",
                                extra={"b": ["<2"]})
        self.assertIsNone(moves)
        self.assertIn("no newer b release accepts a 2.0", why)


class Markers(unittest.TestCase):
    """A requirement for another Python version or platform is not installed, so it forces no move."""

    def test_python_version_and_platform_clauses(self):
        import sys
        this = "%d.%d" % sys.version_info[:2]
        self.assertFalse(registry.marker_applies('python_version < "3.0"'))
        self.assertTrue(registry.marker_applies(f'python_version >= "{this}"'))
        self.assertTrue(registry.marker_applies(f'python_version == "{this}" and extra == "speedups"'))
        self.assertFalse(registry.marker_applies('python_version < "3.0" and sys_platform == "linux"'))
        self.assertTrue(registry.marker_applies(f'python_version < "3.0" or python_version >= "{this}"'))
        self.assertFalse(registry.marker_applies('sys_platform == "no-such-os"'))
        self.assertTrue(registry.marker_applies('(python_version < "3.0" or os_name == "no-such-os") and extra == "x"'))
        self.assertTrue(registry.marker_applies('(python_version < "3.0")'))     # grouped clauses: not evaluated, cautious
        self.assertTrue(registry.marker_applies('something_new == "1"'))

    def test_requirements_for_another_interpreter_are_skipped(self):
        meta = {"info": {"requires_dist": ['urlkit<2.0,>=1.17.0', 'backport>=4.0; python_version < "3.0"',
                                           'winonly>=1; sys_platform == "no-such-os"', 'speed>=1; extra == "speedups"',
                                           'attrs (>=17.3.0)']}}
        fetcher = mock.Mock()
        fetcher.json.return_value = meta
        self.assertEqual(registry.pypi_requires_env(fetcher, "webclient", "3.14.4"),
                         {"urlkit": "<2.0,>=1.17.0", "attrs": ">=17.3.0"})

    def test_a_failing_pass_leaves_the_plan_standing(self):
        case = BlockedByADependent("test_switched_off_keeps_the_plain_deferral")
        case.setUp()
        self.addCleanup(case.doCleanups)
        with mock.patch.object(plan.coupgrade, "solve", side_effect=RuntimeError("boom")):
            p = case.plan(HELD, case.FILES)
        self.assertEqual(p.groups, [])
        self.assertEqual([d["package"] for d in p.deferred], ["locker"])
        self.assertIn("co-upgrade pass failed (RuntimeError: boom)", p.notes[0])


class ResolverDryRun(Case):
    """apply asks pip's resolver about a coupled group before it installs anything."""

    def verifier(self, output, ok):
        (self.root / "requirements.txt").write_text("urlkit==1.17.0\nwebclient==3.14.4\n")
        cfg = config.load(self.root)
        v = verify.Verifier(self.root, cfg, use_docker=False)
        calls = []

        def run(name, argv, cwd, timeout=900, env=None):
            calls.append((name, argv))
            if name == "resolve":
                return verify.StepResult(name, ok, 1.0, "exit 1: python -m pip", output)
            return verify.StepResult(name, True, 1.0, "exit 0")
        ch = plan.Change(ecosystem="PyPI", package="webclient", source="requirements.txt", line=2, current="3.7.4",
                         target="3.14.4", bump="minor", clears=[], remaining=[], reason="t")
        with mock.patch.object(verify, "_run", run), mock.patch.object(verify.Verifier, "ensure_venv", lambda s: None), \
                mock.patch.object(verify.shutil, "which", lambda name: None):
            return v.run(changes=[ch], resolve=True), v.run(changes=[ch]), calls

    def test_a_refusal_fails_the_group_before_install_and_quotes_pip(self):
        out = ("ERROR: Cannot install -r requirements.txt (line 2) and urlkit==1.9.3 because these package versions "
               "have conflicting dependencies.\nERROR: ResolutionImpossible: for help visit https://pip.pypa.io\n")
        v, plain, calls = self.verifier(out, ok=False)
        self.assertFalse(v.ok)
        self.assertEqual([s.name for s in v.steps], ["resolve"])
        self.assertIn("pip's resolver refuses the pins in requirements.txt: ERROR: Cannot install", v.steps[0].detail)
        dry = next(argv for name, argv in calls if name == "resolve")
        self.assertIn("--dry-run", dry)
        self.assertTrue(dry[0].replace("\\", "/").endswith((".rollguard-venv/Scripts/python.exe", ".rollguard-venv/bin/python")))
        self.assertNotIn("resolve", [s.name for s in plain.steps])    # only coupled groups pay for the dry run

    def test_any_other_dry_run_failure_is_inconclusive_and_the_tests_decide(self):
        v, _, _ = self.verifier("no such option: --dry-run\n", ok=False)
        self.assertTrue(v.ok)
        self.assertIn("inconclusive", v.steps[0].detail)
        self.assertEqual([s.name for s in v.steps][:2], ["resolve", "install"])


if __name__ == "__main__":
    unittest.main()
