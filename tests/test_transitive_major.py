"""The opt-in transitive-major lane: npm overrides across a major line, and precise reasons without it.

Third trial: about 110 advisories of one frontend stayed open on transitive packages. An override
was only ever made to a version inside the major line of every installed copy, and js-yaml,
brace-expansion, minimatch and others had copies in two major lines, or their only clean version in
the next one. A few had no clean version at all, and all of them carried the same generic deferral.
The packages here are synthetic, in those shapes. npm is never run: verify._run is replaced.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rollguard import cli, config, plan, registry, report, verify, vex
from rollguard.apply import run_apply
from rollguard.net import Fetcher
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "cache"
LOCKFILE = "frontend/package-lock.json"
LOCK = {"name": "spa", "lockfileVersion": 3, "packages": {
    "": {"name": "spa", "dependencies": {"lint": "^1.0.0"}},
    "node_modules/lint": {"version": "1.0.0", "dependencies": {"yamlish": "^3.14.0", "mini": "^1.2.0"}},
    "node_modules/yamlish": {"version": "4.1.0"},
    "node_modules/lint/node_modules/yamlish": {"version": "3.14.1"},
    "node_modules/mini": {"version": "1.2.0"},
    "node_modules/driver": {"version": "0.7.4"},
    "node_modules/router": {"version": "6.28.0"},
    "node_modules/spawn": {"version": "6.0.5"}}}
FILES = {"requirements.txt": "demo-lib==1.0.0\n",
         "frontend/package.json": '{"name": "spa", "dependencies": {"lint": "^1.0.0"}}\n',
         LOCKFILE: json.dumps(LOCK, indent=2) + "\n"}
VERSIONS = {"yamlish": ["3.14.1", "3.14.2", "4.1.0", "4.1.1"], "mini": ["1.2.0", "1.2.8"],
            "driver": ["0.7.4", "0.7.5"], "router": ["6.28.0", "6.30.4", "7.1.0"], "spawn": ["6.0.5", "7.0.5"],
            "lint": ["1.0.0"]}


def adv(n, pkg, *events):
    return {"id": f"GHSA-tm-{n:04d}", "summary": f"flaw in {pkg}", "affected": [{
        "package": {"ecosystem": "npm", "name": pkg}, "ranges": [{"type": "SEMVER", "events": list(events)}]}]}


ADVISORIES = {
    "yamlish": [adv(1, "yamlish", {"introduced": "0"}, {"fixed": "4.1.1"})],          # 3.x has no fixed release
    "mini": [adv(2, "mini", {"introduced": "0"}, {"fixed": "1.2.8"})],
    "driver": [adv(3, "driver", {"introduced": "0"})],                                 # nothing published is clean
    "router": [adv(4, "router", {"introduced": "0"}, {"fixed": "6.30.4"}),
               adv(5, "router", {"introduced": "0"}, {"fixed": "7.1.0"})],
    "spawn": [adv(6, "spawn", {"introduced": "0"}, {"fixed": "7.0.5"})],
}


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        for name, text in FILES.items():
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_text(text, encoding="utf-8")
        for p in [
            mock.patch.object(registry, "npm_versions", lambda f, name: VERSIONS.get(name)),
            mock.patch.object(registry, "pypi_versions", lambda f, name: None),
            mock.patch.object(registry, "pypi_requires_specs", lambda f, name, version: {}),
            mock.patch.object(registry, "pypi_parent_graph", lambda f, comps: ({}, True)),
            mock.patch("rollguard.osv.OSVSource.advisories",
                       lambda s, pairs: {p: list(ADVISORIES.get(p[1], [])) if p[0] == "npm" else [] for p in pairs}),
            mock.patch.object(verify.Verifier, "ensure_venv", lambda self: None),
        ]:
            p.start()
            self.addCleanup(p.stop)
        self.fetcher = Fetcher(FIX, offline=True)

    def cfg(self, **policy):
        cfg = config.load(self.root)
        cfg["policy"].update(policy)
        return cfg

    def scan(self, **policy):
        return run_scan(self.root, self.cfg(**policy), self.fetcher, use_syft=False)


class Reasons(Case):
    def why(self, **policy):
        p = plan.build_plan(self.scan(**policy), self.fetcher)
        self.assertEqual(p.groups, [])
        return {(d["package"], d["version"]): d["reason"] for d in p.deferred}

    def test_a_fix_in_the_next_major_names_the_version_and_the_switch(self):
        why = self.why()
        for key in (("yamlish", "3.14.1"), ("yamlish", "4.1.0")):
            self.assertIn("the lowest version clear of these advisories is 4.1.1, a major jump from an installed copy "
                          "(3.14.1, 4.1.0)", why[key])
            self.assertIn("policy.transitive_major or --transitive-major", why[key])
        self.assertIn("is 7.0.5, a major jump from an installed copy (6.0.5)", why[("spawn", "6.0.5")])
        self.assertIn("is 7.1.0, a major jump from an installed copy (6.28.0) (the best version inside the major line, "
                      "6.30.4, clears only some)", why[("router", "6.28.0")])

    def test_no_fixed_version_is_said_as_such(self):
        why = self.why()[("driver", "0.7.4")]
        self.assertTrue(why.startswith("no fixed version: no published version of driver at or above the installed 0.7.4 "
                                       "is clear of these advisories"), why)
        self.assertNotIn("pinned with npm overrides", why)

    def test_a_fix_inside_the_major_line_keeps_the_old_wording(self):
        self.assertEqual(self.why()[("mini", "1.2.0")], "transitive dependency (pulled in by lint); re-checked after "
                                                        "direct bumps, pinned with npm overrides if it survives them")

    def test_with_the_lane_on_the_reason_says_it_is_tried(self):
        why = self.why(transitive_major=True)[("yamlish", "4.1.0")]
        self.assertIn("tried after the direct bumps in the opt-in transitive-major lane", why)
        self.assertNotIn("--transitive-major", why)


class Groups(Case):
    def test_off_by_default(self):
        self.assertIs(config.DEFAULTS["policy"]["transitive_major"], False)
        gs = plan.build_override_groups(self.scan(), self.fetcher, 1)
        self.assertEqual([(g.kind, [(c.package, c.target) for c in g.changes]) for g in gs],
                         [("deps", [("mini", "1.2.8"), ("router", "6.30.4")])])
        router = gs[0].changes[1]
        self.assertEqual(router.partial["next_version"], "7.1.0")      # the partial fix now says where the fix is
        self.assertIn("the next version that clears it is 7.1.0 (major from 6.28.0)", plan.partial_text(router))

    def test_the_lane_is_its_own_risky_group_after_the_in_major_overrides(self):
        gs = plan.build_override_groups(self.scan(transitive_major=True), self.fetcher, 4)
        self.assertEqual([(g.id, g.kind, g.risk) for g in gs], [("G4", "deps", "risky"), ("G5", "transitive-major", "risky")])
        lane = gs[1]
        self.assertEqual([(c.package, c.current, c.target, c.bump, c.mode, c.lane) for c in lane.changes], [
            ("router", "6.28.0", "7.1.0", "major", "override", "transitive-major"),
            ("spawn", "6.0.5", "7.0.5", "major", "override", "transitive-major"),
            ("yamlish", "3.14.1,4.1.0", "4.1.1", "major", "override", "transitive-major")])
        self.assertTrue(lane.title.startswith("transitive-major npm overrides in frontend/package.json: router@7.1.0"))
        self.assertNotIn("driver", lane.title)                     # nothing to override it to
        self.assertEqual(lane.changes[2].clears, ["GHSA-tm-0001"])
        self.assertEqual(lane.verified_by, "none")                 # no test command for frontend/: applied, unverified
        self.assertIn(plan.TRANSITIVE_MAJOR, plan.plan_text(plan.Plan(groups=[lane])))

    def test_a_copy_that_is_already_clean_sets_the_target(self):
        lock = json.loads(FILES[LOCKFILE])
        lock["packages"]["node_modules/lint/node_modules/spawn"] = {"version": "7.0.5"}
        (self.root / LOCKFILE).write_text(json.dumps(lock), encoding="utf-8")
        gs = plan.build_override_groups(self.scan(transitive_major=True), self.fetcher, 1)
        spawn = next(c for c in gs[-1].changes if c.package == "spawn")
        self.assertEqual((spawn.current, spawn.target), ("6.0.5,7.0.5", "7.0.5"))   # never below the highest copy

    def test_the_flag_sets_the_policy(self):
        seen = {}

        def fake_scan(root, cfg, fetcher, **kw):
            seen.update(cfg["policy"])
            raise SystemExit(0)
        with mock.patch.object(cli, "run_scan", fake_scan), self.assertRaises(SystemExit):
            cli.main(["plan", str(self.root), "--transitive-major", "--offline", "--cache", str(FIX), "--no-syft"])
        self.assertIs(seen["transitive_major"], True)


class ApplyCase(Case):
    def lane(self):
        return plan.build_override_groups(self.scan(transitive_major=True), self.fetcher, 1)[1]

    def fake_npm(self, refuse=(), tests_ok=True):
        calls = self.calls = []

        def run(name, argv, cwd, timeout=900, env=None):
            calls.append((name, argv, env))
            if name == "sublock":
                pj = json.loads((Path(cwd) / "package.json").read_text(encoding="utf-8"))
                over = pj.get("overrides") or {}
                bad = sorted(set(over) & set(refuse))
                if bad:
                    return verify.StepResult(name, False, 0.4, "exit 1: npm install --package-lock-only",
                                             f"npm error code ERESOLVE\nnpm error could not resolve {bad[0]}")
                lock = json.loads((Path(cwd) / "package-lock.json").read_text(encoding="utf-8"))
                for key, meta in lock["packages"].items():
                    if key.rsplit("node_modules/", 1)[-1] in over:
                        meta["version"] = over[key.rsplit("node_modules/", 1)[-1]]
                (Path(cwd) / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
                return verify.StepResult(name, True, 0.5, "exit 0: npm install --package-lock-only")
            if name in ("subinstall", "subtests"):
                ok = tests_ok or name == "subinstall"
                return verify.StepResult(name, ok, 0.5, "exit 0" if ok else "exit 1: npm run build", "" if ok else "build failed")
            return verify.StepResult(name, True, 0.1, "exit 0")
        return run

    def apply(self, groups, run, **cfg_over):
        cfg = self.cfg(transitive_major=True)
        cfg.update(install=False, test_command=[sys.executable, "-c", "print('ok')"])
        cfg["smoke"]["enabled"] = False
        cfg.update(cfg_over)
        self.after = {}

        def after(project):
            self.after = {n: (project / n).read_text(encoding="utf-8") for n in FILES}
        with mock.patch.object(verify, "_run", run), \
                mock.patch.object(verify.shutil, "which", lambda name: "npm" if name == "npm" else None):
            return run_apply(self.root, cfg, plan.Plan(groups=groups), log=lambda m: None, use_docker=False,
                             prefer_git=False, after=after)


class Apply(ApplyCase):
    def test_without_a_test_command_it_is_applied_unverified(self):
        res = self.apply([self.lane()], self.fake_npm())
        [gr] = res.groups
        self.assertEqual(gr.outcome, "unverified")
        self.assertIn("no test or build command is configured for that sub-project", gr.reason)
        lock = next(argv for name, argv, _ in self.calls if name == "sublock")
        self.assertEqual(lock[1:4], ["install", "--package-lock-only", "--ignore-scripts"])
        self.assertEqual(json.loads(self.after["frontend/package.json"])["overrides"],
                         {"router": "7.1.0", "spawn": "7.0.5", "yamlish": "4.1.1"})
        self.assertNotIn('"version": "3.14.1"', self.after[LOCKFILE])

    def test_the_sub_projects_command_verifies_it(self):
        res = self.apply([self.lane()], self.fake_npm(), subprojects={"frontend": {"test_command": ["{npm}", "run", "build"]}})
        self.assertEqual([gr.outcome for gr in res.groups], ["kept"])
        self.assertEqual([n for n, _, _ in self.calls if n.startswith("sub")], ["sublock", "subinstall", "subtests"])

    def test_a_failing_build_rolls_everything_back(self):
        res = self.apply([self.lane()], self.fake_npm(tests_ok=False),
                         subprojects={"frontend": {"test_command": ["{npm}", "run", "build"]}}, retry={"split": False})
        self.assertEqual([gr.outcome for gr in res.groups], ["rolled-back"])
        self.assertEqual(self.after, FILES)

    def test_npm_refusing_one_override_costs_only_that_package(self):
        res = self.apply([self.lane()], self.fake_npm(refuse=("yamlish",)))
        self.assertEqual(res.groups[0].outcome, "split")
        self.assertIn("sublock failed", res.groups[0].reason)
        kept = sorted(c["package"] for gr in res.groups[1:] if gr.outcome == "unverified" for c in gr.changes)
        back = sorted(c["package"] for gr in res.groups[1:] if gr.outcome == "rolled-back" for c in gr.changes)
        self.assertEqual((kept, back), (["router", "spawn"], ["yamlish"]))
        self.assertEqual(json.loads(self.after["frontend/package.json"])["overrides"], {"router": "7.1.0", "spawn": "7.0.5"})
        self.assertIn('"version": "3.14.1"', self.after[LOCKFILE])

    def test_the_report_explains_the_lane_and_counts_what_it_would_take(self):
        scan = self.scan(transitive_major=True)
        p = plan.build_plan(scan, self.fetcher)
        g = self.lane()
        res = self.apply([g], self.fake_npm())
        p.groups.append(g)
        out = Path(self.tmp.name) / "out"
        report.write_all(out, scan, p, res, None, offline=True)
        md = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("transitive-major npm overrides in frontend/package.json: router@7.1.0, spawn@7.0.5, "
                      "yamlish@4.1.1: APPLIED, UNVERIFIED", md)
        self.assertIn(f"- {plan.TRANSITIVE_MAJOR}.", md)
        self.assertIn("1 of these have no fixed version", md)
        off = plan.build_plan(self.scan(), self.fetcher)
        report.write_all(out, self.scan(), off, None, None, offline=True)
        md = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("4 of these are transitive npm packages whose only clean version is a major jump. "
                      "`--transitive-major`", md)


PASSED = [sys.executable, "-c", "print('ok')"]
SUB_BUILD = {"frontend": {"test_command": ["{npm}", "run", "build"]}}


class Vex(ApplyCase):
    def test_an_unverified_override_of_two_copies_says_so_for_each(self):
        # proves: "3.14.1,4.1.0" in a change reaches the findings on 3.14.1 and on 4.1.0, so none reads as plain fixed
        scan = self.scan(transitive_major=True)
        res = self.apply([self.lane()], self.fake_npm())
        for name, text in self.after.items():
            (self.root / name).write_text(text, encoding="utf-8")
        statements = vex.build("proj", scan.findings, res, self.scan())["statements"]
        mine = [st for st in statements if st["products"][0]["subcomponents"][0]["@id"].endswith("yamlish@4.1.1")]
        self.assertEqual([st["status"] for st in mine], ["fixed", "fixed"])
        for st in mine:
            self.assertIn("Applied, unverified", st.get("status_notes", ""))

    def test_a_rolled_back_override_of_two_copies_says_so_for_each(self):
        # proves: the rollback reason is on the statement of every installed copy, not lost with the joined version
        scan = self.scan(transitive_major=True)
        res = self.apply([self.lane()], self.fake_npm(tests_ok=False), subprojects=SUB_BUILD, retry={"split": False})
        doc = {st["products"][0]["subcomponents"][0]["@id"]: st for st in vex.build("proj", scan.findings, res)["statements"]
               if "yamlish" in st["products"][0]["subcomponents"][0]["@id"]}
        self.assertEqual(sorted(doc), ["pkg:npm/yamlish@3.14.1", "pkg:npm/yamlish@4.1.0"])
        for st in doc.values():
            self.assertEqual(st["status"], "affected")
            self.assertIn("Automatic upgrade was rolled back: subtests failed", st["action_statement"])


class RootProject(ApplyCase):
    """The same lane where package.json is at the root of a Node project."""

    def setUp(self):
        super().setUp()
        self.root = Path(self.tmp.name) / "node"
        self.root.mkdir()
        (self.root / "package.json").write_text(FILES["frontend/package.json"], encoding="utf-8")
        (self.root / "package-lock.json").write_text(FILES[LOCKFILE], encoding="utf-8")

    def go(self, run, **cfg_over):
        cfg = self.cfg(transitive_major=True)
        cfg["smoke"]["enabled"] = False
        cfg.update(cfg_over)
        with mock.patch.object(verify, "_run", run), \
                mock.patch.object(verify.shutil, "which", lambda name: "npm" if name == "npm" else None):
            return run_apply(self.root, cfg, plan.Plan(groups=[self.lane()]), log=lambda m: None, use_docker=False,
                             prefer_git=False, write=True)

    def test_a_lock_that_keeps_an_old_copy_is_rolled_back(self):
        # proves: npm exiting 0 is not enough at the root; a copy left behind (nested override, alias) fails the step
        real = self.fake_npm()

        def run(name, argv, cwd, timeout=900, env=None):
            r = real(name, argv, cwd, timeout, env)
            if name == "sublock":
                lock = json.loads((Path(cwd) / "package-lock.json").read_text(encoding="utf-8"))
                lock["packages"]["node_modules/lint/node_modules/yamlish"]["version"] = "3.14.1"
                (Path(cwd) / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            return r
        res = self.go(run, test_command=PASSED, retry={"split": False})
        self.assertEqual([g.outcome for g in res.groups], ["rolled-back"])
        self.assertIn("left yamlish at 3.14.1 instead of 4.1.1", res.groups[0].reason)
        self.assertEqual(res.written, [])

    def test_a_copy_newer_than_the_override_is_not_accepted_either(self):
        # proves: an override names one version, so a lock with a second, newer copy does not hold it
        real = self.fake_npm()

        def run(name, argv, cwd, timeout=900, env=None):
            r = real(name, argv, cwd, timeout, env)
            if name == "sublock":
                lock = json.loads((Path(cwd) / "package-lock.json").read_text(encoding="utf-8"))
                lock["packages"]["node_modules/yamlish"]["version"] = "5.0.0"
                (Path(cwd) / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            return r
        res = self.go(run, test_command=PASSED, retry={"split": False})
        self.assertIn("left yamlish at 5.0.0 instead of 4.1.1", res.groups[0].reason)

    def test_without_a_test_step_it_is_unverified_and_not_written(self):
        # proves: an install alone does not verify a lane override at the root
        res = self.go(self.fake_npm())
        self.assertEqual([g.outcome for g in res.groups], ["unverified"])
        self.assertIn("the transitive-major lane leaves the major upgrade of yamlish to the tests, and no test step ran",
                      res.groups[0].reason)
        self.assertEqual(res.written, [])

    def test_the_lock_is_regenerated_without_scripts_then_installed_and_tested(self):
        # proves: the root gets the script-free lock step the README and the CLI help promise, and tests still decide
        res = self.go(self.fake_npm(), test_command=PASSED)
        self.assertEqual([g.outcome for g in res.groups], ["kept"])
        self.assertEqual([n for n, _, _ in self.calls], ["install", "tests", "sublock", "install", "tests"])
        lock = next(argv for name, argv, _ in self.calls if name == "sublock")
        self.assertEqual(lock[1:4], ["install", "--package-lock-only", "--ignore-scripts"])
        self.assertIn('"version": "4.1.1"', (self.root / "package-lock.json").read_text(encoding="utf-8"))


class Known(Case):
    """A deferral says what was looked up and found, never more."""

    def look(self, copies, advisories, published, overrides=None, **policy):
        """(reason per version, [(group kind, current, target)]) for one package `p` with these installed copies."""
        pkgs = {f"node_modules/{'x/node_modules/' * i}p": {"version": v} for i, v in enumerate(copies)}
        lock = {"name": "spa", "lockfileVersion": 3, "packages": {"": {"name": "spa"}, **pkgs}}
        (self.root / LOCKFILE).write_text(json.dumps(lock), encoding="utf-8")
        if overrides is not None:
            (self.root / "frontend/package.json").write_text(json.dumps({"name": "spa", **overrides}), encoding="utf-8")
        with mock.patch.dict(ADVISORIES, {"p": advisories}, clear=True), mock.patch.dict(VERSIONS, {"p": published}, clear=True):
            scan = self.scan(**policy)
            self.planned = plan.build_plan(scan, self.fetcher)
            groups = plan.build_override_groups(scan, self.fetcher, 1)
        self.changes = [c for g in groups for c in g.changes]
        return ({d["version"]: d["reason"] for d in self.planned.deferred},
                [(g.kind, c.current, c.target) for g in groups for c in g.changes])

    def category(self, reason, version, fixed_in=()):
        from trials import run_trial
        f = {"id": "A", "package": "p", "version": version, "source": LOCKFILE, "fixed_in": list(fixed_in)}
        cat, _ = run_trial.categorize({"findings": [f], "residual_findings": [f], "summary": {},
                                       "plan": {"deferred": [{"package": "p", "version": version, "reason": reason}]}})
        return next(k for k in ("no_fixed_version", "transitive", "other") if cat[k])

    def test_a_newest_copy_that_is_clean_is_a_fix_inside_the_major_line(self):
        # proves: 4.17.20 next to a clean 4.17.21 is an ordinary override, not "a major jump" behind the opt-in
        why, groups = self.look(["4.17.21", "4.17.20"], [adv(1, "p", {"introduced": "0"}, {"fixed": "4.17.21"})],
                                ["4.17.20", "4.17.21"])
        self.assertIn("pinned with npm overrides", why["4.17.20"])
        self.assertNotIn("major jump", why["4.17.20"])
        self.assertEqual(groups, [("deps", "4.17.20,4.17.21", "4.17.21")])

    def test_a_registry_that_was_not_read_is_not_reported_as_no_fix(self):
        # proves: without the version list and without a fixed event the reason says the answer is not known
        why, groups = self.look(["1.2.3"], [adv(1, "p", {"introduced": "0"}, {"last_affected": "1.2.3"})], None)
        self.assertIn("version list was not available, so it is not known whether", why["1.2.3"])
        self.assertNotIn("no fixed version", why["1.2.3"])
        self.assertEqual((groups, self.category(why["1.2.3"], "1.2.3")), ([], "transitive"))

    def test_a_fix_that_is_only_a_prerelease_is_named(self):
        # proves: a published prerelease fix is not called "no fixed version"
        why, _ = self.look(["2.0.0"], [adv(1, "p", {"introduced": "0"}, {"fixed": "3.0.0-rc.1"})], ["2.0.0", "3.0.0-rc.1"])
        self.assertIn("is 3.0.0-rc.1, which is not selected because it is a prerelease", why["2.0.0"])
        self.assertNotIn("no fixed version", why["2.0.0"])
        self.assertEqual(self.category(why["2.0.0"], "2.0.0"), "transitive")

    def test_a_fix_the_registry_list_leaves_out_is_named(self):
        # proves: an advisory's fixed version dropped as deprecated is not called "no fixed version"
        fixed = adv(1, "p", {"introduced": "0"}, {"fixed": "1.2.8"})
        why, _ = self.look(["1.2.3"], [fixed], ["1.2.3"])
        self.assertIn("is 1.2.8, which is not selected because the registry does not list it, or marks it deprecated",
                      why["1.2.3"])
        self.assertNotIn("no fixed version", why["1.2.3"])
        why, _ = self.look(["1.2.3"], [fixed], ["1.2.3", "2.0.0"])      # and it is not hidden behind a later major
        self.assertIn("is 2.0.0, a major jump from an installed copy (1.2.3) (1.2.8 is lower and clear too, but not "
                      "selected because", why["1.2.3"])

    def test_a_partial_fix_says_the_same(self):
        # proves: the three cases above hold for what a kept override leaves open, in the plan, report and trial counts
        from trials import run_trial
        first = adv(1, "p", {"introduced": "0"}, {"fixed": "1.2.8"})
        for second, published, nxt, words in (
                (adv(2, "p", {"introduced": "0"}, {"last_affected": "1.9.0"}), None, "", "it is not known whether"),
                (adv(2, "p", {"introduced": "0"}, {"fixed": "2.0.0-rc.1"}), ["1.2.3", "1.2.8", "2.0.0-rc.1"], "2.0.0-rc.1",
                 "it is a prerelease"),
                (adv(2, "p", {"introduced": "0"}, {"fixed": "1.2.9"}), ["1.2.3", "1.2.8"], "1.2.9", "marks it deprecated")):
            with self.subTest(words):
                why, groups = self.look(["1.2.3"], [first, second], published)
                self.assertEqual(groups, [("deps", "1.2.3", "1.2.8")])
                self.assertIn(words, why["1.2.3"])
                self.assertNotIn("no fixed version", why["1.2.3"])
                [ch] = self.changes
                self.assertEqual(ch.partial["next_version"], nxt)
                self.assertIn(words, plan.partial_text(ch))
                f = {"id": ch.remaining[0], "package": "p", "version": "1.2.3", "source": LOCKFILE}
                cat, _ = run_trial.categorize({
                    "findings": [f], "residual_findings": [dict(f, version="1.2.8")], "summary": {},
                    "apply": {"groups": [{"group": "G1", "outcome": "unverified", "changes": [ch.__dict__]}]}})
                self.assertEqual((cat["partial"], cat["no_fixed_version"]), (1, 0))

    def test_overrides_that_are_not_an_object_are_deferred(self):
        # proves: a string, list or null under "overrides" is an EditMiss and a deferral, not a TypeError out of apply
        fix = [adv(1, "p", {"introduced": "0"}, {"fixed": "1.2.8"})]
        for bad in ("oops", ["a"], None):
            with self.subTest(bad):
                with self.assertRaises(plan.EditMiss):
                    plan.edit_npm_override(json.dumps({"overrides": bad}), "p", "1.2.8")
                why, groups = self.look(["1.2.3"], fix, ["1.2.3", "1.2.8"], {"overrides": bad})
                self.assertIn('"overrides" in package.json is not an object', why["1.2.3"])
                self.assertEqual(groups, [])

    def test_an_override_the_project_wrote_is_not_replaced(self):
        # proves: an object or "$name" entry for the package survives; only a plain version is moved
        fix = [adv(1, "p", {"introduced": "0"}, {"fixed": "1.2.8"})]
        for mine in ({".": "1.2.3", "x": "1.0.0"}, "$other"):
            with self.subTest(mine):
                why, groups = self.look(["1.2.3"], fix, ["1.2.3", "1.2.8"], {"overrides": {"p": mine}}, transitive_major=True)
                self.assertIn('already has an "overrides" entry for p that is more than a version', why["1.2.3"])
                self.assertEqual(groups, [])
        _, groups = self.look(["1.2.3"], fix, ["1.2.3", "1.2.8"], {"overrides": {"p": "1.2.3"}})
        self.assertEqual(groups, [("deps", "1.2.3", "1.2.8")])

    def test_a_copy_without_a_plain_version_is_never_the_target(self):
        # proves: a GitHub reference or an impossible number sorts above every release but never becomes the override
        fix = [adv(1, "p", {"introduced": "0"}, {"fixed": "7.0.5"})]
        for odd in ("github:foo/bar#abc", "999999999999999999999.0.0"):
            with self.subTest(odd):
                why, groups = self.look(["6.0.5", odd], fix, ["6.0.5", "7.0.5"], transitive_major=True)
                self.assertIn(f"the lock holds a copy at {odd}, which is not a plain version", why["6.0.5"])
                self.assertEqual(groups, [])


if __name__ == "__main__":
    unittest.main()
