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

from rollguard import cli, config, plan, registry, report, verify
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


class Apply(Case):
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


if __name__ == "__main__":
    unittest.main()
