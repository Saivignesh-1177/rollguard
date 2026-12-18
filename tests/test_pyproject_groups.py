"""Pins in pyproject.toml development groups are read, planned and edited like [project] pins.

The field trial showed the gap: a project locked with uv pinned `pytest==8.4.2` in
`[dependency-groups] dev` (PEP 735). The plan moved the lock entry but left that pin alone, so
`uv lock --upgrade-package pytest==9.0.3` was refused ("depends on pytest==8.4.2 and
pytest==9.0.3"). The fixtures below are synthetic projects in that shape.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rollguard import apply, config, plan, registry, sbom, verify
from rollguard.net import Fetcher
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "cache"

PYPROJECT = '''[project]
name = "app"
version = "0.1.0"
dependencies = ["webkit==2.0.0"]

[project.optional-dependencies]
docs = ["docgen==1.0.0"]

[dependency-groups]
dev = [
    "runner==8.4.2",  # test runner
    'linter==1.0.0 ; python_version >= "3.9"',
    {include-group = "extra"},
]
extra = ["helper>=1"]

[tool.uv]
dev-dependencies = [ "oldstyle==1.0.0" ]

[tool.other]
names = ["not-a-dependency==1.0.0"]
'''

UV_LOCK = '''version = 1
requires-python = ">=3.11"

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "webkit" },
]

[package.dev-dependencies]
dev = [
    { name = "runner" },
]

[[package]]
name = "runner"
version = "8.4.2"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "webkit"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
'''


def advisory(n, pkg, fixed):
    return {"id": f"GHSA-grp-{n:04d}", "summary": f"flaw in {pkg}", "affected": [{
        "package": {"ecosystem": "PyPI", "name": pkg},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


VERSIONS = {"runner": ["8.4.2", "8.4.3", "9.0.3"], "oldstyle": ["1.0.0", "1.0.1"], "docgen": ["1.0.0", "1.1.0"],
            "linter": ["1.0.0"], "webkit": ["2.0.0"]}
FIXED = [("runner", "8.4.3"), ("oldstyle", "1.0.1"), ("docgen", "1.1.0")]


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()

    def write(self, files):
        for name, text in files.items():
            (self.root / name).write_text(text, encoding="utf-8")

    def plan(self, files, uv=True, **policy):
        self.write(files)
        cfg = config.load(self.root)
        cfg["policy"].update(policy)
        f = Fetcher(FIX, offline=True)
        for p in [
            mock.patch.object(registry, "pypi_versions", lambda f, name: VERSIONS.get(name.lower())),
            mock.patch.object(registry, "pypi_requires_specs", lambda f, name, version: {}),
            mock.patch.object(registry, "pypi_requires_env", lambda f, name, version: {}),
            mock.patch.object(registry, "pypi_parent_graph", lambda f, comps: ({}, True)),
            mock.patch.object(plan, "uv_available", lambda: uv),
            mock.patch("rollguard.osv.OSVSource.advisories",
                       lambda s, pairs: {p: [advisory(i, p[1], fx) for i, (name, fx) in enumerate(FIXED)
                                             if name == p[1].lower()] for p in pairs}),
        ]:
            p.start()
            self.addCleanup(p.stop)
        self.scan = run_scan(self.root, cfg, f, use_syft=False)
        return plan.build_plan(self.scan, f)


class Parser(Case):
    def test_reads_every_dependency_array_and_nothing_else(self):
        self.write({"pyproject.toml": PYPROJECT})
        got = sbom.pyproject_entries(self.root / "pyproject.toml")
        self.assertEqual([(line, entry.split(" ")[0], dev) for line, entry, dev in got],
                         [(4, "webkit==2.0.0", False), (7, "docgen==1.0.0", False), (11, "runner==8.4.2", True),
                          (12, "linter==1.0.0", True), (15, "helper>=1", False), (18, "oldstyle==1.0.0", True)])
        # the name of an included group is not a requirement, and [tool.other] is not a dependency table
        self.assertNotIn("extra", [e for _, e, _ in got])
        self.assertEqual(sbom.pyproject_group_lines(self.root / "pyproject.toml"), {11, 12, 15, 18})
        self.assertEqual([e for _, e, _ in sbom.pyproject_entries(self.root / "pyproject.toml", groups=False)],
                         ["webkit==2.0.0", "docgen==1.0.0"])


    def test_the_order_of_the_tables_does_not_change_what_is_development_only(self):
        # proves: the same pin in a dev group and in [project] is a runtime one, whichever table stands first
        group, project = '[dependency-groups]\ndev = ["webkit==2.0.0"]\n', '[project]\ndependencies = ["webkit==2.0.0"]\n'
        for text in (group + project, project + group):
            self.write({"pyproject.toml": text})
            got = [c for c in sbom.inventory(self.root, use_syft=False) if c.name == "webkit"]
            self.assertEqual([c.dev for c in got], [False], text)


class LineEndings(Case):
    def test_an_edit_and_a_rollback_keep_crlf(self):
        # proves: a pyproject written on Windows changes on one line only, and a rollback gives back the same bytes
        raw = PYPROJECT.replace("\n", "\r\n").encode()
        for keep in (True, False):
            with self.subTest(keep=keep):
                self.write({"pyproject.toml": ""})
                (self.root / "pyproject.toml").write_bytes(raw)
                p = self.plan({})
                g = next(g for g in p.groups if any(c.package == "runner" for c in g.changes))
                self.assertEqual(sum(ln.startswith("+") for ln in g.diff.splitlines()), len(g.changes) + 1, g.diff)
                ws = apply.Workspace(self.root, prefer_git=False)
                self.addCleanup(ws.close)
                ok = verify.Verification(ok=keep)
                ver = verify.Verifier(ws.project, self.scan.config, use_docker=False)
                with mock.patch.object(verify.Verifier, "run", lambda self, **k: ok):
                    apply._try(ws, ver, g, None, lambda m: None)
                want = raw
                for c in g.changes if keep else ():
                    want = want.replace(f"{c.package}=={c.current}".encode(), f"{c.package}=={c.target}".encode())
                self.assertEqual((ws.project / "pyproject.toml").read_bytes(), want)

    def test_an_npm_override_keeps_crlf(self):
        # proves: the one edit that writes the whole file again keeps its line endings too
        self.assertEqual(plan.edit_npm_override('{\r\n  "name": "a"\r\n}\r\n', "b", "1.0.0").count("\r\n"), 6)


class NothingRan(Case):
    def test_a_pin_no_step_installed_or_tested_is_not_kept(self):
        # proves: a pyproject with development groups only gives apply nothing to run; the change is reported unverified
        p = self.plan({"pyproject.toml": '[dependency-groups]\ndev = ["runner==8.4.2"]\n'})
        res = apply.run_apply(self.root, self.scan.config, p, prefer_git=False, log=lambda m: None, use_docker=False)
        self.assertEqual([g.outcome for g in res.groups], ["unverified"])
        self.assertIn("nothing exercised pyproject.toml", res.groups[0].reason)

    def test_a_test_command_verifies_it(self):
        # proves: the way out the message names works
        p = self.plan({"pyproject.toml": '[dependency-groups]\ndev = ["runner==8.4.2"]\n',
                       "rollguard.json": json.dumps({"test_command": [sys.executable, "-c", "pass"]})})
        res = apply.run_apply(self.root, self.scan.config, p, prefer_git=False, log=lambda m: None, use_docker=False)
        self.assertEqual([g.outcome for g in res.groups], ["kept"])


class WithoutALock(Case):
    def test_group_pins_are_found_planned_and_edited_in_place(self):
        p = self.plan({"pyproject.toml": PYPROJECT})
        moved = {c.package: (c.source, c.line, c.target) for g in p.groups for c in g.changes}
        self.assertEqual(moved, {"runner": ("pyproject.toml", 11, "8.4.3"), "oldstyle": ("pyproject.toml", 18, "1.0.1"),
                                 "docgen": ("pyproject.toml", 7, "1.1.0")})
        new = plan.render(self.root, [c for g in p.groups for c in g.changes])["pyproject.toml"].splitlines()
        old = PYPROJECT.splitlines()
        self.assertEqual(new[10], '    "runner==8.4.3",  # test runner')
        self.assertEqual(new[17], 'dev-dependencies = [ "oldstyle==1.0.1" ]')
        self.assertEqual(new[6], 'docs = ["docgen==1.1.0"]')
        self.assertEqual([i for i, (a, b) in enumerate(zip(old, new)) if a != b], [6, 10, 17])   # nothing else moved

    def test_a_major_of_a_group_pin_takes_the_dev_major_lane(self):
        # proves a development group counts as development-only: its unimported pin is the lane's subject
        with mock.patch.dict(VERSIONS, {"runner": ["8.4.2", "9.0.3"]}), \
                mock.patch.dict("rollguard.reach.PY_IMPORT_NAMES", {"runner": ["runner"]}):
            p = self.plan({"pyproject.toml": PYPROJECT, "app.py": "import webkit\n"}, dev_major=True)
        g = next(g for g in p.groups if any(c.package == "runner" for c in g.changes))
        self.assertEqual(g.kind, "dev-major", plan.plan_text(p))
        self.assertIn('+    "runner==9.0.3",  # test runner', g.diff)


class NextToAUvLock(Case):
    def test_the_group_pin_is_edited_in_the_same_step_as_the_lock(self):
        p = self.plan({"pyproject.toml": PYPROJECT, "uv.lock": UV_LOCK})
        chs = [c for g in p.groups for c in g.changes if c.package == "runner"]
        self.assertEqual(len(chs), 1, plan.plan_text(p))
        ch = chs[0]
        self.assertEqual((ch.source, ch.mode, ch.target, ch.relock), ("uv.lock", "lock", "8.4.3", ["uv.lock"]))
        self.assertEqual(ch.also, [{"source": "pyproject.toml", "line": 11}])
        files = plan.render(self.root, [ch])
        self.assertEqual(list(files), ["pyproject.toml"])          # the lock itself is rewritten by uv, never by hand
        self.assertIn('    "runner==8.4.3",  # test runner\n', files["pyproject.toml"])

    def test_a_major_edits_the_group_pin_too_and_stays_out_of_the_lane(self):
        # uv.lock does not say which entries are for development only, so the package is never shown unused: an
        # ordinary risky group, even with the lane on
        with mock.patch.dict(VERSIONS, {"runner": ["8.4.2", "9.0.3"]}):
            p = self.plan({"pyproject.toml": PYPROJECT, "uv.lock": UV_LOCK, "app.py": "import webkit\n"},
                          dev_major=True)
        g = next(g for g in p.groups if any(c.package == "runner" for c in g.changes))
        self.assertEqual((g.kind, g.risk), ("deps", "risky"))
        self.assertEqual(g.changes[0].also, [{"source": "pyproject.toml", "line": 11}])
        self.assertIn('+    "runner==9.0.3",  # test runner', g.diff)

    def test_without_uv_the_pin_and_the_lock_both_stay(self):
        p = self.plan({"pyproject.toml": PYPROJECT, "uv.lock": UV_LOCK}, uv=False)
        self.assertFalse([c for g in p.groups for c in g.changes if c.package == "runner"])
        self.assertTrue(any(d["package"] == "runner" and "uv is not installed" in d["reason"] for d in p.deferred))


class Install(Case):
    def test_only_an_edited_group_pin_is_added_to_the_install(self):
        self.write({"pyproject.toml": PYPROJECT})
        cfg = config.load(self.root)
        ver = verify.Verifier(self.root, cfg, use_docker=False)
        self.assertEqual(ver._pyproject_deps(), ["webkit==2.0.0", "docgen==1.0.0"])
        ch = plan.Change(ecosystem="PyPI", package="runner", source="pyproject.toml", line=11, current="8.4.2",
                         target="8.4.3", bump="patch", clears=[], remaining=[], reason="")
        with mock.patch.object(verify.Verifier, "install", lambda self: None), \
                mock.patch.object(verify.Verifier, "tests", lambda self: None):
            ver.run(changes=[ch], with_smoke=False)
        self.assertEqual(ver._pyproject_deps(), ["webkit==2.0.0", "docgen==1.0.0", "runner==8.4.2"])


if __name__ == "__main__":
    unittest.main()
