"""A package that runs with no import statement naming it must never be reported as unused.

Each class is one kind of test, and each test says what it proves. The claim under test is the
one behind an OpenVEX `not_affected`: "no first-party code reaches this package". A driver behind a
URL, a plugin behind an entry point, a command behind an npm script and metadata from the wrong
environment each made that claim falsely.
"""
import json
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rollguard import config, plan, reach, report, verify, vex
from rollguard.apply import run_apply
from rollguard.net import Fetcher
from rollguard.prioritize import Finding, reach_dict
from rollguard.sbom import Component
from rollguard.scan import run_scan
from tests.test_dev_major import DEMO      # the demo with pyjwt as a development-only pin

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "cache"


def comp(name, eco="PyPI", version="1.0"):
    return Component(name=name, version=version, ecosystem=eco, source="requirements.txt")


def finding(c, r):
    return Finding(id="CVE-1", ids=["CVE-1"], cves=["CVE-1"], summary="", ecosystem=c.ecosystem, package=c.name,
                   version=c.version, source=c.source, purl=f"pkg:pypi/{c.name}@{c.version}", direct=True,
                   kind="package", severity={}, kev=None, epss=None, reach=reach_dict(r), internet_facing=False)


def vex_status(c, r):
    return vex.build("proj", [finding(c, r)])["statements"][0]["status"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def files(self, files):
        for k, v in files.items():
            (self.root / k).parent.mkdir(parents=True, exist_ok=True)
            if isinstance(v, bytes):
                (self.root / k).write_bytes(v)
            else:
                (self.root / k).write_text(v, encoding="utf-8")

    def dist(self, name, version="1.0", top=None, entry_points=None):
        info = self.root / ".venv" / "lib" / "python3.12" / "site-packages" / f"{name.replace('-', '_')}-{version}.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        (info / "top_level.txt").write_text((top or name.replace("-", "_")) + "\n")
        if entry_points is not None:
            (info / "entry_points.txt").write_text(entry_points)

    def status(self, c, parents=None, code="import os\n"):
        self.files({"app.py": code})
        r = reach.assess(c, reach.scan_imports(self.root), parents or {})
        if r.status != "not-imported":   # whatever the reason, the VEX file must then not say not_affected
            self.assertNotEqual(vex_status(c, r), "not_affected")
        return r


class Drivers(Base):
    """Regression: a database driver chosen by a URL scheme or a backend path was reported as unused."""

    def test_a_driver_is_never_unused_even_when_its_url_exists_only_at_run_time(self):
        # proves the verdict does not hang on finding the URL: DATABASE_URL usually lives outside the source
        for code in ("DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql'}}\n",
                     "import sqlalchemy\nsqlalchemy.create_engine('postgresql://db/app')\n",
                     "import os, sqlalchemy\nsqlalchemy.create_engine(os.environ['DATABASE_URL'])\n"):
            for name in ("psycopg2", "psycopg2-binary", "psycopg", "asyncpg", "mysqlclient", "PyMySQL"):
                with self.subTest(code=code, name=name):
                    if not list(self.root.glob(f".venv/lib/python3.12/site-packages/{name.replace('-', '_')}-*")):
                        self.dist(name)
                    r = self.status(comp(name), code=code)
                    self.assertEqual(r.status, "unknown")
                    self.assertIn("driver", r.detail)

    def test_what_only_a_driver_depends_on_is_not_unused_either(self):
        # proves the rule follows the dependency graph: the driver loads its own dependencies when it loads
        r = self.status(comp("typing-extensions"), parents={"typing-extensions": {"psycopg"}})
        self.assertEqual(r.status, "unknown")

    def test_an_imported_driver_is_still_reported_as_imported(self):
        # proves the rule does not blunt the stronger finding
        self.assertEqual(self.status(comp("psycopg2-binary"), code="import psycopg2\n").status, "imported")


class Plugins(Base):
    """Regression: a plugin found through an entry point runs with no import and was reported as unused."""

    def test_a_distribution_with_a_plugin_entry_point_is_never_unused(self):
        # proves installed entry_points.txt is read: pytest loads pytest11 plugins by name
        self.dist("pytest-acme", entry_points="[pytest11]\nacme = pytest_acme.plugin\n")
        r = self.status(comp("pytest-acme"))
        self.assertEqual(r.status, "unknown")
        self.assertIn("pytest11", r.detail)

    def test_what_a_plugin_depends_on_is_not_unused_either(self):
        self.dist("pytest-acme", entry_points="[pytest11]\nacme = pytest_acme.plugin\n")
        self.dist("acme-core")
        self.assertEqual(self.status(comp("acme-core"), parents={"acme-core": {"pytest-acme"}}).status, "unknown")

    def test_console_scripts_alone_are_not_a_plugin(self):
        # proves the rule is not so wide that nothing can be shown unused any more
        self.dist("acme-cli", entry_points="[console_scripts]\nacme = acme_cli:main\n[gui_scripts]\nacmew = acme_cli:gui\n")
        self.assertEqual(self.status(comp("acme-cli")).status, "not-imported")

    def test_a_group_the_distribution_loads_itself_is_not_a_plugin_hook(self):
        # virtualenv registers virtualenv.create for its own use; only virtualenv running can load it
        self.dist("virtualenv", entry_points="[console_scripts]\nvirtualenv = virtualenv.__main__:run\n"
                                             "[virtualenv.create]\ncpython3-posix = virtualenv.create:CPython3Posix\n")
        self.assertEqual(self.status(comp("virtualenv")).status, "not-imported")

    def test_the_table_answers_when_nothing_is_installed(self):
        # proves the verdict does not depend on whether the package happens to be installed
        r = self.status(comp("black"))
        self.assertEqual(r.status, "unknown")
        self.assertIn("validate_pyproject.tool_schema", r.detail)
        self.assertEqual(self.status(comp("pytest")).status, "not-imported")


class Commands(Base):
    """Regression: a package run through a command named differently from it was reported as unused."""

    def lock(self, packages, version=3):
        self.files({"package-lock.json": json.dumps({"lockfileVersion": version, "packages": packages})})

    def test_an_npm_script_running_tsc_uses_typescript(self):
        self.lock({"": {"name": "web"}, "node_modules/typescript": {"version": "5.4.0", "bin": {"tsc": "bin/tsc", "tsserver": "bin/tsserver"}},
                   "node_modules/left-pad": {"version": "1.3.0"}})
        self.files({"package.json": '{"scripts": {"build": "tsc -p ."}}'})
        r = self.status(comp("typescript", "npm"))
        self.assertEqual(r.status, "unknown")
        self.assertIn("package.json", r.detail)
        # and a package no script runs is still shown unused, so the rule did not swallow everything
        self.assertEqual(self.status(comp("left-pad", "npm")).status, "not-imported")

    def test_a_nested_or_scoped_package_and_a_bare_bin_path(self):
        self.lock({"node_modules/@acme/builder": {"bin": "cli.js"},
                   "node_modules/a/node_modules/rimraf": {"bin": {"rimraf": "bin.js"}}})
        self.files({"package.json": '{"scripts": {"build": "builder --prod", "clean": "rimraf dist"}}'})
        self.assertEqual(self.status(comp("@acme/builder", "npm")).status, "unknown")
        self.assertEqual(self.status(comp("rimraf", "npm")).status, "unknown")

    def test_what_the_command_depends_on_is_not_unused_either(self):
        self.lock({"node_modules/typescript": {"bin": {"tsc": "bin/tsc"}}})
        self.files({"Dockerfile": "FROM node:22\nRUN npx tsc\n"})
        self.assertEqual(self.status(comp("ts-helper", "npm"), parents={"ts-helper": {"typescript"}}).status, "unknown")

    def test_a_lock_without_command_names_proves_nothing(self):
        # a version 1 lock has no `packages` and so no `bin`: with nothing to go by, nothing is shown unused
        self.files({"package-lock.json": '{"lockfileVersion": 1, "dependencies": {"typescript": {"version": "5.4.0"}}}'})
        r = self.status(comp("typescript", "npm"))
        self.assertEqual(r.status, "unknown")
        self.assertIn("a version 1 lock records none", r.detail)

    def test_a_python_console_script_named_unlike_its_package(self):
        self.dist("httpie", entry_points="[console_scripts]\nhttp = httpie.__main__:main\n")
        self.files({"Procfile": "release: http --check-status POST localhost/migrate\n"})
        self.assertEqual(self.status(comp("httpie")).status, "unknown")
        self.files({"Procfile": "web: python serve.py\n", "run.sh": "py.test -q\n"})   # from the table: py.test is pytest
        self.assertEqual(self.status(comp("pytest")).status, "unknown")

    def test_the_verdict_says_which_names_were_searched_for(self):
        # proves a reader of the VEX file can check the claim: the names behind "no import" are in it
        self.dist("httpie", entry_points="[console_scripts]\nhttp = httpie.__main__:main\n")
        r = self.status(comp("httpie"))
        self.assertEqual(r.status, "not-imported")
        self.assertIn("names searched for: http, httpie", r.detail)


class HostileInput(Base):
    """Proves files written to mislead or to crash the scan do neither."""

    def test_broken_locks_never_raise_and_never_prove_a_package_unused(self):
        for text in ("", "not json", "[]", "null", '{"packages": []}', '{"packages": null}', '{"packages": "x"}',
                     '{"packages": {"node_modules/typescript": null}}'[:30], "\x00\x01\x02", "{" * 5000):
            with self.subTest(text=text[:20]):
                self.files({"package-lock.json": text})
                self.assertEqual(self.status(comp("typescript", "npm")).status, "unknown")

    def test_odd_bin_values_never_raise(self):
        self.files({"package-lock.json": json.dumps({"packages": {
            "node_modules/a": {"bin": 7}, "node_modules/b": {"bin": {"": "x", "x y": 1}}, "node_modules/c": None,
            "node_modules/": {"bin": {"z": "z"}}, "": {"bin": {"root": "r"}}, "node_modules/d": {"bin": ["l"]},
            "node_modules/e": "str"}}), "package.json": '{"scripts": {"x": "x"}}'})
        idx = reach.scan_imports(self.root)
        self.assertEqual(idx.bin_dirs, {"."})
        for name in "abcde":
            reach.assess(comp(name, "npm"), idx, {})    # no exception is the proof

    def test_garbage_metadata_never_raises(self):
        self.dist("acme-a", entry_points="[[[\n= = =\n\x00")
        self.dist("acme-b", entry_points="")
        info = self.root / ".venv" / "lib" / "python3.12" / "site-packages" / "broken-1.0.dist-info"
        info.mkdir()                                     # a dist-info with no METADATA at all
        self.files({".venv/lib/python3.12/site-packages/acme_c-1.0.dist-info/METADATA": b"\xff\xfe\x00Name"})
        for name in ("acme-c", "broken"):
            self.assertEqual(self.status(comp(name)).status, "unknown")   # no readable names: never shown unused
        for name in ("acme-a", "acme-b"):                                 # names readable, entry points say nothing
            self.assertEqual(self.status(comp(name)).status, "not-imported")

    def test_a_package_name_made_of_regex_characters_is_matched_as_text(self):
        # proves a name is never run as a pattern: `a.*` must not match every script
        self.files({"package-lock.json": '{"packages": {"node_modules/a.*": {"bin": {"(x+)+$": "b"}}}}',
                    "package.json": '{"scripts": {"go": "' + "x" * 4000 + '"}}'})
        t0 = time.perf_counter()
        self.assertEqual(self.status(comp("a.*", "npm")).status, "not-imported")
        self.assertLess(time.perf_counter() - t0, 5)

    def test_bytes_that_are_not_text_in_a_run_file(self):
        self.files({"Dockerfile": b"FROM x\nCMD [\"gunicorn\"]\n\xff\xfe\x80"})
        self.assertEqual(self.status(comp("gunicorn")).status, "unknown")


LOADERS = [                      # every way this module knows a package can run with no import of its own name
    lambda n: {"Dockerfile": f'FROM python:3.12\nCMD ["{n}", "app:app"]\n'},
    lambda n: {"Procfile": f"web: {n} app:app\n"},
    lambda n: {"deploy/run.sh": f"#!/bin/sh\nexec {n} --bind 0.0.0.0\n"},
    lambda n: {"docker-compose.yml": f"services:\n  web:\n    command: {n} serve\n"},
    lambda n: {"settings.py": f"INSTALLED_APPS = ['{n}.apps.Config']\n"},
    lambda n: {"settings.py": f"BACKEND = '{n}.backends.Default'\n"},
    lambda n: {"db.py": f"URL = 'thing+{n}://host/db'\n"},
    lambda n: {"load.py": f"import importlib\nm = importlib.import_module('{n}.sub')\n"},
    lambda n: {"load.py": f"m = __import__('{n}')\n"},
    lambda n: {"load.py": "import importlib\nm = importlib.import_module(name)\n"},
    lambda n: {"nb.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": [f"import {n}\n"]}]})},
    lambda n: {"fast.pyx": f"cimport {n}\n"},
    lambda n: {"old.py": f"import {n}\nprint 'python 2'\n"},
]


class Property(Base):
    """Fuzz: for random names and random surroundings, one loader in the project is enough to block `not-imported`."""

    def test_no_loader_form_leaves_a_package_looking_unused(self):
        rng = random.Random(20261217)
        for i in range(120):
            name = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(4, 10)))
            loader = rng.choice(LOADERS)
            with self.subTest(i=i, name=name, loader=LOADERS.index(loader)):
                with tempfile.TemporaryDirectory() as d:
                    self.root = Path(d)
                    self.dist(name)
                    # noise: other files that import and mention other things
                    self.files({f"pkg{j}/m{j}.py": f"import os\nX = 'value-{rng.random()}'\n" for j in range(rng.randint(0, 4))})
                    self.files(loader(name))
                    r = reach.assess(comp(name), reach.scan_imports(self.root), {})
                    self.assertNotEqual(r.status, "not-imported", r.detail)
                    self.assertNotEqual(vex_status(comp(name), r), "not_affected")

    def test_without_any_loader_the_same_projects_do_show_it_unused(self):
        # the other half of the property: the check above is not passing because everything is "unknown"
        rng = random.Random(7)
        for i in range(20):
            name = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(8))
            with tempfile.TemporaryDirectory() as d:
                self.root = Path(d)
                self.dist(name)
                self.files({f"pkg{j}/m{j}.py": "import os\nX = 'value'\n" for j in range(3)})
                self.assertEqual(reach.assess(comp(name), reach.scan_imports(self.root), {}).status, "not-imported")


class Budget(Base):
    """Performance budget: the scan and 300 verdicts over a 400-file project stay within seconds."""

    def test_scan_and_assess_a_large_project(self):
        self.files({f"src/p{i % 20}/m{i}.py": "import os\n" + "".join(f"S{j} = 'setting.value.{i}.{j}'\n" for j in range(25))
                    for i in range(400)})
        self.files({"package-lock.json": json.dumps({"packages": {f"node_modules/pkg{i}": {"bin": {f"cmd{i}": "b"}} for i in range(500)}}),
                    "package.json": '{"scripts": {"build": "cmd7 && cmd9"}}'})
        t0 = time.process_time()    # CPU time: a busy CI runner does not fail the budget
        idx = reach.scan_imports(self.root)
        got = [reach.assess(comp(f"pkg{i}", "npm"), idx, {}).status for i in range(300)]
        spent = time.process_time() - t0
        self.assertEqual(got.count("unknown"), 2)        # pkg7 and pkg9, run by the build script
        self.assertEqual(got.count("not-imported"), 298)
        self.assertLess(spent, 30, f"{spent:.1f}s of CPU for 400 files, 10,000 strings and 300 verdicts")


def demo_plan(mutate=None, **policy):
    f = Fetcher(FIX, offline=True)
    cfg = config.load(DEMO)
    cfg["policy"].update(policy)
    res = run_scan(DEMO, cfg, f, use_syft=False)
    if mutate:
        mutate(res)
    return res, plan.build_plan(res, f)


class LanePolicy(unittest.TestCase):
    """Regressions from the review of the dev-major lane."""

    def test_the_lane_works_when_unreachable_majors_are_not_deferred(self):
        # dev_major used to do nothing unless defer_unreachable_major was also on
        _, p = demo_plan(dev_major=True, defer_unreachable_major=False)
        self.assertEqual(p.groups[-1].kind, "dev-major")
        self.assertEqual([c.lane for c in p.groups[-1].changes], ["dev-major"])

    def test_the_lane_takes_nothing_the_tests_cannot_judge(self):
        # the lane text promised a test verdict for a group apply could only report as unverified
        with mock.patch.object(plan, "verified_by", lambda g, cfg, root: "none"):
            res, p = demo_plan(dev_major=True)
        self.assertFalse(any(c.lane for g in p.groups for c in g.changes))
        why = next(d for d in p.deferred if d["package"] == "pyjwt")["reason"]
        self.assertIn("the dev-major lane is on, but nothing in apply tests requirements-dev.txt", why)
        self.assertNotIn("`--dev-major`", report.markdown(report.evidence(res, p)))   # no advice to turn on what is on

    def test_unknown_reach_is_planned_like_an_import_and_says_why(self):
        # the documented decision: only a package shown unused is deferred or sent to the lane
        def unknown(res):
            for f in res.findings:
                if f.package == "pyjwt":
                    f.reach = {"status": "unknown", "detail": "import use could not be established", "evidence": []}
        for policy in ({}, {"dev_major": True}):
            with self.subTest(policy=policy):
                _, p = demo_plan(unknown, **policy)
                ch = next(c for g in p.groups for c in g.changes if c.package == "pyjwt")
                self.assertEqual((ch.bump, ch.lane), ("major", ""))
                self.assertIn("could not show the package unused", ch.reason)
                self.assertFalse(any(d["package"] == "pyjwt" for d in p.deferred))

    def test_the_lane_text_promises_only_what_apply_does(self):
        self.assertIn("every verification step that runs", plan.DEV_MAJOR)
        self.assertIn("if no test step runs it is reported as applied, unverified", plan.DEV_MAJOR)
        self.assertNotIn("install and tests pass", plan.DEV_MAJOR)


class LaneApply(unittest.TestCase):
    """Failure and recovery: what the lane does, and says, when verification is thin or fails."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()
        (self.root / "requirements.txt").write_text("testtool==7.4.3\n")
        self.cfg = config.load(self.root)
        self.cfg["smoke"]["enabled"] = False
        patcher = mock.patch.object(verify.Verifier, "ensure_venv", lambda self: None)
        patcher.start()
        self.addCleanup(patcher.stop)
        ch = plan.Change(ecosystem="PyPI", package="testtool", source="requirements.txt", line=1, current="7.4.3",
                         target="9.0.3", bump="major", clears=["CVE-1"], remaining=[], reason="t", lane="dev-major")
        self.plan = plan.Plan(groups=[plan.Group(id="G1", title="dev-major upgrade testtool 7.4.3 -> 9.0.3",
                                                 risk="risky", kind="dev-major", changes=[ch])])
        self.finding = finding(comp("testtool", version="7.4.3"), reach.Reach("not-imported", "no import in 3 files"))

    def apply(self):
        return run_apply(self.root, self.cfg, self.plan, log=lambda m: None, use_docker=False, prefer_git=False, write=True)

    def test_with_no_test_step_the_upgrade_is_unverified_and_the_vex_note_claims_no_test(self):
        # a project with no test step at all (a Node project without a test script): nothing judged the major,
        # and nothing may say it did
        self.cfg.update(install=False)
        with mock.patch.object(verify.Verifier, "tests", lambda self: None):
            res = self.apply()
        self.assertEqual(res.groups[0].outcome, "unverified")
        self.assertIn("no test step ran", res.groups[0].reason)
        [st] = vex.build("proj", [self.finding], res)["statements"]
        self.assertEqual(st["status"], "fixed")
        self.assertIn("Applied, unverified", st["status_notes"])
        self.assertIn("No test step ran with the new version", st["status_notes"])
        self.assertNotIn("passed", st["status_notes"])

    def test_the_vex_note_lists_exactly_the_steps_that_ran(self):
        (self.root / "check.py").write_text("print('ok')\n")
        self.cfg.update(install=False, test_command=[sys.executable, "check.py"])
        res = self.apply()
        self.assertEqual(res.groups[0].outcome, "kept")
        [st] = vex.build("proj", [self.finding], res)["statements"]
        self.assertTrue(st["status_notes"].rstrip().endswith("A failure would have rolled it back."))
        self.assertIn("with the new version: tests.", st["status_notes"])

    def test_a_mixed_group_does_not_carry_the_lane_note(self):
        # the note says "no path from the application's code to this package": untrue for the imported member
        (self.root / "requirements.txt").write_text("testtool==7.4.3\nusedlib==1.0.0\n")
        (self.root / "check.py").write_text("print('ok')\n")
        self.cfg.update(install=False, test_command=[sys.executable, "check.py"])
        used = plan.Change(ecosystem="PyPI", package="usedlib", source="requirements.txt", line=2, current="1.0.0",
                           target="2.0.0", bump="major", clears=["CVE-2"], remaining=[], reason="u")
        scan = SimpleNamespace(components=[], findings=[self.finding], seconds=0.0, config={"name": "proj", "scan": {}},
                               notes=[], images={}, excluded={})
        alone = report.markdown(report.evidence(scan, self.plan, self.apply()))
        self.assertIn("dev-major lane: the import scan found no path", alone)
        (self.root / "requirements.txt").write_text("testtool==7.4.3\nusedlib==1.0.0\n")
        self.plan.groups[0].changes.append(used)
        self.plan.groups[0].kind = "deps"
        mixed = report.markdown(report.evidence(scan, self.plan, self.apply()))
        self.assertIn("usedlib 1.0.0 -> 2.0.0", mixed)
        self.assertNotIn("dev-major lane: the import scan found no path", mixed)

    def test_a_failed_lane_group_is_rolled_back_and_the_file_is_as_before(self):
        (self.root / "check.py").write_text("import sys\nsys.exit(1 if '9.0.3' in open('requirements.txt').read() else 0)\n")
        self.cfg.update(install=False, test_command=[sys.executable, "check.py"])
        res = self.apply()
        self.assertEqual(res.groups[0].outcome, "rolled-back")
        self.assertEqual((self.root / "requirements.txt").read_text(), "testtool==7.4.3\n")
        [st] = vex.build("proj", [self.finding], res)["statements"]
        self.assertEqual(st["status"], "not_affected")
        self.assertIn("rolled back", st["impact_statement"])


if __name__ == "__main__":
    unittest.main()
