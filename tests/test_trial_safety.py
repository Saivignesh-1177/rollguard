"""Regressions from the 20 project field trial: isolation, unverified groups, base image release lines.

Every fixture here is a few lines written for the test. Each one mirrors the shape of a trial
case (named in the test) without using any code from that project.
"""
import dataclasses
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rollguard import config, gha, plan, registry, report, sbom, verify, vex
from rollguard.apply import ApplyResult, GroupResult, run_apply, unverified_reason
from rollguard.cli import build_parser
from rollguard.net import Fetcher
from rollguard.scan import ScanResult, run_scan

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
FIX = ROOT / "tests" / "fixtures" / "cache"


def project(tmp, files):
    root = Path(tmp) / "proj"
    root.mkdir()
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def no_venv(test):
    """Skip building a real virtual environment in tests that run an explicit interpreter."""
    patcher = mock.patch.object(verify.Verifier, "ensure_venv", lambda self: None)
    patcher.start()
    test.addCleanup(patcher.stop)


class Isolation(unittest.TestCase):
    """Trial: with "install": false no venv was made and {python} quietly became the host interpreter."""

    def test_install_false_still_runs_tests_inside_a_venv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = project(tmp, {"requirements.txt": "demo-lib==1.0.0\n"})
            cfg = config.load(root)
            cfg.update(install=False, test_command=["{python}", "-c", "import sys; print('PREFIX', sys.prefix)"])
            if os.name == "posix":   # a bare `python` resolves through PATH there, so it must land in the venv too
                cfg["behaviour_command"] = ["python", "-c", "import sys; print(sys.prefix)"]
            cfg["smoke"]["enabled"] = False
            v = verify.Verifier(root, cfg, use_docker=False)
            res = v.run()
            self.assertTrue(res.ok, [s.to_dict() for s in res.steps])
            self.assertTrue(Path(v.python).exists())
            tests = next(s for s in res.steps if s.name == "tests")
            self.assertIn(".rollguard-venv", tests.output)
            self.assertNotIn(f"PREFIX {sys.prefix}\n", tests.output)
            self.assertFalse(any(s.name == "install" for s in res.steps))
            if os.name == "posix":
                self.assertIn(".rollguard-venv", res.behaviour)

    def failing_venv(self, calls):
        def run(name, argv, cwd, timeout=900, env=None):
            calls.append((name, argv))
            return verify.StepResult(name, name != "venv", 0.0, "exit 1: python -m venv")
        return run

    def test_fails_closed_when_the_venv_cannot_be_made(self):
        for install in (True, False):
            with tempfile.TemporaryDirectory() as tmp, self.subTest(install=install):
                root = project(tmp, {"requirements.txt": "demo-lib==1.0.0\n"})
                cfg = config.load(root)
                cfg.update(install=install, test_command=["{python}", "-m", "unittest"])
                cfg["smoke"]["enabled"] = False
                calls = []
                with mock.patch.object(verify, "_run", self.failing_venv(calls)):
                    res = verify.Verifier(root, cfg, use_docker=False).run()
                self.assertFalse(res.ok)
                self.assertEqual(res.failed_step.name, "venv")
                self.assertIn("does not fall back to the host interpreter", res.failed_step.detail)
                self.assertEqual([c[0] for c in calls], ["venv"])   # nothing else ran, least of all the tests

    def test_python_placeholder_outside_a_python_project_is_isolated_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = project(tmp, {"Dockerfile": "FROM alpine:3.21.0\n"})
            cfg = config.load(root)
            cfg.update(test_command=["{python}", "-c", "pass"])
            cfg["smoke"]["enabled"] = False
            calls = []
            with mock.patch.object(verify, "_run", self.failing_venv(calls)):
                v = verify.Verifier(root, cfg, use_docker=False)
                self.assertEqual(v.kind, "other")
                res = v.run()
            self.assertFalse(res.ok)
            self.assertNotIn(sys.executable, [a for _, argv in calls[1:] for a in argv])
            self.assertEqual([c[0] for c in calls], ["venv"])

    def test_default_test_command_never_uses_the_host_interpreter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = project(tmp, {"requirements.txt": "demo-lib==1.0.0\n"})
            cfg = config.load(root)
            cfg["install"] = False
            v = verify.Verifier(root, cfg, use_docker=False)
            calls = []

            def run(name, argv, cwd, timeout=900, env=None):
                calls.append((name, argv))
                if name == "venv":
                    Path(v.python).parent.mkdir(parents=True)
                    Path(v.python).write_text("")
                return verify.StepResult(name, True, 0.0, "ok")
            with mock.patch.object(verify, "_run", run):
                v.tests()
            self.assertEqual([c[0] for c in calls], ["venv", "tests"])
            self.assertEqual(calls[1][1][0], v.python)


class TestTimeout(unittest.TestCase):
    """Trial: the 1800 s limit on the test command could not be changed."""

    def test_config_key_limits_the_test_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = project(tmp, {"requirements.txt": "demo-lib==1.0.0\n"})
            no_venv(self)
            cfg = config.load(root)
            self.assertEqual(cfg["test_timeout"], 1800)
            cfg.update(install=False, test_timeout=1,
                       test_command=[sys.executable, "-c", "import time; time.sleep(20)"])
            step = verify.Verifier(root, cfg, use_docker=False).tests()
            self.assertFalse(step.ok)
            self.assertIn("timed out after 1s", step.detail)
            self.assertIn("--test-timeout", step.detail)

    def test_flag(self):
        a = build_parser().parse_args(["apply", ".", "--test-timeout", "45"])
        self.assertEqual(a.test_timeout, 45)
        self.assertIsNone(build_parser().parse_args(["apply", "."]).test_timeout)


def docker_change(source="Dockerfile", current="3.21.0", target="3.21.3"):
    return plan.Change(ecosystem="docker", package="library/alpine", source=source, line=1, current=current,
                       target=target, bump="patch", clears=[], remaining=[], reason="test", spec=f"alpine:{current}")


class Unverified(unittest.TestCase):
    """Trial: Dockerfile and npm override groups were reported "kept" though nothing exercised them."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        no_venv(self)

    def apply(self, files, groups, **cfg_over):
        root = project(self.tmp.name, files)
        cfg = config.load(root)
        cfg.update(install=False, test_command=[sys.executable, "-c", "print('ok')"])
        cfg["smoke"]["enabled"] = False
        cfg.update(cfg_over)
        logs = []
        res = run_apply(root, cfg, plan.Plan(groups=groups), log=logs.append, use_docker=False, prefer_git=False,
                        write=True)
        return root, res, logs

    def test_dockerfile_group_without_smoke_is_applied_unverified(self):
        files = {"requirements.txt": "demo-lib==1.0.0\n", "Dockerfile": "FROM alpine:3.21.0\n"}
        pin = plan.Change(ecosystem="PyPI", package="demo-lib", source="requirements.txt", line=1, current="1.0.0",
                          target="1.0.1", bump="patch", clears=["X"], remaining=[], reason="test")
        groups = [plan.Group(id="G1", title="patch demo-lib", risk="low", kind="deps", changes=[pin]),
                  plan.Group(id="G2", title="base image", risk="low", kind="base-image", changes=[docker_change()])]
        root, res, logs = self.apply(files, groups)
        self.assertEqual([(g.group, g.outcome) for g in res.groups], [("G1", "kept"), ("G2", "unverified")])
        self.assertIn("container smoke check, which did not run (smoke.enabled is false)", res.groups[1].reason)
        self.assertTrue(any("G2 applied, unverified" in line for line in logs))
        # --write copies what was verified and leaves the unverified Dockerfile edit in the report only
        self.assertEqual(res.written, ["requirements.txt"])
        self.assertEqual((root / "Dockerfile").read_text(), "FROM alpine:3.21.0\n")
        self.assertIn("+FROM alpine:3.21.3", res.groups[1].diff)

    def test_summary_report_and_action_output_keep_the_states_apart(self):
        res, f = run_scan(EX / "docker-base", config.load(EX / "docker-base"), Fetcher(FIX, offline=True),
                          use_syft=False), Fetcher(FIX, offline=True)
        p = plan.build_plan(res, f)
        self.assertEqual(p.groups[0].verified_by, "smoke")
        self.assertIn("applied, unverified", plan.plan_text(p))
        gr = GroupResult(group="G1", title=p.groups[0].title, risk="low", outcome="unverified",
                         changes=[c.__dict__ for c in p.groups[0].changes], verification={"ok": True, "steps": []},
                         reason="Dockerfile is exercised only by the container smoke check, which did not run")
        applied = ApplyResult(workspace_mode="copy", branch="", baseline={"ok": True, "steps": []}, groups=[gr],
                              written=[], seconds=1.0)
        residual = dataclasses.replace(res, findings=[], components=[
            dataclasses.replace(c, version="9.9") if c.kind == "os-package" else c for c in res.components])
        ev = report.evidence(res, p, applied, residual)
        self.assertEqual((ev["summary"]["groups_kept"], ev["summary"]["groups_unverified"]), (0, 1))
        md = report.markdown(ev)
        self.assertIn("| groups applied, unverified | 1 |", md)
        self.assertIn(": APPLIED, UNVERIFIED", md)
        self.assertNotIn(": KEPT", md)
        doc = vex.build("demo", res.findings, applied, residual)
        fixed = [s for s in doc["statements"] if s["status"] == "fixed"]
        self.assertTrue(fixed)
        self.assertTrue(all("Applied, unverified" in s["status_notes"] for s in fixed))
        results = [{"path": ".", "evidence": ev, "error": "", "exit": 0}]
        self.assertEqual((gha.totals(results)["groups-kept"], gha.totals(results)["groups-unverified"]), (0, 1))
        self.assertIn("applied, unverified", gha.summary_md("apply", results))

    def test_smoke_disabled_or_another_dockerfile_is_known_at_plan_time(self):
        root = project(self.tmp.name, {"Dockerfile": "FROM alpine:3.21.0\n"})
        cfg = config.load(root)
        g = plan.Group(id="G1", title="t", risk="low", kind="base-image", changes=[docker_change()])
        self.assertEqual(plan.verified_by(g, cfg, root), "smoke")
        cfg["smoke"]["enabled"] = False
        self.assertEqual(plan.verified_by(g, cfg, root), "none")
        cfg["smoke"]["enabled"] = "auto"
        g.changes = [docker_change(source="docker/dev.Dockerfile")]
        self.assertEqual(plan.verified_by(g, cfg, root), "none")

    def test_npm_override_below_a_python_project_is_applied_unverified(self):
        # django-allauth shape: Python project at the root, a JavaScript app with its own package.json below it
        files = {"requirements.txt": "demo-lib==1.0.0\n",
                 "frontend/package.json": '{"name": "spa", "dependencies": {"left-pad": "^1.0.0"}}\n',
                 "frontend/package-lock.json": "{}\n"}
        over = plan.Change(ecosystem="npm", package="minimist", source="frontend/package-lock.json", line=0,
                           current="1.2.0", target="1.2.8", bump="patch", clears=["X"], remaining=[], reason="test",
                           mode="override")
        g = plan.Group(id="G1", title="npm overrides", risk="risky", kind="deps", changes=[over])
        with mock.patch.object(verify.shutil, "which", lambda name: None):   # no npm: the lock cannot follow the edit
            root, res, _ = self.apply(files, [g])
        self.assertEqual(res.groups[0].outcome, "rolled-back")
        self.assertIn("npm is not installed, so frontend/package-lock.json cannot be regenerated", res.groups[0].reason)
        self.assertEqual(res.written, [])
        self.assertNotIn("overrides", (root / "frontend/package.json").read_text())
        self.assertEqual(plan.verified_by(g, config.load(root), root), "none")

    def test_npm_change_at_the_root_of_a_node_project_is_still_kept(self):
        root = project(self.tmp.name, {"package.json": '{"name": "app"}\n'})
        v = verify.Verifier(root, config.load(root), use_docker=False)
        over = plan.Change(ecosystem="npm", package="minimist", source="package-lock.json", line=0, current="1.2.0",
                           target="1.2.8", bump="patch", clears=[], remaining=[], reason="test", mode="override")
        g = plan.Group(id="G1", title="npm overrides", risk="risky", kind="deps", changes=[over])
        ran = verify.Verification(ok=True, steps=[verify.StepResult("install", True, 0.1), verify.StepResult("tests", True, 0.1)])
        self.assertEqual(unverified_reason(g, v, ran), "")
        self.assertEqual(plan.verified_by(g, config.load(root), root), "tests")
        self.assertIn("neither npm install nor the tests ran", unverified_reason(g, v, verify.Verification(ok=True)))

    def test_smoke_that_ran_makes_a_dockerfile_group_kept(self):
        root = project(self.tmp.name, {"Dockerfile": "FROM alpine:3.21.0\n"})
        cfg = config.load(root)
        cfg["smoke"]["enabled"] = True
        v = verify.Verifier(root, cfg, use_docker=False)
        g = plan.Group(id="G1", title="t", risk="low", kind="base-image", changes=[docker_change()])
        ran = verify.Verification(ok=True, steps=[verify.StepResult("smoke", True, 0.1)])
        self.assertEqual(unverified_reason(g, v, ran), "")


class ImageLines(unittest.TestCase):
    """Trial: python:3.12 was moved to 3.15 as a low risk group, and ${PY_VERSION} became a literal."""

    TAGS = ["3.12", "3.12-slim", "3.12.7", "3.12.9", "3.12.9-slim", "3.13", "3.14", "3.14.1", "3.14.1-slim",
            "3.14.3", "3.14.3-slim", "3.15", "3.15-slim", "3.15.2", "3.15.2-slim"]

    def test_floating_tag_stays_in_its_release_line(self):
        self.assertEqual(plan.choose_image_tag("3.12", self.TAGS), {"target": None, "next_line": "3.15"})
        self.assertEqual(plan.choose_image_tag("3.12-slim", self.TAGS), {"target": None, "next_line": "3.15-slim"})
        self.assertEqual(plan.choose_image_tag("3.12.7", self.TAGS), {"target": "3.12.9", "next_line": "3.15.2"})
        self.assertEqual(plan.choose_image_tag("3.15", self.TAGS), {"target": None, "next_line": None})

    def build(self, dockerfile, **policy):
        with tempfile.TemporaryDirectory() as tmp:
            root = project(tmp, {"Dockerfile": dockerfile})
            cfg = config.load(root)
            cfg["policy"].update(policy)
            res = ScanResult(root=str(root), config=cfg, components=sbom.inventory(root, use_syft=False), findings=[],
                             advisories={})
            with mock.patch.object(registry, "docker_tags", lambda f, repo, flt: [t for t in self.TAGS if t.startswith(flt)]), \
                    mock.patch.object(registry, "image_eol", lambda *a: None):
                p = plan.build_plan(res, Fetcher(None, offline=True))
            return p, {g.id: plan.render(root, g.changes) for g in p.groups}

    def test_floating_base_image_is_deferred_not_planned(self):
        p, _ = self.build("FROM python:3.12\nCOPY . /app\n")   # django-allauth and CTFd shape
        self.assertEqual(p.groups, [])
        self.assertEqual(len(p.deferred), 1)
        self.assertIn("newer release line 3.15 exists", p.deferred[0]["reason"])
        self.assertIn("floating tag 3.12 already follows its own line", p.deferred[0]["reason"])

    def test_release_line_change_is_risky_when_policy_allows_it(self):
        p, files = self.build("FROM python:3.12\n", allow_image_line_change=True)
        self.assertEqual([(g.risk, g.kind) for g in p.groups], [("risky", "base-image")])
        self.assertIn("release line change", p.groups[0].title)
        self.assertEqual(files["G1"]["Dockerfile"], "FROM python:3.15\n")
        self.assertEqual(p.deferred, [])

    def test_patch_move_inside_the_line_is_still_low_risk(self):
        p, files = self.build("FROM python:3.14.1-slim AS build\n")
        self.assertEqual([(g.risk, g.changes[0].target) for g in p.groups], [("low", "3.14.3-slim")])
        self.assertEqual(files["G1"]["Dockerfile"], "FROM python:3.14.3-slim AS build\n")
        self.assertTrue(any("3.15.2-slim" in d["reason"] for d in p.deferred))

    ARGS = ("ARG PY_VERSION=3.14.1\n\nFROM python:${PY_VERSION} AS base\nRUN true\n\n"
            "ARG PY_VERSION\nFROM python:${PY_VERSION}-slim\n")

    def test_build_arg_reference_is_never_replaced_by_a_literal(self):
        p, files = self.build(self.ARGS)   # pypa/bandersnatch shape, with a patch level default
        self.assertEqual(len(p.groups), 1)   # one ARG feeds both FROM lines: one group
        ch = p.groups[0].changes[0]
        self.assertEqual((ch.mode, ch.line, ch.spec, ch.arg), ("arg", 1, "PY_VERSION=3.14.1", "PY_VERSION=3.14.3"))
        self.assertEqual(files["G1"]["Dockerfile"], self.ARGS.replace("ARG PY_VERSION=3.14.1", "ARG PY_VERSION=3.14.3"))
        self.assertEqual(files["G1"]["Dockerfile"].count("${PY_VERSION}"), 2)

    def test_floating_build_arg_is_deferred(self):
        text = self.ARGS.replace("3.14.1", "3.14")   # exactly the trial case: ARG PY_VERSION=3.14
        p, _ = self.build(text)
        self.assertEqual(p.groups, [])
        self.assertTrue(p.deferred and all("release line" in d["reason"] for d in p.deferred))
        p, files = self.build(text, allow_image_line_change=True)
        self.assertEqual(files["G1"]["Dockerfile"], text.replace("ARG PY_VERSION=3.14", "ARG PY_VERSION=3.15"))

    def test_arg_edit_refuses_what_it_cannot_express(self):
        self.assertEqual(plan.arg_edit("ARG V=3.14.1\nFROM python:${V}-slim\n", 2, "python:${V}-slim", "3.14.1-slim",
                                       "3.14.3-slim"), (1, "V", "3.14.1", "3.14.3"))
        self.assertIn("2 build ARGs", plan.arg_edit("", 1, "${REG}/python:${V}", "3.14.1", "3.14.3"))
        self.assertIn("no default", plan.arg_edit("ARG V\nFROM python:$V\n", 2, "python:$V", "3.14.1", "3.14.3"))
        self.assertIn("cannot be written", plan.arg_edit("ARG V=3.14.1\nFROM python:${V}-slim\n", 2,
                                                         "python:${V}-slim", "3.14.1-slim", "3.14.3-alpine"))
        with self.assertRaises(plan.EditMiss):
            plan.edit_dockerfile("FROM python:${V}\n", 1, "python:${V}", "python:3.15")
        with self.assertRaises(plan.EditMiss):
            plan.edit_dockerfile_arg("ARG V=3.14.1\n", 1, "V=3.13.0", "V=3.13.2")


if __name__ == "__main__":
    unittest.main()
