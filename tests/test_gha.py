"""The GitHub Action entry point and the read-only quickstart, offline from recorded data."""
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rollguard import gha
from rollguard.cli import main

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
FIX = ROOT / "tests" / "fixtures" / "cache"


def tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(root)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def run_action(env: dict) -> tuple[int, dict, str, str]:
    with tempfile.TemporaryDirectory() as td:
        out, summary = Path(td) / "out", Path(td) / "summary.md"
        env = {"ROLLGUARD_OFFLINE": "true", "ROLLGUARD_CACHE": str(FIX), "ROLLGUARD_REPORT_DIR": str(Path(td) / "r"),
               "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)} | env
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = gha.main(env)
        outputs = dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines()) if out.exists() else {}
        return code, outputs, summary.read_text(encoding="utf-8") if summary.exists() else "", buf.getvalue()


class Helpers(unittest.TestCase):
    def test_split_paths(self):
        self.assertEqual(gha.split_paths(""), ["."])
        self.assertEqual(gha.split_paths("a, b\n\n c\n"), ["a", "b", "c"])

    def test_slug(self):
        self.assertEqual(gha.slug("./examples/flask-app"), "examples-flask-app")
        self.assertEqual(gha.slug("."), "root")

    def test_trips_uses_residual_after_apply(self):
        ev = {"findings": [{"priority": "P1"}], "residual_findings": [{"priority": "P3"}]}
        self.assertFalse(gha.trips(ev, "P2"))
        self.assertTrue(gha.trips(ev, "P3"))
        self.assertFalse(gha.trips(ev, ""))

    def test_cell_escapes_table_breakers(self):
        self.assertEqual(gha._cell("a|b\nc"), r"a\|b c")


class ActionMain(unittest.TestCase):
    def test_plan_two_paths(self):
        before = tree_digest(EX)
        code, out, summary, _ = run_action({"ROLLGUARD_MODE": "plan", "ROLLGUARD_PATHS": f"{EX / 'flask-app'}\n{EX / 'express-app'}"})
        self.assertEqual(code, 0)
        self.assertEqual(out["findings"], "56")
        self.assertEqual(out["groups-planned"], "5")      # flask-app 3 (the pyjwt major is planned), express-app 2
        self.assertEqual(out["highest-priority"], "P1")
        self.assertEqual(out["branches"], "0")
        self.assertIn("## Rollguard plan", summary)
        self.assertIn("Planned groups in", summary)
        self.assertEqual(tree_digest(EX), before, "plan must not change the project")

    def test_fail_on_trips(self):
        code, out, _, log = run_action({"ROLLGUARD_MODE": "scan", "ROLLGUARD_PATHS": str(EX / "express-app"), "ROLLGUARD_FAIL_ON": "p1"})
        self.assertEqual(code, 1)
        self.assertIn("::error::open findings at P1", log)

    def test_bad_inputs_rejected(self):
        self.assertEqual(run_action({"ROLLGUARD_MODE": "deploy"})[0], 2)
        self.assertEqual(run_action({"ROLLGUARD_MODE": "scan", "ROLLGUARD_FAIL_ON": "high"})[0], 2)

    def test_apply_refused_on_untrusted_events(self):
        code, _, _, log = run_action({"ROLLGUARD_MODE": "apply", "GITHUB_EVENT_NAME": "pull_request_target",
                                      "ROLLGUARD_PATHS": str(EX / "flask-app")})
        self.assertEqual(code, 2)
        self.assertIn("refuses", log)

    def test_missing_path_is_reported_not_raised(self):
        code, _, summary, log = run_action({"ROLLGUARD_MODE": "scan", "ROLLGUARD_PATHS": "no/such/dir"})
        self.assertEqual(code, 3)
        self.assertIn("not a directory", summary)
        self.assertIn("::error::rollguard failed on no/such/dir", log)

    def test_default_report_dir_is_outside_the_checkout(self):
        with tempfile.TemporaryDirectory() as td:
            env = {"ROLLGUARD_MODE": "scan", "ROLLGUARD_PATHS": str(EX / "flask-app"), "ROLLGUARD_OFFLINE": "true",
                   "ROLLGUARD_CACHE": str(FIX), "RUNNER_TEMP": td, "GITHUB_OUTPUT": str(Path(td) / "o")}
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gha.main(env), 0)
            self.assertTrue((Path(td) / "rollguard-report" / "evidence.json").is_file())


class Quickstart(unittest.TestCase):
    def test_read_only_scan_and_plan(self):
        before = tree_digest(EX / "flask-app")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["quickstart", str(EX / "flask-app"), "--offline", "--cache", str(FIX)])
        text = buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("read-only scan and plan", text)
        self.assertIn("requirements.txt: 5 entries, 5 pinned", text)
        self.assertIn("33 findings", text)
        self.assertIn("G1", text)
        self.assertIn("rollguard apply", text)
        self.assertEqual(tree_digest(EX / "flask-app"), before)

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(main(["quickstart", td, "--offline", "--cache", str(FIX)]), 0)
            self.assertIn("No manifest found", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
