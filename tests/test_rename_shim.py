"""The old SUTURE names keep working for one release, with a deprecation notice."""
import contextlib
import importlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OldImportPath(unittest.TestCase):
    def test_import_warns_and_reexports(self):
        sys.modules.pop("suture", None)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            suture = importlib.import_module("suture")
        self.assertTrue(any(issubclass(w.category, DeprecationWarning) for w in caught))
        import rollguard
        import rollguard.cli
        self.assertEqual(suture.__version__, rollguard.__version__)
        self.assertIs(importlib.import_module("suture.cli"), rollguard.cli)


class OldCommand(unittest.TestCase):
    def test_python_m_suture_prints_notice_and_runs(self):
        r = subprocess.run([sys.executable, "-m", "suture", "--version"], cwd=ROOT,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("renamed to 'rollguard'", r.stderr)
        self.assertIn("0.2.0", r.stdout + r.stderr)

    def test_console_script_entry_point(self):
        import suture
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                suture.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("renamed to 'rollguard'", err.getvalue())


class OldConfigAndEnv(unittest.TestCase):
    def test_old_config_file_is_read_with_warning(self):
        from rollguard import config
        with tempfile.TemporaryDirectory() as d:
            Path(d, "suture.json").write_text(json.dumps({"name": "legacy-app"}), encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                cfg = config.load(Path(d))
        self.assertEqual(cfg["name"], "legacy-app")
        self.assertIn("rollguard.json", err.getvalue())

    def test_new_config_file_wins(self):
        from rollguard import config
        with tempfile.TemporaryDirectory() as d:
            Path(d, "suture.json").write_text(json.dumps({"name": "old"}), encoding="utf-8")
            Path(d, "rollguard.json").write_text(json.dumps({"name": "new"}), encoding="utf-8")
            self.assertEqual(config.load(Path(d))["name"], "new")

    def test_old_env_names_are_aliases(self):
        from rollguard import config
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            env = config.legacy_env({"SUTURE_MODE": "plan", "SUTURE_CACHE": "a", "ROLLGUARD_CACHE": "b"})
        self.assertEqual(env["ROLLGUARD_MODE"], "plan")
        self.assertEqual(env["ROLLGUARD_CACHE"], "b")
        self.assertIn("SUTURE_MODE is deprecated", err.getvalue())


if __name__ == "__main__":
    unittest.main()
