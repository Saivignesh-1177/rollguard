"""Field trial tooling: candidates file, workflow matrix, RESULTS.md rendering, and one offline trial."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "trials"))

import report  # noqa: E402
import run_trial  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "trials"


class Candidates(unittest.TestCase):
    def test_real_candidates_file(self):
        cands = report.load_candidates(ROOT / "trials" / "candidates.yml")
        self.assertEqual(len(cands), 20)
        self.assertEqual(len({c["repo"].lower() for c in cands}), 20)
        for c in cands:
            for key in ("repo", "ref", "path", "manifest", "license", "stars", "pushed", "test", "why"):
                self.assertTrue(c.get(key), f"{c.get('repo')}: {key} missing")
            self.assertNotIn("Saivignesh-1177", c["repo"])

    def test_quoting(self):
        cands = report.load_candidates(FIX / "candidates.yml")
        self.assertEqual(cands[0]["test"], '"$PY" -m pytest -q tests')
        self.assertEqual(cands[2]["test"], "echo it's fine")
        self.assertEqual(cands[1]["path"], "service")
        self.assertEqual(cands[3]["path"], ".")

    def test_bad_repo_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.yml"
            p.write_text("candidates:\n  - repo: ../etc\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                report.load_candidates(p)

    def test_setup_fields_checked(self):
        def load(*extra):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "c.yml"
                p.write_text("\n".join(("candidates:", "  - repo: acme/web") + extra) + "\n",
                             encoding="utf-8")
                return report.load_candidates(p)[0]
        c = load("    python: 3.14", "    apt: libssl-dev dbus-daemon", "    install: false")
        self.assertEqual((c["python"], c["apt"], c["install"]), ("3.14", "libssl-dev dbus-daemon", "false"))
        for bad in ("    python: 3.14; id", "    apt: curl $(id)", "    apt: -o=x", "    install: maybe"):
            with self.assertRaises(ValueError):
                load(bad)

    def test_install_false_reaches_config(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rollguard.json"
            run_trial.write_config({"repo": "acme/web", "install": "false"}, p)
            self.assertIs(json.loads(p.read_text(encoding="utf-8"))["install"], False)
            run_trial.write_config({"repo": "acme/web"}, p)
            self.assertIs(json.loads(p.read_text(encoding="utf-8"))["install"], True)

    def test_matrix_filter(self):
        cands = report.load_candidates(FIX / "candidates.yml")
        rows = report.matrix(cands, "ACME/web, acme/cli")
        self.assertEqual([r["repo"] for r in rows], ["acme/web", "acme/cli"])
        self.assertEqual(set(rows[0]), {"repo", "ref", "path", "test", "slug", "python", "apt", "install", "include",
                                        "dev_major", "tools", "retries", "transitive_major"})
        self.assertEqual((rows[0]["python"], rows[0]["apt"], rows[0]["install"]), ("3.12", "", "true"))
        self.assertEqual(rows[0]["slug"], "acme__web")
        self.assertEqual(len(report.matrix(cands)), 4)


class Render(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.md = report.render(report.load_results(FIX / "artifacts"), report.load_candidates(FIX / "candidates.yml"))

    def row(self, repo):
        return next(line for line in self.md.splitlines() if line.startswith(f"| {repo} |"))

    def test_summary_counts(self):
        self.assertIn("Projects: 4.", self.md)
        self.assertIn("missing: 1", self.md)
        self.assertIn("red baseline: 1", self.md)
        self.assertIn("some rolled back: 1", self.md)
        self.assertIn("rollguard error: 1", self.md)

    def test_rolled_back_group_and_reason(self):
        row = self.row("acme/web")
        self.assertIn("| 12 | 1/4/5/2 | 2 | 2 | 1 | 9 | 3 | 125.6 | some rolled back |", row)
        self.assertIn("G2 rolled-back (55.0s) major upgrade django 4.2.1 -> 5.2.3: tests failed", self.md)
        self.assertIn("deferred pyyaml 5.3", self.md)
        self.assertIn("1 in CISA KEV", self.md)

    def test_red_baseline_is_not_a_rollguard_result(self):
        self.assertTrue(self.row("acme/api").endswith("red baseline |"))
        self.assertIn("Apply stopped: baseline verification failed", self.md)

    def test_rollguard_failures_listed(self):
        self.assertTrue(self.row("acme/cli").endswith("rollguard error |"))
        self.assertIn("- plan: KeyError: 'requires_dist'", self.md)

    def test_missing_artifact_listed(self):
        self.assertTrue(self.row("acme/gone").endswith("missing |"))
        self.assertIn("No result artifact", self.md)

    def test_table_cells_escaped(self):
        self.assertNotIn("ImportError | cannot", self.md.split("## acme/web")[0])

    def test_cli_render_to_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "RESULTS.md"
            self.assertEqual(report.main(["render", str(FIX / "artifacts"), "--candidates",
                                          str(FIX / "candidates.yml"), "--out", str(out)]), 0)
            self.assertEqual(out.read_text(encoding="utf-8"), self.md)


class OfflineTrial(unittest.TestCase):
    def test_scan_plan_verify_on_the_demo(self):
        cand = {"repo": "demo/flask-app", "ref": "main", "path": "examples/flask-app",
                "test": '"$PY" -m unittest discover -s tests'}
        with tempfile.TemporaryDirectory() as td:
            with contextlib.redirect_stdout(io.StringIO()):
                run_trial.main(["--candidate", json.dumps(cand), "--project", str(ROOT), "--out", td,
                                "--steps", "scan,plan,verify", "--offline", "--cache", str(ROOT / "tests/fixtures/cache")])
            r = json.loads((Path(td) / "result.json").read_text(encoding="utf-8"))
            cfg = json.loads((Path(td) / "rollguard.json").read_text(encoding="utf-8"))
        self.assertEqual(r["scan"]["findings"], 33)
        self.assertEqual(len(r["plan"]["groups"]), 3)        # the pyjwt major is planned: a runtime pin is never shown unused
        self.assertEqual(r["plan"]["deferred"], [])
        self.assertEqual(r["rollguard_errors"], [])
        self.assertEqual(r["steps"]["verify"]["exit"], 0)
        self.assertEqual(cfg["test_command"][:2], ["bash", "-c"])
        self.assertEqual(cfg["test_command"][-1], "{python}")
        self.assertIn(cand["test"], cfg["test_command"][2])
        md = report.render([r])
        self.assertIn("| demo/flask-app |", md)


if __name__ == "__main__":
    unittest.main()
