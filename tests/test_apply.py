"""apply: workspace isolation, rollback, fallback, --write, git branch mode.

Uses a synthetic project whose "test suite" is a small script that fails when
demo-lib is upgraded to 2.x, so no package installs or network are needed.
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from rollguard import config, verify
from rollguard.apply import run_apply
from rollguard.plan import Change, EditMiss, Group, Plan, edit_miss, edit_pyproject, render, unified_diff

CHECK = """import sys
text = open('requirements.txt').read()
if 'demo-lib==2.' in text:
    print('ImportError: demo_lib 2.x removed old_api()')
    sys.exit(1)
print('ok')
"""


def change(pkg, cur, tgt, line, bump="patch"):
    return Change(ecosystem="PyPI", package=pkg, source="requirements.txt", line=line, current=cur, target=tgt,
                  bump=bump, clears=["X"], remaining=[], reason="test")


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()
        (self.root / "requirements.txt").write_text("other-lib==1.0.0\ndemo-lib==1.0.0\n")
        (self.root / "check.py").write_text(CHECK)
        (self.root / "show.py").write_text("print(open('requirements.txt').read())\n")
        self.cfg = config.load(self.root)
        self.cfg.update(install=False, test_command=[sys.executable, "check.py"])
        self.cfg["smoke"]["enabled"] = False
        # the check script is run with an explicit interpreter, so these tests skip building a real
        # virtual environment (Isolation below covers that) and stay fast
        patcher = mock.patch.object(verify.Verifier, "ensure_venv", lambda self: None)
        patcher.start()
        self.addCleanup(patcher.stop)
        risky = Group(id="G2", title="major demo-lib", risk="risky", kind="deps",
                      changes=[change("demo-lib", "1.0.0", "2.0.0", 2, "major")])
        risky.fallback = Group(id="G2b", title="fallback demo-lib", risk="low", kind="deps",
                               changes=[change("demo-lib", "1.0.0", "1.4.0", 2, "minor")])
        self.plan = Plan(groups=[Group(id="G1", title="patch other-lib", risk="low", kind="deps",
                                       changes=[change("other-lib", "1.0.0", "1.0.1", 1)]), risky])

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self, **kw):
        logs = []
        res = run_apply(self.root, self.cfg, self.plan, log=logs.append, use_docker=False, **kw)
        return res, logs

    def test_rollback_and_fallback_without_touching_original(self):
        res, _ = self.run_it(prefer_git=False)
        self.assertEqual([(g.group, g.outcome) for g in res.groups],
                         [("G1", "kept"), ("G2", "rolled-back"), ("G2b", "kept")])
        self.assertIn("tests failed", res.groups[1].reason)
        self.assertIn("old_api", res.groups[1].verification["steps"][0]["output"])
        self.assertEqual((self.root / "requirements.txt").read_text(), "other-lib==1.0.0\ndemo-lib==1.0.0\n")
        self.assertEqual(res.written, [])

    def test_write_copies_only_verified_state(self):
        res, _ = self.run_it(prefer_git=False, write=True)
        self.assertEqual(res.written, ["requirements.txt"])
        self.assertEqual((self.root / "requirements.txt").read_text(), "other-lib==1.0.1\ndemo-lib==1.4.0\n")

    def test_red_baseline_aborts(self):
        (self.root / "check.py").write_text("raise SystemExit(3)\n")
        res, _ = self.run_it(prefer_git=False)
        self.assertTrue(res.aborted)
        self.assertEqual(res.groups, [])

    def test_behaviour_must_match(self):
        self.cfg.update(behaviour_command=[sys.executable, "show.py"], behaviour_must_match=True)
        res, _ = self.run_it(prefer_git=False)
        self.assertEqual(res.groups[0].outcome, "rolled-back")
        self.assertIn("behaviour", res.groups[0].reason)
        self.assertIn("+other-lib==1.0.1", res.groups[0].verification["behaviour_diff"])

    def test_behaviour_diff_informational(self):
        self.cfg.update(behaviour_command=[sys.executable, "show.py"])
        res, _ = self.run_it(prefer_git=False)
        self.assertEqual(res.groups[0].outcome, "kept")
        self.assertIn("-other-lib==1.0.0", res.groups[0].verification["behaviour_diff"])

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_worktree_branch(self):
        def git(*a):
            return subprocess.run(["git", *a], cwd=self.root, capture_output=True, text=True, check=True).stdout
        git("init", "-q")
        git("add", ".")
        git("-c", "user.name=t", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", "commit", "-qm", "init")
        res, _ = self.run_it()
        self.assertEqual(res.workspace_mode, "git")
        self.assertTrue(res.branch.startswith("rollguard/remediate-"))
        log = git("log", "--format=%s", res.branch)
        self.assertIn("rollguard G1", log)
        self.assertIn("rollguard G2b", log)
        self.assertNotIn("rollguard G2:", log)
        self.assertEqual(git("status", "--porcelain"), "")
        self.assertIn("demo-lib==1.4.0", git("show", f"{res.branch}:requirements.txt"))


class Rendering(unittest.TestCase):
    def test_requirement_edit_keeps_extras_and_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("Flask[async]==2.2.2 ; python_version>'3.7'  # web\n")
            out = render(root, [change("Flask", "2.2.2", "2.2.5", 1)])
            self.assertEqual(out["requirements.txt"], "Flask[async]==2.2.5 ; python_version>'3.7'  # web\n")
            self.assertIn("+Flask[async]==2.2.5", unified_diff(root, out))

    def test_package_json_keeps_operator(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text('{\n  "dependencies": {\n    "express": "^4.17.1"\n  }\n}\n')
            ch = Change(ecosystem="npm", package="express", source="package-lock.json", line=0, current="4.17.1",
                        target="4.20.0", bump="minor", clears=[], remaining=[], reason="", spec="^4.17.1")
            self.assertIn('"express": "^4.20.0"', render(root, [ch])["package.json"])



PYPROJECT = (
    '[project]\n'                                                  # 1
    'name = "app"\n'                                               # 2
    'dependencies = [\n'                                           # 3
    '    "flask==2.2.2",  # web\n'                                 # 4
    '    "requests[socks]==2.31.0",\n'                             # 5
    "    'pywin32==306; sys_platform == \"win32\"',\n"             # 6
    '    "click>=8",\n'                                            # 7
    ']\n'                                                          # 8
    '[project.optional-dependencies]\n'                            # 9
    'test = ["pytest==7.4.0", "coverage==7.4.0"]\n'                # 10
)


class PyprojectEditing(unittest.TestCase):
    def edit(self, line, pkg, old, new):
        out = edit_pyproject(PYPROJECT, line, pkg, old, new).splitlines()
        before = PYPROJECT.splitlines()
        self.assertEqual([i + 1 for i, (a, b) in enumerate(zip(before, out)) if a != b], [line])
        return out[line - 1]

    def test_multi_line_array_keeps_quotes_comma_and_comment(self):
        self.assertEqual(self.edit(4, "Flask", "2.2.2", "2.3.2"), '    "flask==2.3.2",  # web')

    def test_extras(self):
        self.assertEqual(self.edit(5, "requests", "2.31.0", "2.32.4"), '    "requests[socks]==2.32.4",')

    def test_single_quoted_with_marker(self):
        self.assertEqual(self.edit(6, "pywin32", "306", "311"), "    'pywin32==311; sys_platform == \"win32\"',")

    def test_single_line_array_two_entries_matches_by_name(self):
        self.assertEqual(self.edit(10, "coverage", "7.4.0", "7.6.1"),
                         'test = ["pytest==7.4.0", "coverage==7.6.1"]')
        self.assertEqual(self.edit(10, "pytest", "7.4.0", "7.4.4"),
                         'test = ["pytest==7.4.4", "coverage==7.4.0"]')

    def test_an_edit_that_changes_nothing_raises(self):
        with self.assertRaises(EditMiss):
            edit_pyproject(PYPROJECT, 7, "click", "8", "9")            # a range, not a pin
        with self.assertRaises(EditMiss):
            edit_pyproject(PYPROJECT, 4, "flask", "2.0.0", "2.3.2")    # wrong version on that line
        with self.assertRaises(EditMiss):
            edit_pyproject(PYPROJECT, 40, "flask", "2.2.2", "2.3.2")   # line out of range

    def test_edit_miss_names_the_site_that_would_not_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(PYPROJECT)
            ok = change("flask", "2.2.2", "2.3.2", 4)
            ok.source = "pyproject.toml"
            self.assertEqual(edit_miss(root, ok), "")
            bad = change("flask", "2.2.2", "2.3.2", 5)
            bad.source = "pyproject.toml"
            self.assertEqual(edit_miss(root, bad), "flask==2.2.2 not found on line 5")

    def test_render_edits_every_declaration_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("flask==2.2.2\n")
            (root / "pyproject.toml").write_text(PYPROJECT)
            ch = change("flask", "2.2.2", "2.3.2", 1)
            ch.also = [{"source": "pyproject.toml", "line": 4}]
            out = render(root, [ch])
            self.assertEqual(out["requirements.txt"], "flask==2.3.2\n")
            self.assertIn('    "flask==2.3.2",  # web\n', out["pyproject.toml"])


def fake_run(calls, v):
    """Stand-in for verify._run that records calls and pretends the venv step made an interpreter."""
    def run(name, argv, cwd, timeout=900, env=None):
        calls.append((name, argv))
        if name == "venv":
            Path(v.python).parent.mkdir(parents=True, exist_ok=True)
            Path(v.python).write_text("")
        return verify.StepResult(name, True, 0.0, "ok")
    return run


class PyprojectInstall(unittest.TestCase):
    def kind(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                (root / name).write_text(text)
            return verify.Verifier(root, config.load(root), use_docker=False).kind

    def test_project_kind(self):
        tool_only = '[tool.ruff]\nline-length = 100\n'
        self.assertEqual(self.kind({"pyproject.toml": PYPROJECT}), "python")
        self.assertEqual(self.kind({"pyproject.toml": tool_only}), "other")
        self.assertEqual(self.kind({"pyproject.toml": tool_only, "package.json": "{}"}), "node")
        self.assertEqual(self.kind({"pyproject.toml": PYPROJECT, "package.json": "{}"}), "node")
        self.assertEqual(self.kind({"requirements.txt": "flask==2.2.2\n", "package.json": "{}"}), "python")

    def install_argv(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                (root / name).write_text(text)
            cfg = config.load(root)
            v = verify.Verifier(root, cfg, use_docker=False)
            calls = []
            orig = verify._run
            verify._run = fake_run(calls, v)
            try:
                v.install()
            finally:
                verify._run = orig
            self.assertEqual([c[0] for c in calls], ["venv", "install"])
            return calls[1][1][calls[1][1].index("--no-input") + 1:]

    def test_requirements_and_pyproject_are_installed_together(self):
        argv = self.install_argv({"requirements.txt": "gunicorn==21.2.0\n", "pyproject.toml": PYPROJECT})
        self.assertEqual(argv[:2], ["-r", "requirements.txt"])
        self.assertIn("flask==2.2.2", argv)

    def test_entries_starting_with_a_dash_are_not_passed_to_pip(self):
        argv = self.install_argv({"pyproject.toml": '[project]\ndependencies = ["--index-url=https://x", "flask==2.2.2"]\n'})
        self.assertEqual(argv, ["flask==2.2.2"])

    def test_installs_declared_dependencies_without_building_the_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(PYPROJECT)
            cfg = config.load(root)
            cfg["smoke"]["enabled"] = False
            v = verify.Verifier(root, cfg, use_docker=False)
            self.assertEqual(v.kind, "python")
            calls = []
            orig = verify._run
            verify._run = fake_run(calls, v)
            try:
                v.install()
            finally:
                verify._run = orig
            self.assertEqual([c[0] for c in calls], ["venv", "install"])
            argv = calls[1][1]
            self.assertNotIn("-r", argv)
            self.assertNotIn(".", argv)
            self.assertEqual(argv[-6:], ["flask==2.2.2", "requests[socks]==2.31.0",
                                         'pywin32==306; sys_platform == "win32"', "click>=8",
                                         "pytest==7.4.0", "coverage==7.4.0"])

if __name__ == "__main__":
    unittest.main()
