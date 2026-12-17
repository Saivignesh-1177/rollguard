"""apply: a failed group of several packages is split, retried and only its culprit rolled back.

The shape is the field trial's worst rollback: one low risk group of five pins where pip refused a
single one, and all five were undone. The synthetic project's "test suite" fails when a pin named
in BAD is present, so no package installs or network are needed.
"""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rollguard import apply as applymod
from rollguard import config, report, verify
from rollguard.apply import run_apply, units
from rollguard.plan import Change, Group, Plan

CHECK = """import sys
text = open('requirements.txt').read()
bad = [b for b in {bad!r} if b in text]
if bad:
    print('ERROR: Cannot install ' + ' and '.join(bad) + ' because these package versions have conflicting dependencies.')
    sys.exit(1)
print('ok')
"""
NAMES = ["aaa", "bbb", "ccc", "ddd", "eee"]


def change(pkg, line, source="requirements.txt"):
    return Change(ecosystem="PyPI", package=pkg, source=source, line=line, current="1.0.0", target="1.1.0",
                  bump="minor", clears=[f"ADV-{pkg}"], remaining=[], reason="test")


class SplitRetry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "proj"
        self.root.mkdir()
        (self.root / "requirements.txt").write_text("".join(f"{n}==1.0.0\n" for n in NAMES))
        self.cfg = config.load(self.root)
        self.cfg.update(install=False, test_command=[sys.executable, "check.py"])
        self.cfg["smoke"]["enabled"] = False
        patcher = mock.patch.object(verify.Verifier, "ensure_venv", lambda self: None)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.group = Group(id="G1", title="patch/minor bumps in requirements.txt", risk="low", kind="deps",
                           changes=[change(n, i + 1) for i, n in enumerate(NAMES)])

    def run_it(self, bad, **kw):
        (self.root / "check.py").write_text(CHECK.format(bad=[f"{b}==1.1.0" for b in bad]))
        logs = []
        res = run_apply(self.root, self.cfg, Plan(groups=[self.group]), log=logs.append, use_docker=False,
                        prefer_git=False, **kw)
        return res, logs

    def outcomes(self, res):
        return [(g.group, g.outcome, [c["package"] for c in g.changes]) for g in res.groups]

    def test_one_bad_pin_is_rolled_back_alone_and_named(self):
        res, _ = self.run_it(["ddd"], write=True)
        self.assertEqual(self.outcomes(res), [
            ("G1", "split", NAMES),
            ("G1.1", "kept", ["aaa", "bbb", "ccc"]),
            ("G1.3", "rolled-back", ["ddd"]),
            ("G1.4", "kept", ["eee"])])
        culprit = res.groups[2]
        self.assertEqual(culprit.culprit, ["ddd"])
        self.assertIn("tests failed", culprit.reason)
        self.assertIn("conflicting dependencies", culprit.verification["steps"][0]["output"])
        self.assertEqual(res.groups[0].culprit, ["ddd"])
        self.assertIn("kept aaa, bbb, ccc, eee; culprit ddd", res.groups[0].reason)
        self.assertEqual([t["members"] for t in res.groups[0].retries],
                         [["aaa", "bbb", "ccc"], ["ddd", "eee"], ["ddd"], ["eee"]])
        self.assertEqual((self.root / "requirements.txt").read_text(),
                         "aaa==1.1.0\nbbb==1.1.0\nccc==1.1.0\nddd==1.0.0\neee==1.1.0\n")

    def test_the_order_of_retries_is_the_same_on_every_run(self):
        first = [t["members"] for t in self.run_it(["bbb", "eee"])[0].groups[0].retries]
        again = [t["members"] for t in self.run_it(["bbb", "eee"])[0].groups[0].retries]
        self.assertEqual(first, again)
        self.assertEqual(first, [["aaa", "bbb", "ccc"], ["aaa", "bbb"], ["aaa"], ["bbb"], ["ccc"], ["ddd", "eee"],
                                 ["ddd"], ["eee"]])

    def test_two_culprits_are_both_found(self):
        res, _ = self.run_it(["bbb", "eee"], write=True)
        self.assertEqual(sorted(p for g in res.groups if g.outcome == "rolled-back" for p in g.culprit), ["bbb", "eee"])
        self.assertEqual((self.root / "requirements.txt").read_text(),
                         "aaa==1.1.0\nbbb==1.0.0\nccc==1.1.0\nddd==1.1.0\neee==1.0.0\n")

    def test_the_attempt_budget_stops_the_search_and_says_so(self):
        self.cfg["retry"]["max_attempts"] = 2
        res, _ = self.run_it(["ddd"], write=True)
        self.assertEqual([(g.outcome, [c["package"] for c in g.changes]) for g in res.groups[1:]], [
            ("kept", ["aaa", "bbb", "ccc"]), ("rolled-back", ["ddd"]), ("rolled-back", ["eee"])])
        for g in res.groups[2:]:
            self.assertIn("retry budget for G1 was used up (2 of 2 attempts", g.reason)
            self.assertEqual(g.culprit, [])            # never tried alone, so not blamed
            self.assertIsNone(g.verification)
        self.assertEqual((self.root / "requirements.txt").read_text(),
                         "aaa==1.1.0\nbbb==1.1.0\nccc==1.1.0\nddd==1.0.0\neee==1.0.0\n")

    def test_the_time_budget_stops_the_search(self):
        self.cfg["retry"]["max_seconds"] = 0
        res, _ = self.run_it(["ddd"], write=True)
        self.assertEqual([g.outcome for g in res.groups], ["split", "rolled-back", "rolled-back"])
        self.assertEqual(res.written, [])
        self.assertIn("0 of 8 attempts", res.groups[1].reason)

    def test_split_can_be_switched_off(self):
        self.cfg["retry"]["split"] = False
        res, _ = self.run_it(["ddd"])
        self.assertEqual(self.outcomes(res), [("G1", "rolled-back", NAMES)])

    def test_a_coupled_group_is_never_split(self):
        self.group.coupled = True
        res, _ = self.run_it(["ddd"])
        self.assertEqual(self.outcomes(res), [("G1", "rolled-back", NAMES)])

    def test_a_fallback_after_a_split_only_moves_what_the_split_did_not_keep(self):
        major = [Change(ecosystem="PyPI", package=n, source="requirements.txt", line=i + 1, current="1.0.0",
                        target="2.0.0", bump="major", clears=[f"ADV-{n}"], remaining=[], reason="test")
                 for i, n in enumerate(NAMES)]
        self.group = Group(id="G1", title="majors", risk="risky", kind="deps", changes=major,
                           fallback=Group(id="G1b", title="minors", risk="low", kind="deps",
                                          changes=[change(n, i + 1) for i, n in enumerate(NAMES)]))
        (self.root / "check.py").write_text(CHECK.format(bad=["ddd==2.0.0"]))
        res = run_apply(self.root, self.cfg, Plan(groups=[self.group]), log=lambda *_: None, use_docker=False,
                        prefer_git=False, write=True)
        fb = res.groups[-1]
        self.assertEqual((fb.group, fb.outcome, [c["package"] for c in fb.changes]), ("G1b", "kept", ["ddd"]))
        self.assertEqual((self.root / "requirements.txt").read_text(),
                         "aaa==2.0.0\nbbb==2.0.0\nccc==2.0.0\nddd==1.1.0\neee==2.0.0\n")

    def test_the_same_package_pinned_twice_moves_as_one_unit(self):
        (self.root / "requirements-dev.txt").write_text("ddd==1.0.0\n")
        self.group.changes.append(change("ddd", 1, "requirements-dev.txt"))
        self.assertEqual([[c.source for c in u] for u in units(self.group)][3], ["requirements.txt", "requirements-dev.txt"])
        res, _ = self.run_it(["ddd"], write=True)
        bad = next(g for g in res.groups if g.culprit and g.outcome == "rolled-back")
        self.assertEqual([c["source"] for c in bad.changes], ["requirements.txt", "requirements-dev.txt"])
        self.assertEqual((self.root / "requirements-dev.txt").read_text(), "ddd==1.0.0\n")

    def test_a_failure_that_does_not_reproduce_keeps_everything_and_is_reported_as_flaky(self):
        real = applymod._try
        seen = []

        def first_fails(ws, ver, g, baseline_out, log):
            seen.append(g.id)
            if len(seen) == 1:
                (ws.project / "check.py").write_text("raise SystemExit(1)\n")
                try:
                    return real(ws, ver, g, baseline_out, log)
                finally:
                    (ws.project / "check.py").write_text("print('ok')\n")
            return real(ws, ver, g, baseline_out, log)

        with mock.patch.object(applymod, "_try", first_fails):
            res, _ = self.run_it([])
        self.assertEqual([g.outcome for g in res.groups], ["split", "kept", "kept"])
        self.assertIn("did not reproduce", res.groups[0].reason)

    def test_every_kept_state_passed_a_full_verification(self):
        """After each retry the workspace file equals the last state the tests accepted."""
        real = applymod._try
        states = []

        def spy(ws, ver, g, baseline_out, log):
            r = real(ws, ver, g, baseline_out, log)
            states.append((r.outcome, (ws.project / "requirements.txt").read_text()))
            return r

        with mock.patch.object(applymod, "_try", spy):
            self.run_it(["bbb"])
        passed = "".join(f"{n}==1.0.0\n" for n in NAMES)
        for outcome, text in states:
            if outcome == "kept":
                passed = text
            self.assertEqual(text, passed)
            self.assertNotIn("bbb==1.1.0", text)

    def test_report_names_the_culprit_and_shows_the_failing_output(self):
        res, _ = self.run_it(["ddd"])
        scan = SimpleNamespace(components=[], findings=[], seconds=0.0, config={"name": "proj", "scan": {}}, notes=[],
                               images={}, excluded={})
        ev = report.evidence(scan, Plan(groups=[self.group]), res)
        self.assertEqual(ev["summary"]["groups_split"], 1)
        self.assertEqual(ev["summary"]["groups_kept"], 2)
        self.assertEqual(ev["summary"]["groups_rolled_back"], 1)
        self.assertEqual(ev["summary"]["culprits"][0]["packages"], ["ddd"])
        md = report.markdown(ev)
        self.assertIn("G1 [low] patch/minor bumps in requirements.txt: FAILED, SPLIT AND RETRIED", md)
        self.assertIn("- Culprit: ddd.", md)
        self.assertIn("Cannot install ddd==1.1.0 because these package versions have conflicting dependencies", md)
        self.assertIn("failed groups split and retried by package | 1 (culprits: ddd)", md)


if __name__ == "__main__":
    unittest.main()
