"""Two gaps left after the co-upgrade change.

plan: the solver read what a pin requires at its current version, while the plan was already moving that
pin to a version with other requirements. apply: a fallback group can hold fixes that do not depend on
each other, and one that failed took the others down with it.
"""
import unittest

from rollguard.apply import run_apply
from rollguard.plan import Group, Plan
from tests.test_co_upgrade import Case, World
from tests.test_split_retry import CHECK, NAMES, SplitRetry, change

FILES = {"requirements.txt": "fixme==1.0\ndep==1.0\n", "app.py": "import fixme, dep\n"}


def moves(p):
    return [[(c.package, c.current, c.target) for c in g.changes] for g in p.groups]


class APinAlreadyMoving(Case):
    def test_a_fix_the_pins_new_version_forbids_moves_the_pin_further(self):
        # proves: dep's own fix (1.5) forbids fixme 1.1; the plan does not put both in one install, it moves
        # dep to the first release that accepts the fix and keeps dep's own fix as the fallback
        w = World(versions={"fixme": ["1.0", "1.1"], "dep": ["1.0", "1.5", "1.6"]},
                  requires={("dep", "1.5"): {"fixme": "<1.1"}, ("dep", "1.6"): {"fixme": ">=1.0"}},
                  advisories=[("fixme", "1.1"), ("dep", "1.5")])
        p = self.plan(w, FILES)
        [g] = p.groups
        self.assertTrue(g.coupled)
        self.assertEqual(moves(p), [[("fixme", "1.0", "1.1"), ("dep", "1.0", "1.6")]])
        self.assertIn("dep 1.5 requires fixme<1.1", g.title)
        self.assertEqual([(c.package, c.target) for c in g.fallback.changes], [("dep", "1.5")])
        self.assertEqual(p.deferred, [])

    def test_without_a_release_that_accepts_the_fix_the_plan_says_the_install_will_conflict(self):
        # proves: when nothing newer accepts the fix, both changes stay planned and the reason names the clash
        w = World(versions={"fixme": ["1.0", "1.1"], "dep": ["1.0", "1.5"]},
                  requires={("dep", "1.5"): {"fixme": "<1.1"}}, advisories=[("fixme", "1.1"), ("dep", "1.5")])
        p = self.plan(w, FILES)
        self.assertEqual(sorted(x for g in moves(p) for x in g), [("dep", "1.0", "1.5"), ("fixme", "1.0", "1.1")])
        reasons = " ".join(c.reason for g in p.groups for c in g.changes)
        self.assertIn("expect a conflict at install", reasons)
        self.assertIn("dep 1.5 requires fixme<1.1", reasons)

    def test_a_pin_whose_new_version_still_accepts_the_fix_changes_nothing(self):
        # proves: the second check adds no coupling where there is no clash (the common case)
        w = World(versions={"fixme": ["1.0", "1.1"], "dep": ["1.0", "1.5"]},
                  requires={("dep", "1.5"): {"fixme": ">=1.0"}}, advisories=[("fixme", "1.1"), ("dep", "1.5")])
        p = self.plan(w, FILES)
        [g] = p.groups
        self.assertFalse(g.coupled)
        self.assertEqual(sorted(g.changes, key=lambda c: c.package)[0].target, "1.5")
        self.assertNotIn("conflict", " ".join(c.reason for c in g.changes))

    def test_a_blocked_fix_is_deferred_when_a_pin_moving_elsewhere_forbids_it(self):
        # proves: a fix held by one pin (holder) is not planned as a set that a third pin's own upgrade breaks
        w = World(versions={"fixme": ["1.0", "1.1"], "holder": ["1.0", "1.1"], "dep": ["1.0", "1.5"]},
                  requires={("holder", "1.0"): {"fixme": "<1.1"}, ("dep", "1.5"): {"fixme": "<1.1"}},
                  advisories=[("fixme", "1.1"), ("dep", "1.5")])
        p = self.plan(w, {"requirements.txt": "fixme==1.0\nholder==1.0\ndep==1.0\n", "app.py": "import fixme, dep, holder\n"})
        self.assertEqual(moves(p), [[("dep", "1.0", "1.5")]])
        [d] = p.deferred
        self.assertIn("a pin that is already planned to move does not accept fixme 1.1", d["reason"])


class FallbackIsSplit(unittest.TestCase):
    setUp, outcomes = SplitRetry.setUp, SplitRetry.outcomes   # the same synthetic project, without its tests

    def test_a_fallback_that_fails_keeps_the_fixes_that_pass_alone(self):
        # proves: the fallback of a failed major holds two independent minors; bbb breaks, aaa is still kept
        two = NAMES[:2]
        major = [change(n, i + 1) for i, n in enumerate(two)]
        for c in major:
            c.target, c.bump = "2.0.0", "major"
        self.group = Group(id="G1", title="majors", risk="risky", kind="deps", changes=major, coupled=True,
                           fallback=Group(id="G1b", title="minors", risk="low", kind="deps",
                                          changes=[change(n, i + 1) for i, n in enumerate(two)]))
        (self.root / "check.py").write_text(CHECK.format(bad=["aaa==2.0.0", "bbb==1.1.0"]))
        res = run_apply(self.root, self.cfg, Plan(groups=[self.group]), log=lambda *_: None, use_docker=False,
                        prefer_git=False, write=True)
        self.assertEqual(self.outcomes(res), [("G1", "rolled-back", two), ("G1b", "split", two),
                                              ("G1b.1", "kept", ["aaa"]), ("G1b.2", "rolled-back", ["bbb"])])
        self.assertEqual(res.groups[-1].culprit, ["bbb"])
        self.assertEqual((self.root / "requirements.txt").read_text().splitlines()[:2], ["aaa==1.1.0", "bbb==1.0.0"])

    def test_a_fallback_of_one_change_is_not_retried(self):
        # proves: nothing to split means no extra verification run
        one = change("aaa", 1)
        big = change("aaa", 1)
        big.target, big.bump = "2.0.0", "major"
        self.group = Group(id="G1", title="major", risk="risky", kind="deps", changes=[big],
                           fallback=Group(id="G1b", title="minor", risk="low", kind="deps", changes=[one]))
        (self.root / "check.py").write_text(CHECK.format(bad=["aaa==2.0.0", "aaa==1.1.0"]))
        res = run_apply(self.root, self.cfg, Plan(groups=[self.group]), log=lambda *_: None, use_docker=False,
                        prefer_git=False)
        self.assertEqual(self.outcomes(res), [("G1", "rolled-back", ["aaa"]), ("G1b", "rolled-back", ["aaa"])])


del SplitRetry   # imported for its fixture; do not run its tests a second time from this module

if __name__ == "__main__":
    unittest.main()
