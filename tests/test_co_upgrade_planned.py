"""plan: the co-upgrade pass knows what the rest of the plan is doing.

Trial, one project, 49 advisories left open:

- filelock's fix (4.x) was deferred as "virtualenv 20.36.0 requires filelock<4 and no newer
  virtualenv release accepts filelock 4.3.0", while the same plan moved virtualenv to 21.14.13,
  which does accept it. More than 40 releases lie between the two, and the search stopped at 40.
- that virtualenv upgrade was planned alone and refused by pip, because 21.14.13 needs newer
  distlib, filelock, platformdirs and packaging pins: five pins, one more than a set could hold.
- setuptools was pinned at the same version in two requirements files that are installed
  together, upgraded as two groups, kept in one file and rolled back in the other.

The fixtures are synthetic packages in those shapes.
"""
import unittest
from unittest import mock

from rollguard import coupgrade, registry

from tests.test_co_upgrade import Case, World

MANY = [f"20.36.{i}" for i in range(0, 60)]          # 59 releases between the pin and the next major
NEEDS = {"locker": "<5,>=3.24", "distkit": "<1,>=0.4.3", "dirs": "<5,>=4.4", "pack": ">=26.3"}
WORLD = World(
    versions={"locker": ["3.20.3", "3.24.2", "4.3.0"], "venvtool": MANY + ["21.14.13", "21.20.0"],
              "distkit": ["0.3.9", "0.4.3"], "dirs": ["4.3.8", "4.4.0"], "pack": ["23.2", "26.3"]},
    requires={**{("venvtool", v): {"locker": "<4,>=3.20", "distkit": "<1,>=0.3.7"} for v in MANY},
              ("venvtool", "21.14.13"): NEEDS, ("venvtool", "21.20.0"): NEEDS},
    advisories=[("locker", "4.3.0"), ("venvtool", "21.14.13")])
DEV = "dirs==4.3.8\ndistkit==0.3.9\nlocker==3.20.3\npack==23.2\nvenvtool==20.36.0\n"
APP = "import locker\nimport venvtool\n"


def moves(g):
    return sorted((c.package, c.current, c.target) for c in g.changes)


class BlockedFixAndPlannedMajor(Case):
    def test_the_blocked_fix_moves_with_the_upgrade_the_plan_already_makes(self):
        p = self.plan(WORLD, {"requirements-dev.txt": DEV, "app.py": APP})
        self.assertEqual(p.deferred, [])
        [g] = p.groups                                  # one set of five pins, not a deferral and a lone major
        self.assertEqual((g.coupled, g.risk), (True, "risky"))
        self.assertEqual(moves(g), [("dirs", "4.3.8", "4.4.0"), ("distkit", "0.3.9", "0.4.3"),
                                    ("locker", "3.20.3", "4.3.0"), ("pack", "23.2", "26.3"),
                                    ("venvtool", "20.36.0", "21.14.13")])
        self.assertEqual(g.changes[0].package, "locker")
        self.assertEqual(sorted(i for c in g.changes for i in c.clears), ["GHSA-test-0000", "GHSA-test-0001"])

    def test_the_bound_still_holds_and_the_major_then_says_why_it_goes_alone(self):
        p = self.plan(WORLD, {"requirements-dev.txt": DEV, "app.py": APP}, co_upgrade_max=4)
        [d] = p.deferred
        self.assertEqual(d["package"], "locker")
        self.assertIn("more than 4 pins would have to move together", d["reason"])
        [g] = p.groups
        self.assertEqual(moves(g), [("venvtool", "20.36.0", "21.14.13")])
        self.assertIn("it is tried alone, because no set of pins could be worked out to move with it (more than 4 pins",
                      g.changes[0].reason)

    def test_without_a_planned_target_the_newest_release_is_read_past_the_bound(self):
        world = World(WORLD.versions, WORLD.requires, [("locker", "4.3.0")])     # nothing moves venvtool by itself
        p = self.plan(world, {"requirements-dev.txt": DEV, "app.py": APP})
        [g] = p.groups
        self.assertIn(("venvtool", "20.36.0", "21.20.0"), moves(g))

    def test_a_deferral_says_how_much_was_not_checked(self):
        world = World({**WORLD.versions, "venvtool": MANY + ["21.14.13", "21.20.0"]},
                      {**WORLD.requires, ("venvtool", "21.20.0"): {"locker": "<4"}}, [("locker", "4.3.0")])
        p = self.plan(world, {"requirements-dev.txt": DEV, "app.py": APP})
        self.assertEqual(p.groups, [])
        why = p.deferred[0]["reason"]
        self.assertIn("none of the 41 newer venvtool releases that were checked accepts locker 4.3.0 "
                      "(20 more were not checked)", why)
        self.assertNotIn("no newer venvtool release accepts", why)
        self.assertIn("the blocking pin is venvtool==20.36.0 in requirements-dev.txt:5", why)


class Solver(unittest.TestCase):
    def test_a_planned_target_is_tried_before_the_lowest_release(self):
        requires = {("b", "1.0"): {"a": "<2"}, ("b", "1.1"): {"a": "<3"}, ("b", "5.0"): {}}
        with mock.patch.object(registry, "pypi_requires_env", lambda f, n, v: dict(requires.get((n, v), {}))), \
                mock.patch.object(registry, "pypi_versions", lambda f, n: {"b": ["1.0", "1.1", "5.0"]}.get(n)):
            pins = {"a": {"1.0"}, "b": {"1.0"}}
            low, _ = coupgrade.solve(None, pins, "a", "2.0")
            planned, _ = coupgrade.solve(None, pins, "a", "2.0", prefer={"b": ["5.0"]})
            older, _ = coupgrade.solve(None, pins, "a", "2.0", prefer={"b": ["0.9"]})   # not an upgrade: ignored
        self.assertEqual((low["b"].target, planned["b"].target, older["b"].target), ("1.1", "5.0", "1.1"))

    def test_default_bound(self):
        self.assertEqual(coupgrade.MAX_SET, 6)


class SamePinInTwoFiles(Case):
    WORLD = World(versions={"buildkit": ["80.10.1", "84.1.0"], "plain": ["1.0.0", "1.0.1"], "web": ["1.0", "2.0"]},
                  requires={}, advisories=[("buildkit", "84.1.0"), ("plain", "1.0.1")])
    BOOT = "pipx==25.2\nbuildkit==80.10.1\n"
    MAIN = "buildkit==80.10.1\nplain==1.0.0\nweb==2.0\n"

    def test_one_group_edits_both_files(self):
        p = self.plan(self.WORLD, {"requirements-bootstrap.txt": self.BOOT, "requirements.txt": self.MAIN,
                                   "app.py": "import buildkit\n"})
        majors = [g for g in p.groups if g.risk == "risky"]
        self.assertEqual(len(majors), 1, [g.title for g in p.groups])
        [ch] = majors[0].changes
        self.assertEqual((ch.source, ch.line, ch.also), ("requirements-bootstrap.txt", 2,
                                                         [{"source": "requirements.txt", "line": 1}]))
        self.assertIn("requirements.txt pins the same version and is installed with requirements-bootstrap.txt",
                      ch.reason)
        self.assertIn("+++ b/requirements-bootstrap.txt", majors[0].diff)
        self.assertIn("+++ b/requirements.txt", majors[0].diff)
        low = [g for g in p.groups if g.risk == "low"]
        self.assertEqual([(c.package, c.also) for g in low for c in g.changes], [("plain", [])])

    def test_files_that_cannot_be_installed_together_keep_their_own_groups(self):
        p = self.plan(self.WORLD, {"requirements-bootstrap.txt": self.BOOT + "web==1.0\n", "requirements.txt": self.MAIN,
                                   "app.py": "import buildkit\n"})
        majors = [g for g in p.groups if g.risk == "risky"]
        self.assertEqual(sorted((c.source, c.also) for g in majors for c in g.changes),
                         [("requirements-bootstrap.txt", []), ("requirements.txt", [])])

    def test_low_risk_twins_fold_too(self):
        p = self.plan(self.WORLD, {"requirements.txt": self.MAIN, "requirements-dev.txt": "plain==1.0.0\n"})
        plain = [c for g in p.groups for c in g.changes if c.package == "plain"]
        self.assertEqual([(c.source, c.also) for c in plain],
                         [("requirements-dev.txt", [{"source": "requirements.txt", "line": 2}])])



class OnePinOneEdit(Case):
    def test_a_later_set_does_not_edit_a_pin_an_earlier_set_moves_in_a_second_file(self):
        # regression for b81fab4: a pin folded into a change as an extra file was not claimed, so a later set
        # edited the same line a second time
        world = World(
            versions={"apkg": ["1.0", "1.1", "1.2"], "dkit": ["1.0", "2.0"], "lpkg": ["1.0", "1.1"],
                      "xpkg": ["1.0", "2.0"]},
            requires={("apkg", "1.1"): {"dkit": ">=2.0"}, ("apkg", "1.2"): {"dkit": ">=2.0"},
                      ("lpkg", "1.1"): {"apkg": ">=1.2"}},
            advisories=[("apkg", "1.1"), ("lpkg", "1.1")])
        # a and b are installed together, b and c too, a and c not (xpkg differs): apkg moves in a and in b
        p = self.plan(world, {"requirements-a.txt": "apkg==1.0\ndkit==1.0\nxpkg==1.0\n",
                              "requirements-b.txt": "apkg==1.0\n",
                              "requirements-c.txt": "lpkg==1.0\nxpkg==2.0\n",
                              "app.py": "import apkg, dkit, lpkg, xpkg\n"})
        edits = [(s, c.package) for g in p.groups for c in g.changes
                 for s in [c.source, *(x["source"] for x in c.also)]]
        self.assertEqual(len(edits), len(set(edits)), edits)   # no pin is edited by two groups
        [cg] = [g for g in p.groups if g.coupled]
        self.assertEqual(sorted((c.source, c.target) for c in cg.changes if c.package == "apkg"),
                         [("requirements-a.txt", "1.1"), ("requirements-b.txt", "1.1")])
        self.assertNotIn(("requirements-b.txt", "apkg", "1.2"),
                         [(c.source, c.package, c.target) for g in p.groups for c in g.changes])

    def test_a_set_is_not_made_across_two_files_that_are_never_installed_together(self):
        # proves the installed-together check looks at every file the lead is pinned in. lead is pinned in a and b;
        # its fix needs plug moved in c, and b and c are never one install (x differs)
        world = World(versions={"lead": ["1.0", "1.1"], "plug": ["1.2", "1.5"], "x": ["1.0", "2.0"]},
                      requires={("lead", "1.1"): {"plug": ">=1.5"}}, advisories=[("lead", "1.1")])
        p = self.plan(world, {"requirements-a.txt": "lead==1.0\n",
                              "requirements-b.txt": "lead==1.0\nx==1.0\n",
                              "requirements-c.txt": "plug==1.2\nx==2.0\n",
                              "app.py": "import lead, plug, x\n"})
        self.assertEqual([g for g in p.groups if g.coupled], [])
        self.assertEqual([(c.package, c.target) for g in p.groups for c in g.changes], [("lead", "1.1")])

    WORLD = World(versions={"lead": ["1.0", "1.1"], "plug": ["1.0", "1.1", "1.2"], "x": ["1.0", "2.0"]},
                  requires={("lead", "1.1"): {"plug": ">=1.2"}}, advisories=[("lead", "1.1"), ("plug", "1.1")])
    APP = {"app.py": "import lead, plug, x\n"}

    def sites(self, p):
        return sorted((s, c.package, c.target) for g in p.groups for c in g.changes
                      for s in [c.source, *(x["source"] for x in c.also)])

    def test_two_files_never_installed_together_are_not_folded_through_a_third(self):
        # proves one group never edits b and c, which pin x differently, only because both go with a
        p = self.plan(self.WORLD, {"requirements-a.txt": "plug==1.0\n", "requirements-b.txt": "plug==1.0\nx==1.0\n",
                                   "requirements-c.txt": "plug==1.0\nx==2.0\n", **self.APP})
        for g in p.groups:
            files = {s for c in g.changes for s in [c.source, *(x["source"] for x in c.also)]}
            self.assertFalse({"requirements-b.txt", "requirements-c.txt"} <= files, files)
        self.assertEqual(self.sites(p), [(f"requirements-{f}.txt", "plug", "1.1") for f in "abc"])

    def test_a_set_takes_its_pin_out_of_a_fold_and_the_other_file_keeps_its_fix(self):
        # proves no line is edited twice and no fix is lost when a set needs one of two files with the same pin:
        # lead (c) is installed with b and not with a, and needs plug 1.2 where the plan moves plug to 1.1.
        # b is also installed with a, which keeps plug at 1.1, so the set cannot take b's pin to 1.2 (the two
        # would disagree): plug stays folded and lead is planned alone, saying why
        for first, second in (("a", "b"), ("b", "a")):      # either file may be the one that held the folded change
            with self.subTest(first=first):
                p = self.plan(self.WORLD, {
                    f"requirements-{first}.txt": "plug==1.0\nx==1.0\n", f"requirements-{second}.txt": "plug==1.0\n",
                    "requirements-c.txt": "lead==1.0\nx==2.0\n", **self.APP})
                self.assertEqual(self.sites(p), sorted([(f"requirements-{first}.txt", "plug", "1.1"),
                                                        (f"requirements-{second}.txt", "plug", "1.1"),
                                                        ("requirements-c.txt", "lead", "1.1")]))
                [lead] = [c for g in p.groups for c in g.changes if c.package == "lead"]
                self.assertIn("planned alone", lead.reason)


if __name__ == "__main__":
    unittest.main()
