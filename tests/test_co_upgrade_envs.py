"""plan: a co-upgrade stays inside the manifests that are installed together.

Trial: requirements-dev.txt pinned pytest 7.4.3 with pluggy 1.2.0, requirements-docs.txt pinned
pytest 3.3.1 with pluggy 0.6.0. The fix for the dev file (pytest 9.0.3, which needs pluggy>=1.5)
moved pluggy in both files, and pip refused the docs file: its own pytest 3.3.1 cannot live with
pluggy 1.5.0. The whole group was rolled back. The fixtures are synthetic packages in that shape;
`runner` 3.3.1 publishes no requirements, as the real old release does, so only the layout of the
files can tell the two environments apart.
"""
from unittest import mock

from rollguard import plan, registry

from tests.test_co_upgrade import Case, World

TWO = World(
    versions={"runner": ["3.3.1", "7.4.3", "9.0.3"], "plug": ["0.6.0", "1.2.0", "1.5.0"]},
    requires={("runner", "7.4.3"): {"plug": "<2.0,>=0.12"}, ("runner", "9.0.3"): {"plug": "<2,>=1.5"}},
    advisories=[("runner", "9.0.3")])
DEV = "plug==1.2.0\nrunner==7.4.3\n"
DOCS = "other==1.0.0\nplug==0.6.0\nrunner==3.3.1\n"


def sites(g):
    return [(c.package, c.source, c.current, c.target) for c in g.changes]


class SeparateEnvironments(Case):
    def test_each_file_gets_its_own_coupled_set(self):
        p = self.plan(TWO, {"requirements-dev.txt": DEV, "requirements-docs.txt": DOCS})
        self.assertEqual(p.deferred, [])
        got = sorted(sites(g) for g in p.groups)
        self.assertEqual(got, [
            [("runner", "requirements-dev.txt", "7.4.3", "9.0.3"), ("plug", "requirements-dev.txt", "1.2.0", "1.5.0")],
            [("runner", "requirements-docs.txt", "3.3.1", "9.0.3"), ("plug", "requirements-docs.txt", "0.6.0", "1.5.0")],
        ])
        self.assertTrue(all(g.coupled for g in p.groups))
        for g in p.groups:      # no group edits both files, so a refusal in one cannot roll back the other
            self.assertEqual(len({c.source for c in g.changes}), 1, g.title)

    def test_a_pin_of_another_environment_is_left_alone_when_its_own_file_has_no_fix_to_make(self):
        # the docs file pins the companion but not the package being fixed: nothing forces its pin to move
        p = self.plan(TWO, {"requirements-dev.txt": DEV, "requirements-docs.txt": "plug==0.6.0\n"})
        [g] = p.groups
        self.assertEqual(sites(g), [("runner", "requirements-dev.txt", "7.4.3", "9.0.3"),
                                    ("plug", "requirements-dev.txt", "1.2.0", "1.5.0")])
        self.assertNotIn("requirements-docs.txt", g.diff)

    def test_a_dependent_in_another_environment_does_not_block(self):
        world = World(versions={"locker": ["3.0.0", "3.20.3", "3.25.0"], "venvtool": ["20.36.0"]},
                      requires={("venvtool", "20.36.0"): {"locker": "<3.21"}}, advisories=[("locker", "3.25.0")])
        p = self.plan(world, {"requirements.txt": "locker==3.20.3\n",
                              "requirements-old.txt": "locker==3.0.0\nvenvtool==20.36.0\n"})
        moved = {(c.source, c.target) for g in p.groups for c in g.changes}
        self.assertIn(("requirements.txt", "3.25.0"), moved)      # venvtool is not installed next to this pin
        [d] = p.deferred                                           # in its own file it does block, and says where
        self.assertEqual(d["source"], "requirements-old.txt")
        self.assertIn("the blocking pin is venvtool==20.36.0 in requirements-old.txt:2", d["reason"])


class SharedBaseFile(Case):
    """Regression: a base file installed with two files that are never installed with each other."""

    WORLD = World(versions={"lead": ["1.0", "1.1"], "plug": ["0.6.0", "1.2.0", "1.5.0"], "runner": ["3.3.1", "7.4.3"]},
                  requires={("lead", "1.1"): {"plug": ">=1.5"}, ("runner", "7.4.3"): {"plug": "<2.0,>=0.12"}},
                  advisories=[("lead", "1.1")])
    FILES = {"requirements.txt": "lead==1.0\n", "requirements-dev.txt": DEV, "requirements-docs.txt": DOCS}

    def test_a_set_does_not_edit_two_manifests_that_are_not_installed_together(self):
        # proves no group is built that pip could never install: dev and docs pin runner and plug differently
        p = self.plan(self.WORLD, self.FILES)
        for g in p.groups:
            files = {c.source for c in g.changes}
            self.assertFalse({"requirements-dev.txt", "requirements-docs.txt"} <= files, g.title)

    def test_the_fix_is_still_planned_and_says_why_it_goes_alone(self):
        # proves the fix is not lost and the reader is told which two files kept the companions from moving
        p = self.plan(self.WORLD, self.FILES)
        [lead] = [c for g in p.groups for c in g.changes if c.package == "lead"]
        self.assertEqual((lead.source, lead.target), ("requirements.txt", "1.1"))
        self.assertIn("planned alone", lead.reason)
        self.assertIn("requirements-dev.txt and requirements-docs.txt", lead.reason)
        self.assertNotIn("plug", [c.package for g in p.groups for c in g.changes])

    def test_with_one_of_the_two_files_gone_the_set_is_built_as_before(self):
        # proves the new stop is narrow: the same fix with only the dev file still moves plug with it
        p = self.plan(self.WORLD, {k: v for k, v in self.FILES.items() if k != "requirements-docs.txt"})
        [g] = [g for g in p.groups if g.coupled]
        self.assertEqual(sorted(sites(g)), [("lead", "requirements.txt", "1.0", "1.1"),
                                            ("plug", "requirements-dev.txt", "1.2.0", "1.5.0")])


class EveryFileASetEditsCanTakeIt(Case):
    """Regression: a set was solved for the file of its fix only, then edited a second file installed with other pins."""

    WORLD = World(
        versions={"x": ["1.0", "1.1"], "z": ["1.0", "2.0"], "k": ["1.0", "2.0"], "h": ["1.0"]},
        requires={("x", "1.1"): {"z": ">=2"}, ("h", "1.0"): {"x": "<1.1"}}, advisories=[("x", "1.1")])
    FILES = {"requirements.txt": "x==1.0\nz==1.0\nk==1.0\n", "requirements-dev.txt": "x==1.0\n",
             "requirements-docs.txt": "h==1.0\nk==2.0\n"}

    def test_a_set_is_not_built_when_a_second_file_is_installed_with_a_pin_that_refuses_it(self):
        # proves no group takes x to 1.1 in the dev file, which is also installed with the docs file and its h
        p = self.plan(self.WORLD, self.FILES)
        self.assertNotIn(("x", "requirements-dev.txt"), [(c.package, c.source) for g in p.groups for c in g.changes])
        said = " ".join([d["reason"] for d in p.deferred] + [c.reason for g in p.groups for c in g.changes])
        self.assertIn("requirements-dev.txt", said)
        self.assertIn("h 1.0 requires x<1.1", said)

    def test_the_set_is_built_once_that_pin_accepts_the_move(self):
        # proves the stop is narrow: the same layout with an h that accepts x 1.1 still moves both files in one set
        world = World(self.WORLD.versions, {**self.WORLD.requires, ("h", "1.0"): {"x": "<2"}}, self.WORLD.adv)
        p = self.plan(world, self.FILES)
        [g] = [g for g in p.groups if any(c.package == "x" for c in g.changes)]
        self.assertEqual({(c.package, c.source) for c in g.changes},
                         {("x", "requirements.txt"), ("z", "requirements.txt"), ("x", "requirements-dev.txt")})


class MajorsMergeInsideOneEnvironment(Case):
    """Regression: majors were merged by package name alone, across files that are never installed together."""

    @staticmethod
    def risky(*rows):
        return [(plan.Change(ecosystem="PyPI", package=n, current=a, target=b, bump="major", source=f, line=1, reason="",
                             clears=[], remaining=[]), None, 0.0) for n, a, b, f in rows]

    def merged(self, rows, together):
        with mock.patch.object(registry, "pypi_requires_specs",
                               lambda f, name, version: {"plug": ">=2"} if name == "lead" else {}):
            return sorted(sorted((m[0].package, m[0].source) for m in ms)
                          for ms, _ in plan.couple_risky(self.risky(*rows), None, together))

    def test_each_major_is_merged_with_the_companion_of_its_own_files(self):
        # proves the pairing follows the files, whichever of the two plug upgrades is listed last
        rows = [("lead", "1.0", "2.0", "a.txt"), ("plug", "1.0", "2.0", "a.txt"), ("plug", "1.5", "2.0", "b.txt")]
        for order in (rows, rows[::-1]):
            self.assertEqual(self.merged(order, lambda x, y: x == y),
                             [[("lead", "a.txt"), ("plug", "a.txt")], [("plug", "b.txt")]])

    def test_a_merge_never_joins_two_files_through_a_third(self):
        # proves base + a and base + b stay apart when a and b are not installed together
        rows = [("lead", "1.0", "2.0", "base.txt"), ("plug", "1.0", "2.0", "a.txt"), ("plug", "1.5", "2.0", "b.txt")]
        for ms in self.merged(rows, lambda x, y: {x, y} != {"a.txt", "b.txt"}):
            self.assertFalse({"a.txt", "b.txt"} <= {f for _, f in ms}, ms)


class CoveredByAnEarlierSet(Case):
    def test_a_blocked_fix_is_covered_when_an_earlier_set_moves_its_pin_past_the_fix(self):
        # regression for 3a38c2a: locker was deferred as "already moves in another coupled group" although
        # that group takes it past its own fix
        world = World(
            versions={"host": ["1.0", "1.1"], "tool": ["1.0", "1.1"], "locker": ["3.20.3", "3.25.0", "3.26.0"],
                      "venvtool": ["20.36.0", "20.37.0"]},
            requires={("host", "1.0"): {"tool": "<1.1"}, ("host", "1.1"): {"tool": "<2"},
                      ("tool", "1.1"): {"locker": ">=3.26"},
                      ("venvtool", "20.36.0"): {"locker": "<3.21"}, ("venvtool", "20.37.0"): {"locker": "<4"}},
            advisories=[("tool", "1.1"), ("locker", "3.25.0")])
        # tool is imported, so its blocked fix scores higher and is solved first; its set takes locker to 3.26.0
        p = self.plan(world, {"requirements.txt": "host==1.0\nlocker==3.20.3\ntool==1.0\nvenvtool==20.36.0\n",
                              "app.py": "import tool\n"})
        self.assertEqual(p.deferred, [])
        [g] = p.groups
        self.assertTrue(g.coupled)
        locker = next(c for c in g.changes if c.package == "locker")
        self.assertEqual((locker.current, locker.target, locker.clears), ("3.20.3", "3.26.0", ["GHSA-test-0001"]))


class InstalledTogether(Case):
    FILES = {"requirements.txt": "runner==7.4.3\n", "requirements-dev.txt": DEV}

    def test_the_same_pin_in_two_files_moves_as_one_set(self):
        p = self.plan(TWO, self.FILES)
        self.assertEqual(p.deferred, [])
        [g] = p.groups
        self.assertTrue(g.coupled)
        self.assertEqual(sorted(sites(g)), [("plug", "requirements-dev.txt", "1.2.0", "1.5.0"),
                                            ("runner", "requirements-dev.txt", "7.4.3", "9.0.3"),
                                            ("runner", "requirements.txt", "7.4.3", "9.0.3")])
        self.assertEqual(plan.requirement_files(p), ["requirements-dev.txt", "requirements.txt"])

    def test_helper(self):
        from rollguard.sbom import Component
        pins = {"a": [Component(name="a", version="1", ecosystem="PyPI", source="x.txt"),
                      Component(name="a", version="2", ecosystem="PyPI", source="y.txt"),
                      Component(name="a", version="1", ecosystem="PyPI", source="z.txt")],
                "b": [Component(name="b", version="1", ecosystem="PyPI", source="w.txt")]}
        together = plan.installed_together(pins)
        self.assertTrue(together("x.txt", "z.txt"))
        self.assertFalse(together("x.txt", "y.txt"))
        self.assertTrue(together("x.txt", "w.txt"))        # nothing in common: no proof they are separate
        self.assertTrue(together("x.txt", "unknown.lock"))


class SecondCheckStaysInItsEnvironment(Case):
    """Regression: the check against planned targets read the pins of every manifest, not only this environment's."""

    WORLD = World(
        versions={**TWO.versions, "holder": ["1.0"]},
        requires={**TWO.requires, ("holder", "1.0"): {"runner": "<9"}}, advisories=[("runner", "9.0.3")])

    def test_a_dependent_pinned_only_in_another_environment_raises_no_conflict(self):
        # proves holder, which is never installed next to the dev file, neither blocks its fix nor is reported against it
        p = self.plan(self.WORLD, {"requirements-dev.txt": DEV, "requirements-docs.txt": "holder==1.0\n" + DOCS})
        [dev] = [g for g in p.groups if any(c.source == "requirements-dev.txt" for c in g.changes)]
        self.assertEqual(sites(dev), [("runner", "requirements-dev.txt", "7.4.3", "9.0.3"),
                                      ("plug", "requirements-dev.txt", "1.2.0", "1.5.0")])
        self.assertNotIn("holder", " ".join(c.reason for c in dev.changes))
        self.assertNotIn("expect a conflict", " ".join(c.reason for c in dev.changes))


class BlockedFixAcrossTwoEnvironments(Case):
    def test_a_blocked_fix_whose_companions_sit_in_two_environments_is_deferred_and_names_both(self):
        # proves the fix is not dropped in silence: host (dev) and plug (docs) would both have to move with lead
        world = World(
            versions={"lead": ["1.0", "1.1"], "host": ["1.0", "1.1"], "plug": ["0.6.0", "1.5.0"], "runner": ["3.3.1", "7.4.3"]},
            requires={("host", "1.0"): {"lead": "<1.1"}, ("host", "1.1"): {"lead": "<2"}, ("lead", "1.1"): {"plug": ">=1.5"}},
            advisories=[("lead", "1.1")])
        p = self.plan(world, {"requirements.txt": "lead==1.0\n", "requirements-dev.txt": "host==1.0\nrunner==7.4.3\n",
                              "requirements-docs.txt": "plug==0.6.0\nrunner==3.3.1\n"})
        self.assertEqual(p.groups, [])
        [d] = p.deferred
        self.assertEqual((d["package"], d["source"]), ("lead", "requirements.txt"))
        self.assertIn("requirements-dev.txt and requirements-docs.txt", d["reason"])
        self.assertIn("no single install can verify them", d["reason"])
