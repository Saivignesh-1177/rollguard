"""plan: a co-upgrade stays inside the manifests that are installed together.

Trial: requirements-dev.txt pinned pytest 7.4.3 with pluggy 1.2.0, requirements-docs.txt pinned
pytest 3.3.1 with pluggy 0.6.0. The fix for the dev file (pytest 9.0.3, which needs pluggy>=1.5)
moved pluggy in both files, and pip refused the docs file: its own pytest 3.3.1 cannot live with
pluggy 1.5.0. The whole group was rolled back. The fixtures are synthetic packages in that shape;
`runner` 3.3.1 publishes no requirements, as the real old release does, so only the layout of the
files can tell the two environments apart.
"""
from rollguard import plan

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


class InstalledTogether(Case):
    FILES = {"requirements.txt": "runner==7.4.3\n", "requirements-dev.txt": DEV}

    def test_the_same_pin_in_two_files_moves_as_one_set(self):
        p = self.plan(TWO, self.FILES)
        self.assertEqual(p.deferred, [])
        [g] = p.groups
        self.assertTrue(g.coupled)
        self.assertEqual(sorted(sites(g)), [("plug", "requirements-dev.txt", "1.2.0", "1.5.0"),
                                            ("runner", "requirements-dev.txt", "7.4.3", "9.0.3")])
        self.assertEqual(g.changes[0].also, [{"source": "requirements.txt", "line": 1}])   # the same pin, same step
        self.assertIn("+++ b/requirements.txt\n@@ -1 +1 @@\n-runner==7.4.3\n+runner==9.0.3", g.diff)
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
