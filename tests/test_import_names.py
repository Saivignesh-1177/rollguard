"""'Nothing imports it' only when the import names are known, never guessed from the distribution name.

A guessed name that differs from the real one (djangorestframework is imported as rest_framework)
would read as "not imported", keep a major in the dev-major lane and write a false not_affected
VEX statement. Names come from installed metadata or the explicit table; anything else is unknown.
"""
import tempfile
import unittest
from pathlib import Path

from rollguard import reach, vex
from rollguard.prioritize import Finding, reach_dict
from rollguard.sbom import Component

MISMATCHES = {"djangorestframework": "rest_framework", "PyYAML": "yaml", "beautifulsoup4": "bs4", "Pillow": "PIL",
              "python-dateutil": "dateutil", "scikit-learn": "sklearn", "opencv-python": "cv2"}


def comp(name):
    return Component(name=name, version="1.0", ecosystem="PyPI", source="requirements.txt")


def vex_status(c, r):
    f = Finding(id="CVE-1", ids=["CVE-1"], cves=["CVE-1"], summary="", ecosystem="PyPI", package=c.name,
                version=c.version, source=c.source, purl=f"pkg:pypi/{c.name}@{c.version}", direct=True, kind="package",
                severity={}, kev=None, epss=None, reach=reach_dict(r), internet_facing=False)
    return vex.build("proj", [f])["statements"][0]["status"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def scan(self, code, metadata=False):
        (self.root / "app.py").write_text(code)
        idx = reach.scan_imports(self.root)
        if not metadata:
            idx.py_dists = {}   # as if nothing were installed: only the table can name the imports
        return idx


class Mismatches(Base):
    def test_each_mismatch_is_seen_as_imported_and_gets_no_not_affected(self):
        for dist, mod in MISMATCHES.items():
            with self.subTest(dist=dist):
                idx = self.scan(f"import {mod}\n")
                r = reach.assess(comp(dist), idx, {})
                self.assertEqual(r.status, "imported")
                self.assertNotEqual(vex_status(comp(dist), r), "not_affected")

    def test_a_name_known_neither_from_metadata_nor_the_table_is_unknown(self):
        idx = self.scan("import some_other_module\n")
        r = reach.assess(comp("acme-plugin"), idx, {})
        self.assertEqual(r.status, "unknown")
        self.assertIn("import use could not be established", r.detail)
        self.assertEqual(vex_status(comp("acme-plugin"), r), "affected")

    def test_an_unknown_parent_name_means_an_indirect_path_cannot_be_ruled_out(self):
        idx = self.scan("import acme_sdk_core\n")
        r = reach.assess(comp("requests"), idx, {"requests": {"acme-sdk"}})
        self.assertEqual(r.status, "unknown")
        self.assertIn("acme-sdk", r.detail)


class Metadata(Base):
    def dist(self, name, top=None, record=None):
        sp = self.root / ".venv" / "lib" / "python3.12" / "site-packages" / f"{name.replace('-', '_')}-1.0.dist-info"
        sp.mkdir(parents=True)
        (sp / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        if top:
            (sp / "top_level.txt").write_text(top + "\n")
        if record:
            (sp / "RECORD").write_text("".join(f"{p},,\n" for p in record))
            for p in record:   # importlib.metadata skips RECORD entries that are not on disk
                (sp.parent / p).parent.mkdir(parents=True, exist_ok=True)
                (sp.parent / p).touch()

    def test_top_level_txt_names_the_import(self):
        self.dist("acme-plugin", top="acmeplug")
        r = reach.assess(comp("acme-plugin"), self.scan("import acmeplug\n", metadata=True), {})
        self.assertEqual(r.status, "imported")

    def test_record_paths_name_the_import(self):
        self.dist("acme-plugin", record=["acmeplug/__init__.py", "acme_plugin-1.0.dist-info/METADATA", "../../bin/acme"])
        r = reach.assess(comp("acme-plugin"), self.scan("import acmeplug\n", metadata=True), {})
        self.assertEqual(r.status, "imported")

    def test_a_truly_unused_package_with_known_names_is_still_not_imported(self):
        self.dist("acme-plugin", top="acmeplug")
        r = reach.assess(comp("acme-plugin"), self.scan("import os\n", metadata=True), {})
        self.assertEqual(r.status, "not-imported")
        self.assertEqual(vex_status(comp("acme-plugin"), r), "not_affected")
        # and from the table alone
        r = reach.assess(comp("pytest"), self.scan("import os\n"), {})
        self.assertEqual(r.status, "not-imported")


class DynamicImports(Base):
    def test_a_computed_import_name_means_nothing_can_be_shown_unused(self):
        for code in ("import importlib\nimportlib.import_module(name)\n", "__import__(plugin)\n",
                     "from importlib import import_module\nimport_module(f'x.{n}')\n"):
            with self.subTest(code=code):
                r = reach.assess(comp("pytest"), self.scan(code), {})
                self.assertEqual(r.status, "unknown")
                self.assertIn("computed name at app.py:", r.detail)

    def test_a_literal_dynamic_import_counts_as_an_import(self):
        idx = self.scan("import importlib\nimportlib.import_module('yaml.loader')\n")
        self.assertEqual(reach.assess(comp("PyYAML"), idx, {}).status, "imported")
        self.assertEqual(reach.assess(comp("pytest"), idx, {}).status, "not-imported")

    def test_a_computed_require_in_js(self):
        (self.root / "web.js").write_text("const m = require(driverName);\n")
        r = reach.assess(Component(name="pg", version="1", ecosystem="npm", source="x"), self.scan("import os\n"), {})
        self.assertEqual(r.status, "unknown")
        self.assertIn("web.js:1", r.detail)


if __name__ == "__main__":
    unittest.main()
