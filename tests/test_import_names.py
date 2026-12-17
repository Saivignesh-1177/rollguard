"""'Nothing imports it' only when the import names are known, never guessed from the distribution name.

A guessed name that differs from the real one (djangorestframework is imported as rest_framework)
would read as "not imported", keep a major in the dev-major lane and write a false not_affected
VEX statement. Names come from installed metadata or the explicit table; anything else is unknown.
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def test_an_editable_install_finder_is_not_an_import_name(self):
        self.dist("acme-plugin", record=["__editable___acme_plugin_1_0_finder.py", "__editable__.acme_plugin-1.0.pth",
                                         "_editable_impl_acme_plugin.py", "acme_plugin-1.0.dist-info/METADATA"])
        r = reach.assess(comp("acme-plugin"), self.scan("import acmeplug\n", metadata=True), {})
        self.assertEqual(r.status, "unknown")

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
                     "from importlib import import_module as load\nload(cfg.backend)\n",
                     "import builtins\nbuiltins.__import__(name)\n", "import importlib\nimportlib.__import__(name)\n",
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
        (self.root / "package-lock.json").write_text('{"packages": {}}')
        r = reach.assess(Component(name="left-pad", version="1", ecosystem="npm", source="package-lock.json"), self.scan("import os\n"), {})
        self.assertEqual(r.status, "unknown")
        self.assertIn("web.js:1", r.detail)


class LoadedWithoutAnImport(Base):
    """Packages that run with no import statement must never read as unused (each gave not_affected before)."""

    def files(self, files):
        for k, v in files.items():
            (self.root / k).parent.mkdir(parents=True, exist_ok=True)
            (self.root / k).write_text(v)

    def assert_not_unused(self, name, code="import os\n", eco="PyPI", parents=None, dists=None):
        idx = self.scan(code)
        if dists:
            idx.py_dists = dists
        c = Component(name=name, version="1.0", ecosystem=eco, source="x")
        r = reach.assess(c, idx, parents or {})
        self.assertNotEqual(r.status, "not-imported", r.detail)
        if eco == "PyPI":
            self.assertNotEqual(vex_status(c, r), "not_affected")

    def test_a_server_started_by_the_container_or_procfile(self):
        self.files({"Dockerfile": 'FROM python:3.12\nCMD ["gunicorn", "app:app"]\n'})
        self.assert_not_unused("gunicorn")
        self.files({"Procfile": "web: uvicorn app:app\n"})
        self.assert_not_unused("uvicorn", dists={"uvicorn": ["uvicorn"]})
        self.files({"docker/entrypoint.sh": "exec celery -A app worker\n"})
        self.assert_not_unused("celery", dists={"celery": ["celery"]})

    def test_a_dependency_of_a_package_started_by_a_run_file(self):
        self.files({"docker-compose.yml": "services:\n  web:\n    command: gunicorn app:app\n"})
        self.assert_not_unused("acme-worker-lib", parents={"acme-worker-lib": {"gunicorn"}},
                               dists={"acme-worker-lib": ["acme_worker_lib"]})

    def test_a_dotted_path_in_settings_or_a_driver_in_a_url(self):
        self.assert_not_unused("django-cors-headers", "MIDDLEWARE = ['corsheaders.middleware.CorsMiddleware']\n",
                               dists={"django-cors-headers": ["corsheaders"]})
        self.assert_not_unused("psycopg2-binary", "import sqlalchemy\nsqlalchemy.create_engine('postgresql+psycopg2://h/d')\n")
        self.assert_not_unused("PyYAML", "exec('import yaml')\n")

    def test_a_docstring_alone_does_not_count(self):
        r = reach.assess(comp("pytest"), self.scan('"""Run the tests with pytest."""\nimport os\n'), {})
        self.assertEqual(r.status, "not-imported")

    def test_a_ci_workflow_running_a_tool_does_not_count(self):
        self.files({".github/workflows/ci.yml": "steps:\n  - run: pytest -q\n"})
        self.assertEqual(reach.assess(comp("pytest"), self.scan("import os\n"), {}).status, "not-imported")

    def test_notebooks_cython_and_unparseable_files_are_scanned(self):
        self.files({"nb.ipynb": '{"cells": [{"cell_type": "code", "source": ["%matplotlib inline\\n", "import yaml\\n"]}]}'})
        self.assert_not_unused("PyYAML")
        (self.root / "nb.ipynb").unlink()
        self.files({"fast.pyx": "cimport numpy\nfrom bs4 import BeautifulSoup\ncdef int x = 1\n"})
        self.assert_not_unused("beautifulsoup4")
        (self.root / "fast.pyx").unlink()
        self.files({"legacy.py": "import dateutil\nprint 'python 2'\n"})
        self.assert_not_unused("python-dateutil")

    def test_js_single_file_components_and_npm_scripts(self):
        self.files({"src/App.vue": "<script>\nimport _ from 'lodash'\n</script>\n",
                    "src/Card.svelte": "<script>\nimport dayjs from 'dayjs'\n</script>\n"})
        self.assert_not_unused("lodash", eco="npm")
        self.assert_not_unused("dayjs", eco="npm")
        self.files({"package.json": '{"scripts": {"start": "pm2-runtime server.js"}}'})
        self.assert_not_unused("pm2-runtime", eco="npm")


class WrongEnvironment(Base):
    """Proves installed names are believed only when they describe the project's own environment."""

    def other_interpreter(self, names):
        orig = reach._interpreter_metadata
        reach._interpreter_metadata = lambda: (names, ({k: {"1.0"} for k in names}, {}, {}))
        self.addCleanup(setattr, reach, "_interpreter_metadata", orig)

    def test_an_interpreter_outside_the_project_is_not_asked(self):
        # the interpreter running Rollguard holds an older acme-plugin whose module had another name; believing it
        # would show the project's `acmeplug_v2` import as no import at all
        self.other_interpreter({"acme-plugin": ["acmeplug_v1"]})
        r = reach.assess(comp("acme-plugin"), self.scan("import acmeplug_v2\n", metadata=True), {})
        self.assertEqual(r.status, "unknown")
        self.assertNotEqual(vex_status(comp("acme-plugin"), r), "not_affected")

    def test_an_interpreter_inside_the_project_is_joined_with_the_project_venv(self):
        Metadata.dist(self, "acme-plugin", top="acmeplug_v2")
        self.other_interpreter({"acme-plugin": ["acmeplug_v1"]})
        with mock.patch.object(reach.sys, "prefix", str(self.root / "tools-env")):
            for mod in ("acmeplug_v1", "acmeplug_v2"):
                with self.subTest(mod=mod):
                    r = reach.assess(comp("acme-plugin"), self.scan(f"import {mod}\n", metadata=True), {})
                    self.assertEqual(r.status, "imported")

    def test_a_stale_venv_holding_another_version_does_not_prove_the_pin_unused(self):
        Metadata.dist(self, "acme-plugin", top="acmeplug_old")           # the venv has 1.0
        idx = self.scan("import os\n", metadata=True)
        pinned = Component(name="acme-plugin", version="2.0", ecosystem="PyPI", source="requirements.txt")
        self.assertEqual(reach.assess(pinned, idx, {}).status, "unknown")
        self.assertEqual(reach.assess(comp("acme-plugin"), idx, {}).status, "not-imported")   # 1.0: same version
        idx = self.scan("import acmeplug_old\n", metadata=True)          # its names are still searched for
        self.assertEqual(reach.assess(pinned, idx, {}).status, "imported")

    def test_installed_metadata_does_not_hide_the_table(self):
        idx = self.scan("import _pytest\n")
        idx.py_dists = {"pytest": ["pytest"]}   # an odd install that lists only one of pytest's names
        self.assertEqual(reach.assess(comp("pytest"), idx, {}).status, "imported")


if __name__ == "__main__":
    unittest.main()
