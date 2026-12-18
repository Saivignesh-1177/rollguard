"""Regressions from the review of the reachability change: each case below read "not imported" (and so
`not_affected` in the VEX file) for a package the project does use, or let one odd file stop the scan.
"""
import json
import random
import shutil
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from rollguard import reach, registry, sbom, vex
from rollguard.sbom import Component
from tests.test_reach_loaders import Base, comp, finding


def npm(name, source="package-lock.json", version="1.0.0"):
    return Component(name=name, version=version, ecosystem="npm", source=source)


def lock(packages):
    return json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, **packages}})


class NpmLoadedByName(Base):
    def unused(self, name, files, parents=None):
        self.files(files)
        return self.status(npm(name), parents).status == "not-imported"

    def test_a_package_named_in_the_source_is_never_unused(self):
        # proves: a view engine, a database client and a webpack loader are named in a string, and that counts
        for name, src in (("ejs", "const app = require('express')();\napp.set('view engine', 'ejs');\n"),
                          ("pg", "const db = require('knex')({ client: 'pg' });\n"),
                          ("babel-loader", "module.exports = { module: { rules: [{ use: 'babel-loader' }] } };\n")):
            with self.subTest(name):
                self.assertFalse(self.unused(name, {"package-lock.json": lock({f"node_modules/{name}": {"version": "1.0.0"}}),
                                                    "server.js": src}))

    def test_a_package_named_in_a_stylesheet_or_a_page(self):
        for path, text in (("src/app.scss", "@import '~bootstrap/scss/bootstrap';\n"),
                           ("public/index.html", "<script src='node_modules/bootstrap/dist/js/bootstrap.js'></script>\n")):
            with self.subTest(path):
                self.assertFalse(self.unused("bootstrap", {"package-lock.json": lock({}), "index.js": "let x = 1;\n", path: text}))

    def test_the_same_project_without_the_name_does_show_it_unused(self):
        # the control: the cases above are not passing because everything is unknown
        self.assertTrue(self.unused("left-pad", {"package-lock.json": lock({}), "server.js": "const app = require('express')();\n"}))

    def test_a_peer_dependency_of_an_imported_package_is_reached_through_it(self):
        # proves: react-dom is nobody's dependency; next names it as a peer and loads it
        self.files({"package-lock.json": lock({
            "node_modules/next": {"version": "14.0.0", "peerDependencies": {"react-dom": "^18"}},
            "node_modules/react-dom": {"version": "18.2.0"}}), "pages/index.js": "import Link from 'next/link';\n"})
        comps = sbom.parse_package_lock(self.root / "package-lock.json", self.root)
        dom = next(c for c in comps if c.name == "react-dom")
        r = self.status(dom, registry.npm_parent_graph(comps))
        self.assertEqual(r.status, "indirect")

    def test_a_package_installed_under_another_name_is_found_by_that_name(self):
        # proves: "lodash4": "npm:lodash@4" is required as lodash4, and a dependent names it that way too
        self.files({"package-lock.json": lock({
            "node_modules/lodash4": {"name": "lodash", "version": "4.17.20", "bin": {"lo": "cli.js"}},
            "node_modules/uses": {"version": "1.0.0", "dependencies": {"lodash4": "npm:lodash@4"}}}),
            "index.js": "const _ = require('lodash4');\n"})
        comps = sbom.parse_package_lock(self.root / "package-lock.json", self.root)
        lodash = next(c for c in comps if c.name == "lodash")
        self.assertEqual(lodash.parents, ["uses"])
        self.assertEqual(self.status(lodash).status, "imported")
        idx = reach.scan_imports(self.root)
        self.assertEqual((idx.aliases["lodash"], idx.commands["lodash"]), (["lodash4"], ["lo"]))

    def test_a_sub_project_without_its_own_lock_proves_nothing_about_commands(self):
        # proves: the root lock's command names say nothing about web/package.json; `tsc` there is typescript
        self.files({"package-lock.json": lock({}), "web/package.json": '{"scripts": {"build": "tsc -p ."}}',
                    "web/index.ts": "export const a = 1;\n"})
        r = self.status(npm("typescript", "web/package.json"))
        self.assertEqual(r.status, "unknown")
        self.assertIn("next to web/package.json", r.detail)


class PythonImports(Base):
    def test_a_submodule_import_counts_for_a_dotted_table_name(self):
        # proves: protobuf's import name is google.protobuf, and importing below it is importing it
        for code in ("from google.protobuf.json_format import MessageToDict\n", "import google.protobuf.message\n",
                     "from google import protobuf\n", "import importlib\nm = importlib.import_module('google.protobuf.text_format')\n",
                     "cimport google.protobuf.message\nprint 'py2'\n"):
            with self.subTest(code):
                self.assertEqual(self.status(comp("protobuf"), code=code).status, "imported")
        self.assertEqual(self.status(comp("protobuf"), code="import google.cloud.storage\n").status, "not-imported")

    def test_a_parent_whose_installed_version_is_not_the_pinned_one_proves_nothing_for_its_child(self):
        # proves: the venv holds parentpkg 1.0 (module old_mod), the project pins 2.0 and imports new_mod
        self.dist("parentpkg", "1.0", top="old_mod")
        self.dist("childpkg", "3.0")
        self.files({"app.py": "import new_mod\n"})
        idx = reach.scan_imports(self.root)
        idx.pins = {"parentpkg": {"2.0"}, "childpkg": {"3.0"}}
        r = reach.assess(comp("childpkg", version="3.0"), idx, {"childpkg": {"parentpkg"}})
        self.assertEqual(r.status, "unknown")
        idx.pins["parentpkg"] = {"1.0"}       # the control: at the installed version the names are the full list
        self.assertEqual(reach.assess(comp("childpkg", version="3.0"), idx, {"childpkg": {"parentpkg"}}).status, "not-imported")

    def test_python_files_without_the_py_extension_are_read(self):
        for path, text in (("bin/fetch", "#!/usr/bin/env python3\nimport requests\n"), ("site.wsgi", "import requests\n"),
                           ("api/spec/loader.py", "import requests\n")):
            with self.subTest(path):
                self.files({path: text})
                self.assertEqual(self.status(comp("requests")).status, "imported")
                (self.root / path).unlink()
        self.files({"bin/notes": "import requests\n"})          # no shebang: not known to be a script, so it proves nothing
        self.assertEqual(self.status(comp("requests")).status, "unknown")


class RunFiles(Base):
    def test_a_command_in_a_deploy_or_build_file_is_never_unused(self):
        # proves: the installed metadata is complete and nothing imports the package, and it is still not unused
        for name in ("uvicorn", "uwsgi", "waitress", "flask", "pyyaml"):
            self.dist(name, "1.0")
        (next((self.root / ".venv").rglob("waitress-1.0.dist-info")) / "entry_points.txt").write_text(
            "[console_scripts]\nwaitress-serve = waitress.runner:run\n")
        self.assertEqual(self.status(comp("uvicorn")).status, "not-imported")      # the control, before any run file
        for path, text, name in (
                ("k8s/deployment.yaml", "command: ['uvicorn', 'main:app']\n", "uvicorn"),
                ("app.yaml", "entrypoint: uwsgi --ini uwsgi.ini\n", "uwsgi"), ("uwsgi.ini", "[uwsgi]\nmodule = app\n", "uwsgi"),
                ("fly.toml", "[processes]\napp = 'waitress-serve --port 8080 app:app'\n", "waitress"),
                ("Makefile", "run:\n\tpython -m flask run\n", "flask"), ("Dockerfile", "RUN pip install PyYAML\n", "pyyaml")):
            with self.subTest(path):
                self.files({path: text})
                self.assertEqual(self.status(comp(name)).status, "unknown")
                (self.root / path).unlink()

    def test_files_that_list_dependencies_or_run_only_in_ci_do_not_count(self):
        # proves: a manifest names every package and CI runs tools, so neither says the product uses one
        self.files({"pyproject.toml": "[project]\ndependencies = ['pytest']\n", ".github/workflows/ci.yml": "run: pytest\n",
                    "tox.ini": "[testenv]\ncommands = pytest\n", ".pre-commit-config.yaml": "repos: [pytest]\n",
                    "environment.yml": "dependencies: [pytest]\n", "pnpm-lock.yaml": "pytest: 1\n"})
        self.assertEqual(self.status(comp("pytest")).status, "not-imported")


class HostileFiles(Base):
    """Project content is untrusted: no file may raise out of the scan, stall it, or prove a package unused."""

    def test_a_notebook_that_is_not_shaped_like_one(self):
        for i, text in enumerate(('{"cells": 5}', '{"cells": ["x"]}', '{"cells": [{"cell_type": "code", "source": [1, 2]}]}',
                                  '{"cells": [{"cell_type": "code"}]}', "[]", "[" * 100_000)):
            with self.subTest(text[:40]):
                self.files({f"n{i}.ipynb": text + "\nimport requests\n"})
                reach.scan_imports(self.root)                         # no exception is the first proof
        self.assertEqual(self.status(comp("requests")).status, "imported")   # and the raw text was still searched

    def test_json_nested_too_deep_to_parse(self):
        deep = "[" * 100_000
        self.files({"package-lock.json": '{"packages": ' + deep, "web/package.json": '{"scripts": ' + deep,
                    "web/package-lock.json": deep, "index.js": "let x = 1;\n"})
        idx = reach.scan_imports(self.root)
        self.assertEqual(idx.bin_dirs, set())
        self.assertEqual(reach.assess(npm("typescript"), idx, {}).status, "unknown")

    def test_python_source_the_parser_gives_up_on(self):
        self.files({"deep.py": "import requests\nx = " + "(" * 5000 + "1" + ")" * 5000 + "\n", "nul.py": "import flask\n\x00\n"})
        idx = reach.scan_imports(self.root)
        self.assertIn("requests", idx.py)
        self.assertIn("flask", idx.py)

    def test_blank_lines_in_a_file_that_does_not_parse_cost_linear_time(self):
        # regression: \s in the import-line pattern crossed newlines, and 60,000 blank lines did not finish in a minute
        self.files({"big.pyx": "cimport numpy\n" + "\n" * 200_000 + "print 'x'\n"})
        t0 = time.process_time()
        idx = reach.scan_imports(self.root)
        self.assertLess(time.process_time() - t0, 10)
        self.assertIn("numpy", idx.py)

    def test_many_requires_in_one_file_cost_one_pass(self):
        # regression: every `x = require()` rescanned the whole file
        self.files({"package-lock.json": lock({}),
                    "big.js": "".join(f"const v{i} = require('p{i}');\nv{i}.call{i}();\n" for i in range(3000)) + "// pad\n" * 60_000})
        t0 = time.process_time()
        idx = reach.scan_imports(self.root)
        self.assertLess(time.process_time() - t0, 10)
        self.assertEqual(idx.names["p2999"], {"call2999"})

    def test_many_strings_and_many_verdicts(self):
        # regression: each verdict searched every string again; 200,000 strings and 100 verdicts did not finish
        self.files({"data.py": "X = [\n" + "".join(f"  'value-{i}',\n" for i in range(200_000)) + "]\n"})
        self.dist("acme", "1.0")
        idx = reach.scan_imports(self.root)
        t0 = time.process_time()
        got = {reach.assess(comp(f"acme{i}" if i else "acme"), idx, {}).status for i in range(100)}
        self.assertLess(time.process_time() - t0, 10)
        self.assertEqual(got, {"unknown", "not-imported"})       # acme is known and unused; the rest have no known names

    def test_a_record_file_the_csv_reader_refuses(self):
        self.dist("acme", "1.0")
        info = next((self.root / ".venv").rglob("acme-1.0.dist-info"))
        (info / "top_level.txt").unlink()
        (info / "RECORD").write_text("a" * 140_000 + ",,\n")
        self.assertEqual(self.status(comp("acme")).status, "unknown")

    def test_a_large_data_file_is_not_read_and_the_verdict_says_so(self):
        # proves: the size is checked before the read (a 150 MB .json cost its whole size in memory), and the claim
        # "unused" names what it did not look at
        self.files({"data/dump.json": " " * (reach.MAX_TEXT + 1), "conf.json": "{}"})
        opened = []
        real = type(self.root).read_bytes

        def spy(p):
            opened.append(p.name)
            return real(p)
        with mock.patch.object(type(self.root), "read_bytes", spy):
            r = self.status(comp("requests"))
        self.assertEqual((r.status, "dump.json" in opened, "conf.json" in opened), ("not-imported", False, True))
        self.assertIn("taken as data and not read for being over 2 MB: data/dump.json", r.detail)


class RuntimeDependencies(Base):
    """Regression: a runtime dependency that an imported library loads for an optional feature read "not imported"."""

    def verdict(self, name, runtime, parents=None):
        for d in ("Django", "Pillow", "devtool", "unusedlib", "childlib"):
            self.dist(d, top="PIL" if d == "Pillow" else None)
        self.files({"app.py": "import django\nfrom django.db import models\nphoto = models.ImageField()\n"})
        c = comp(name)
        r = reach.assess(c, reach.scan_imports(self.root), parents or {}, runtime=runtime)
        return r, vex.build("proj", [finding(c, r)])["statements"][0]["status"]

    def test_a_runtime_dependency_nothing_imports_is_not_shown_unused(self):
        # proves: Pillow, which Django imports itself for an ImageField, gets no not_affected statement
        r, status = self.verdict("pillow", runtime={"django", "pillow"})
        self.assertEqual(r.status, "unknown")
        self.assertIn("pillow is declared as a runtime dependency", r.detail)
        self.assertNotEqual(status, "not_affected")

    def test_a_development_only_package_nothing_imports_is_still_shown_unused(self):
        # proves: the verdict the dev-major lane and the deferral policy rest on is kept where it holds
        r, status = self.verdict("devtool", runtime={"django", "pillow"})
        self.assertEqual((r.status, status), ("not-imported", "not_affected"))
        self.assertIn("names searched for: devtool", r.detail)

    def test_a_package_only_a_development_package_needs_is_shown_unused(self):
        r, _ = self.verdict("childlib", runtime={"django"}, parents={"childlib": {"devtool"}})
        self.assertEqual(r.status, "not-imported")

    def test_a_package_an_unimported_runtime_dependency_needs_is_not_shown_unused(self):
        # proves: the runtime rule follows the dependency graph, so a child never contradicts its parent
        r, status = self.verdict("childlib", runtime={"django", "unusedlib"}, parents={"childlib": {"unusedlib"}})
        self.assertEqual(r.status, "unknown")
        self.assertIn("unusedlib is not shown to be needed for development only", r.detail)
        self.assertNotEqual(status, "not_affected")

    def test_without_the_runtime_set_the_verdict_is_as_before(self):
        self.assertEqual(self.verdict("pillow", runtime=None)[0].status, "not-imported")

    def test_which_requirements_files_are_development_only(self):
        # proves: the file name decides, on whole words, so "latest" and "devices" are not "test" and "dev"
        dev = ("requirements-dev.txt", "dev-requirements.txt", "requirements/test.txt", "requirements.lint.txt",
               "requirements/CI.txt", "requirements-py3.11-ci.txt")
        runtime = ("requirements.txt", "requirements/base.txt", "requirements-prod.txt", "requirements-latest.txt",
                   "devices.txt", "requirements-contest.txt", "requirements_docs.txt",      # a docs site can be deployed
                   "requirements-no-dev.txt", "requirements-non-dev.txt", "requirements-dev-and-prod.txt")
        self.files({name: "somepkg==1.0\n" for name in dev + runtime})
        got = {name: sbom.parse_requirements(self.root / name, self.root)[0].dev for name in dev + runtime}
        self.assertEqual(got, {**dict.fromkeys(dev, True), **dict.fromkeys(runtime, False)})

    def test_a_file_included_from_a_development_file_keeps_its_own_kind(self):
        self.files({"requirements-dev.txt": "-r requirements.txt\ndevtool==1.0\n", "requirements.txt": "django==4.2\n"})
        got = {c.name: c.dev for c in sbom.parse_requirements(self.root / "requirements-dev.txt", self.root)}
        self.assertEqual(got, {"django": False, "devtool": True})

    def test_which_inventory_entries_count_as_runtime(self):
        # proves: a lock that does not say what is direct (poetry.lock) cannot make a main package "unused"
        def c(name, source, direct, dev=False, eco="PyPI"):
            return Component(name=name, version="1.0", ecosystem=eco, source=source, direct=direct, dev=dev)
        comps = [c("Pillow", "poetry.lock", False), c("pytest", "poetry.lock", False, dev=True),
                 c("Django", "requirements.txt", True), c("black", "requirements-dev.txt", True, dev=True),
                 c("idna", "uv.lock", False), c("httpx", "uv.lock", True),
                 c("express", "package-lock.json", True, eco="npm"), c("qs", "package-lock.json", False, eco="npm"),
                 c("jest", "package-lock.json", True, dev=True, eco="npm")]
        self.assertEqual(reach.runtime_keys(comps, "PyPI"), {"pillow", "django", "httpx", "idna"})
        self.assertEqual(reach.runtime_keys(comps, "npm"), {"express", "qs"})

    def test_a_pin_declared_for_runtime_and_for_development_is_a_runtime_dependency(self):
        # proves: folding a pyproject.toml runtime pin into its requirements-dev.txt twin does not hide it
        self.files({"requirements-dev.txt": "pillow==10.0.0\n",
                    "pyproject.toml": '[project]\nname = "app"\ndependencies = [\n    "pillow==10.0.0",\n]\n'})
        [c] = [c for c in sbom.inventory(self.root, use_syft=False) if c.name == "pillow"]
        self.assertEqual((c.dev, len(c.also_declared)), (False, 1))


class RuntimeDeclarations(Base):
    """Real manifests through the inventory to a verdict. Nothing imports the package and nothing names it in the code."""

    def outcomes(self, files):
        for old in self.root.iterdir():
            shutil.rmtree(old) if old.is_dir() else old.unlink()
        self.files({"main.py": "import used\n", **files})
        comps = sbom.inventory(self.root, use_syft=False)
        idx = reach.scan_imports(self.root)
        idx.py_dists.update({sbom.normalize_pypi(c.name): [c.name.lower()] for c in comps})
        # PyPI metadata does not list what an extra brings in, so the Python graph has no edge here
        graph = registry.npm_parent_graph(comps)
        return {c.name: reach.assess(c, idx, graph if c.ecosystem == "npm" else {}, [], graph_known=True,
                                     runtime=reach.runtime_keys(comps, c.ecosystem)).status for c in comps}

    def outcome(self, name, files):
        return self.outcomes(files)[name]

    @staticmethod
    def lock(root, packages):
        return json.dumps({"lockfileVersion": 3, "packages": {"": root, **packages}})

    def test_a_development_package_beside_read_runtime_declarations_can_be_shown_unused(self):
        # the control for every case below: the rule must still leave something to show
        self.assertEqual(self.outcome("quietlib", {"requirements.txt": "used==1.0\n", "requirements-dev.txt": "quietlib==1.0\n"}),
                         "not-imported")
        self.assertEqual(self.outcome("quietlib", {"pyproject.toml": '[project]\ndependencies = ["used==1.0"]\n'
                         '[project.optional-dependencies]\ntest = ["quietlib==1.0"]\n'}), "not-imported")

    def test_python_runtime_declarations(self):
        dev = {"requirements-dev.txt": "quietlib==1.0\n"}
        run = {"requirements.txt": "used==1.0\n"}
        project = '[project]\ndependencies = ["used==1.0"]\n'
        uv = ('[[package]]\nname = "app"\nversion = "1"\nsource = { editable = "." }\ndependencies = [\n'
              '    { name = "used", extra = ["standard"] },\n]\n\n[[package]]\nname = "used"\nversion = "1.0"\n\n'
              '[package.optional-dependencies]\nstandard = [\n    { name = "quietlib" },\n]\n\n'
              '[[package]]\nname = "quietlib"\nversion = "1.0"\n')
        cases = {
            "an extra of a runtime dependency in uv.lock": {"uv.lock": uv},
            "an extra that is a feature": {"pyproject.toml": project + '[project.optional-dependencies]\nimages = ["quietlib==1.0"]\n'},
            "a test extra written before the same runtime pin": {
                "pyproject.toml": '[project.optional-dependencies]\ntest = ["quietlib==1.0"]\n[project]\ndependencies = ["quietlib==1.0"]\n'},
            "a development file included by the runtime one": {**dev, "requirements.txt": "used==1.0\n-r requirements-dev.txt\n"},
            "the same with --requirement=": {**dev, "requirements.txt": "used==1.0\n--requirement=requirements-dev.txt\n"},
            "only a development file": dev,
            "install_requires in setup.py": {**dev, **run, "setup.py": "from setuptools import setup\nsetup(install_requires=open('r').read())\n"},
            "install_requires in setup.cfg": {**dev, **run, "setup.cfg": "[options]\ninstall_requires = file: r.in\n"},
            "a poetry pyproject with no lock": {**dev, **run, "pyproject.toml": '[tool.poetry.dependencies]\nother = "^1"\n'},
            "dynamic dependencies": {**dev, **run, "pyproject.toml": '[project]\ndynamic = ["version", "dependencies"]\n'},
            "a Pipfile": {**dev, **run, "Pipfile": "[packages]\nother = '*'\n"},
            "a runtime requirement given as a URL": {**dev, "requirements.txt": "used==1.0\nother @ https://example.org/other.zip\n"},
            "an extra of a runtime dependency": {**dev, "pyproject.toml": '[project]\ndependencies = ["used[standard]>=1.0"]\n'},
            "the same in requirements.txt": {**dev, "requirements.txt": "used[standard]\n"},
            "an include that is not found": {**dev, "requirements.txt": 'used==1.0\n-r "requirements-dev.txt"\n'},
            "a conda environment": {**dev, **run, "environment.yml": "dependencies:\n  - other\n"},
            "a URL in pyproject.toml": {**dev, "pyproject.toml": '[project]\ndependencies = ["used==1.0", "other @ https://example.org/o.zip"]\n'},
        }
        for line in ("./vendor/lib", "-e ./lib", "--editable=../lib", "wheels/lib-1.0-py3-none-any.whl", "lib-1.0-py3-none-any.whl",
                     "lib-1.0.tar.gz", "lib@file:vendor/lib", "lib @ file:///x", "used [a]", "used[a]==1.0", "-r .", "-r C:/x.txt",
                     "git+https://example.org/x", "${LIB}", "$LIB"):
            cases["requirement " + line] = {**dev, "requirements.txt": "used==1.0\n" + line + "\n"}
            if not line.startswith("-"):
                cases["entry " + line] = {**dev, "pyproject.toml": f'[project]\ndependencies = ["used==1.0", " {line}"]\n'}
        cases["an extra in a development file the runtime one includes"] = {
            "requirements.txt": "used==1.0\n-r requirements-ci.txt\n", "requirements-ci.txt": "other[a]==1.0\n", **dev}
        for text in ('project = { dependencies = ["other"] }\n', '[project]\n"dynamic" = [ # [x]\n  "dependencies",\n]\n'):
            cases["pyproject " + text] = {**dev, **run, "pyproject.toml": text}
        for why, files in cases.items():
            with self.subTest(why):
                self.assertEqual(self.outcome("quietlib", files), "unknown")

    def test_an_extra_one_level_down_is_followed(self):
        # proves: fastapi-cli requires uvicorn[standard], which brings pyyaml; the graph has that edge, and only then
        meta = {"fastapi-cli": ["uvicorn[standard]>=0.15", "typer; extra == 'new'"],
                "uvicorn": ["click", 'pyyaml>=5.1; extra == "standard"', "uvicorn[standard]; extra == 'all'"],
                "click": [], "pyyaml": [], "loop": ["loop[a]"], "other": ["uvicorn[All]"]}

        class Pypi:
            def json(self, url, shape=None):
                return {"info": {"requires_dist": meta[url.split("/")[4]]}}

        def graph(*names):
            return registry.pypi_parent_graph(Pypi(), [sbom.Component(n, "1.0", "PyPI", "requirements.txt") for n in names])
        self.assertEqual(graph("uvicorn", "fastapi-cli", "pyyaml"),
                         ({"uvicorn": {"fastapi-cli"}, "click": {"uvicorn"}, "pyyaml": {"uvicorn"}}, True))
        self.assertEqual(graph("uvicorn", "pyyaml"), ({"click": {"uvicorn"}}, True))
        self.assertEqual(graph("uvicorn", "other")[0]["pyyaml"], {"uvicorn"})
        self.assertEqual(graph("loop"), ({}, True))

    def test_what_does_not_hide_a_runtime_declaration(self):
        # an index address, a URL in project metadata and a setup.cfg for flake8 are not dependencies
        files = {"requirements.txt": "--extra-index-url https://example.org/simple\n-i https://example.org/s\n# see https://example.org\n"
                 "used==1.0 \\\n    --hash=sha256:aa\nUsed.Two (>=1.0, <2) ; python_version >= '3.8'  # note\nused-3\n-c limits.txt\n",
                 "requirements-dev.txt": "quietlib==1.0\n", "setup.cfg": "[flake8]\nmax-line-length = 100\n",
                 "pyproject.toml": '[project]\ndependencies = ["used==1.0"]\n[project.urls]\nhome = "https://example.org"\n'}
        self.assertEqual(self.outcome("quietlib", files), "not-imported")

    def test_npm_runtime_declarations(self):
        pkg = {"version": "1.0.0"}
        used = {"node_modules/used": pkg}
        main = {"main.py": "", "index.js": "require('used')\n"}
        cases = {
            "an alias": ({"dependencies": {"q": "npm:quietlib@1"}}, {"node_modules/q": {"name": "quietlib", **pkg}}),
            "a peer": ({"peerDependencies": {"quietlib": "1"}}, {"node_modules/quietlib": {"peer": True, **pkg}}),
            "a peer also listed for development": ({"peerDependencies": {"quietlib": "1"}, "devDependencies": {"quietlib": "1"}},
                                                   {"node_modules/quietlib": {"dev": True, **pkg}}),
            "a peer under another name, also for development": ({"peerDependencies": {"q": "npm:quietlib@1"}},
                                                               {"node_modules/q": {"name": "quietlib", "dev": True, **pkg}}),
            "declared by nobody": ({}, {"node_modules/quietlib": pkg}),
            "two copies, one for development": ({"dependencies": {"used": "1"}}, {
                "node_modules/a/node_modules/quietlib": {"dev": True, **pkg}, "node_modules/b/node_modules/quietlib": pkg}),
        }
        for why, (root, packages) in cases.items():
            with self.subTest(why):
                self.assertEqual(self.outcome("quietlib", {**main, "package-lock.json": self.lock(root, {**used, **packages})}), "unknown")
        self.assertEqual(self.outcome("quietlib", {**main, "package-lock.json": self.lock(
            {"devDependencies": {"quietlib": "1"}}, {**used, "node_modules/quietlib": {"dev": True, **pkg}})}), "not-imported")

    def test_a_lock_entry_of_an_odd_shape_is_skipped(self):
        self.files({"package-lock.json": self.lock({}, {"node_modules/a": 7, "node_modules/c": {"name": 5},
                                                             "node_modules/d": {"version": 5}, "node_modules/b": {"version": "1.0.0"}})})
        self.assertEqual([c.name for c in sbom.inventory(self.root, use_syft=False)], ["b"])

    def test_a_file_of_blank_lines_is_read_in_linear_time(self):
        self.files({"requirements.txt": "used==1.0\n" + (" " * 200 + "\n") * 20_000, "requirements-dev.txt": "quietlib==1.0\n"})
        t = time.perf_counter()
        sbom.inventory(self.root, use_syft=False)
        self.assertLess(time.perf_counter() - t, 5)

    def test_a_hostile_manifest_does_not_stall_the_scan(self):
        # proves: one line repeated to 100 KB is read in linear time, whatever the line
        for line in ("dynamic = [", "dynamic = ['a',", "project", "[project", '"', "a" * 5000, "a[", "a (", "a ;", "-r x", "-r requirements.txt", "[tool.poetry"):
            body = (line + "\n") * (100_000 // (len(line) + 1))
            for files in ({"pyproject.toml": body, "requirements.txt": "used==1.0\n"}, {"requirements.txt": "used==1.0\n" + body}):
                with self.subTest(line[:20], file=list(files)[0]):
                    self.files(files)
                    t = time.perf_counter()
                    sbom.inventory(self.root, use_syft=False)
                    self.assertLess(time.perf_counter() - t, 5)

    def test_random_layouts_never_show_a_runtime_declaration_unused(self):
        # proves: wherever else it is also declared, one runtime declaration of a package is enough
        rnd, seen = random.Random(48), set()
        for _ in range(150):
            runtime, dev = rnd.random() < .5, rnd.random() < .8
            pin = "QuietLib==1.0" if rnd.random() < .3 else "quietlib==1.0"
            req, devreq, deps, test = ["used==1.0"], ["tool==1.0"], ["used==1.0"], ["tool==1.0"]
            if runtime:
                rnd.choice([req, deps]).append(pin)
            if dev or not runtime:
                rnd.choice([devreq, test]).append("quietlib==1.0")
            if rnd.random() < .3:
                devreq.insert(0, "-r requirements.txt")
            tables = ["[project]\ndependencies = [%s]\n" % ", ".join(f'"{d}"' for d in deps),
                      "[project.optional-dependencies]\ntest = [%s]\n" % ", ".join(f'"{d}"' for d in test)]
            rnd.shuffle(tables)
            files = {"requirements.txt": "\n".join(req), rnd.choice(["requirements-dev.txt", "requirements_test.txt"]): "\n".join(devreq),
                     "pyproject.toml": "".join(tables)}
            seen |= {(runtime, got) for name, got in self.outcomes(files).items() if name.lower() == "quietlib"}
        self.assertEqual(seen, {(True, "unknown"), (False, "not-imported")})


class VexNotes(unittest.TestCase):
    def build(self, outcome, steps, reason="why"):
        c = comp("pytest", version="7.0.0")
        r = reach.Reach("not-imported", "no import")
        ch = {"ecosystem": "PyPI", "package": "pytest", "current": "7.0.0", "target": "8.0.0", "remaining": [], "lane": "dev-major"}
        res = SimpleNamespace(groups=[SimpleNamespace(outcome=outcome, reason=reason, changes=[ch],
                                                      verification={"steps": [{"name": s, "ok": True} for s in steps]})])
        return vex.build("proj", [finding(c, r)], res)["statements"][0]

    def test_an_unverified_lane_change_whose_tests_ran_says_so(self):
        # proves: "unverified" for another cause (a lock the tests do not install from) is not "no test ran"
        note = self.build("unverified", ["install", "tests"])["status_notes"]
        self.assertIn("ran and passed with the new version: install, tests", note)
        self.assertNotIn("No test step ran", note)
        self.assertNotIn("no test or smoke check", note)     # the first sentence must not deny what the second says

    def test_without_a_test_step_the_note_claims_none(self):
        self.assertIn("No test step ran", self.build("unverified", ["install"])["status_notes"])

    def test_a_rollback_without_a_reason_does_not_print_empty_brackets(self):
        st = self.build("rolled-back", [], reason="")
        self.assertEqual(st["status"], "not_affected")
        self.assertNotIn("()", st["impact_statement"])


if __name__ == "__main__":
    unittest.main()
