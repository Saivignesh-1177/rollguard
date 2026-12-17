"""Which files the reachability scan reads, and what it costs.

The scan once opened a fixed list of file names, and every name missing from that list (Dockerfile.prod,
angular.json, a shell script with no extension) hid a use and produced a false `not_affected`. It now reads
every text file except the ones it names, so a kind of file nobody thought of gives "unknown".
"""
import json
import os
import random
import re
import string
import time
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rollguard import config, plan, reach, sbom, vex
from rollguard.sbom import Component
from tests.test_reach_loaders import Base, comp, finding
from tests.test_reach_review import lock, npm

APP = "import os\n"


class EveryTextFileCounts(Base):
    def test_a_server_command_in_any_file_is_never_unused(self):
        # regression: each of these read "not imported" for flask, whose command the file runs
        names = ("Dockerfile.prod", "prod.Dockerfile", "docker/Dockerfile.web", "Containerfile.dev", "Procfile.dev", "Makefile.am",
                 "Makefile.inc", ".justfile", "Dockerfile.j2", "start.bash", "run.bat", "run.cmd", "run.ps1", "supervisor.cfg",
                 "chart/deploy.tpl", "ecs-task.json", "Jenkinsfile", "main.tf", "crontab", "app.socket", "app.timer", "app.json",
                 "deploy/environment-vars.yaml", "some.kind-nobody-thought-of")
        for path in names:
            with self.subTest(path):
                self.files({path: "flask run --port 80\n"})
                self.assertEqual(self.status(comp("flask"), code=APP).status, "unknown")
                (self.root / path).unlink()
        self.assertEqual(self.status(comp("flask"), code=APP).status, "not-imported")     # the control

    def test_a_script_with_no_extension(self):
        # proves: a shell script is read whatever its shebang; a node one is read as JavaScript
        for first in ("#!/bin/sh", "#!/usr/bin/env -S uv run", "#!/usr/bin/env bash"):
            with self.subTest(first):
                self.files({"bin/start": f"{first}\nexec flask run\n"})
                self.assertEqual(self.status(comp("flask"), code=APP).status, "unknown")
        self.files({"bin/cli": "#!/usr/bin/env node\nrequire('left-pad')\n", "package-lock.json": lock({})})
        self.assertEqual(self.status(npm("left-pad")).status, "imported")

    def test_python_under_another_name(self):
        # regression: these files import requests, and it read "not imported"
        for path in ("gui.pyw", "x.cgi", "x.fcgi", "api/spec/x.pyx", "api/spec/site.wsgi"):
            with self.subTest(path):
                self.files({path: "#!/usr/bin/env python3\nimport requests\n"})
                self.assertIn(self.status(comp("requests"), code=APP).status, ("imported", "unknown"))
                (self.root / path).unlink()

    def test_encodings(self):
        # proves: a byte order mark and UTF-16 (what PowerShell writes by default) do not hide the name
        for path, data in (("run.ps1", "flask run\n".encode("utf-16")), ("run2.ps1", b"\xfe\xff" + "flask run\n".encode("utf-16-be")),
                           ("m.py", "\ufeffimport flask\n".encode()), ("old.py", "import flask\rx = 1\r".encode())):
            with self.subTest(path):
                self.files({path: data})
                self.assertIn(self.status(comp("flask"), code=APP).status, ("imported", "unknown"))
                (self.root / path).unlink()

    def test_npm_packages_named_only_in_configuration(self):
        # regression: none of these files is JavaScript, and each loads the package it names
        base = {"package-lock.json": lock({}), "index.js": "let x = 1;\n"}
        for path, text, name in (
                (".babelrc", '{"presets": ["acme-env"]}', "acme-env"), ("babel.config.json", '{"presets": ["@acme/env"]}', "@acme/env"),
                ("package.json", '{"name": "app", "jest": {"runner": "acme-jest"}}', "acme-jest"),
                ("angular.json", '{"builder": "@acme/build-angular:browser"}', "@acme/build-angular"),
                (".postcssrc", "plugins: [autoprefixer]\n", "autoprefixer"), ("src/a.coffee", "x = require 'left-pad'\n", "left-pad"),
                ("src/a.styl", "@import 'nib'\n", "nib"), ("views/a.ejs", "<% require('left-pad') %>\n", "left-pad")):
            with self.subTest(path):
                self.files({**base, path: text})
                self.assertEqual(self.status(npm(name)).status, "unknown")
                (self.root / path).unlink()
        self.files(base)
        self.assertEqual(self.status(npm("left-pad")).status, "not-imported")     # the control

    def test_the_files_left_out(self):
        # proves: prose, lists of dependencies, Rollguard's own report and an image say nothing about use
        self.files({"README.md": "flask", "notes.txt": "flask", "yarn.lock": "flask", "setup.cfg": "install_requires = flask",
                    "requirements/base.in": "flask", "environment.yml": "name: x\ndependencies:\n  - flask\n",
                    "rollguard-report/evidence.json": '"flask"', "rollguard-report/vex.openvex.json": '"flask"',
                    "bom.json": '"flask"', "logo.png": b"\x89PNG\0\0 flask ", "tests/Dockerfile": "flask run",
                    "package.json": '{"name": "flask", "dependencies": {"flask": "1"}}',
                    "pyproject.toml": "[project]\ndependencies = ['flask']\n", "Pipfile": "[packages]\nflask = '*'\n"})
        self.assertEqual(self.status(comp("flask"), code=APP).status, "not-imported")

    def test_a_file_that_may_hold_secrets_is_never_opened(self):
        # proves: .env, keys and registry credentials are passed over by name, before any read
        names = (".env", ".env.production", ".npmrc", ".pypirc", ".netrc", "server.pem", "tls.key", "id_rsa", "id_ed25519",
                 "prod.env", ".env-prod", ".yarnrc.yml", "pip.conf", ".git-credentials", "live.tfvars", "live.tfvars.json",
                 "terraform.tfstate", ".pgpass", ".htpasswd", "credentials.json", "secrets.yaml", "putty.ppk", "id_rsa.bak", ".env~", "service-account.json", "x.keytab", ".aws/config",
                 ".aws/credentials", ".docker/config.json", ".kube/config", ".ssh/known_hosts", ".ssh/tool.py")
        self.files({n: "flask" for n in names} | {"app.py": APP})
        opened, real = [], type(self.root).open

        def spy(p, *a, **k):
            opened.append(p.relative_to(self.root).as_posix())
            return real(p, *a, **k)

        def spy_bytes(p):       # Python 3.14 reads bytes without going through Path.open
            with spy(p, "rb") as fh:
                return fh.read()
        with mock.patch.object(type(self.root), "open", spy), mock.patch.object(type(self.root), "read_bytes", spy_bytes):
            reach.scan_imports(self.root)
        self.assertIn("app.py", opened)
        self.assertFalse(set(opened) & set(names))

    def test_a_run_file_beside_a_login_file_still_counts(self):
        # proves: .aws, .docker and .kube also hold ECS tasks, Dockerfiles and manifests, and those start the program
        for path in (".aws/task-definition.json", ".docker/Dockerfile", ".kube/deploy.yaml", "env.yaml", "secrets_loader.yaml"):
            with self.subTest(path):
                self.files({path: "flask run"})
                self.assertEqual(self.status(comp("flask"), code=APP).status, "unknown")
                (self.root / path).unlink()

    def test_the_readme_names_the_files_left_out(self):
        # proves: the list a reader checks a not_affected statement against is the one the code uses, both ways
        text = (Path(reach.__file__).parents[1] / "README.md").read_text(encoding="utf-8")
        section = text.split("Files the scan does not search for names", 1)[1].split("A file or directory that cannot be read", 1)[0]
        listed = set(re.findall(r"`([^`\s]+)`", section))
        searched = {"pyproject.toml", "Pipfile", "package.json", "package-lock.json"}       # read in part, as the text says
        other = {"NOT_RUN_RE", "NOT_RUN_DIRS", "SECRET_RE", "SECRET_DIRS", "LOGIN_DIRS", ".bak", "config", *reach.LOGIN_DIRS, "node_modules", "dist", "build"}
        self.assertGreater(len(listed), 60)
        for name in sorted(listed - searched - other):
            with self.subTest(name):
                tried = [name + "x.yaml"] if name.endswith("/") else [name, "x" + name]
                self.assertFalse(all(reach._may_load(Path(t)) for t in tried))
        self.assertEqual({d + "/" for d in reach.NOT_RUN_DIRS | reach.SECRET_DIRS} - listed, set())
        self.assertEqual(reach.LOGIN_DIRS - listed, set())
        # each alternative of the two patterns matches something listed, so a new one cannot be added in silence
        for pattern in (reach.NOT_RUN_RE.pattern, reach.SECRET_RE.pattern):
            body = pattern.removesuffix(r"(\.bak|\.backup|\.old|~)?$").removesuffix("$")[2:-1]
            alternatives, depth, word = [], 0, ""
            for ch in body + "|":
                depth += (ch == "(") - (ch == ")")
                if ch == "|" and not depth:
                    alternatives.append(word)
                    word = ""
                else:
                    word += ch
            self.assertGreater(len(alternatives), 15)
            for alt in alternatives:
                with self.subTest(alt):
                    self.assertTrue(any(re.fullmatch(alt, t, re.I) for n in listed for t in (n, "x" + n)))

    def test_commands_defined_in_a_manifest(self):
        # proves: the task tables of pyproject.toml and Pipfile count, though the dependency lists beside them do not
        for path, text in (("pyproject.toml", "[project]\ndependencies = ['flask']\n[tool.poe.tasks]\nserve = 'flask run'\n"),
                           ("pyproject.toml", "[tool.pdm.scripts]\nserve = {cmd = 'flask run'}\n"),
                           ("pyproject.toml", "[tool.pixi]\ntasks = {serve = 'flask run'}\n"),
                           ("Pipfile", "[packages]\nflask = '*'\n[scripts]\nserve = 'flask run'\n")):
            with self.subTest(text):
                self.files({path: text})
                self.assertEqual(self.status(comp("flask"), code=APP).status, "unknown")
                (self.root / path).unlink()

    def test_a_file_that_cannot_be_read_leaves_every_package_unknown(self):
        # proves: "nothing names it" is not claimed when one file was never seen, and the verdict names that file
        self.files({"deploy.yaml": "flask"})
        real = type(self.root).read_bytes

        def locked(p):
            if p.name == "deploy.yaml":
                raise PermissionError(13, "denied", str(p))
            return real(p)
        with mock.patch.object(type(self.root), "read_bytes", locked):
            r = self.status(comp("requests"), code=APP)
        self.assertEqual(r.status, "unknown")
        self.assertIn("deploy.yaml could not be read", r.detail)

    def test_a_directory_that_cannot_be_listed_leaves_every_package_unknown(self):
        def walk(root, onerror):
            onerror(PermissionError(13, "denied", str(self.root / "secret")))
            return iter([(str(root), [], ["app.py"])])
        with mock.patch.object(reach.os, "walk", walk):
            r = self.status(comp("requests"), code=APP)
        self.assertEqual(r.status, "unknown")
        self.assertIn("secret could not be read", r.detail)


class Links(Base):
    """A link that leads out of the project is not followed, and what it hides is not called unused."""

    def link(self, name, target, is_dir=False):
        try:
            os.symlink(target, self.root / name, target_is_directory=is_dir)
        except OSError as e:
            self.skipTest(f"this machine does not let a test make links: {e}")

    def setUp(self):
        super().setUp()
        self.outside = self.root / "outside"
        self.root = self.root / "project"
        self.files({"app.py": APP, "../outside/deploy.yaml": "flask run"})

    def test_a_link_out_of_the_project(self):
        for name, target, is_dir in (("deploy.yaml", self.outside / "deploy.yaml", False), ("deploy", self.outside, True),
                                     ("gone.yaml", self.outside / "only-in-the-container.yaml", False)):
            with self.subTest(name):
                self.link(name, target, is_dir)
                r = self.status(comp("flask"), code=APP)
                self.assertEqual(r.status, "unknown")
                self.assertIn(f"{name} (a link out of the project) could not be read", r.detail)
                (self.root / name).rmdir() if is_dir and os.name == "nt" else (self.root / name).unlink()

    def test_a_link_that_says_nothing_about_use(self):
        # proves: the README of a parent folder, and a link to a file inside the project, cost no verdict
        self.files({"real.yaml": "x: 1\n"})
        self.link("README.md", self.outside / "deploy.yaml")
        self.link("alias.yaml", self.root / "real.yaml")
        self.assertEqual(self.status(comp("flask"), code=APP).status, "not-imported")

    def test_a_link_does_not_open_a_secret(self):
        self.files({".env": "flask"})
        self.link("config.yaml", self.root / ".env")
        self.assertNotIn("flask", reach.scan_imports(self.root).mentioned)
        self.assertEqual(self.status(comp("flask"), code=APP).status, "unknown")

    def test_a_link_to_what_the_scan_leaves_out(self):
        # regression: the link was dropped in silence, so a Dockerfile kept in .devcontainer read "not imported" and its
        # advisory went from affected to not_affected
        self.files({p: "flask run" for p in (".devcontainer/Dockerfile", "ops/start.txt", "prod.env", "dist/plug/run.sh", "tests/plug/run.sh")})
        for name, target, is_dir in (("Dockerfile", ".devcontainer/Dockerfile", False), ("start", "ops/start.txt", False),
                                     ("settings.yaml", "prod.env", False), ("plug", "dist/plug", True), ("plug", "tests/plug", True)):
            with self.subTest(target):
                self.link(name, self.root / target, is_dir)
                r = self.status(comp("flask"), code=APP)
                self.assertEqual(r.status, "unknown")
                self.assertIn(f"{name} (a link to what the scan leaves out)", r.detail)
                (self.root / name).rmdir() if is_dir and os.name == "nt" else (self.root / name).unlink()

    def test_a_linked_folder_is_judged_as_a_folder(self):
        # proves: a folder called secrets is not a secret file, and one linked from tests/ is still a test
        self.link("secrets", self.outside, True)
        self.assertEqual(self.status(comp("flask"), code=APP).status, "unknown")
        (self.root / "secrets").rmdir() if os.name == "nt" else (self.root / "secrets").unlink()
        self.link("tests", self.outside, True)
        self.assertEqual(self.status(comp("flask"), code=APP).status, "not-imported")

    @unittest.skipUnless(os.name == "nt" and hasattr(os.path, "isjunction"), "junctions are a Windows feature")
    def test_a_junction_out_of_the_project_is_not_followed(self):
        import _winapi
        _winapi.CreateJunction(str(self.outside), str(self.root / "plug"))
        self.addCleanup((self.root / "plug").rmdir)
        idx = reach.scan_imports(self.root)
        self.assertNotIn("flask", idx.mentioned)
        self.assertEqual(idx.unread, ["plug (a link out of the project)"])

    def test_a_link_that_cannot_be_looked_at(self):
        with mock.patch.object(type(self.root), "is_symlink", side_effect=PermissionError(13, "denied")):
            self.assertEqual(self.status(comp("flask"), code=APP).status, "unknown")


class LoadedWithoutItsName(Base):
    def test_packages_a_compiler_adds_an_import_of(self):
        # regression: Babel's transform-runtime writes require("@babel/runtime/...") into lib/; the source has no such
        # import, and the package read "not imported"
        self.files({"package-lock.json": lock({}), "src/index.js": "export async function load(u) { return { ...(await fetch(u)) }; }\n",
                    ".babelrc": '{"plugins": [["@babel/plugin-transform-runtime", {"regenerator": true}]]}'})
        for name in ("@babel/runtime", "@babel/runtime-corejs2", "@babel/runtime-corejs3", "tslib", "core-js", "core-js-pure",
                     "regenerator-runtime", "@swc/helpers", "react", "vue", "react-compiler-runtime", "@emotion/react"):
            with self.subTest(name):
                r = self.status(npm(name))
                self.assertEqual(r.status, "unknown")
                self.assertIn("imported by code that a compiler or bundler writes", r.detail)
        self.assertEqual(self.status(npm("left-pad")).status, "not-imported")     # the control

    def test_a_polyfill_a_bundler_puts_in_place_of_a_node_module(self):
        # regression: Parcel builds `import "crypto"` with crypto-browserify, which brings elliptic; both read "not imported"
        self.files({"package-lock.json": lock({}), "src/i.js": 'import {createHash} from "crypto";\ncreateHash("sha256");\n'})
        up = {"elliptic": {"browserify-sign"}, "browserify-sign": {"crypto-browserify"}}
        for name in ("crypto-browserify", "stream-browserify", "elliptic"):
            with self.subTest(name):
                self.assertEqual(self.status(npm(name), up).status, "unknown")

    def test_a_secret_file_left_closed_is_named_in_the_verdict(self):
        # proves: a command set only in prod.env cannot be seen, and the reader is told which file to check
        self.files({"prod.env": "START=flask run", "live.tfvars": "x"})
        r = self.status(comp("flask"), code=APP)
        self.assertEqual(r.status, "not-imported")
        self.assertIn("not opened because it may hold secrets: live.tfvars and 1 more", r.detail)
        self.assertNotIn("START", r.detail)

    def test_a_command_shipped_as_a_script_file(self):
        # regression: awscli installs `aws` as a file, not an entry point, and read "not imported" while a script ran it
        self.dist("awscli")
        info = next(self.root.glob(".venv/**/awscli-1.0.dist-info"))
        self.files({"start.sh": "aws s3 cp s3://cfg/app.ini .\n"})
        self.assertEqual(self.status(comp("awscli")).status, "not-imported")     # nothing yet says aws is awscli's
        for file, line in (("RECORD", "../../../bin/aws,sha256=x,1"), ("RECORD", "../../Scripts/aws.cmd,,"),
                           ("RECORD", '"C:\\py\\Scripts\\aws.exe",,'), ("RECORD", "/usr/local/bin/aws,,"),
                           ("installed-files.txt", "../../../../bin/aws"), ("RECORD", "../../../sbin/aws,,")):
            with self.subTest(line):
                (info / file).write_text(f"awscli/__init__.py,,\n{line}\n")
                self.assertEqual(self.status(comp("awscli")).status, "unknown")
                (info / file).unlink()
        for line in ("awscli/bin/aws,,", "../../../bin/aws/x.pyc,,"):        # neither is a command
            (info / "RECORD").write_text(line + "\n")
            self.assertEqual(self.status(comp("awscli")).status, "not-imported")
        (info / "RECORD").write_bytes(b"../../../bin/aws\xff\xfe,,\n")
        self.assertEqual(self.status(comp("awscli")).status, "unknown")

    def test_a_name_behind_an_escape_or_joined_to_a_flag(self):
        # regression: each of these read "not imported"
        for path, text, c in (("task.json", r'{"run": "cd /srv\nflask run"}', comp("flask")), ("t.json", r'{"run": "\u0066lask run"}', comp("flask")),
                              ("a.json", r'{"use": "@acme\/core"}', npm("@acme/core")), ("run.sh", "node -rdotenv/config app\n", npm("dotenv")),
                              ("a.js", r"run('\x66lask')", comp("flask")), ("run.sh", "python -Imflask run\n", comp("flask")),
                              ("run.sh", "node -r@acme/register app\n", npm("@acme/register")), ("run.sh", "python -mflask run\n", comp("flask")),
                              ("run.py", "import subprocess\nsubprocess.run([b'flask', b'run'])\n", comp("flask"))):
            with self.subTest(text):
                self.files({path: text, "package-lock.json": lock({})})
                self.assertEqual(self.status(c, code=APP).status, "unknown")
                (self.root / path).unlink()

    def test_npm_drivers_engines_and_plugins(self):
        # proves: the URL scheme, the template's file extension or a short name loads these, so a search for the
        # package's own name shows nothing
        self.files({"package-lock.json": lock({}), "index.js": "knex(process.env.DATABASE_URL)\n"})
        for name in ("pg", "mysql2", "mongodb", "ejs", "pug", "@babel/preset-env", "eslint-plugin-react", "eslint-config-airbnb",
                     "karma-jasmine", "css-loader", "ts-transform-x"):
            with self.subTest(name):
                self.assertEqual(self.status(npm(name)).status, "unknown")
        for name in ("left-pad", "configstore", "pluginless"):       # the pattern is whole words, not substrings
            with self.subTest(name):
                self.assertEqual(self.status(npm(name)).status, "not-imported")

    def test_an_engine_named_by_a_file_extension(self):
        # proves: Express requires `whiskers` for render('index.whiskers'), an engine no list here holds
        self.files({"package-lock.json": lock({}), "index.js": "res.render('index.whiskers')\n"})
        self.assertEqual(self.status(npm("whiskers")).status, "unknown")

    def test_the_import_function_in_any_position(self):
        # regression: only a direct call counted, so each of these left "unused" standing
        for code in ("mods = list(map(__import__, names))\n", "import importlib\nload = importlib.import_module\nload(x)\n",
                     "import importlib\nf = getattr(importlib, 'import_module')\nf(x)\n", "from importlib import import_module as im\nim(x)\n",
                     "from django.utils.module_loading import import_string\nimport_string(path)\n", "import pkgutil\npkgutil.resolve_name(x)\n",
                     "import runpy\nrunpy.run_module(x)\n", "print 'python 2'\nm = __import__(name)\n", "cimport numpy\nm = import_module(name)\n"):
            with self.subTest(code):
                self.assertEqual(self.status(comp("requests"), code=code).status, "unknown")
        self.assertEqual(self.status(comp("requests"), code="import importlib\nimportlib.import_module('json')\n").status, "not-imported")

    def test_a_computed_require_in_any_position(self):
        for code in ("names.map(require)\n", "require('acme-' + kind)\n", "import(name)\n", "const r = require;\n"):
            with self.subTest(code):
                self.files({"package-lock.json": lock({}), "index.js": code})
                self.assertEqual(self.status(npm("left-pad")).status, "unknown")

    def test_notebook_commands(self):
        for line in ("%load_ext sql_magic", "!python -msql_magic"):
            with self.subTest(line):
                self.files({"a.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": [line + "\n", "x = 1\n"]}]})})
                self.dist("sql-magic") if not list(self.root.glob(".venv/lib/*/site-packages/sql_magic*")) else None
                self.assertEqual(self.status(comp("sql-magic")).status, "unknown")

    def test_an_entry_point_file_that_cannot_be_read_may_hold_a_plugin(self):
        self.dist("acme", entry_points="[pytest11\nbroken")
        self.assertEqual(self.status(comp("acme")).status, "unknown")

    def test_the_second_import_name_and_a_submodule_reached_by_attribute(self):
        self.assertEqual(self.status(comp("python-multipart"), code="import python_multipart\n").status, "imported")
        self.assertEqual(self.status(comp("protobuf"), code="import google\nx = google.protobuf.message\n").status, "imported")


class Cost(Base):
    """Project content is untrusted: cost must grow in step with size. Budgets are CPU time, with a wide margin."""

    def timed(self, fn, budget):
        t0 = time.process_time()
        out = fn()
        self.assertLess(time.process_time() - t0, budget)
        return out

    def test_a_lock_with_many_aliases_and_commands(self):
        # regression: the list was sorted again for each entry; 10,000 aliases took 24 s and 10,000 commands 49 s
        self.files({"package-lock.json": lock({f"node_modules/a{i}": {"name": "lodash", "version": "1", "bin": {f"b{i}": "x"}}
                                               for i in range(20_000)})})
        idx = self.timed(lambda: reach.scan_imports(self.root), 15)
        self.assertEqual((len(idx.aliases["lodash"]), len(idx.commands["lodash"])), (20_000, 20_000))

    def test_many_imports_in_files_that_need_line_numbers(self):
        # regression: the line number was counted from the top for each match; 100,000 lines took 45 s
        self.files({"big.pyx": "import a\n" * 60_000 + "print 'x'\n", "big.js": "require(x)\n" * 60_000,
                    "static.js": "require('p')\n" * 60_000})
        idx = self.timed(lambda: reach.scan_imports(self.root), 20)
        self.assertEqual((idx.py["a"][-1], idx.dynamic["npm"][-1], idx.js["p"][-1]), ("big.pyx:60000", "big.js:60000", "static.js:60000"))

    def test_many_verdicts_over_a_large_tree(self):
        # regression: each verdict searched the whole source again when its words occurred anywhere in it; 295
        # packages over 22 MB took 285 s
        words = ["is", "number", "types", "node"]
        for n in range(8):
            self.files({f"src/{n}.js": "".join(f"const is{i} = number[{i}] + types.node;\n" for i in range(12_000))})
        self.files({"package-lock.json": lock({})})
        idx = reach.scan_imports(self.root)
        got = self.timed(lambda: [reach.assess(npm("-".join([*words, str(i)])), idx, {}).status for i in range(3000)], 10)
        self.assertEqual(set(got), {"not-imported"})

    def test_one_very_long_dotted_word(self):
        self.files({"a.yaml": "a." * 400_000, "b.yaml": "@a/" * 200_000, "c.yaml": "-" * 900_000})
        self.timed(lambda: reach.scan_imports(self.root), 20)

    def test_many_dotted_words_do_not_fill_memory(self):
        # regression: every dotted prefix of every word was kept, 60 MB and 5.5 s for each MB of text
        self.files({"a.yaml": "\n".join(f"{i}." + "a." * 100 for i in range(5000))})
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        idx = self.timed(lambda: reach.scan_imports(self.root), 10)
        self.assertLess(tracemalloc.get_traced_memory()[1], 40_000_000)
        self.assertIn("0.a", idx.mentioned)


class Randomized(Base):
    def test_a_name_put_anywhere_in_any_text_file_is_never_unused(self):
        # property: for a random file name, random text around it and random letter case, a whole-word mention of the
        # package means the verdict is not "not-imported"
        rng = random.Random(20261217)
        self.files({"package-lock.json": lock({}), "index.js": "let x = 1;\n"})
        for _ in range(150):
            name = "".join(rng.choice(string.ascii_lowercase) for _ in range(7))
            if rng.random() < .5:
                name = f"@{name[:3]}/{name}-x"
            before, after = rng.choice(" \n\t'\"=:,[({/`|;$@"), rng.choice(" \n\t'\"=:,])}/`|;.@")
            text = "".join(rng.choice(string.printable) for _ in range(40)) + before + \
                "".join(c.upper() if rng.random() < .2 else c for c in name) + after + "".join(rng.choice(string.printable) for _ in range(40))
            path = "".join(rng.choice(string.ascii_lowercase) for _ in range(5)) + rng.choice(("", ".x", ".yaml", ".json", ".conf", ".sh"))
            self.files({path: text})
            with self.subTest(path=path, text=text):
                self.assertNotEqual(reach.assess(npm(name), reach.scan_imports(self.root), {}).status, "not-imported")
            (self.root / path).unlink()


class VexKeys(unittest.TestCase):
    def build(self, findings, groups):
        return vex.build("proj", findings, SimpleNamespace(groups=[SimpleNamespace(**g) for g in groups]))["statements"]

    def change(self, current, target, eco="PyPI", lane="dev-major", remaining=()):
        return {"ecosystem": eco, "package": "acme", "current": current, "target": target, "remaining": list(remaining), "lane": lane}

    def group(self, ch, outcome="kept", steps=("install", "tests"), reason=""):
        return {"outcome": outcome, "reason": reason, "changes": [ch], "verification": {"steps": [{"name": s, "ok": True} for s in steps]}}

    def test_one_package_at_two_versions_or_in_two_ecosystems_keeps_its_own_note(self):
        # regression: notes were keyed by name alone, so an imported package got "no application code imports acme"
        unused, used = reach.Reach("not-imported", "no import"), reach.Reach("imported", "imported by app.py:1")
        a, b = comp("acme", version="1.0"), comp("acme", version="2.0")
        c = Component(name="acme", version="1.0", ecosystem="npm", source="package.json")
        sts = self.build([finding(a, unused), finding(b, used), finding(c, used)],
                         [self.group(self.change("1.0", "3.0")), self.group(self.change("2.0", "2.1", lane="")),
                          self.group(self.change("1.0", "1.1", eco="npm", lane=""))])
        self.assertIn("dev-major lane", sts[0]["status_notes"])
        self.assertNotIn("status_notes", sts[1])
        self.assertNotIn("status_notes", sts[2])

    def test_a_sub_project_test_run_counts_as_a_test_run(self):
        [st] = self.build([finding(comp("acme"), reach.Reach("not-imported", "x"))],
                          [self.group(self.change("1.0", "3.0"), steps=("subtests",))])
        self.assertIn("ran and passed with the new version: subtests", st["status_notes"])

    def test_a_kept_fallback_is_not_described_as_the_old_version(self):
        # regression: the statement said "so acme stays at 1.0" after the fallback had moved it to 1.5
        [st] = self.build([finding(comp("acme"), reach.Reach("not-imported", "x"))],
                          [self.group(self.change("1.0", "3.0"), outcome="rolled-back", reason="tests failed"),
                           self.group(self.change("1.0", "1.5", lane="", remaining=["CVE-1"]))])
        self.assertEqual(st["status"], "not_affected")
        self.assertIn("the fallback acme 1.5, which is still affected, was kept", st["impact_statement"])
        self.assertNotIn("stays at", st["impact_statement"])


class Locks(Base):
    def test_dependency_tables_of_an_odd_shape(self):
        # regression: "peerDependencies": [] raised out of the scan
        for odd in ([], "x", None, 5):
            with self.subTest(odd):
                self.files({"package-lock.json": lock({"node_modules/a": {
                    "version": "1", "dependencies": odd, "optionalDependencies": odd, "peerDependencies": odd}})})
                self.assertEqual([c.name for c in sbom.parse_package_lock(self.root / "package-lock.json", self.root)], ["a"])


if __name__ == "__main__":
    unittest.main()
