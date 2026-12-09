import json
import tempfile
import unittest
from pathlib import Path

from rollguard import sbom

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class Parsers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def test_requirements(self):
        self.write("base.txt", "urllib3==1.26.4\n")
        p = self.write("requirements.txt", "# c\n-r base.txt\nFlask[async]==2.2.2 ; python_version>'3.7'\n"
                                           "requests>=2.0,<3\n-e .\nhttps://x/y.whl\nJinja2===3.1.2  # pinned\n")
        comps = {c.name: c for c in sbom.parse_requirements(p, self.root)}
        self.assertEqual(comps["Flask"].version, "2.2.2")
        self.assertEqual(comps["Flask"].line, 3)
        self.assertIsNone(comps["requests"].version)
        self.assertEqual(comps["requests"].spec, ">=2.0,<3")
        self.assertEqual(comps["Jinja2"].version, "3.1.2")
        self.assertEqual(comps["urllib3"].source, "base.txt")
        self.assertEqual(comps["Flask"].purl, "pkg:pypi/flask@2.2.2")

    def test_poetry_lock(self):
        p = self.write("poetry.lock", '[[package]]\nname = "Django"\nversion = "3.2.0"\ncategory = "main"\n\n'
                                      '[package.dependencies]\nasgiref = ">=3.3.2"\n\n[[package]]\nname = "pytest"\n'
                                      'version = "7.0.0"\ncategory = "dev"\n')
        comps = sbom.parse_poetry_lock(p, self.root)
        self.assertEqual([(c.name, c.version, c.dev) for c in comps], [("Django", "3.2.0", False), ("pytest", "7.0.0", True)])

    def test_uv_lock(self):
        # trimmed from astral-sh/uv-docker-example's uv.lock; the project's own entry is editable "."
        fixture = Path(__file__).resolve().parent / "fixtures" / "uv"
        comps = sbom.parse_uv_lock(fixture / "uv.lock", fixture)
        self.assertEqual([(c.name, c.version, c.line) for c in comps],
                         [("anyio", "4.14.2", 5), ("idna", "3.20", 18), ("ruff", "0.13.3", 27)])
        self.assertTrue(all(c.source == "uv.lock" and c.ecosystem == "PyPI" for c in comps))
        # ruff is in the project's dev group; idna only comes in through anyio
        self.assertEqual([(c.direct, c.parents) for c in comps], [(False, []), (False, ["anyio"]), (True, [])])
        self.assertEqual(comps[0].spec, "==4.14.2")
        self.assertEqual(comps[0].purl, "pkg:pypi/anyio@4.14.2")

    def test_uv_lock_skips_virtual_root_and_reads_inventory(self):
        self.write("svc/uv.lock", 'version = 1\nrequires-python = ">=3.12"\n\n[[package]]\nname = "app"\n'
                                  'version = "0.1.0"\nsource = { virtual = "." }\ndependencies = [\n'
                                  '    { name = "flask" },\n]\n\n[package.metadata]\n'
                                  'requires-dist = [{ name = "flask", specifier = ">=2" }]\n\n[[package]]\n'
                                  'name = "flask"\nversion = "2.2.2"\nsource = { registry = "https://pypi.org/simple" }\n'
                                  'dependencies = [\n    { name = "jinja2" },\n]\n\n[[package]]\nname = "lib"\n'
                                  'version = "0.2.0"\nsource = { editable = "packages/lib" }\n')
        comps = {c.name: c for c in sbom.inventory(self.root, use_syft=False)}
        self.assertNotIn("app", comps)
        self.assertEqual(comps["flask"].version, "2.2.2")
        self.assertEqual(comps["flask"].line, 15)
        self.assertEqual(comps["flask"].source, "svc/uv.lock")
        self.assertEqual(comps["lib"].version, "0.2.0")

    PYPROJECT = (
        '[build-system]\nrequires = ["setuptools>=61"]\n\n'
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = [\n'
        '    "flask==2.2.2",  # pinned\n'
        '    "urllib3>=1.26,<2",\n'
        '    "requests[socks]==2.31.0",\n'
        "    'pywin32==306; sys_platform == \"win32\"',\n"
        '    "mylib @ https://example.com/mylib.whl",\n'
        ']\nclassifiers = ["Programming Language :: Python"]\n\n'
        '[project.optional-dependencies]\ntest = ["pytest==7.4.0", "coverage"]\n\n'
        '[tool.ruff]\nselect = ["E"]\n')

    def test_pyproject(self):
        p = self.write("pyproject.toml", self.PYPROJECT)
        comps = sbom.parse_pyproject(p, self.root)
        self.assertEqual([(c.name, c.version, c.spec, c.line, c.dev) for c in comps], [
            ("flask", "2.2.2", "==2.2.2", 8, False),
            ("urllib3", None, ">=1.26,<2", 9, False),
            ("requests", "2.31.0", "==2.31.0", 10, False),
            ("pywin32", "306", "==306", 11, False),
            ("pytest", "7.4.0", "==7.4.0", 17, True),
            ("coverage", None, "", 17, True),
        ])
        self.assertTrue(all(c.direct and c.source == "pyproject.toml" for c in comps))
        self.assertEqual(comps[2].purl, "pkg:pypi/requests@2.31.0")

    def test_pyproject_single_line_and_lockfiles_win(self):
        self.write("a/pyproject.toml", '[project]\nname = "a"\ndependencies = ["jinja2==3.1.2"]\n')
        self.write("b/pyproject.toml", '[project]\nname = "b"\ndependencies = ["django>=3"]\n')
        self.write("b/poetry.lock", '[[package]]\nname = "django"\nversion = "3.2.0"\ncategory = "main"\n')
        self.write("c/pyproject.toml", '[project]\nname = "c"\ndependencies = ["flask>=2"]\n')
        self.write("c/uv.lock", 'version = 1\n\n[[package]]\nname = "c"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n'
                                '[[package]]\nname = "flask"\nversion = "2.2.2"\nsource = { registry = "https://pypi.org/simple" }\n')
        comps = sbom.inventory(self.root, use_syft=False)
        self.assertEqual(sorted((c.name, c.version, c.source) for c in comps),
                         [("django", "3.2.0", "b/poetry.lock"), ("flask", "2.2.2", "c/uv.lock"),
                          ("jinja2", "3.1.2", "a/pyproject.toml")])

    def test_package_lock_v3_from_demo(self):
        comps = sbom.parse_package_lock(EXAMPLES / "express-app" / "package-lock.json", EXAMPLES / "express-app")
        by = {c.name: c for c in comps}
        self.assertTrue(by["express"].direct)
        self.assertEqual(by["express"].version, "4.17.1")
        self.assertEqual(by["express"].spec, "4.17.1")
        self.assertFalse(by["qs"].direct)
        self.assertIn("body-parser", by["qs"].parents)
        self.assertEqual(by["express"].purl, "pkg:npm/express@4.17.1")

    def test_package_lock_v1(self):
        p = self.write("package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}))
        comps = {c.name: c for c in sbom.parse_package_lock(p, self.root)}
        self.assertTrue(comps["a"].direct)
        self.assertEqual(comps["b"].parents, ["a"])

    def test_package_json_without_lock(self):
        self.write("package.json", json.dumps({"dependencies": {"lodash": "4.17.15", "express": "^4.0.0"},
                                               "devDependencies": {"mocha": "=10.0.0"}}))
        comps = {c.name: c for c in sbom.inventory(self.root, use_syft=False)}
        self.assertEqual(comps["lodash"].version, "4.17.15")
        self.assertIsNone(comps["express"].version)
        self.assertTrue(comps["mocha"].dev)

    def test_scoped_npm_purl(self):
        c = sbom.Component(name="@babel/core", version="7.0.0", ecosystem="npm", source="x")
        self.assertEqual(c.purl, "pkg:npm/%40babel/core@7.0.0")

    def test_go_mod(self):
        p = self.write("go.mod", "module x\n\ngo 1.21\n\nrequire github.com/a/b v1.2.3\n\nrequire (\n"
                                 "\tgolang.org/x/net v0.17.0\n\tgolang.org/x/text v0.3.7 // indirect\n)\n")
        comps = {c.name: c for c in sbom.parse_go_mod(p, self.root)}
        self.assertEqual(comps["github.com/a/b"].version, "v1.2.3")
        self.assertFalse(comps["golang.org/x/text"].direct)
        self.assertEqual(comps["golang.org/x/net"].line, 8)

    def test_dockerfile(self):
        p = self.write("Dockerfile", "ARG BASE=python:3.11.4-slim\nFROM --platform=linux/amd64 ${BASE} AS build\n"
                                     "FROM build AS test\nFROM gcr.io/distroless/base@sha256:abc\nFROM scratch\n"
                                     "from alpine\n")
        comps = sbom.parse_dockerfile(p, self.root)
        self.assertEqual([(c.name, c.version) for c in comps],
                         [("library/python", "3.11.4-slim"), ("gcr.io/distroless/base", "@sha256:abc"),
                          ("library/alpine", "latest")])
        self.assertEqual(comps[0].line, 2)
        self.assertEqual(comps[0].kind, "base-image")

    def test_split_image(self):
        self.assertEqual(sbom.split_image("localhost:5000/app:1.0"), ("localhost:5000/app", "1.0"))
        self.assertEqual(sbom.split_image("nginx"), ("library/nginx", "latest"))

    def test_syft_cyclonedx_merge(self):
        doc = {"components": [{"purl": "pkg:pypi/flask@2.2.2", "version": "2.2.2"},
                              {"purl": "pkg:pypi/click@8.1.3", "version": "8.1.3"},
                              {"purl": "pkg:deb/debian/libc6@2.36"}]}
        theirs = sbom.from_cyclonedx(doc)
        self.assertEqual({c.name for c in theirs}, {"flask", "click"})
        ours = [sbom.Component(name="flask", version="2.2.2", ecosystem="PyPI", source="requirements.txt")]
        merged = sbom.merge(ours, theirs)
        self.assertEqual(sorted(c.name for c in merged), ["click", "flask"])

    def test_inventory_skips_node_modules_and_cyclonedx(self):
        self.write("node_modules/x/package.json", json.dumps({"dependencies": {"y": "1.0.0"}}))
        self.write("requirements.txt", "six==1.16.0\n")
        comps = sbom.inventory(self.root, use_syft=False)
        self.assertEqual([c.name for c in comps], ["six"])
        bom = sbom.to_cyclonedx(comps, "demo")
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertEqual(bom["components"][0]["purl"], "pkg:pypi/six@1.16.0")


if __name__ == "__main__":
    unittest.main()
