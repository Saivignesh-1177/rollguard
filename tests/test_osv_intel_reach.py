import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from rollguard import intel, osv, reach
from rollguard.net import Fetcher, OfflineMiss
from rollguard.prioritize import Finding, score_finding
from rollguard.sbom import Component

FIX = Path(__file__).resolve().parent / "fixtures" / "cache"


def rec(id_, events, eco="PyPI", name="pkg", aliases=(), versions=()):
    return {"id": id_, "aliases": list(aliases),
            "affected": [{"package": {"ecosystem": eco, "name": name}, "versions": list(versions),
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


class Matching(unittest.TestCase):
    def test_ranges(self):
        r = rec("A", [{"introduced": "0"}, {"fixed": "2.2.3"}, {"introduced": "2.3.0"}, {"fixed": "2.3.8"}])
        self.assertTrue(osv.is_affected(r, "PyPI", "pkg", "2.2.2"))
        self.assertFalse(osv.is_affected(r, "PyPI", "pkg", "2.2.3"))
        self.assertTrue(osv.is_affected(r, "PyPI", "pkg", "2.3.1"))
        self.assertFalse(osv.is_affected(r, "PyPI", "pkg", "3.0.0"))

    def test_last_affected_and_versions_list(self):
        r = rec("B", [{"introduced": "1.0.0"}, {"last_affected": "1.4.0"}], eco="npm", versions=["0.9.0"])
        self.assertTrue(osv.is_affected(r, "npm", "pkg", "1.4.0"))
        self.assertFalse(osv.is_affected(r, "npm", "pkg", "1.4.1"))
        self.assertTrue(osv.is_affected(r, "npm", "pkg", "0.9.0"))

    def test_pypi_name_normalisation_and_release_ecosystem(self):
        r = rec("C", [{"introduced": "0"}, {"fixed": "1.0"}], name="Py_JWT")
        self.assertTrue(osv.is_affected(r, "PyPI", "py-jwt", "0.5"))
        a = rec("D", [{"introduced": "0"}, {"fixed": "1.2.12-r2"}], eco="Alpine:v3.14", name="zlib")
        self.assertTrue(osv.is_affected(a, "Alpine:v3.14", "zlib", "1.2.11-r3"))
        self.assertFalse(osv.is_affected(a, "Alpine:v3.15", "zlib", "1.2.11-r3"))

    def test_grouping_twins(self):
        g = osv.group_advisories([rec("GHSA-1", [], aliases=["CVE-2023-1"]),
                                  rec("PYSEC-9", [], aliases=["CVE-2023-1"]),
                                  rec("GHSA-2", [])])
        self.assertEqual(sorted(len(x) for x in g), [1, 2])
        self.assertEqual(osv.cve_ids({"id": "ALPINE-CVE-2022-37434", "aliases": []}), ["CVE-2022-37434"])

    def test_offline_zip_matches_api_records(self):
        # rebuild an OSV export zip from the recorded API responses and scan against it
        recs = []
        for p in FIX.rglob("*.json"):
            d = json.loads(p.read_text(encoding="utf-8"))
            if d["request"].startswith("GET https://api.osv.dev/v1/vulns/") and d["body"]:
                if any(a["package"]["ecosystem"] == "PyPI" for a in d["body"].get("affected", [])):
                    recs.append(d["body"])
        self.assertGreater(len(recs), 20)
        with tempfile.TemporaryDirectory() as tmp:
            z = Path(tmp) / "PyPI" / "all.zip"
            z.parent.mkdir()
            with zipfile.ZipFile(z, "w") as zf:
                for r in recs:
                    zf.writestr(f"{r['id']}.json", json.dumps(r))
            src = osv.OSVSource(Fetcher(None, offline=True), tmp)
            got = src.advisories([("PyPI", "werkzeug"), ("PyPI", "Jinja2")])
            self.assertTrue(got[("PyPI", "werkzeug")])
            c = Component(name="werkzeug", version="2.2.2", ecosystem="PyPI", source="r.txt")
            ids = {i for g in osv.match(c, got[("PyPI", "werkzeug")]) for r in g for i in [r["id"], *r.get("aliases", [])]}
            self.assertIn("CVE-2024-34069", ids)

    def test_offline_miss_is_loud(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(OfflineMiss):
                Fetcher(tmp, offline=True).json("https://api.osv.dev/v1/vulns/X")


class Cvss(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(intel.cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(intel.cvss3_base("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"), 6.1)
        self.assertEqual(intel.cvss3_base("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)
        self.assertEqual(intel.cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(intel.cvss3_base("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)
        self.assertIsNone(intel.cvss3_base("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))

    def test_severity_fallbacks(self):
        s = intel.severity_of([{"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}],
                                "database_specific": {"severity": "HIGH"}}])
        self.assertEqual(s["score"], 8.0)
        self.assertIn("CVSS 4.0", s["source"])
        self.assertEqual(intel.severity_of([{}])["score"], 5.0)


def finding(**kw):
    base = dict(id="CVE-1", ids=["CVE-1"], cves=["CVE-1"], summary="", ecosystem="PyPI", package="p", version="1",
                source="r", purl="pkg:pypi/p@1", direct=True, kind="package",
                severity={"score": 7.5, "source": "x", "vector": "CVSS:3.1/X"}, kev=None, epss=None,
                reach={"status": "imported", "detail": "imported at app.py:1", "evidence": []}, internet_facing=False)
    base.update(kw)
    return Finding(**base)


class Scoring(unittest.TestCase):
    def test_kev_internet_imported_is_p1(self):
        f = score_finding(finding(kev={"dateAdded": "2024-01-01"}, internet_facing=True))
        self.assertEqual(f.score, 90)  # 30 + 35 + 15 + 10
        self.assertEqual(f.priority, "P1")
        self.assertTrue(any("CISA" in line for line in f.explanation))

    def test_epss_scaling_and_halving(self):
        f = score_finding(finding(epss={"epss": 0.02, "percentile": 0.8}))
        self.assertEqual(f.score, round(30 + 3.5 + 15))
        g = score_finding(finding(epss={"epss": 0.02, "percentile": 0.8},
                                  reach={"status": "not-imported", "detail": "no import", "evidence": []}))
        self.assertEqual(g.score, round((30 + 3.5) / 2))
        self.assertIn("Halved", " ".join(g.explanation))

    def test_every_score_is_explained(self):
        f = score_finding(finding())
        self.assertEqual(len(f.explanation), 5)
        self.assertTrue(f.explanation[-1].startswith("Total"))


class Reachability(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "app.py").write_text("import flask\nfrom yaml import safe_load\nimport jwt as J\nJ.decode('x')\n")
        (root / "tests").mkdir()
        (root / "tests" / "test_x.py").write_text("import requests\n")
        (root / "web.js").write_text("const _ = require('lodash');\n_.template('x');\nimport x from '@scope/pkg/sub';\n"
                                     "const fs = require('fs');\n")
        (root / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {}}')   # command names known: none
        self.idx = reach.scan_imports(root)

    def tearDown(self):
        self.tmp.cleanup()

    def c(self, name, eco="PyPI"):
        return Component(name=name, version="1", ecosystem=eco, source="package-lock.json" if eco == "npm" else "x")

    def test_python(self):
        self.assertEqual(reach.assess(self.c("PyYAML"), self.idx, {}).status, "imported")
        self.assertEqual(reach.assess(self.c("Flask"), self.idx, {}).status, "imported")
        # imported only from tests: not production reachable
        self.assertEqual(reach.assess(self.c("requests"), self.idx, {}).status, "not-imported")
        self.assertEqual(reach.assess(self.c("werkzeug"), self.idx, {"werkzeug": {"flask"}}).status, "indirect")
        self.assertEqual(reach.assess(self.c("six"), self.idx, {}, graph_known=False).status, "unknown")

    def test_symbols(self):
        r = reach.assess(self.c("PyJWT"), self.idx, {}, symbols=["jwt.decode"])
        self.assertIn("calls the named vulnerable symbol", r.detail)
        r = reach.assess(self.c("lodash", "npm"), self.idx, {}, symbols=["merge"])
        self.assertIn("none of the advisory's named symbols", r.detail)

    def test_js(self):
        self.assertEqual(reach.assess(self.c("lodash", "npm"), self.idx, {}).status, "imported")
        self.assertEqual(reach.assess(self.c("@scope/pkg", "npm"), self.idx, {}).status, "imported")
        self.assertNotIn("fs", self.idx.js)
        self.assertEqual(reach.assess(self.c("left-pad", "npm"), self.idx, {}).status, "not-imported")

    def test_os_packages_are_unknown(self):
        c = Component(name="zlib", version="1", ecosystem="Alpine:v3.14", source="Dockerfile", kind="os-package")
        self.assertEqual(reach.assess(c, self.idx, {}).status, "unknown")


if __name__ == "__main__":
    unittest.main()
