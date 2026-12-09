"""OSV matching: online API (cached) or an offline ecosystem zip.

Online: POST https://api.osv.dev/v1/querybatch with package name only (no
version) to learn every advisory id for the package, then GET
https://api.osv.dev/v1/vulns/{id} for the full records. Asking for all
advisories, not just the ones that hit the current version, is deliberate:
the planner needs the whole history to find a version that is clean of all
of them.

Offline: the same records read from
https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip
"""
from __future__ import annotations

import functools
import json
import re
import zipfile
from pathlib import Path

from . import versions
from .net import Fetcher
from .sbom import Component, normalize_pypi

OSV_API = "https://api.osv.dev/v1"
OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def norm_name(ecosystem: str, name: str) -> str:
    eco = ecosystem.split(":")[0]
    if eco == "PyPI":
        return normalize_pypi(name)
    if eco in ("npm", "Go"):
        return name
    return name.lower()


def base_eco(ecosystem: str) -> str:
    return ecosystem.split(":")[0]


class OSVSource:
    """Fetches all advisories for (ecosystem, name) pairs."""

    def __init__(self, fetcher: Fetcher, db_dir: str | Path | None = None):
        self.fetcher = fetcher
        self.db_dir = Path(db_dir) if db_dir else None
        self._zip_index: dict[str, dict[str, list[dict]]] = {}

    # ---------------------------------------------------------- offline zip
    def zip_path(self, ecosystem: str) -> Path | None:
        if not self.db_dir:
            return None
        p = self.db_dir / base_eco(ecosystem) / "all.zip"
        return p if p.exists() else None

    def download_db(self, ecosystem: str) -> Path:
        if not self.db_dir:
            raise ValueError("no --osv-db directory given")
        eco = base_eco(ecosystem)
        return self.fetcher.download(f"{OSV_BUCKET}/{eco}/all.zip", self.db_dir / eco / "all.zip")

    def _index_zip(self, ecosystem: str, wanted: set[str]) -> dict[str, list[dict]]:
        eco = base_eco(ecosystem)
        idx = self._zip_index.setdefault(eco, {})
        missing = {w for w in wanted if w not in idx}
        if not missing:
            return idx
        for w in missing:
            idx[w] = []
        with zipfile.ZipFile(self.zip_path(ecosystem)) as z:
            for info in z.infolist():
                if not info.filename.endswith(".json"):
                    continue
                rec = json.loads(z.read(info))
                hit = {norm_name(a["package"]["ecosystem"], a["package"]["name"])
                       for a in rec.get("affected", []) if "package" in a
                       and base_eco(a["package"]["ecosystem"]) == eco}
                for n in hit & missing:
                    idx[n].append(rec)
        return idx

    # ---------------------------------------------------------- public
    def advisories(self, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], list[dict]]:
        """pairs: (ecosystem, name). Returns full OSV records per pair."""
        out: dict[tuple[str, str], list[dict]] = {}
        online: list[tuple[str, str]] = []
        for eco, name in pairs:
            if self.zip_path(eco):
                idx = self._index_zip(eco, {norm_name(eco, n) for e, n in pairs if base_eco(e) == base_eco(eco)})
                out[(eco, name)] = [r for r in idx.get(norm_name(eco, name), []) if not r.get("withdrawn")]
            else:
                online.append((eco, name))
        for i in range(0, len(online), 500):
            chunk = online[i:i + 500]
            queries = [{"package": {"ecosystem": e, "name": norm_name(e, n)}} for e, n in chunk]
            res = self.fetcher.json(f"{OSV_API}/querybatch", {"queries": queries}) or {"results": []}
            for (eco, name), r in zip(chunk, res.get("results", [])):
                ids = [v["id"] for v in r.get("vulns", [])]
                token = r.get("next_page_token")
                while token:
                    more = self.fetcher.json(f"{OSV_API}/query", {
                        "package": {"ecosystem": eco, "name": norm_name(eco, name)}, "page_token": token}) or {}
                    ids += [v["id"] for v in more.get("vulns", [])]
                    token = more.get("next_page_token")
                recs = []
                for vid in sorted(set(ids)):
                    rec = self.fetcher.json(f"{OSV_API}/vulns/{vid}")
                    if rec and not rec.get("withdrawn"):
                        recs.append(rec)
                out[(eco, name)] = recs
        return out


# ------------------------------------------------------------------ matching
def _affected_entries(rec: dict, ecosystem: str, name: str):
    want = norm_name(ecosystem, name)
    for a in rec.get("affected", []):
        pkg = a.get("package", {})
        if base_eco(pkg.get("ecosystem", "")) != base_eco(ecosystem):
            continue
        # Alpine:v3.14 records must match the release, Debian:10 likewise
        if ":" in ecosystem and ":" in pkg.get("ecosystem", "") and pkg["ecosystem"] != ecosystem:
            continue
        if norm_name(ecosystem, pkg.get("name", "")) == want:
            yield a


def _in_range(ecosystem: str, version: str, events: list[dict]) -> bool:
    def cmp_events(a, b):
        va, vb = next(iter(a.values())), next(iter(b.values()))
        if va == vb:
            return 0
        if va == "0":
            return -1
        if vb == "0":
            return 1
        return versions.compare(ecosystem, va, vb)

    ordered = sorted(events, key=functools.cmp_to_key(cmp_events))
    affected = False
    for e in ordered:
        if "introduced" in e:
            if e["introduced"] == "0" or versions.compare(ecosystem, version, e["introduced"]) >= 0:
                affected = True
        elif "fixed" in e:
            if versions.compare(ecosystem, version, e["fixed"]) >= 0:
                affected = False
        elif "last_affected" in e:
            if versions.compare(ecosystem, version, e["last_affected"]) > 0:
                affected = False
    return affected


def is_affected(rec: dict, ecosystem: str, name: str, version: str) -> bool:
    for a in _affected_entries(rec, ecosystem, name):
        if version in a.get("versions", []):
            return True
        for r in a.get("ranges", []):
            if r.get("type") in ("ECOSYSTEM", "SEMVER") and _in_range(ecosystem, version, r.get("events", [])):
                return True
    return False


def fixed_versions(rec: dict, ecosystem: str, name: str) -> list[str]:
    out = []
    for a in _affected_entries(rec, ecosystem, name):
        for r in a.get("ranges", []):
            if r.get("type") in ("ECOSYSTEM", "SEMVER"):
                out += [e["fixed"] for e in r.get("events", []) if "fixed" in e]
    return out


def affected_functions(rec: dict, ecosystem: str, name: str) -> list[str]:
    """Symbols named by the advisory, when the database records them (Go vulndb does)."""
    syms: list[str] = []
    for a in _affected_entries(rec, ecosystem, name):
        es = a.get("ecosystem_specific") or {}
        for imp in es.get("imports", []) or []:
            syms += imp.get("symbols", []) or []
        syms += es.get("affected_functions", []) or []
    return sorted(set(syms))


def cve_ids(rec: dict) -> list[str]:
    ids = [rec.get("id", "")] + rec.get("aliases", []) + rec.get("upstream", [])
    return sorted({m for i in ids for m in CVE_RE.findall(i)})


def group_advisories(recs: list[dict]) -> list[list[dict]]:
    """Merge records that describe the same flaw (GHSA, PYSEC and CVE twins)."""
    parent: dict[str, str] = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for r in recs:
        ids = [r["id"]] + r.get("aliases", [])
        for i in ids[1:]:
            parent[find(i)] = find(ids[0])
    groups: dict[str, list[dict]] = {}
    for r in recs:
        groups.setdefault(find(r["id"]), []).append(r)
    return list(groups.values())


def match(component: Component, recs: list[dict]) -> list[list[dict]]:
    if not component.version or component.version.startswith("@"):
        return []
    hits = [r for r in recs if is_affected(r, component.ecosystem, component.name, component.version)]
    return group_advisories(hits)
