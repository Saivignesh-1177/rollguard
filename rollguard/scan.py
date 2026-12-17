"""scan + prioritize: inventory, OSV matching, intel, reachability, scoring."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from . import dockerimg, intel, osv, reach, registry, sbom
from .net import Fetcher, OfflineMiss
from .prioritize import Finding, reach_dict, score_finding


@dataclass
class ScanResult:
    root: str
    config: dict
    components: list[sbom.Component]
    findings: list[Finding]
    advisories: dict            # (ecosystem, name) -> [OSV records], used by the planner
    notes: list[str] = field(default_factory=list)
    images: dict = field(default_factory=dict)
    seconds: float = 0.0
    excluded: dict = field(default_factory=dict)   # {directory left out of the scan: [manifest files in it]}
    excluded_advisories: dict = field(default_factory=dict)   # {directory left out: advisories its manifests match}


def run_scan(root: Path, cfg: dict, fetcher: Fetcher, osv_db: str | None = None,
             use_syft: bool | None = None, scan_images: bool | None = None,
             count_excluded: bool | None = None) -> ScanResult:
    t0 = time.perf_counter()
    root = Path(root)
    notes: list[str] = []
    excluded: dict[str, list[str]] = {}
    comps = sbom.inventory(root, use_syft=use_syft, scope=cfg.get("scan"), excluded=excluded)
    for d, files in sorted(excluded.items()):
        notes.append(f"scan scope: {len(files)} manifest file(s) under {d}/ were left out (example, docs, fixture or "
                     f"vendored directory); pass --include {d} or set scan.include to scan them")

    # base images -> OS packages
    images = {}
    if scan_images if scan_images is not None else cfg["policy"].get("scan_images", True):
        for base in [c for c in comps if c.kind == "base-image"]:
            ref = dockerimg.image_ref(base)
            try:
                if not fetcher.offline and not dockerimg.docker_available():
                    raise RuntimeError("docker is not reachable")
                extra, inv = dockerimg.os_components(fetcher, base)
                images[ref] = {k: v for k, v in inv.items() if k != "packages"} | {"package_count": len(extra)}
                comps += extra
            except (OfflineMiss, RuntimeError, OSError) as e:
                notes.append(f"OS packages of {ref} not inventoried: {e}")

    source = osv.OSVSource(fetcher, osv_db)
    pairs = sorted({(c.ecosystem, c.name) for c in comps
                    if c.version and c.ecosystem != "docker" and c.matches_registry_advisories})
    try:
        advisories = source.advisories(pairs)
    except OfflineMiss as e:
        notes.append(f"OSV data missing in offline mode: {e}")
        advisories = {}
    excluded_advisories: dict[str, int] = {}
    if excluded and (count_excluded if count_excluded is not None else (cfg.get("scan") or {}).get("count_excluded", True)):
        try:
            excluded_advisories = count_excluded_advisories(root, excluded, source, cfg)
            total = sum(excluded_advisories.values())
            if total:
                notes.append(f"left out of the scan: those directories hold {total} more advisories ("
                             + ", ".join(f"{d}/ {n}" for d, n in sorted(excluded_advisories.items()) if n)
                             + "); they are counted in no number of this scan")
        except OfflineMiss:
            notes.append("left out of the scan: advisories in those directories were not counted (offline, not in the cache)")
        except (ValueError, KeyError, TypeError, OSError) as e:
            # fixtures and vendored trees hold manifests no parser has to accept; they must not stop the scan
            notes.append(f"left out of the scan: advisories in those directories were not counted "
                         f"(a manifest there could not be read: {type(e).__name__}: {e})")
    for c in comps:
        if not c.matches_registry_advisories:
            notes.append(f"{c.name} in {c.source} ({c.source_kind} source) was not checked against PyPI advisories")
        elif c.ecosystem != "docker" and not c.version:
            notes.append(f"{c.name} in {c.source} is not pinned ({c.spec or 'no version'}); cannot match it to advisories")

    # reachability inputs
    idx = reach.scan_imports(root)
    for c in comps:
        if c.ecosystem == "PyPI" and c.version:
            idx.pins.setdefault(sbom.normalize_pypi(c.name), set()).add(c.version)
    runtime = {eco: reach.runtime_keys(comps, eco) for eco in ("PyPI", "npm")}
    py_registry = [c for c in comps if c.ecosystem == "PyPI" and c.matches_registry_advisories]
    py_parents, py_complete = registry.pypi_parent_graph(fetcher, py_registry) if py_registry else ({}, True)
    has_lock = any(c.ecosystem == "npm" and c.source.endswith("package-lock.json") for c in comps)
    npm_parents = registry.npm_parent_graph(comps)
    if not py_complete:
        notes.append("Python dependency graph incomplete (PyPI metadata unavailable); reachability falls back to 'unknown'")

    kev_db = None
    raw: list[tuple[sbom.Component, list[dict]]] = []
    for c in comps:
        if not c.matches_registry_advisories:
            continue
        recs = advisories.get((c.ecosystem, c.name), [])
        for group in osv.match(c, recs):
            ids = sorted({r["id"] for r in group} | {a for r in group for a in r.get("aliases", [])})
            if any(i in cfg.get("ignore", []) for i in ids):
                continue
            raw.append((c, group))
    ti = intel.Intel(fetcher)
    all_cves = sorted({cve for _, g in raw for r in g for cve in osv.cve_ids(r)})
    epss = ti.epss(all_cves) if all_cves else {}
    kev_db = ti.kev() if all_cves else {}
    notes += ti.notes

    findings: list[Finding] = []
    for c, group in raw:
        cves = sorted({cve for r in group for cve in osv.cve_ids(r)})
        ids = sorted({r["id"] for r in group} | {a for r in group for a in r.get("aliases", [])})
        primary = cves[0] if cves else sorted(r["id"] for r in group)[0]
        symbols = sorted({s for r in group for s in osv.affected_functions(r, c.ecosystem, c.name)})
        if c.ecosystem == "PyPI":
            r = reach.assess(c, idx, py_parents, symbols, graph_known=py_complete, runtime=runtime["PyPI"])
        else:
            r = reach.assess(c, idx, npm_parents, symbols, graph_known=has_lock, runtime=runtime["npm"])
        kev = next((kev_db[x] for x in cves if x in kev_db), None)
        ep = max((epss[x] for x in cves if x in epss), key=lambda e: e["epss"], default=None)
        fixed = sorted({v for rec in group for v in osv.fixed_versions(rec, c.ecosystem, c.name)})
        summary = next((rec.get("summary") for rec in group if rec.get("summary")), "") or \
            (group[0].get("details", "")[:140])
        f = Finding(
            id=primary, ids=ids, cves=cves, summary=summary.strip(), ecosystem=c.ecosystem, package=c.name,
            version=c.version or "", source=c.source, purl=c.purl, direct=c.direct, kind=c.kind,
            severity=intel.severity_of(group), kev=kev and {k: kev.get(k) for k in ("dateAdded", "knownRansomwareCampaignUse", "vulnerabilityName")},
            epss=ep, reach=reach_dict(r), internet_facing=bool(cfg.get("internet_facing")),
            fixed_in=fixed, image=c.image,
            also_declared=[f"{d['source']}:{d['line']}" for d in c.also_declared],
        )
        f = score_finding(f)
        if f.also_declared:
            f.explanation.append(f"Also pinned at this version in {', '.join(f.also_declared)}; a fix edits every site.")
        findings.append(f)
    findings.sort(key=lambda f: (-f.score, f.package, f.id))
    return ScanResult(root=str(root), config=cfg, components=comps, findings=findings,
                      advisories={f"{k[0]}|{k[1]}": v for k, v in advisories.items()}, notes=notes,
                      images=images, seconds=round(time.perf_counter() - t0, 2), excluded=excluded,
                      excluded_advisories=excluded_advisories)


def count_excluded_advisories(root: Path, excluded: dict, source: "osv.OSVSource", cfg: dict) -> dict[str, int]:
    """How many advisories the manifests in each left out directory match: {directory: count}.

    A count only: the same inventory and OSV matching as the scan, without scoring, reachability or
    planning. It lets a report say how much the default scope hides, so the number of findings in
    scope is not mistaken for the number in the whole tree.
    """
    where = {f: d for d, files in excluded.items() for f in files}
    comps = [c for c in sbom.inventory(root, use_syft=False, scope={"default_excludes": False})
             if c.source in where and c.version and c.ecosystem != "docker" and c.matches_registry_advisories]
    advisories = source.advisories(sorted({(c.ecosystem, c.name) for c in comps}))
    ignore = set(cfg.get("ignore", []))
    out = {d: 0 for d in excluded}
    for c in comps:
        for group in osv.match(c, advisories.get((c.ecosystem, c.name), [])):
            ids = {r["id"] for r in group} | {a for r in group for a in r.get("aliases", [])}
            if not ids & ignore:
                out[where[c.source]] += 1
    return out
