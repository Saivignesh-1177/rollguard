"""Command line: rollguard {quickstart,scan,plan,apply,report,db} ... (or python -m rollguard ...)"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, config, plan as planmod, report, sbom
from .apply import run_apply
from .net import Fetcher
from .scan import run_scan


def default_cache() -> Path:
    env = config.legacy_env({k: v for k, v in os.environ.items() if k.endswith("_CACHE")})
    if env.get("ROLLGUARD_CACHE"):
        return Path(env["ROLLGUARD_CACHE"])
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "rollguard"


def _common(p: argparse.ArgumentParser, optional_path: bool = False) -> None:
    if optional_path:
        p.add_argument("path", type=Path, nargs="?", default=Path("."), help="project directory (default: current directory)")
    else:
        p.add_argument("path", type=Path, help="project directory")
    p.add_argument("--config", help="path to rollguard.json (default: <path>/rollguard.json)")
    p.add_argument("--cache", type=Path, default=None, help="HTTP response cache directory (default ~/.cache/rollguard)")
    p.add_argument("--offline", action="store_true", help="never touch the network; use only the cache and --osv-db")
    p.add_argument("--osv-db", default=None, help="directory holding <Ecosystem>/all.zip OSV exports")
    p.add_argument("--no-syft", action="store_true", help="do not call syft even if it is installed")
    p.add_argument("--no-images", action="store_true", help="skip OS package inventory of base images")
    p.add_argument("--include", action="append", default=[], metavar="DIR",
                   help="scan this directory although it is left out by default (examples, docs, fixtures, "
                        "vendored code); repeatable, relative to the project")
    p.add_argument("--dev-major", action="store_true",
                   help="plan major upgrades of packages nothing imports (test runners, linters, build tools) as "
                        "their own risky groups, verified by the tests and rolled back on failure, in place of "
                        "deferring them by policy")
    p.add_argument("--transitive-major", action="store_true",
                   help="override transitive npm packages to a clean version in a newer major line when none "
                        "exists in their own, as one risky group per package.json: npm has to accept the lock, "
                        "every copy in it has to move, the tests decide, and a failure rolls it back; with no test "
                        "command it is reported as applied, unverified")
    p.add_argument("--no-default-excludes", action="store_true",
                   help="scan every directory; only .git, node_modules, virtualenvs and build output are skipped")


def _scan(a):
    root = a.path.resolve()
    cfg = config.load(root, a.config)
    cfg["scan"]["include"] = list(cfg["scan"].get("include") or []) + list(a.include)
    if a.no_default_excludes:
        cfg["scan"]["default_excludes"] = False
    if a.dev_major:
        cfg["policy"]["dev_major"] = True
    if a.transitive_major:
        cfg["policy"]["transitive_major"] = True
    fetcher = Fetcher(a.cache or default_cache(), offline=a.offline)
    res = run_scan(root, cfg, fetcher, osv_db=a.osv_db, use_syft=False if a.no_syft else None,
                   scan_images=False if a.no_images else None)
    return root, cfg, fetcher, res


def cmd_scan(a) -> int:
    _, _, _, res = _scan(a)
    for f in res.findings:
        print(f"{f.priority} {f.score:3d}  {f.id:22s} {f.package} {f.version}  [{f.reach['status']}]"
              f"{'  KEV' if f.kev else ''}")
        if a.explain:
            for line in f.explanation:
                print(f"        {line}")
    for n in res.notes:
        print(f"note: {n}", file=sys.stderr)
    print(f"{len(res.components)} components, {len(res.findings)} findings, {res.seconds}s")
    if a.json:
        Path(a.json).write_text(json.dumps(report.evidence(res, offline=a.offline), indent=2), encoding="utf-8")
    if a.sbom:
        Path(a.sbom).write_text(json.dumps(sbom.to_cyclonedx(res.components, res.config["name"]), indent=2), encoding="utf-8")
    if a.fail_on:
        order = ["P1", "P2", "P3", "P4"]
        limit = order.index(a.fail_on)
        if any(order.index(f.priority) <= limit for f in res.findings):
            return 1
    return 0


def cmd_quickstart(a) -> int:
    """Read-only first look: scan and plan, with base image inspection and syft switched off."""
    a.no_syft = a.no_images = True
    root = a.path.resolve()
    print(f"rollguard {__version__} quickstart: read-only scan and plan of {root}")
    print("Nothing is installed, executed or changed. " + (
        "Offline: only the local cache is read." if a.offline else
        "Package names go to OSV and PyPI or npm, advisory ids to FIRST EPSS, and the CISA KEV list is downloaded."))
    print()
    _, _, fetcher, res = _scan(a)
    if not res.components:
        print("No manifest found here. rollguard reads requirements*.txt, poetry.lock, uv.lock, pyproject.toml, "
              "package-lock.json, package.json, go.mod and Dockerfile FROM lines.")
        print("Run it from the project root, or pass the directory: rollguard quickstart path/to/project")
        return 0
    sources: dict[str, list] = {}
    for c in res.components:
        sources.setdefault(c.source, []).append(c)
    print("manifests read:")
    for src, comps in sorted(sources.items()):
        pinned = sum(1 for c in comps if c.version)
        print(f"  {src}: {len(comps)} entries, {pinned} pinned")
    for d, files in sorted(res.excluded.items()):
        n = res.excluded_advisories.get(d)
        print(f"  left out: {d}/ ({len(files)} manifest file(s)"
              + (f", {n} advisories not counted below" if n is not None else "") + f"); --include {d} scans it")
    unpinned = sum(1 for c in res.components if c.ecosystem != "docker" and not c.version)
    if unpinned:
        print(f"  {unpinned} entries have no exact version and cannot be matched to advisories")
    print()
    if not res.findings:
        print(f"No known advisories match the {len(res.components)} components read. Nothing to plan.")
        return 0
    print(f"findings (top {min(a.top, len(res.findings))} of {len(res.findings)}, highest score first):")
    for f in res.findings[:a.top]:
        print(f"  {f.priority} {f.score:3d}  {f.id:22s} {f.package} {f.version}  [{f.reach['status']}]"
              f"{'  KEV' if f.kev else ''}")
    print(f"{len(res.components)} components, {len(res.findings)} findings, {res.seconds}s")
    print()
    print(planmod.plan_text(planmod.build_plan(res, fetcher)))
    print()
    where = "." if a.path == Path(".") else str(a.path)
    print("next steps:")
    print(f"  rollguard scan {where} --explain    every finding with the reasoning behind its score")
    print(f"  rollguard report {where}            report.md, evidence.json, OpenVEX and SBOM; still changes nothing")
    print(f"  rollguard apply {where}             apply each group in a separate workspace, run your tests, roll back")
    print("                              failures; your tree is untouched unless you add --write")
    print("apply installs dependencies and runs the project's tests, so use it on code you trust.")
    return 0


def cmd_plan(a) -> int:
    _, _, fetcher, res = _scan(a)
    p = planmod.build_plan(res, fetcher)
    print(planmod.plan_text(p))
    if a.out:
        Path(a.out).write_text(planmod.dumps(p), encoding="utf-8")
    return 0


def cmd_report(a) -> int:
    _, _, fetcher, res = _scan(a)
    p = planmod.build_plan(res, fetcher)
    report.write_all(a.out_dir, res, p, offline=a.offline)
    print(f"wrote {a.out_dir}/report.md, evidence.json, vex.openvex.json, sbom.cdx.json")
    return 0


def cmd_apply(a) -> int:
    root, cfg, fetcher, res = _scan(a)
    if a.test_timeout:
        cfg["test_timeout"] = a.test_timeout
    cfg["retry"] = cfg.get("retry") or {}
    if a.no_split:
        cfg["retry"]["split"] = False
    if a.split_attempts is not None:
        cfg["retry"]["max_attempts"] = a.split_attempts
    p = planmod.build_plan(res, fetcher)
    print(f"scan: {len(res.findings)} findings in {res.seconds}s; plan: {len(p.groups)} groups, {len(p.deferred)} deferred")
    print(planmod.plan_text(p))
    residual_box = {}

    def after(project: Path):
        print("rescanning the remediated workspace")
        residual_box["r"] = run_scan(project, cfg, fetcher, osv_db=a.osv_db, use_syft=False if a.no_syft else None,
                                     scan_images=False if a.no_images else None, count_excluded=False)

    def followup(project: Path, n: int):
        if not any(c.ecosystem == "npm" for c in res.components):
            return []
        mid = run_scan(project, cfg, fetcher, osv_db=a.osv_db, use_syft=False if a.no_syft else None, scan_images=False,
                       count_excluded=False)
        return planmod.build_override_groups(mid, fetcher, n)

    applied = run_apply(root, cfg, p, write=a.write, prefer_git=not a.no_git, keep=a.keep, after=after,
                        use_docker=False if a.no_docker else None, followup=followup)
    residual = residual_box.get("r")
    ev = report.write_all(a.out_dir, res, p, applied, residual, offline=a.offline)
    s = ev["summary"]
    print(f"found {s['findings']}, groups kept {s.get('groups_kept', 0)}, "
          f"applied unverified {s.get('groups_unverified', 0)}, rolled back {s.get('groups_rolled_back', 0)}, "
          + (f"split {s['groups_split']}, " if s.get("groups_split") else "") +
          f"fixed {s.get('findings_fixed', 'n/a')}, remaining {s.get('findings_remaining', 'n/a')}, "
          f"scan {s['scan_seconds']}s, apply {s.get('apply_seconds', 0)}s")
    print(f"report: {a.out_dir}/report.md")
    return 2 if applied.aborted else 0


def cmd_db(a) -> int:
    from .osv import OSVSource
    src = OSVSource(Fetcher(None), a.osv_db)
    for eco in a.ecosystems:
        path = src.download_db(eco)
        print(f"{eco}: {path} ({path.stat().st_size // 1024} KiB)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="rollguard", description="safe vulnerability remediation")
    ap.add_argument("--version", action="version", version=f"rollguard {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("quickstart", help="first look at a project: read-only scan and plan, changes nothing")
    _common(q, optional_path=True)
    q.add_argument("--top", type=int, default=10, help="how many findings to list (default 10)")
    q.set_defaults(fn=cmd_quickstart)

    s = sub.add_parser("scan", help="inventory, match advisories, score and explain")
    _common(s)
    s.add_argument("--explain", action="store_true", help="print the reasoning behind every score")
    s.add_argument("--json", help="write findings as JSON evidence")
    s.add_argument("--sbom", help="write a CycloneDX 1.5 SBOM")
    s.add_argument("--fail-on", choices=["P1", "P2", "P3", "P4"], help="exit 1 if a finding at this priority or higher exists")
    s.set_defaults(fn=cmd_scan)

    p = sub.add_parser("plan", help="show the grouped, minimal upgrade plan and its diff; changes nothing")
    _common(p)
    p.add_argument("--out", help="write the plan as JSON")
    p.set_defaults(fn=cmd_plan)

    r = sub.add_parser("report", help="scan + plan, write report.md, evidence.json, VEX and SBOM; changes nothing")
    _common(r)
    r.add_argument("--out-dir", type=Path, default=Path("rollguard-report"))
    r.set_defaults(fn=cmd_report)

    x = sub.add_parser("apply", help="apply groups in a separate workspace, verify each, roll back failures")
    _common(x)
    x.add_argument("--out-dir", type=Path, default=Path("rollguard-report"))
    x.add_argument("--write", action="store_true", help="copy verified changes back into the original tree")
    x.add_argument("--no-git", action="store_true", help="use a temp copy instead of a git worktree")
    x.add_argument("--keep", action="store_true", help="keep the workspace directory for inspection")
    x.add_argument("--no-docker", action="store_true", help="skip container smoke checks")
    x.add_argument("--test-timeout", type=int, default=None, metavar="SECONDS",
                   help='seconds the test command may run (default 1800, or "test_timeout" in rollguard.json)')
    x.add_argument("--no-split", action="store_true",
                   help="roll a failed group back whole; do not retry its packages one by one")
    x.add_argument("--split-attempts", type=int, default=None, metavar="N",
                   help='verification runs spent retrying the members of one failed group (default 8, or '
                        '"retry.max_attempts" in rollguard.json)')
    x.set_defaults(fn=cmd_apply)

    d = sub.add_parser("db", help="download OSV ecosystem exports for offline use")
    d.add_argument("ecosystems", nargs="+", help="e.g. PyPI npm Go Alpine Debian")
    d.add_argument("--osv-db", required=True)
    d.set_defaults(fn=cmd_db)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except config.ConfigError as e:
        print(f"rollguard: error: {e}", file=sys.stderr)
        return 2
