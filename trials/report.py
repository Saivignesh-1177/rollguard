"""Field trial helpers: read trials/candidates.yml, build the workflow matrix, render RESULTS.md.

    python trials/report.py matrix trials/candidates.yml [--only owner/repo,...]   # JSON for the workflow
    python trials/report.py render <artifacts dir> [--candidates trials/candidates.yml] [--out trials/RESULTS.md]
                                   [--previous <an earlier RESULTS.md>]

render reads every result.json under the artifacts directory (one per candidate, as
written by trials/run_trial.py) and writes one section per project: advisories found,
groups kept, groups rolled back and why, time taken, and Rollguard's own failures. A
candidate with no result.json is listed as missing, not dropped. The fix rate is broken down by
what happened to each advisory (CATEGORIES), and --previous adds a before and after comparison
against a RESULTS.md saved from an earlier run.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


# lock file tools a candidate may ask the workflow to pip install on the runner, pinned so a trial rerun is comparable
TOOLS = {"uv": "0.13.17", "poetry": "2.5.3"}

# What happened to each advisory a trial found. "fixed" is confirmed by the rescan; every other
# key counts advisories still open afterwards, by the first reason that applies (see
# run_trial.categorize). "excluded" is separate: advisories in directories the scan left out,
# which are in no other number.
CATEGORIES = (
    ("fixed", "fixed"),
    ("rolled_back", "rolled back"),
    ("deferred_policy", "deferred by policy"),
    ("blocked", "blocked by other pins"),
    ("transitive", "transitive dependency"),
    ("unsupported", "unsupported ecosystem"),
    ("no_fixed_version", "no fixed version"),
    ("partial", "partial fix"),
    ("other", "other"),
)


def _scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1]
    return v


def load_candidates(path: Path) -> list[dict]:
    """Read the flat list of string maps in candidates.yml (no PyYAML on the runner or here)."""
    items: list[dict] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()     # no inline comments: values may contain "#"
        if not line.strip() or line.lstrip().startswith("#") or line.strip() == "candidates:":
            continue
        m = re.match(r"^\s*(-\s+)?([A-Za-z_]+):\s*(.*)$", line)
        if not m:
            raise ValueError(f"cannot read line: {raw!r}")
        if m.group(1):
            items.append({})
        if not items:
            raise ValueError(f"key outside a list item: {raw!r}")
        items[-1][m.group(2)] = _scalar(m.group(3))
    for c in items:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*", c.get("repo", "")):
            raise ValueError(f"bad repo: {c.get('repo')!r}")
        c.setdefault("path", ".")
        c["slug"] = c["repo"].replace("/", "__")
        # optional per-candidate setup; each value reaches the workflow, so each is checked here
        if not re.fullmatch(r"3\.\d{1,2}", c.setdefault("python", "3.12")):
            raise ValueError(f"{c['repo']}: bad python version: {c['python']!r}")
        if not all(re.fullmatch(r"[a-z0-9][a-z0-9.+-]*", pkg) for pkg in c.setdefault("apt", "").split()):
            raise ValueError(f"{c['repo']}: bad apt package list: {c['apt']!r}")
        if c.setdefault("install", "true") not in ("true", "false"):
            raise ValueError(f"{c['repo']}: install must be true or false: {c['install']!r}")
        # opt-ins: directories the default scan scope leaves out, the dev-major and transitive-major lanes, tools, retry budget
        for d in c.setdefault("include", "").split():
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*", d):
                raise ValueError(f"{c['repo']}: bad include directory: {d!r}")
        if c.setdefault("dev_major", "false") not in ("true", "false"):
            raise ValueError(f"{c['repo']}: dev_major must be true or false: {c['dev_major']!r}")
        if c.setdefault("transitive_major", "false") not in ("true", "false"):
            raise ValueError(f"{c['repo']}: transitive_major must be true or false: {c['transitive_major']!r}")
        if not set(c.setdefault("tools", "").split()) <= TOOLS.keys():
            raise ValueError(f"{c['repo']}: tools may only name {', '.join(sorted(TOOLS))}: {c['tools']!r}")
        if not re.fullmatch(r"|[1-9]\d?", c.setdefault("retries", "")):
            raise ValueError(f"{c['repo']}: retries must be a number from 1 to 99: {c['retries']!r}")
    return items


def matrix(cands: list[dict], only: str = "") -> list[dict]:
    want = {x.strip().lower() for x in only.split(",") if x.strip()}
    keep = ("repo", "ref", "path", "test", "slug", "python", "apt", "install", "include", "dev_major", "tools",
            "retries", "transitive_major")
    rows = [{k: c.get(k, "") for k in keep} for c in cands if not want or c["repo"].lower() in want]
    for r in rows:
        r["tools"] = " ".join(f"{t}=={TOOLS[t]}" for t in r["tools"].split())
    return rows


def load_results(root: Path) -> list[dict]:
    out = []
    for p in sorted(Path(root).rglob("result.json")):
        try:
            out.append(json.loads(p.read_text(encoding="utf-8")))
        except ValueError as e:
            out.append({"repo": p.parent.name, "broken": f"unreadable result.json: {e}"})
    return out


def _cell(s) -> str:
    return str("" if s is None else s).replace("|", "\\|").replace("\n", " ").strip()


def _secs(r: dict) -> float:
    return round(sum(float(s.get("seconds") or 0) for s in (r.get("steps") or {}).values()), 1)


def outcome(r: dict) -> str:
    """One word per project: what the trial established."""
    if r.get("broken"):
        return "no result"
    if r.get("rollguard_errors"):
        return "rollguard error"
    ap = r.get("apply")
    if ap is None:
        return "scanned" if "scan" in r else "no result"
    if ap.get("aborted"):
        return "red baseline" if ap.get("baseline_failed_step") else "aborted"
    kept = sum(g["outcome"] == "kept" for g in ap["groups"])
    rolled = sum(g["outcome"] == "rolled-back" for g in ap["groups"])
    if not ap["groups"]:
        return "nothing to apply"
    return "all kept" if not rolled else "some rolled back" if kept else "all rolled back"


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def category_totals(results: list[dict]) -> dict:
    """Sum of every category over the projects that reached apply, plus advisories and excluded."""
    tot = {k: 0 for k, _ in CATEGORIES} | {"advisories": 0, "fixed_unverified": 0, "excluded": 0, "projects": 0}
    for r in results:
        cat = r.get("categories")
        if not cat:
            continue
        tot["projects"] += 1
        tot["advisories"] += cat.get("advisories", 0)
        tot["fixed_unverified"] += cat.get("fixed_unverified", 0)
        tot["excluded"] += cat.get("excluded") or 0
        for k, _ in CATEGORIES:
            tot[k] += cat.get(k, 0)
    return tot


def category_section(results: list[dict], order: list[str]) -> list[str]:
    by_repo = {r.get("repo", "").lower(): r for r in results}
    heads = ["project", "advisories"] + [label for _, label in CATEGORIES] + ["fixed but unverified", "in excluded folders"]
    L = ["", "## Fix rate by category", "",
         "Every advisory found is in exactly one of the columns from *fixed* to *other*. *fixed* is confirmed by "
         "the rescan; *rolled back* its upgrade failed verification and was undone; *deferred by policy* a major "
         "upgrade of a package nothing imports; *blocked by other pins* a fixed version exists but another pin's "
         "constraint forbids it and no co-upgrade was found; *transitive dependency* a package another package "
         "pulls in that the project does not declare, left open because its clean version is a major jump for "
         "an installed copy (npm overrides make that jump only in the opt-in transitive-major lane), because it "
         "is a prerelease or deprecated, because it could not be looked up, or because "
         "no file Rollguard edits declares it; *unsupported ecosystem* a lock or manifest Rollguard "
         "could not regenerate or edit here; *no fixed version* nothing published clears it; *partial fix* an "
         "upgrade was kept but this advisory is still on the new version. *fixed but unverified* is the part of "
         "*fixed* that came from groups applied without any test exercising them. *in excluded folders* counts "
         "advisories in example, docs and vendored directories the scan left out; they are in no other column.", "",
         "| " + " | ".join(heads) + " |", "|" + "---|" * len(heads)]
    for repo in order:
        cat = (by_repo.get(repo.lower()) or {}).get("categories")
        if not cat:
            continue
        L.append("| " + " | ".join(_cell(x) for x in (
            [repo, cat.get("advisories", 0)] + [cat.get(k, 0) for k, _ in CATEGORIES]
            + [cat.get("fixed_unverified", 0), "not counted" if cat.get("excluded") is None else cat["excluded"]])) + " |")
    tot = category_totals(results)
    L.append("| **total** | " + " | ".join(str(x) for x in (
        [tot["advisories"]] + [tot[k] for k, _ in CATEGORIES] + [tot["fixed_unverified"], tot["excluded"]])) + " |")
    L += ["", f"Fix rate: {tot['fixed']} of {tot['advisories']} advisories fixed ({_pct(tot['fixed'], tot['advisories'])}), "
          f"{tot['fixed'] - tot['fixed_unverified']} of them verified by tests."]
    culprits = [(repo, c) for repo in order for c in (by_repo.get(repo.lower()) or {}).get("culprits") or []]
    if culprits:
        L += ["", "Rolled back, with the package that failed:", ""]
        L += [f"- {repo} {c['group']}: {', '.join(c['packages'])}: {_cell(c['reason'])[:400]}" for repo, c in culprits]
    return L


def parse_previous(text: str) -> dict:
    """Numbers from an earlier RESULTS.md: {"projects": {repo: {"advisories", "fixed", "open"}}, "categories": {label: n}}.

    Reads the summary table by its column names, and the total row of "Fix rate by category" when
    the earlier file has that section. Cells that are not numbers are skipped.
    """
    out: dict = {"projects": {}, "categories": {}}
    heads: list[str] = []
    section = ""
    for line in text.splitlines():
        if line.startswith("## "):
            section, heads = line[3:].strip(), []
            continue
        if not line.startswith("|"):
            heads = [] if not line.strip() else heads
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not heads:
            heads = cells
            continue
        if set(cells[0]) <= {"-", ":"}:
            continue
        row = dict(zip(heads, cells))
        if section == "" and "advisories" in row and "fixed (rescan)" in row:
            nums = {k: row.get(h, "") for k, h in (("advisories", "advisories"), ("fixed", "fixed (rescan)"),
                                                   ("open", "still open"))}
            if all(v.isdigit() for v in nums.values()):
                out["projects"][row["project"]] = {k: int(v) for k, v in nums.items()}
        elif section == "Fix rate by category" and row.get("project") == "**total**":
            out["categories"] = {h: int(v) for h, v in row.items() if v.isdigit()}
    return out


def comparison_section(results: list[dict], order: list[str], previous: dict, name: str) -> list[str]:
    by_repo = {r.get("repo", "").lower(): r for r in results}
    prev = {k.lower(): v for k, v in previous["projects"].items()}
    L = ["", f"## Before and after ({name})", "",
         "Before is the earlier results file, after is this run. A project is listed when either run found "
         "advisories. The two runs may have scanned different commits and a different scope, so the advisory "
         "counts can differ; compare the rates.", "",
         "| project | advisories before | fixed before | advisories after | fixed after | change in fixed |",
         "|---|---|---|---|---|---|"]
    tb = ta = fb = fa = 0
    for repo in order:
        b = prev.get(repo.lower())
        cat = (by_repo.get(repo.lower()) or {}).get("categories") or {}
        ap = (by_repo.get(repo.lower()) or {}).get("apply") or {}
        after_adv = cat.get("advisories", ((by_repo.get(repo.lower()) or {}).get("scan") or {}).get("findings", 0))
        after_fix = cat.get("fixed", ap.get("findings_fixed") or 0)
        if not (b and b["advisories"]) and not after_adv:
            continue
        b = b or {"advisories": 0, "fixed": 0}
        tb, fb, ta, fa = tb + b["advisories"], fb + b["fixed"], ta + after_adv, fa + after_fix
        L.append(f"| {repo} | {b['advisories']} | {b['fixed']} | {after_adv} | {after_fix} | {after_fix - b['fixed']:+d} |")
    L.append(f"| **total** | {tb} | {fb} ({_pct(fb, tb)}) | {ta} | {fa} ({_pct(fa, ta)}) | {fa - fb:+d} |")
    tot = category_totals(results)
    if previous["categories"]:
        L += ["", "| category | before | after |", "|---|---|---|"]
        L += [f"| {label} | {previous['categories'].get(label, 'n/a')} | {tot[k]} |" for k, label in CATEGORIES]
    else:
        L += ["", "The earlier file has no category table, so only totals are compared."]
    return L


def render(results: list[dict], cands: list[dict] | None = None, previous: dict | None = None,
           previous_name: str = "") -> str:
    cands = cands or []
    by_repo = {r.get("repo", "").lower(): r for r in results}
    meta = {c["repo"].lower(): c for c in cands}
    order = [c["repo"] for c in cands] + sorted(r.get("repo", "") for r in results if r.get("repo", "").lower() not in meta)

    tally: dict[str, int] = {}
    for repo in order:
        r = by_repo.get(repo.lower())
        key = outcome(r) if r else "missing"
        tally[key] = tally.get(key, 0) + 1
    versions = sorted({r.get("rollguard_version", "?") for r in results if not r.get("broken")})
    L = ["# Rollguard field trial results", "",
         "Generated by `trials/report.py` from the result artifacts of the `trials` workflow. Every run "
         "happened on a GitHub-hosted runner with a read-only token and no secrets. Nothing was pushed to, "
         "commented on or opened against any of these projects.", "",
         f"Rollguard version: {', '.join(versions) or 'n/a'}. Projects: {len(order)}. "
         + ", ".join(f"{k}: {v}" for k, v in sorted(tally.items())) + ".", "",
         "Outcome key: *all kept* every planned group passed the project's install and tests; *some rolled "
         "back* at least one group failed and was undone; *red baseline* the project's own tests failed "
         "before any change, so nothing could be judged; *rollguard error* Rollguard itself crashed or exited "
         "early (listed below, not hidden); *missing* no artifact came back.", "",
         "| project | commit | components | advisories | P1/P2/P3/P4 | groups planned | kept | rolled back | "
         "fixed (rescan) | still open | time (s) | outcome |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for repo in order:
        r = by_repo.get(repo.lower())
        if not r:
            L.append(f"| {repo} | | | | | | | | | | | missing |")
            continue
        sc, pl, ap = r.get("scan") or {}, r.get("plan") or {}, r.get("apply") or {}
        bp = sc.get("by_priority") or {}
        groups = ap.get("groups") or []
        L.append("| " + " | ".join(_cell(x) for x in (
            repo, (r.get("commit") or "")[:10], sc.get("components", ""), sc.get("findings", ""),
            "/".join(str(bp.get(p, 0)) for p in ("P1", "P2", "P3", "P4")) if bp else "",
            len(pl.get("groups", [])) if pl else "",
            sum(g["outcome"] == "kept" for g in groups) if ap else "",
            sum(g["outcome"] == "rolled-back" for g in groups) if ap else "",
            ap.get("findings_fixed", "") if ap else "", ap.get("findings_remaining", "") if ap else "",
            _secs(r), outcome(r))) + " |")

    if any(r.get("categories") for r in results):
        L += category_section(results, order)
    if previous is not None:
        L += comparison_section(results, order, previous, previous_name or "previous run")

    for repo in order:
        r = by_repo.get(repo.lower())
        c = meta.get(repo.lower(), {})
        L += ["", f"## {repo}", ""]
        if c.get("why"):
            L += [f"Picked because: {c['why']}", ""]
        if not r:
            L += ["No result artifact. The job may have timed out or been cancelled; see the workflow run."]
            continue
        if r.get("broken"):
            L += [f"Result could not be read: {r['broken']}"]
            continue
        L += [f"Commit `{r.get('commit', '')}` on `{r.get('ref', '')}`, Rollguard {r.get('rollguard_version', '?')}, "
              f"Python {r.get('python', '?')}. Steps: " + ", ".join(
                  f"{n} {s.get('seconds', 0)}s" + (f" (exit {s['exit']})" if s.get("exit") else "")
                  for n, s in (r.get("steps") or {}).items()) + "."]
        sc, pl, ap = r.get("scan"), r.get("plan"), r.get("apply")
        if sc:
            L += ["", f"Scan: {sc.get('components', 0)} components, {sc.get('findings', 0)} advisories"
                  + (f", {sc['in_kev']} in CISA KEV" if sc.get("in_kev") else "") + "."]
        if pl:
            for g in pl.get("groups", []):
                L.append(f"- planned {g['id']} [{g['risk']}] {g['title']}")
            for d in pl.get("deferred", []):
                L.append(f"- deferred {d['package']} {d['version']}: {d['reason']}")
        if ap:
            if ap.get("aborted"):
                L += ["", f"Apply stopped: {ap['aborted']}"]
            opted = [f"scan.include {c['include']}" if c.get("include") else "", "dev-major lane" if c.get("dev_major") == "true" else "",
                     "transitive-major lane" if c.get("transitive_major") == "true" else ""]
            if any(opted):
                L += ["", "Opted in for this candidate: " + ", ".join(o for o in opted if o) + "."]
            for g in ap.get("groups", []):
                why = f": {g['reason']}" if g["outcome"] != "kept" and g.get("reason") else ""
                L.append(f"- {g['group']} {g['outcome']} ({g.get('seconds', '?')}s) {g['title']}{why}")
            if ap.get("findings_fixed") is not None:
                L += ["", f"Rescan: {ap['findings_fixed']} fixed, {ap.get('findings_remaining')} still open, "
                      f"{ap.get('new_findings_introduced') or 0} new."]
        errs = r.get("rollguard_errors") or []
        L += ["", "Rollguard failures: " + ("none." if not errs else "")]
        L += [f"- {e['step']}: {e['error']}" for e in errs]
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="field trial matrix and report")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("matrix")
    m.add_argument("candidates", type=Path)
    m.add_argument("--only", default="")
    r = sub.add_parser("render")
    r.add_argument("artifacts", type=Path)
    r.add_argument("--candidates", type=Path, default=Path(__file__).with_name("candidates.yml"))
    r.add_argument("--out", type=Path, default=None)
    r.add_argument("--previous", type=Path, default=None,
                   help="a RESULTS.md saved from an earlier run; adds a before and after comparison")
    a = ap.parse_args(argv)
    if a.cmd == "matrix":
        rows = matrix(load_candidates(a.candidates), a.only)
        if not rows:
            print("no candidate matches --only", file=sys.stderr)
            return 2
        print(json.dumps(rows, separators=(",", ":")))
        return 0
    previous = parse_previous(a.previous.read_text(encoding="utf-8")) if a.previous else None
    md = render(load_results(a.artifacts), load_candidates(a.candidates) if a.candidates.exists() else [],
                previous, a.previous.name if a.previous else "")
    if a.out:
        a.out.write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
