"""Evidence: JSON for machines and auditors, Markdown for a PR description."""
from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path

from . import __version__, plan as planmod, sbom, vex
from .prioritize import reconcile

BASELINE_TAIL = 1500   # characters of a failed baseline step's output shown in report.md

NO_EXPLOIT = ("Rollguard is defensive remediation tooling. It contains no exploit code and does not attempt "
              "exploitation; 'reachable' means an import path exists, not that an attack was performed.")


def summarize(scan, the_plan=None, applied=None, residual=None) -> dict:
    s = {
        "components": len(scan.components),
        "findings": len(scan.findings),
        "by_priority": {p: sum(1 for f in scan.findings if f.priority == p) for p in ("P1", "P2", "P3", "P4")},
        "in_kev": sum(1 for f in scan.findings if f.kev),
        "reach": {k: sum(1 for f in scan.findings if f.reach["status"] == k)
                  for k in ("imported", "indirect", "unknown", "not-imported")},
        "scan_seconds": scan.seconds,
    }
    if the_plan is not None:
        s["groups_planned"] = len(the_plan.groups)
        s["deferred"] = len(the_plan.deferred)
    if applied is not None:
        s["groups_kept"] = sum(1 for g in applied.groups if g.outcome == "kept")
        s["groups_unverified"] = sum(1 for g in applied.groups if g.outcome == "unverified")
        s["groups_rolled_back"] = sum(1 for g in applied.groups if g.outcome == "rolled-back")
        s["groups_split"] = sum(1 for g in applied.groups if g.outcome == "split")
        s["culprits"] = [{"group": g.group, "packages": g.culprit, "reason": g.reason}
                         for g in applied.groups if g.outcome == "rolled-back" and g.culprit]
        s["apply_seconds"] = applied.seconds
        s["aborted"] = applied.aborted
    if residual is not None:
        fixed, still, new = reconcile(scan.findings, residual.findings)
        s["findings_fixed"] = len(fixed)
        s["findings_still_open"] = len(still)
        s["findings_remaining"] = len(residual.findings)     # still open + new
        s["new_findings_introduced"] = len(new)
    return s


def evidence(scan, the_plan=None, applied=None, residual=None, offline=False) -> dict:
    return {
        "tool": {"name": "rollguard", "version": __version__},
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "project": scan.config["name"],
        "mode": "offline (recorded cache)" if offline else "online",
        "statement": NO_EXPLOIT,
        "summary": summarize(scan, the_plan, applied, residual),
        "notes": scan.notes,
        "images": scan.images,
        "scan_scope": {"excluded": getattr(scan, "excluded", {}), "settings": scan.config.get("scan", {}),
                       "excluded_advisories": getattr(scan, "excluded_advisories", {})},
        "findings": [f.to_dict() for f in scan.findings],
        "plan": the_plan.to_dict() if the_plan else None,
        "apply": asdict(applied) if applied else None,
        "residual_findings": [f.to_dict() for f in residual.findings] if residual else None,
    }


def _md_escape(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ")


def markdown(ev: dict) -> str:
    from .plan import partial_text
    s = ev["summary"]
    L = [f"# Rollguard remediation report: {ev['project']}", "",
         f"Generated {ev['generated']} by rollguard {ev['tool']['version']} ({ev['mode']}).", "",
         f"> {ev['statement']}", "", "## Summary", "",
         "| measure | value |", "|---|---|",
         f"| components inventoried | {s['components']} |",
         f"| vulnerability findings | {s['findings']} (P1 {s['by_priority']['P1']}, P2 {s['by_priority']['P2']}, "
         f"P3 {s['by_priority']['P3']}, P4 {s['by_priority']['P4']}) |",
         f"| in CISA KEV | {s['in_kev']} |",
         f"| reachability | imported {s['reach']['imported']}, indirect {s['reach']['indirect']}, "
         f"unknown {s['reach']['unknown']}, not imported {s['reach']['not-imported']} |"]
    if "groups_planned" in s:
        L.append(f"| change groups planned | {s['groups_planned']} (deferred items: {s['deferred']}) |")
    if "groups_kept" in s:
        L.append(f"| groups kept after verification | {s['groups_kept']} |")
        L.append(f"| groups applied, unverified | {s.get('groups_unverified', 0)} |")
        L.append(f"| groups rolled back automatically | {s['groups_rolled_back']} |")
        if s.get("groups_split"):
            L.append(f"| failed groups split and retried by package | {s['groups_split']} (culprits: "
                     f"{', '.join(p for c in s.get('culprits', []) for p in c['packages']) or 'none found'}) |")
    if "findings_fixed" in s:
        L.append(f"| findings fixed (confirmed by rescan) | {s['findings_fixed']} |")
        L.append(f"| findings still open | {s.get('findings_still_open', s['findings_remaining'])} |")
        L.append(f"| new findings introduced by the changes | {s['new_findings_introduced']} |")
    L.append(f"| time | scan {s['scan_seconds']}s" + (f", apply and verify {s['apply_seconds']}s" if "apply_seconds" in s else "") + " |")
    if s.get("aborted"):
        L += ["", f"**Apply aborted:** {s['aborted']}"]

    L += ["", "## Findings", "", "| pri | score | advisory | package | version | reach | KEV | FIRST EPSS (score date) |", "|---|---|---|---|---|---|---|---|"]
    for f in ev["findings"]:
        ep = f"{f['epss']['epss']:.4f} ({f['epss'].get('date') or 'date not recorded'})" if f.get("epss") else "n/a"
        L.append(f"| {f['priority']} | {f['score']} | {f['id']} | {f['package']} | {f['version']} | {f['reach']['status']} | "
                 f"{'yes' if f['kev'] else 'no'} | {ep} |")
    L += ["", "<details><summary>Why each finding scored what it did</summary>", ""]
    for f in ev["findings"]:
        L.append(f"**{f['id']}** in {f['package']} {f['version']}: {_md_escape(f['summary'])}")
        L += [f"- {line}" for line in f["explanation"]]
        L.append("")
    L += ["</details>", ""]

    if ev.get("apply"):
        a = ev["apply"]
        L += ["## Changes", "", f"Workspace: {a['workspace_mode']}" + (f", branch `{a['branch']}`" if a["branch"] else "")
              + (f". {a['note']}" if a.get("note") else "") + ".", ""]
        L += ["Baseline before any change: " + ", ".join(
            f"{st['name']} {'passed' if st['ok'] else 'FAILED'} ({st['seconds']}s)" for st in a["baseline"]["steps"]) + ".", ""]
        red = next((st for st in a["baseline"]["steps"] if not st["ok"]), None)
        if red:
            L += [f"The baseline step `{red['name']}` failed before any change was made ({_md_escape(red['detail'])}). "
                  "Nothing was applied. The end of its output:", "",
                  "```text", (red.get("output") or "").strip()[-BASELINE_TAIL:] or "(the step produced no output)", "```", ""]
        plan_groups = {g["id"]: g for g in (ev["plan"] or {}).get("groups", [])}
        for g in list(plan_groups.values()):
            if g.get("fallback"):
                plan_groups[g["fallback"]["id"]] = g["fallback"]
        for g in a["groups"]:
            mark = {"kept": "KEPT", "unverified": "APPLIED, UNVERIFIED", "split": "FAILED, SPLIT AND RETRIED",
                    "rolled-back": "ROLLED BACK"}.get(g["outcome"], g["outcome"])
            L.append(f"### {g['group']} [{g['risk']}] {g['title']}: {mark}")
            L.append("")
            # only for a group made of lane changes: in a mixed group the note would speak for imported packages
            # too, and each lane change already says so in its own reason
            if g["changes"] and all(c.get("lane") == "dev-major" for c in g["changes"]):
                L.append(f"- {planmod.DEV_MAJOR}.")
            if any(c.get("lane") == "transitive-major" for c in g["changes"]):
                L.append(f"- {planmod.TRANSITIVE_MAJOR}.")
            for c in g["changes"]:
                L.append(f"- {c['package']} {c['current']} -> {c['target']} ({c['bump']}): clears {len(c['clears'])}, "
                         f"leaves {len(c['remaining'])}. {c['reason']}.")
                if partial_text(c):
                    L.append(f"  - {partial_text(c)}.")
            v = g.get("verification") or {}
            for st in v.get("steps", []):
                L.append(f"- {st['name']}: {'passed' if st['ok'] else 'FAILED'} in {st['seconds']}s ({_md_escape(st['detail'])})")
            if g["outcome"] == "unverified":
                L.append(f"- Applied but not verified: {g['reason']}. The steps above passed without exercising "
                         f"this change, so treat it as an unreviewed edit.")
            if g["outcome"] == "split":
                L.append(f"- Failed as a whole and was rolled back: {g['reason']}. Each retry below was applied "
                         f"and verified on its own; only the ones that passed were kept.")
                for t in g.get("retries", []):
                    L.append(f"  - {t.get('group') or 'no attempt'}: {', '.join(t['members'])}: "
                             f"{'rolled back' if t['outcome'] == 'rolled-back' else t['outcome']}"
                             + (f" ({t['seconds']}s)" if t.get("seconds") is not None else ""))
            if g["outcome"] == "rolled-back" and g.get("culprit"):
                L.append(f"- Culprit: {', '.join(g['culprit'])}. This is the package whose upgrade fails "
                         f"verification; the other members of the group were kept or tried separately.")
            if g["outcome"] in ("rolled-back", "split"):
                if g["outcome"] == "rolled-back":
                    L.append(f"- Rolled back because {g['reason']}.")
                bad = next((st for st in v.get("steps", []) if not st["ok"]), None)
                if bad and bad.get("output"):
                    L += ["", "```text", bad["output"].strip()[-1200:], "```"]
            if v.get("behaviour_diff"):
                L += ["", "Behaviour changed (informational):", "", "```diff", v["behaviour_diff"].strip()[-1500:], "```"]
            diff = g.get("diff") or plan_groups.get(g["group"], {}).get("diff")
            if diff:
                L += ["", "```diff", diff.strip(), "```"]
            L.append("")
    elif ev.get("plan"):
        L += ["## Planned changes (not applied)", ""]
        for g in ev["plan"]["groups"]:
            L.append(f"### {g['group'] if 'group' in g else g['id']} [{g['risk']}] {g['title']}")
            if g.get("kind") == "dev-major":
                L += ["", f"{planmod.DEV_MAJOR}."]
            if g.get("verified_by", "tests") != "tests":
                L += ["", "Verification: " + ("container smoke check only; without it this group is reported as "
                                              "applied, unverified." if g["verified_by"] == "smoke" else
                                              "nothing in apply exercises this file; it will be reported as "
                                              "applied, unverified.")]
            L += ["", "```diff", g["diff"].strip(), "```", ""]

    if ev.get("plan") and ev["plan"]["deferred"]:
        L += ["## Deferred at plan time", "", "Final state is in 'Still open after remediation' below.", "", "| package | version | findings | why |", "|---|---|---|---|"]
        for d in ev["plan"]["deferred"]:
            L.append(f"| {d['package']} | {d['version']} | {len(d['findings'])} | {_md_escape(d['reason'])} |")
        L.append("")
        held = sum(1 for d in ev["plan"]["deferred"] if "deferred by policy" in d["reason"])
        if held:
            L += [f"{held} of these are major upgrades of packages the import scan found no path to, deferred by "
                  "policy. `--dev-major` (or `policy.dev_major` in rollguard.json) plans each as its own risky "
                  "group: the project's tests run with it and a failure rolls it back.", ""]
        lane = sum(1 for d in ev["plan"]["deferred"] if "--transitive-major" in d["reason"])
        if lane:
            L += [f"{lane} of these are transitive npm packages whose only clean version is a major jump. "
                  "`--transitive-major` (or `policy.transitive_major` in rollguard.json) overrides each to that "
                  "version in one risky group per package.json: npm has to accept the regenerated lock, the tests "
                  "configured for that package.json decide, and a failure rolls it back.", ""]
        nofix = sum(1 for d in ev["plan"]["deferred"] if d["reason"].startswith("no fixed version"))
        if nofix:
            L += [f"{nofix} of these have no fixed version: nothing published is clear of their advisories, so no "
                  "upgrade or override can close them yet.", ""]
    if ev.get("residual_findings") is not None:
        L += ["## Still open after remediation", ""]
        if not ev["residual_findings"]:
            L.append("None.")
        for f in ev["residual_findings"]:
            L.append(f"- {f['priority']} {f['id']} {f['package']} {f['version']} (reach: {f['reach']['status']})")
        L.append("")
    partial = [(g, c) for g in (ev.get("apply") or {}).get("groups", []) if g["outcome"] in ("kept", "unverified")
               for c in g["changes"] if c.get("remaining")]
    if partial:
        L += ["## Partial fixes", "", "These upgrades were kept but do not clear every advisory of their package. "
              "The advisories named here are still open and are in the list above.", "",
              "| package | now at | still open | next version that clears them | why it was not chosen |", "|---|---|---|---|---|"]
        for g, c in partial:
            p = c.get("partial") or {}
            L.append(f"| {c['package']} | {c['target']} (from {c['current']}, {g['group']}) | {', '.join(c['remaining'])} | "
                     f"{p.get('next_version') or ('not known' if p.get('why_not') == planmod.UNREAD else 'none published')} {('(' + p['bump'] + ')') if p.get('bump') else ''} | "
                     f"{_md_escape(p.get('why_not', ''))} |")
        L.append("")
    left_out = (ev.get("scan_scope") or {}).get("excluded") or {}
    L += ["## Scan scope", ""]
    if left_out:
        L += ["Manifests in these directories were not scanned. They are counted in no number above. "
              "Scan one with `--include <directory>` or `scan.include` in rollguard.json, or all of them with "
              "`--no-default-excludes`.", ""]
        counts = (ev.get("scan_scope") or {}).get("excluded_advisories") or {}
        if counts:
            L += [f"These directories hold {sum(counts.values())} advisories that the headline number of "
                  f"{s['findings']} findings does not include. Nothing in them was planned, changed or fixed.", ""]
        else:
            L += ["The advisories in them were not counted.", ""]
        L += ["| directory | advisories not counted above | manifest files left out |", "|---|---|---|"]
        L += [f"| `{_md_escape(d)}/` | {counts.get(d, 'not counted')} | {', '.join(f'`{_md_escape(f)}`' for f in files[:8])}"
              f"{f' and {len(files) - 8} more' if len(files) > 8 else ''} |" for d, files in sorted(left_out.items())]
    else:
        L.append("Every manifest found below the project root was scanned; no directory was left out.")
    L.append("")
    notes = list(ev["notes"]) + list((ev.get("plan") or {}).get("notes", []))
    if notes:
        L += ["## Data sources and caveats", ""] + [f"- {n}" for n in notes] + [""]
    L += ["## Method", "",
          "Scores add CVSS severity (40), exploitation evidence from CISA KEV or FIRST EPSS (35), an import-level "
          "reachability hint (15) and exposure from rollguard.json (10); no import path halves the total. "
          "Every change was made in a separate workspace, verified with the project's own tests, a container "
          "smoke check where a Dockerfile exists, and a behaviour diff where configured. Failed groups were rolled "
          "back automatically; a failed group of several packages was then retried in halves and one package at "
          "a time, within a retry budget, keeping what passed and naming what failed. A group marked applied, unverified passed those steps without any of them "
          "exercising the changed file; it is not counted as kept. OpenVEX statements are in vex.openvex.json.", ""]
    return "\n".join(L)


def write_all(out_dir: Path, scan, the_plan=None, applied=None, residual=None, offline=False) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ev = evidence(scan, the_plan, applied, residual, offline)
    (out_dir / "evidence.json").write_text(json.dumps(ev, indent=2), encoding="utf-8")
    (out_dir / "report.md").write_text(markdown(ev), encoding="utf-8")
    (out_dir / "vex.openvex.json").write_text(json.dumps(vex.build(scan.config["name"], scan.findings, applied, residual),
                                                         indent=2), encoding="utf-8")
    (out_dir / "sbom.cdx.json").write_text(json.dumps(sbom.to_cyclonedx(scan.components, scan.config["name"]), indent=2),
                                           encoding="utf-8")
    return ev
