"""GitHub Actions entry point: python -m rollguard.gha

Reads its settings from ROLLGUARD_* environment variables (set by action.yml from
the action inputs, never interpolated into a shell line), runs one mode over
one or more project directories, and writes a job summary and step outputs.

  scan   findings only; no project code runs
  plan   findings and the grouped upgrade plan; no project code runs
  apply  applies each group in a separate git worktree, runs the project's
         installer and tests, rolls back failures; the checkout is not changed
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, cli, config

MODES = ("scan", "plan", "apply")
ORDER = ["P1", "P2", "P3", "P4"]
UNTRUSTED_EVENTS = ("pull_request_target", "workflow_run", "issue_comment")


def slug(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", path.strip("./\\")).strip("-") or "root"


def split_paths(raw: str) -> list[str]:
    return [p for p in (line.strip() for line in (raw or "").replace(",", "\n").splitlines()) if p] or ["."]


def run_one(mode: str, path: str, out_dir: Path, extra: list[str]) -> dict:
    """Run one mode on one directory and return {path, exit, evidence, error, report_dir}."""
    out_dir.mkdir(parents=True, exist_ok=True)
    argv = {"scan": ["scan", path, "--json", str(out_dir / "evidence.json"), "--sbom", str(out_dir / "sbom.cdx.json")],
            "plan": ["report", path, "--out-dir", str(out_dir)],
            "apply": ["apply", path, "--out-dir", str(out_dir)]}[mode] + extra
    res = {"path": path, "report_dir": str(out_dir), "exit": 0, "error": "", "evidence": None}
    try:
        a = cli.build_parser().parse_args(argv)    # not cli.main, which prints a settings error and drops it
        res["exit"] = a.fn(a)
    except SystemExit as e:                      # argparse or a deliberate exit
        res["exit"], res["error"] = (e.code if isinstance(e.code, int) else 1), "rollguard exited early"
    except Exception as e:                       # a failure of rollguard itself; report it, keep going
        res["exit"], res["error"] = 3, f"{type(e).__name__}: {e}"
    ev = out_dir / "evidence.json"
    if ev.exists():
        with contextlib.suppress(ValueError):
            res["evidence"] = json.loads(ev.read_text(encoding="utf-8"))
    return res


def open_findings(ev: dict) -> list[dict]:
    """Findings that still stand: the rescan after apply when there is one, else the scan."""
    residual = ev.get("residual_findings")
    return residual if residual is not None else ev.get("findings") or []


def trips(ev: dict | None, fail_on: str) -> bool:
    if not ev or fail_on not in ORDER:
        return False
    limit = ORDER.index(fail_on)
    return any(ORDER.index(f["priority"]) <= limit for f in open_findings(ev) if f.get("priority") in ORDER)


def totals(results: list[dict]) -> dict:
    t = {"findings": 0, "findings-remaining": 0, "findings-fixed": 0, "groups-planned": 0, "groups-kept": 0,
         "groups-unverified": 0,
         "groups-rolled-back": 0, "highest-priority": ""}
    for r in results:
        ev = r["evidence"]
        if not ev:
            continue
        s = ev["summary"]
        t["findings"] += s.get("findings", 0)
        t["findings-remaining"] += len(open_findings(ev))
        t["findings-fixed"] += s.get("findings_fixed", 0)
        t["groups-planned"] += s.get("groups_planned", 0)
        t["groups-kept"] += s.get("groups_kept", 0)
        t["groups-unverified"] += s.get("groups_unverified", 0)
        t["groups-rolled-back"] += s.get("groups_rolled_back", 0)
        for p in ORDER:
            if any(f.get("priority") == p for f in open_findings(ev)):
                if not t["highest-priority"] or ORDER.index(p) < ORDER.index(t["highest-priority"]):
                    t["highest-priority"] = p
                break
    return t


def _cell(s) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def summary_md(mode: str, results: list[dict], fail_on: str = "", top: int = 10) -> str:
    L = [f"## Rollguard {mode}", "", f"rollguard {__version__}, mode `{mode}`"
         + (f", failing on {fail_on} or higher" if fail_on else "") + ".", ""]
    if mode == "apply":
        L += ["| path | found | groups kept | applied, unverified | rolled back | fixed (rescan) | still open | result |",
              "|---|---|---|---|---|---|---|---|"]
    elif mode == "plan":
        L += ["| path | components | findings | P1 | P2 | P3 | P4 | groups planned | deferred |", "|---|---|---|---|---|---|---|---|---|"]
    else:
        L += ["| path | components | findings | P1 | P2 | P3 | P4 |", "|---|---|---|---|---|---|---|"]
    for r in results:
        ev = r["evidence"]
        if not ev:
            L.append(f"| `{_cell(r['path'])}` | rollguard failed: {_cell(r['error'] or 'no evidence written')} |")
            continue
        s, bp = ev["summary"], ev["summary"]["by_priority"]
        if mode == "apply":
            state = f"aborted: {s['aborted']}" if s.get("aborted") else (r["error"] or "ok")
            L.append(f"| `{_cell(r['path'])}` | {s['findings']} | {s.get('groups_kept', 0)} | "
                     f"{s.get('groups_unverified', 0)} | {s.get('groups_rolled_back', 0)} | "
                     f"{s.get('findings_fixed', 'n/a')} | {s.get('findings_remaining', 'n/a')} | {_cell(state)} |")
        else:
            row = f"| `{_cell(r['path'])}` | {s['components']} | {s['findings']} | {bp['P1']} | {bp['P2']} | {bp['P3']} | {bp['P4']} |"
            if mode == "plan":
                row += f" {s.get('groups_planned', 0)} | {s.get('deferred', 0)} |"
            L.append(row)
    for r in results:
        ev = r["evidence"]
        if not ev:
            continue
        groups = (ev.get("apply") or {}).get("groups") or []
        if groups:
            L += ["", f"### Groups in `{r['path']}`", "", "| group | change | risk | outcome | why |", "|---|---|---|---|---|"]
            L += [f"| {g['group']} | {_cell(g['title'])} | {g['risk']} | {g['outcome']} | {_cell(g.get('reason', ''))[:300]} |"
                  for g in groups]
        elif mode == "plan" and (ev.get("plan") or {}).get("groups"):
            L += ["", f"### Planned groups in `{r['path']}` (not applied)", "", "| group | change | risk |", "|---|---|---|"]
            L += [f"| {g['id']} | {_cell(g['title'])} | {g['risk']} |" for g in ev["plan"]["groups"]]
        found = open_findings(ev)
        if found:
            L += ["", f"### Open findings in `{r['path']}` (top {min(top, len(found))} of {len(found)})", "",
                  "| priority | score | advisory | package | version | reachability |", "|---|---|---|---|---|---|"]
            L += [f"| {f['priority']} | {f['score']} | {f['id']} | {_cell(f['package'])} | {_cell(f['version'])} | "
                  f"{(f.get('reach') or {}).get('status', '')} |" for f in found[:top]]
    L += ["", "Reachability is import-level: it means a static import path exists, nothing more. "
          "The full report is in the report directory (see the `report-dir` output)."]
    return "\n".join(L) + "\n"


def pr_body(r: dict) -> str:
    ev = r["evidence"]
    s = ev["summary"]
    L = [f"Rollguard applied {s.get('groups_kept', 0)} upgrade group(s) under `{r['path']}` and kept only those that passed "
         "install and the project's tests in a separate worktree. "
         f"{s.get('groups_rolled_back', 0)} group(s) failed verification and were rolled back."
         + (f" {s['groups_unverified']} group(s) are on this branch as applied, unverified: no test or smoke check "
            "exercised the files they change, so review those by hand." if s.get("groups_unverified") else ""), "",
         f"- findings before: {s['findings']}", f"- fixed, confirmed by a rescan: {s.get('findings_fixed', 'n/a')}",
         f"- still open: {s.get('findings_remaining', 'n/a')}", "", "| group | change | outcome | why |", "|---|---|---|---|"]
    L += [f"| {g['group']} | {_cell(g['title'])} | {g['outcome']} | {_cell(g.get('reason', ''))[:300]} |"
          for g in ev["apply"]["groups"]]
    L += ["", "Review the diff like any other dependency change. This pull request was opened by the rollguard action "
          "because the workflow set `open-pull-request: true`."]
    return "\n".join(L) + "\n"


def main(env: dict | None = None) -> int:
    env = config.legacy_env(os.environ if env is None else env)
    mode = (env.get("ROLLGUARD_MODE") or "scan").strip().lower()
    if mode not in MODES:
        print(f"::error::mode must be one of {', '.join(MODES)}, got {mode!r}")
        return 2
    fail_on = (env.get("ROLLGUARD_FAIL_ON") or "").strip().upper()
    if fail_on and fail_on not in ORDER:
        print(f"::error::fail-on must be empty or one of {', '.join(ORDER)}, got {fail_on!r}")
        return 2
    if mode == "apply" and env.get("GITHUB_EVENT_NAME") in UNTRUSTED_EVENTS:
        print(f"::error::apply runs the project's installer and tests, so this action refuses it on "
              f"{env['GITHUB_EVENT_NAME']} events, where the workflow holds secrets or a write token "
              "and may be looking at code from a fork. Use scan or plan there.")
        return 2
    # Default outside the checkout: untracked report files would make the tree dirty, and apply
    # then falls back to a temp copy with no branch to open a pull request from.
    report_dir = Path(env.get("ROLLGUARD_REPORT_DIR") or
                      Path(env.get("RUNNER_TEMP") or tempfile.gettempdir()) / "rollguard-report").resolve()
    paths = split_paths(env.get("ROLLGUARD_PATHS", "."))
    extra: list[str] = []
    if (env.get("ROLLGUARD_OFFLINE") or "").lower() == "true":
        extra.append("--offline")
    if env.get("ROLLGUARD_CACHE"):
        extra += ["--cache", env["ROLLGUARD_CACHE"]]
    if (env.get("ROLLGUARD_NO_SYFT") or "true").lower() == "true":
        extra.append("--no-syft")
    if mode == "apply" and (env.get("ROLLGUARD_NO_DOCKER") or "").lower() == "true":
        extra.append("--no-docker")

    results = []
    for i, path in enumerate(paths):
        if not Path(path).is_dir():
            results.append({"path": path, "report_dir": "", "exit": 3, "error": "not a directory", "evidence": None})
            continue
        if mode == "apply" and i:
            time.sleep(1.1)      # worktree branch names carry a timestamp to the second
        sub = report_dir if len(paths) == 1 else report_dir / slug(path)
        print(f"::group::rollguard {mode} {path}")
        results.append(run_one(mode, path, sub, extra))
        print("::endgroup::")

    md = summary_md(mode, results, fail_on)
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "summary.md").write_text(md, encoding="utf-8")
    (report_dir / "results.json").write_text(json.dumps(
        [{k: v for k, v in r.items() if k != "evidence"} | {"summary": (r["evidence"] or {}).get("summary")} for r in results],
        indent=2), encoding="utf-8")
    branches = []
    for r in results:
        ap = (r["evidence"] or {}).get("apply") or {}
        if ap.get("branch") and any(g["outcome"] in ("kept", "unverified") and g.get("commit") for g in ap.get("groups", [])):
            body = Path(r["report_dir"]) / "pr-body.md"
            body.write_text(pr_body(r), encoding="utf-8")
            branches.append(f"{ap['branch']}\t{body}\t{r['path']}")
    (report_dir / "branches.tsv").write_text("\n".join(branches) + ("\n" if branches else ""), encoding="utf-8")

    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md)
    else:
        print(md)
    out = totals(results) | {"report-dir": str(report_dir), "branches": str(len(branches))}
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.writelines(f"{k}={v}\n" for k, v in out.items())

    broken = [r for r in results if r["exit"] == 3 or r["evidence"] is None]
    for r in broken:
        print(f"::error::rollguard failed on {r['path']}: {r['error'] or 'no evidence written'}")
    aborted = [r for r in results if ((r["evidence"] or {}).get("summary") or {}).get("aborted")]
    for r in aborted:
        print(f"::error::apply aborted on {r['path']}: {r['evidence']['summary']['aborted']}")
    tripped = [r["path"] for r in results if trips(r["evidence"], fail_on)]
    if tripped:
        print(f"::error::open findings at {fail_on} or higher in: {', '.join(tripped)}")
    return 3 if broken else 2 if aborted else 1 if tripped else 0


if __name__ == "__main__":
    sys.exit(main())
