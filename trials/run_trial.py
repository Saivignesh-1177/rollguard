"""Run one field trial: scan, plan, apply and verify Rollguard on a checked-out project.

Meant for a GitHub-hosted runner (see .github/workflows/trials.yml), never a laptop:
apply installs the project's dependencies and runs its tests.

    python trials/run_trial.py --candidate '<json>' --project project --out result [--steps scan,plan,apply,verify]

Writes <out>/result.json plus each step's log and evidence. Rollguard's own failures
(exceptions, crashes) are caught per step and recorded, so one broken step still
leaves a result for the report.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import platform
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rollguard import __version__, cli, plan  # noqa: E402

STEPS = ("scan", "plan", "apply", "verify")
SCHEMA = 1


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git(project: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=project, capture_output=True, text=True, timeout=60).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def write_config(cand: dict, path: Path) -> None:
    """rollguard.json for the trial, kept outside the checkout so the tree stays clean for a git worktree."""
    # install: false skips Rollguard's own install step (first requirements*.txt plus pyproject
    # dependencies) for projects where that guess is wrong; the test command then installs everything
    cfg = {"name": cand["repo"], "install": str(cand.get("install", "true")).lower() != "false"}
    if cand.get("test"):
        # {python} is replaced by the workspace venv's interpreter; bash sees it as $0.
        cfg["test_command"] = ["bash", "-c", 'PY="$0"; set -eu; ' + cand["test"], "{python}"]
    # opt-ins: a directory the default scope leaves out (an example app with its own lock), the
    # dev-major and transitive-major lanes, a larger retry budget for groups that fail and are split
    if cand.get("include"):
        cfg["scan"] = {"include": cand["include"].split()}
    lanes = {k: True for k in ("dev_major", "transitive_major") if str(cand.get(k, "false")).lower() == "true"}
    if lanes:
        cfg["policy"] = lanes
    if cand.get("retries"):
        cfg["retry"] = {"max_attempts": int(cand["retries"])}
    path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def run_step(name: str, argv: list[str], out: Path) -> dict:
    buf = io.StringIO()
    t0 = time.monotonic()
    step = {"exit": 0, "seconds": 0.0, "error": ""}
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            step["exit"] = cli.main(argv)
        except SystemExit as e:
            step["exit"] = e.code if isinstance(e.code, int) else 1
            step["error"] = f"exited early: {e.code}"
        except Exception as e:  # noqa: BLE001 - a crash of rollguard itself is a trial result
            step["exit"] = 3
            step["error"] = f"{type(e).__name__}: {e}"
            buf.write(traceback.format_exc())
    step["seconds"] = round(time.monotonic() - t0, 2)
    (out / f"{name}.log").write_text(buf.getvalue(), encoding="utf-8")
    return step


def load(path: Path) -> dict | None:
    with contextlib.suppress(OSError, ValueError):
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def summarize(result: dict, scan_ev: dict | None, plan_ev: dict | None, apply_ev: dict | None) -> None:
    ev = scan_ev or plan_ev or apply_ev
    if ev:
        s = ev["summary"]
        comps = ev.get("components")
        result["scan"] = {"components": s.get("components", 0), "findings": s.get("findings", 0),
                          "by_priority": s.get("by_priority", {}), "in_kev": s.get("in_kev", 0),
                          "notes": ev.get("notes", [])[:20]}
        if comps is not None:
            result["scan"]["pinned"] = sum(1 for c in comps if c.get("version"))
    pe = plan_ev or apply_ev
    if pe and pe.get("plan"):
        p = pe["plan"]
        result["plan"] = {"groups": [{"id": g["id"], "title": g["title"], "risk": g["risk"]} for g in p.get("groups", [])],
                          "deferred": [{"package": d["package"], "version": d["version"], "reason": d["reason"]}
                                       for d in p.get("deferred", [])],
                          "notes": p.get("notes", [])[:20]}
    if apply_ev and apply_ev.get("apply"):
        a, s = apply_ev["apply"], apply_ev["summary"]
        bad = next((st for st in a.get("baseline", {}).get("steps", []) if not st.get("ok")), None)
        result["apply"] = {
            "workspace_mode": a.get("workspace_mode", ""),
            "aborted": a.get("aborted", ""),
            "baseline_failed_step": (bad or {}).get("name", ""),
            "groups": [{"group": g["group"], "title": g["title"], "risk": g["risk"], "outcome": g["outcome"],
                        "reason": (g.get("reason") or "")[:500], "seconds": g.get("seconds")} for g in a.get("groups", [])],
            "findings_fixed": s.get("findings_fixed"),
            "findings_remaining": s.get("findings_remaining"),
            "new_findings_introduced": s.get("new_findings_introduced"),
            "seconds": a.get("seconds"),
        }


DEFERRAL_CATEGORY = (       # first match wins; the text is what plan.py writes as the deferral reason
    ("deferred_policy", ("deferred by policy", "the dev-major lane is on, but nothing in apply tests")),
    ("blocked", ("no released version clears these advisories within the constraints", "co-upgrade not possible")),
    ("no_fixed_version", ("no fixed version: ",)),
    # a package another package pulls in: mostly npm packages whose clean version is a major jump, which
    # the overrides pass makes only in the opt-in transitive-major lane, or is a prerelease or deprecated,
    # or could not be looked up. Not a lock Rollguard cannot handle.
    ("transitive", ("transitive dependency",)),
    ("unsupported", ("is not installed", "does not regenerate", "could not be edited in place",
                     "release line", "no newer tag", "build ARG", "`poetry update` does not make")),
)


CLEAR_AT = "the lowest version clear of these advisories is"    # a fix exists even when the advisory names none


def categorize(ev: dict) -> tuple[dict, list[dict]]:
    """Put every advisory of one apply run into one category: ({category: count}, culprits).

    Works from apply's evidence.json. "fixed" is the rescan's count: an advisory is still open when
    the rescan finds it on the same package in the same manifest, at the old version or at the
    version an upgrade moved the package to (the pairing rule of prioritize.reconcile). Each one is
    placed by the first rule that applies: its package's upgrade was rolled back; a kept upgrade
    left this advisory on the new version (partial, or no fixed version when nothing published
    clears it); the plan deferred the package (policy, blocked by other pins, no fixed version,
    transitive dependency, unsupported ecosystem); no fixed version is published; otherwise "other".
    fixed + every open category = advisories found, so no advisory is counted twice or dropped.
    """
    s = ev.get("summary") or {}
    found = ev.get("findings") or []
    after = list(ev.get("residual_findings") or [])
    cat = {"advisories": len(found), "fixed": 0, "fixed_unverified": 0, "rolled_back": 0, "deferred_policy": 0,
           "blocked": 0, "transitive": 0, "unsupported": 0, "no_fixed_version": 0, "partial": 0, "other": 0,
           "new": s.get("new_findings_introduced") or 0, "excluded": None}
    scope = ev.get("scan_scope") or {}
    if scope.get("excluded_advisories"):
        cat["excluded"] = sum(scope["excluded_advisories"].values())
    elif not scope.get("excluded"):
        cat["excluded"] = 0
    groups = [g for g in ((ev.get("apply") or {}).get("groups") or []) if g.get("outcome") != "split"]
    state: dict[tuple, set] = {}        # (package, version before) -> outcomes of the groups that touched it
    leaves: dict[tuple, set] = {}       # (package, version before) -> advisories a kept change leaves open
    nofix: dict[tuple, set] = {}        # the part of `leaves` that no published version clears
    for g in groups:
        for c in g.get("changes") or []:
            for v in str(c.get("current", "")).split(","):
                key = (c["package"].lower(), v)
                state.setdefault(key, set()).add(g["outcome"])
                if g["outcome"] in ("kept", "unverified"):
                    leaves.setdefault(key, set()).update(c.get("remaining") or [])
                    if c.get("partial") and not c["partial"].get("next_version") and \
                            c["partial"].get("why_not") != plan.UNREAD:
                        nofix.setdefault(key, set()).update(c.get("remaining") or [])
    deferred = {}
    for d in ((ev.get("plan") or {}).get("deferred") or []):
        deferred.setdefault((d["package"].lower(), d["version"]), d.get("reason", ""))

    def same(a: dict, b: dict) -> bool:
        return (a["package"].lower(), a["source"]) == (b["package"].lower(), b["source"]) and \
            bool(set(a.get("ids") or [a["id"]]) & set(b.get("ids") or [b["id"]]))

    open_now: dict[int, dict] = {}      # index in found -> the rescan finding it is paired with
    for i, f in enumerate(found):       # first the copies that did not move, so a moved copy cannot take their place
        hit = next((r for r in after if same(f, r) and r["version"] == f["version"]), None)
        if hit is not None:
            after.remove(hit)
            open_now[i] = hit
    for i, f in enumerate(found):       # then the copies an upgrade moved to a version that still has the advisory
        if i not in open_now:
            hit = next((r for r in after if same(f, r)), None)
            if hit is not None:
                after.remove(hit)
                open_now[i] = hit

    for i, f in enumerate(found):
        key = (f["package"].lower(), f["version"])
        hit = open_now.get(i)
        if hit is None:
            cat["fixed"] += 1
            if "unverified" in state.get(key, set()) and "kept" not in state.get(key, set()):
                cat["fixed_unverified"] += 1
            continue
        outcomes = state.get(key, set())
        reason = deferred.get(key, "")
        if "rolled-back" in outcomes and not outcomes & {"kept", "unverified"}:
            cat["rolled_back"] += 1
        elif set(f.get("ids") or [f["id"]]) & nofix.get(key, set()):
            cat["no_fixed_version"] += 1    # the best version was applied; nothing published clears this one
        elif set(f.get("ids") or [f["id"]]) & leaves.get(key, set()) or \
                (hit["version"] != f["version"] and outcomes & {"kept", "unverified"}):
            cat["partial"] += 1
        elif not f.get("fixed_in") and not outcomes and plan.UNREAD not in reason and CLEAR_AT not in reason:
            cat["no_fixed_version"] += 1
        else:
            cat[next((name for name, words in DEFERRAL_CATEGORY if any(w in reason for w in words)), "other")] += 1
    culprits = [{"group": g["group"], "packages": g.get("culprit") or sorted({c["package"] for c in g.get("changes") or []}),
                 "reason": (g.get("reason") or "")[:500]} for g in groups if g.get("outcome") == "rolled-back"]
    return cat, culprits


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidate", required=True, help="candidate entry as JSON (one item of trials/candidates.yml)")
    ap.add_argument("--project", type=Path, required=True, help="checkout of the candidate repository")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--steps", default=",".join(STEPS))
    ap.add_argument("--offline", action="store_true", help="replay recorded advisory data (tests only)")
    ap.add_argument("--cache", type=Path, default=None)
    a = ap.parse_args(argv)

    cand = json.loads(a.candidate)
    steps = [s for s in a.steps.split(",") if s in STEPS]
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    root = a.project.resolve()
    project = (root / cand.get("path", ".")).resolve()
    cfg = out / "rollguard.json"
    write_config(cand, cfg)
    common = ["--config", str(cfg), "--no-syft", "--no-images"] + (["--offline"] if a.offline else []) + \
             (["--cache", str(a.cache)] if a.cache else [])

    result = {"schema": SCHEMA, "repo": cand["repo"], "ref": cand.get("ref", ""), "path": cand.get("path", "."),
              "commit": git(root, "rev-parse", "HEAD"), "rollguard_version": __version__,
              "python": platform.python_version(), "started": now(), "steps": {}, "rollguard_errors": []}
    status_before = git(root, "status", "--porcelain")

    if "scan" in steps:
        result["steps"]["scan"] = run_step("scan", ["scan", str(project), "--json", str(out / "scan.json")] + common, out)
    if "plan" in steps:
        result["steps"]["plan"] = run_step("plan", ["report", str(project), "--out-dir", str(out / "plan")] + common, out)
    if "apply" in steps:
        result["steps"]["apply"] = run_step("apply", ["apply", str(project), "--out-dir", str(out / "apply"),
                                                      "--no-docker"] + common, out)
    scan_ev, plan_ev, apply_ev = load(out / "scan.json"), load(out / "plan" / "evidence.json"), load(out / "apply" / "evidence.json")
    summarize(result, scan_ev, plan_ev, apply_ev)
    if apply_ev and apply_ev.get("residual_findings") is not None:
        result["categories"], result["culprits"] = categorize(apply_ev)
    # the failing baseline step's output tail, so a red baseline can be diagnosed from the artifact
    bad = next((st for st in ((apply_ev or {}).get("apply") or {}).get("baseline", {}).get("steps", [])
                if not st.get("ok")), None)
    if bad:
        (out / "baseline.log").write_text(f"{bad.get('name')}: {bad.get('detail')}\n{bad.get('output') or ''}\n",
                                          encoding="utf-8")

    if "verify" in steps:
        # Two checks: the candidate checkout is exactly as cloned, and (after apply) a rescan of the
        # remediated workspace introduced no new findings.
        t0 = time.monotonic()
        problems = []
        if git(root, "status", "--porcelain") != status_before:
            problems.append("the candidate checkout changed during the trial")
        if apply_ev and (apply_ev["summary"].get("new_findings_introduced") or 0) > 0:
            problems.append(f"{apply_ev['summary']['new_findings_introduced']} new findings after apply")
        result["steps"]["verify"] = {"exit": 1 if problems else 0, "seconds": round(time.monotonic() - t0, 2),
                                     "error": "; ".join(problems)}

    # error is set only for a crash or early exit of rollguard, or a failed verify check;
    # findings, rollbacks and a red baseline are results, not rollguard errors
    result["rollguard_errors"] += [{"step": n, "error": st["error"]} for n, st in result["steps"].items() if st["error"]]
    if "plan" in steps and not plan_ev and not any(e["step"] == "plan" for e in result["rollguard_errors"]):
        result["rollguard_errors"].append({"step": "plan", "error": "no evidence.json written"})
    result["finished"] = now()
    (out / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("repo", "commit", "steps", "rollguard_errors")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
