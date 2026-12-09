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

from rollguard import __version__, cli  # noqa: E402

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
