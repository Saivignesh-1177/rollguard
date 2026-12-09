"""apply: one group at a time, in a separate workspace, with automatic rollback.

Workspace modes:
  git   the project is inside a git repo with no uncommitted changes under
        it: `git worktree add -b rollguard/remediate-<stamp>`; every verified
        group becomes one commit on that branch, a failed group is rolled
        back from file snapshots (no `git reset`).
  copy  anything else: the project is copied to a temp directory and failed
        groups are rolled back from in-memory file snapshots.

The original working tree is only touched with --write, and only after every
kept group has passed verification. A group whose files nothing in the
verification exercised (a Dockerfile without the container smoke check, a
package.json the tests never install) is "unverified": it stays on the branch
and in the report as applied, unverified, and --write does not copy it.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import plan as planmod
from .sbom import SKIP_DIRS
from .verify import Verification, Verifier

GIT_ID = ["-c", "user.name=rollguard", "-c", "user.email=rollguard@localhost", "-c", "commit.gpgsign=false"]


def _git(args: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=check,
                          encoding="utf-8", errors="replace")


class Workspace:
    def __init__(self, root: Path, prefer_git: bool = True):
        self.root = Path(root).resolve()
        self.mode = "copy"
        self.branch = ""
        self.base = Path(tempfile.mkdtemp(prefix="rollguard-ws-"))
        self.note = ""
        top = None
        if prefer_git and shutil.which("git"):
            r = _git(["rev-parse", "--show-toplevel"], self.root, check=False)
            if r.returncode == 0:
                top = Path(r.stdout.strip()).resolve()
        if top is not None:
            dirty = _git(["status", "--porcelain", "--", "."], self.root, check=False).stdout.strip()
            if dirty:
                self.note = "uncommitted changes under the project, used copy mode so they are included"
                top = None
        if top is not None:
            stamp = time.strftime("%Y%m%d-%H%M%S")
            self.branch = f"rollguard/remediate-{stamp}"
            self.wt = self.base / "wt"
            _git(["worktree", "add", "-q", "-b", self.branch, str(self.wt), "HEAD"], top)
            self.top = top
            self.project = self.wt / self.root.relative_to(top)
            self.mode = "git"
        else:
            self.project = self.base / self.root.name
            shutil.copytree(self.root, self.project, ignore=shutil.ignore_patterns(*SKIP_DIRS))

    # snapshots work in both modes; git mode additionally commits
    def snapshot(self, rels: list[str]) -> dict[str, str | None]:
        snap = {}
        for rel in rels:
            p = self.project / rel
            snap[rel] = p.read_text(encoding="utf-8") if p.exists() else None
        return snap

    def restore(self, snap: dict[str, str | None]) -> None:
        for rel, text in snap.items():
            p = self.project / rel
            if text is None:
                p.unlink(missing_ok=True)
            else:
                p.write_text(text, encoding="utf-8", newline="")

    def commit(self, rels: list[str], message: str) -> str:
        if self.mode != "git":
            return ""
        existing = [r for r in rels if (self.project / r).exists()]
        _git(["add", "--", *existing], self.project)
        if not _git(["diff", "--cached", "--quiet"], self.project, check=False).returncode:
            return ""
        _git([*GIT_ID, "commit", "-q", "-m", message], self.project)
        return _git(["rev-parse", "--short", "HEAD"], self.project).stdout.strip()

    def close(self, keep: bool = False) -> None:
        if keep:
            return
        if self.mode == "git":
            _git(["worktree", "remove", "--force", str(self.wt)], self.top, check=False)
        shutil.rmtree(self.base, ignore_errors=True)


@dataclass
class GroupResult:
    group: str
    title: str
    risk: str
    outcome: str                         # kept | unverified | rolled-back
    changes: list[dict]
    verification: dict | None = None
    reason: str = ""
    commit: str = ""
    seconds: float = 0.0
    files: list[str] = field(default_factory=list)
    diff: str = ""


@dataclass
class ApplyResult:
    workspace_mode: str
    branch: str
    baseline: dict
    groups: list[GroupResult]
    written: list[str]
    seconds: float
    note: str = ""
    aborted: str = ""


def _touched(g: planmod.Group, project: Path) -> list[str]:
    rels = set(planmod.render(project, g.changes))
    for ch in g.changes:
        if ch.ecosystem == "npm":
            lock = (Path(ch.source).parent / "package-lock.json").as_posix()
            rels.add(lock)
        rels.update(ch.relock)   # uv.lock is regenerated by `uv lock`, so it is snapshotted and committed too
    return sorted(rels)


def unverified_reason(g: planmod.Group, ver: Verifier, v: Verification) -> str:
    """Why a group that passed every step that ran still was not checked, or "" when it was.

    Passing the project's tests says nothing about a file those tests never read. A Dockerfile is
    exercised only by the container smoke check of that Dockerfile; a package.json at the root of a
    Node project by npm install and the tests; a package.json anywhere else (a sub-project) only by
    the test command configured for it under "subprojects", after npm regenerated its lock.
    """
    ran = {s.name for s in v.steps}
    gaps = []
    for ch in g.changes:
        if ch.ecosystem == "docker":
            if ch.source != ver.cfg["smoke"].get("dockerfile", "Dockerfile"):
                gaps.append(f"{ch.source} is not the Dockerfile the container smoke check builds")
            elif "smoke" not in ran:
                gaps.append(f"{ch.source} is exercised only by the container smoke check, which did not run "
                            f"({ver.smoke_off})")
        elif ch.ecosystem == "npm":
            pj = (Path(ch.source).parent / "package.json").as_posix()
            d = ver.npm_dir(ch)
            if d is not None and d in ver.sub_tested:
                continue    # its lock was regenerated and the sub-project's own test command passed
            if d is not None and "sublock" in ran:
                gaps.append(f"npm regenerated {(Path(d) / 'package-lock.json').as_posix()} from the edited {pj}, but no "
                            f'test or build command is configured for that sub-project ("subprojects": {{"{d}": '
                            f'{{"test_command": [...]}}}} in rollguard.json), so nothing exercised it')
            elif d is not None:
                gaps.append(f"{pj} is not installed or tested by apply (it runs npm only for a package.json at the "
                            f"root of a Node project)")
            elif not ran & {"install", "tests"}:
                gaps.append(f"neither npm install nor the tests ran for {pj}")
    return "; ".join(dict.fromkeys(gaps))


def _try(ws: Workspace, ver: Verifier, g: planmod.Group, baseline_out: str | None, log) -> GroupResult:
    t0 = time.perf_counter()
    rels = _touched(g, ws.project)
    snap = ws.snapshot(rels)
    new = planmod.render(ws.project, g.changes)
    diff = planmod.unified_diff(ws.project, new)
    for rel, text in new.items():
        (ws.project / rel).write_text(text, encoding="utf-8", newline="")
    log(f"  {g.id} {g.title}: applied, verifying")
    v: Verification = ver.run(baseline_behaviour=baseline_out, with_smoke=True, changes=g.changes)
    gr = GroupResult(group=g.id, title=g.title, risk=g.risk, outcome="kept", changes=[c.__dict__ for c in g.changes],
                     verification=v.to_dict(), files=rels, diff=diff)
    if v.ok:
        gap = unverified_reason(g, ver, v)
        if gap:
            gr.outcome, gr.reason = "unverified", gap
        gr.commit = ws.commit(rels, f"rollguard {g.id}: {g.title}" + (" [applied, unverified]" if gap else "") + "\n\n"
                              + "\n".join(f"{c.package} {c.current} -> {c.target}; clears {', '.join(c.clears) or 'none'}"
                                          for c in g.changes) + (f"\n\nNot verified: {gap}" if gap else ""))
        log(f"  {g.id} " + (f"applied, unverified: {gap}" if gap else "kept") + (f" ({gr.commit})" if gr.commit else ""))
    else:
        bad = v.failed_step
        gr.outcome = "rolled-back"
        gr.reason = f"{bad.name} failed: {bad.detail}" if bad else "verification failed"
        ws.restore(snap)
        log(f"  {g.id} rolled back: {gr.reason}; reinstalling previous state")
        if ver.kind in ("python", "node"):
            ver.install()  # put the environment back to match the restored files
    gr.seconds = round(time.perf_counter() - t0, 2)
    return gr


def run_apply(root: Path, cfg: dict, the_plan: planmod.Plan, write: bool = False, prefer_git: bool = True,
              keep: bool = False, log=print, use_docker: bool | None = None, after=None,
              followup=None) -> ApplyResult:
    """followup(project_dir, next_index) -> list of extra groups planned from a rescan (npm overrides)."""
    t0 = time.perf_counter()
    ws = Workspace(root, prefer_git=prefer_git)
    log(f"workspace: {ws.mode} at {ws.project}" + (f" on branch {ws.branch}" if ws.branch else ""))
    try:
        ver = Verifier(ws.project, cfg, use_docker=use_docker, requirements=planmod.requirement_files(the_plan))
        if len(ver.requirements) > 1:
            log(f"install: requirements files, in order: {', '.join(ver.requirements)}")
        log("baseline: install, tests, smoke, behaviour")
        base = ver.run()
        res = ApplyResult(workspace_mode=ws.mode, branch=ws.branch, baseline=base.to_dict(), groups=[], written=[],
                          seconds=0.0, note=ws.note)
        if not base.ok:
            bad = base.failed_step
            res.aborted = f"baseline verification failed before any change ({bad.name}: {bad.detail}); " \
                          f"a change cannot be judged against a red baseline"
            log(res.aborted)
            res.seconds = round(time.perf_counter() - t0, 2)
            return res
        baseline_out = base.behaviour
        for g in the_plan.groups:
            gr = _try(ws, ver, g, baseline_out, log)
            res.groups.append(gr)
            if gr.outcome == "rolled-back" and g.fallback:
                log(f"  trying fallback {g.fallback.id}")
                res.groups.append(_try(ws, ver, g.fallback, baseline_out, log))
        if followup is not None:
            for g in followup(ws.project, len(the_plan.groups) + 1):
                log(f"second pass {g.id}: {g.title}")
                res.groups.append(_try(ws, ver, g, baseline_out, log))
                the_plan.groups.append(g)
        kept = sorted({f for gr in res.groups if gr.outcome == "kept" for f in gr.files})
        held = sorted({f for gr in res.groups if gr.outcome == "unverified" for f in gr.files} - set(kept))
        if after is not None:
            after(ws.project)
        if write and held:
            log(f"--write: not copying {len(held)} file(s) changed only by unverified groups: {', '.join(held)}")
        if write and kept:
            for rel in kept:
                src = ws.project / rel
                if src.exists():
                    dst = Path(root) / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src, dst)
                    res.written.append(rel)
            log(f"--write: copied {len(res.written)} verified file(s) into {root}")
        res.seconds = round(time.perf_counter() - t0, 2)
        return res
    finally:
        ws.close(keep=keep)
