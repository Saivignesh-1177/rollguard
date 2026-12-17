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

A group of several packages that fails is split and retried (see split_retry):
its members are tried again in halves, then one at a time, each on top of what
already passed. What passes is kept, what fails alone is rolled back and named
as the culprit. Every kept state is one that a full verification run passed.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import plan as planmod
from .sbom import SKIP_DIRS, normalize_pypi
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
            snap[rel] = planmod.read_exact(p) if p.exists() else None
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
    outcome: str                         # kept | unverified | rolled-back | split (see split_retry)
    changes: list[dict]
    verification: dict | None = None
    reason: str = ""
    commit: str = ""
    seconds: float = 0.0
    files: list[str] = field(default_factory=list)
    diff: str = ""
    culprit: list[str] = field(default_factory=list)    # packages that failed verification on their own
    retries: list[dict] = field(default_factory=list)   # outcome "split": every retry attempt, in order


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
    the test command configured for it under "subprojects", after npm regenerated its lock. A Python
    pin needs a Python project or a test command: a pyproject.toml that declares only development
    groups does not make one, so there apply has nothing to install or run.
    """
    ran = {s.name for s in v.steps}
    gaps = []
    for ch in g.changes:
        if ch.lane == "dev-major" and "tests" not in ran and ver.npm_dir(ch) not in ver.sub_tested:
            gaps.append(f"the dev-major lane leaves the major upgrade of {ch.package} to the tests, and no test step ran")
        if any(Path(lk).name == "poetry.lock" for lk in ch.relock) and not planmod.tests_use_poetry(ver.cfg):
            gaps.append("poetry regenerated the lock, but the tests did not install from poetry.lock (the install "
                        "step reads requirements files, pyproject.toml and uv.lock); a test_command that runs `poetry install`, "
                        "such as `poetry install` then `poetry run pytest`, has the new lock tested")
            continue
        if ch.ecosystem == "PyPI" and ver.kind != "python" and not ver.cfg.get("test_command"):
            gaps.append(f"apply found no Python project to install or test, so nothing exercised {ch.source}; a "
                        'test_command in rollguard.json, such as ["uv", "run", "pytest"], has it tested')
        elif ch.ecosystem == "docker":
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
    new = planmod.render(ws.project, g.changes, exact=True)
    diff = planmod.unified_diff(ws.project, new)
    for rel, text in new.items():
        (ws.project / rel).write_text(text, encoding="utf-8", newline="")
    log(f"  {g.id} {g.title}: applied, verifying")
    v: Verification = ver.run(baseline_behaviour=baseline_out, with_smoke=True, changes=g.changes,
                              resolve=g.coupled)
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


def units(g: planmod.Group) -> list[list[planmod.Change]]:
    """The parts of a group that can be retried on their own, in plan order.

    A coupled group is one unit: its packages only install together. Otherwise every package is a
    unit, and several changes of one package (the same pin in two places) stay together.
    """
    if g.coupled:
        return [list(g.changes)]
    by: dict[tuple, list] = {}
    for ch in g.changes:
        by.setdefault((ch.ecosystem, normalize_pypi(ch.package) if ch.ecosystem == "PyPI" else ch.package), []).append(ch)
    return list(by.values())


def _names(chunk: list[list[planmod.Change]]) -> list[str]:
    return list(dict.fromkeys(ch.package for unit in chunk for ch in unit))


def split_retry(ws: Workspace, ver: Verifier, g: planmod.Group, failed: GroupResult, baseline_out: str | None,
                log, cfg: dict) -> list[GroupResult]:
    """Retry the members of a failed group and keep the ones that pass. [] when there is nothing to split.

    The failed group is already rolled back. Its units are retried in halves, first half first; a
    half that fails is halved again until a single unit fails alone, which makes it the culprit.
    Each retry runs on top of everything kept so far and goes through the same apply, verify, keep
    or roll back step as a planned group, so the workspace only ever holds states that passed a full
    verification. The order depends only on the plan. "retry" in rollguard.json bounds the work:
    `max_attempts` verification runs and `max_seconds` per failed group; members not reached before
    the budget ran out stay rolled back and say so.
    """
    rc = cfg.get("retry") or {}
    us = units(g)
    if len(us) < 2 or not rc.get("split", True):
        return []
    max_attempts, max_seconds = int(rc.get("max_attempts", 8)), float(rc.get("max_seconds", 1800))
    t0 = time.perf_counter()
    out: list[GroupResult] = []
    used = 0
    log(f"  {g.id} splitting {len(us)} packages to find what failed (at most {max_attempts} retries, {max_seconds:.0f}s)")

    def sub_group(chunk) -> planmod.Group:
        chs = [ch for unit in chunk for ch in unit]
        return planmod.Group(id=f"{g.id}.{used}", title=f"retry of {g.id}: " + ", ".join(
            f"{c.package} {c.current} -> {c.target}" for c in chs), risk=g.risk, kind=g.kind, changes=chs,
            score=g.score, verified_by=g.verified_by, coupled=len(chunk) == 1 and len(chunk[0]) > 1)

    def go(chunk) -> None:
        nonlocal used
        spent = time.perf_counter() - t0
        if used >= max_attempts or spent >= max_seconds:
            why = (f"not retried: the retry budget for {g.id} was used up "
                   f"({used} of {max_attempts} attempts, {spent:.0f}s of {max_seconds:.0f}s); rolled back with the group")
            used_id = f"{g.id}.skipped{len([r for r in out if r.outcome == 'rolled-back' and not r.verification]) + 1}"
            chs = [ch for unit in chunk for ch in unit]
            out.append(GroupResult(group=used_id, title=f"not retried from {g.id}: " + ", ".join(_names(chunk)),
                                   risk=g.risk, outcome="rolled-back", changes=[c.__dict__ for c in chs], reason=why))
            failed.retries.append({"members": _names(chunk), "outcome": "skipped", "reason": why})
            log(f"  {g.id} {', '.join(_names(chunk))}: {why}")
            return
        used += 1
        r = _try(ws, ver, sub_group(chunk), baseline_out, log)
        failed.retries.append({"attempt": used, "group": r.group, "members": _names(chunk), "outcome": r.outcome,
                               "reason": r.reason, "seconds": r.seconds})
        if r.outcome != "rolled-back":
            out.append(r)
        elif len(chunk) == 1:
            r.culprit = _names(chunk)
            r.reason += ("; failed on its own" if not any(x.outcome != "rolled-back" for x in out) else
                         "; failed on top of the members already kept")
            out.append(r)
        else:
            mid = (len(chunk) + 1) // 2
            go(chunk[:mid])
            go(chunk[mid:])

    mid = (len(us) + 1) // 2
    go(us[:mid])
    go(us[mid:])
    failed.outcome = "split"
    culprits = [p for r in out for p in r.culprit]
    kept = [p for r in out if r.outcome != "rolled-back" for p in dict.fromkeys(c["package"] for c in r.changes)]
    failed.culprit = culprits
    failed.reason += f"; split and retried in {used} attempt(s): kept {', '.join(kept) or 'none'}" + (
        f"; culprit {', '.join(culprits)}" if culprits else "")
    if not any(r.outcome == "rolled-back" for r in out):
        failed.reason += ("; every member passed when retried, so the first failure did not reproduce "
                          "(flaky tests or an order effect)")
    log(f"  {g.id} split done: kept {', '.join(kept) or 'none'}; culprit {', '.join(culprits) or 'none found'}")
    return out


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
            rolled = gr.outcome == "rolled-back"    # read first: split_retry relabels a split group "split"
            split = split_retry(ws, ver, g, gr, baseline_out, log, cfg) if rolled else []
            res.groups += split
            if rolled and g.fallback:
                # the split may already have moved some packages; their fallback edits would match nothing
                moved = {c["package"] for r in split if r.outcome != "rolled-back" for c in r.changes}
                fb = g.fallback
                if moved:
                    fb = replace(fb, changes=[c for c in fb.changes if c.package not in moved])
                if fb.changes:
                    log(f"  trying fallback {fb.id}")
                    fr = _try(ws, ver, fb, baseline_out, log)
                    res.groups.append(fr)
                    # a fallback can hold fixes that do not depend on each other; one that fails must not take the rest down
                    if fr.outcome == "rolled-back":
                        res.groups += split_retry(ws, ver, fb, fr, baseline_out, log, cfg)
                else:
                    log(f"  fallback {fb.id} not tried: the split already kept every package it would move")
        if followup is not None:
            for g in followup(ws.project, len(the_plan.groups) + 1):
                log(f"second pass {g.id}: {g.title}")
                gr = _try(ws, ver, g, baseline_out, log)
                res.groups.append(gr)
                res.groups += split_retry(ws, ver, g, gr, baseline_out, log, cfg) if gr.outcome == "rolled-back" else []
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
