"""Verification: install, run the project's tests, smoke test the container,
and diff observable behaviour. Each step returns a StepResult with timing and
the tail of its output, which goes straight into the evidence report.
"""
from __future__ import annotations

import contextlib
import difflib
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import sbom, versions
from .dockerimg import docker_available

TAIL = 1500
_HOME = str(Path.home())


def scrub(text: str, workspace: Path | None = None) -> str:
    """Keep local paths (user name, temp dirs) out of evidence that may be shared."""
    if workspace is not None:
        for form in {str(workspace), str(workspace).replace("\\", "/")}:
            text = text.replace(form, "<workspace>")
    for form in {_HOME, _HOME.replace("\\", "/")}:
        text = text.replace(form, "~")
    return text


@dataclass
class StepResult:
    name: str
    ok: bool
    seconds: float
    detail: str = ""
    output: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Verification:
    ok: bool
    steps: list[StepResult] = field(default_factory=list)
    behaviour: str | None = None   # captured stdout of behaviour_command
    behaviour_diff: str = ""

    def to_dict(self) -> dict:
        return {"ok": self.ok, "steps": [s.to_dict() for s in self.steps], "behaviour_diff": self.behaviour_diff}

    @property
    def failed_step(self) -> StepResult | None:
        return next((s for s in self.steps if not s.ok), None)


def _run(name: str, argv: list[str], cwd: Path, timeout: int = 900, env: dict | None = None) -> StepResult:
    t0 = time.perf_counter()
    try:
        r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout, encoding="utf-8",
                           errors="replace", env=env)
        out = scrub(r.stdout + r.stderr, cwd)
        return StepResult(name, r.returncode == 0, round(time.perf_counter() - t0, 2),
                          f"exit {r.returncode}: {' '.join([Path(argv[0]).stem] + argv[1:6])}", out[-TAIL:])
    except subprocess.TimeoutExpired as e:
        tail = e.output if isinstance(e.output, str) else (e.output or b"").decode("utf-8", "replace")
        return StepResult(name, False, round(time.perf_counter() - t0, 2),
                          f"timed out after {timeout}s: {' '.join([Path(argv[0]).stem] + argv[1:6])}"
                          + (' (raise "test_timeout" or pass --test-timeout)' if name == "tests" else ""),
                          scrub(tail, cwd)[-TAIL:])
    except OSError as e:
        return StepResult(name, False, round(time.perf_counter() - t0, 2), f"{type(e).__name__}: {e}")


class IsolationError(RuntimeError):
    """The virtual environment could not be made, so nothing may run in its place."""


class Verifier:
    def __init__(self, project: Path, cfg: dict, use_docker: bool | None = None,
                 requirements: list[str] | None = None):
        self.project = Path(project)
        self.cfg = cfg
        self.group_lines: set[int] = set()   # lines of development group pins in pyproject.toml that the plan edited
        self.kind = "python" if any(self.project.glob("requirements*.txt")) else \
            "node" if (self.project / "package.json").exists() else \
            "python" if self._pyproject_deps() else "other"
        self.venv = self.project / ".rollguard-venv"
        self.test_timeout = int(cfg.get("test_timeout") or 1800)
        smoke = cfg["smoke"]
        dockerfile = self.project / smoke.get("dockerfile", "Dockerfile")
        want = smoke.get("enabled", "auto")
        self.smoke_on = dockerfile.exists() and (want is True or (want == "auto" and (
            use_docker if use_docker is not None else docker_available())))
        self.smoke_off = "" if self.smoke_on else (
            f"there is no {smoke.get('dockerfile', 'Dockerfile')}" if not dockerfile.exists() else
            "smoke.enabled is false" if want is False else "docker was not available or --no-docker was given")
        self.npm = shutil.which("npm") or "npm"
        self.sub_tested: set[str] = set()   # sub-project directories whose own test command passed in the last run
        self.requirements = self._requirement_files(requirements or [])
        if self.requirements and self.kind == "other":
            self.kind = "python"

    # ------------------------------------------------------------- helpers
    def _pyproject_deps(self) -> list[str]:
        """PEP 621 dependency strings (optional groups too, since tests often need them).

        Development groups ([dependency-groups], [tool.uv] dev-dependencies) are installed by the
        project's own tooling, and two groups may not fit in one environment, so of those only the
        pins a group of the plan edited are added: an edited pin is really installed before the
        tests run. Entries starting with "-" are dropped so none can be read by pip as an option.
        """
        path = self.project / "pyproject.toml"
        if not path.is_file():
            return []
        skip = sbom.pyproject_group_lines(path) - self.group_lines
        return [e.strip() for line, e, _ in sbom.pyproject_entries(path)
                if line not in skip and e.strip() and not e.strip().startswith("-")]

    def _includes(self, rel: str, seen: set | None = None) -> set[str]:
        """Requirements files that `rel` pulls in with -r, at any depth, relative to the project."""
        seen = seen if seen is not None else set()
        path = self.project / rel
        if not path.is_file():
            return seen
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split(" #", 1)[0].strip()
            for flag in ("-r", "--requirement"):
                if line.startswith(flag + " ") or line.startswith(flag + "="):
                    inc = (Path(rel).parent / line[len(flag):].lstrip(" =").strip()).as_posix()
                    inc = os.path.normpath(inc).replace("\\", "/")
                    if inc not in seen and inc != rel:
                        seen.add(inc)
                        self._includes(inc, seen)
        return seen

    def _requirement_files(self, touched: list[str]) -> list[str]:
        """Requirements files the install step installs, in a stable order.

        The first requirements*.txt in the project root, as before, then every requirements file
        the plan changes, sorted. A file another one already includes with -r is left to pip.
        "install_requirements" in rollguard.json replaces the whole list.
        """
        explicit = self.cfg.get("install_requirements")
        if explicit:
            return [str(x) for x in explicit]
        root = sorted(p.name for p in self.project.glob("requirements*.txt"))[:1]
        want = root + sorted(t for t in set(touched) if t not in root and (self.project / t).is_file())
        covered: set[str] = set()
        for f in want:
            covered |= self._includes(f)
        return [f for f in want if f not in covered]

    def _uv_export(self) -> "StepResult | str":
        """With a uv.lock in the root and uv installed: the locked set as a requirements file, so the
        tests run against what the lock pins. "" when there is nothing to export."""
        uv = shutil.which("uv")
        if not uv or not (self.project / "uv.lock").is_file():
            return ""
        out = self.venv / "uv-locked.txt"
        r = _run("install", [uv, "export", "--frozen", "--no-emit-project", "--no-hashes", "-o", str(out)],
                 self.project, 300)
        return str(out) if r.ok else r

    def relock_poetry(self, by_lock: dict[str, list]) -> StepResult:
        """Regenerate poetry.lock with `poetry update --lock <packages>` and check every package moved far enough.

        --lock rewrites only the lock file: nothing is installed. Poetry picks the newest version the
        constraints in pyproject.toml allow, so the result can be newer than the planned target but
        never outside what the project declares; a package left below the target fails the step.
        """
        poetry = shutil.which("poetry")
        if not poetry:
            return StepResult("relock", False, 0.0, "poetry is not installed, so poetry.lock cannot be regenerated")
        last = None
        for lock, chs in sorted(by_lock.items()):
            names = list(dict.fromkeys(ch.package for ch in chs))
            last = _run("relock", [poetry, "update", "--lock", "--no-interaction", *names], (self.project / lock).parent, 900)
            if not last.ok:
                return last
            have: dict[str, set] = {}
            for c in sbom.parse_poetry_lock(self.project / lock, self.project):
                if c.version:
                    have.setdefault(sbom.normalize_pypi(c.name), set()).add(c.version)
            moved = []
            for ch in chs:
                got = have.get(sbom.normalize_pypi(ch.package), set())
                if not got or any(versions.compare("PyPI", v, ch.target) < 0 for v in got):
                    last.ok = False
                    last.detail = (f"poetry update left {ch.package} at {', '.join(sorted(got)) or 'no version'} in {lock}, "
                                   f"below {ch.target}; a constraint in pyproject.toml or of another package holds it there")
                    return last
                jump = sorted(v for v in got if versions.bump_kind("PyPI", ch.current, v) == "major")
                if jump and versions.bump_kind("PyPI", ch.current, ch.target) != "major":
                    last.ok = False
                    last.detail = (f"poetry update moved {ch.package} {ch.current} to {', '.join(jump)} in {lock}, a major "
                                   f"upgrade the plan did not make (target {ch.target}); tighten the constraint in pyproject.toml")
                    return last
                moved.append(f"{ch.package} {', '.join(sorted(got))}")
            last.detail += f"; {lock} now has " + ", ".join(moved)
        return last

    def relock(self, changes) -> StepResult | None:
        """Regenerate uv.lock for the changes that need it and check the lock moved where the plan said.

        Runs `uv lock --upgrade-package name==target` in the lock's directory: uv re-resolves from
        pyproject.toml, so a transitive package moves without any manifest edit and a direct one
        after its pin was edited. A lock that keeps the old version fails the step.
        """
        by_lock: dict[str, list] = {}
        for ch in changes:
            for lock in getattr(ch, "relock", []):
                by_lock.setdefault(lock, []).append(ch)
        if not by_lock:
            return None
        poetry_locks = {lk: by_lock.pop(lk) for lk in sorted(by_lock) if Path(lk).name == "poetry.lock"}
        if poetry_locks:
            done = self.relock_poetry(poetry_locks)
            if not done.ok or not by_lock:
                return done
        uv = shutil.which("uv")
        if not uv:
            return StepResult("relock", False, 0.0, "uv is not installed, so uv.lock cannot be regenerated")
        last = None
        for lock, chs in sorted(by_lock.items()):
            argv = [uv, "lock"] + [a for ch in chs for a in ("--upgrade-package", f"{ch.package}=={ch.target}")]
            last = _run("relock", argv, (self.project / lock).parent, 900)
            if not last.ok:
                return last
            have: dict[str, set] = {}
            for c in sbom.parse_uv_lock(self.project / lock, self.project):
                have.setdefault(sbom.normalize_pypi(c.name), set()).add(c.version)
            for ch in chs:
                got = have.get(sbom.normalize_pypi(ch.package), set())
                if ch.target not in got:
                    last.ok = False
                    last.detail = (f"uv lock left {ch.package} at {', '.join(sorted(got)) or 'no version'} in {lock} "
                                   f"instead of {ch.target}; another constraint holds it there")
                    return last
        return last

    def resolve(self, changes) -> StepResult | None:
        """Ask pip's own resolver whether the pins of a coupled group fit together, before installing.

        A dry run inside the project's virtual environment, one per requirements file the group
        edits: nothing is installed. Only a refusal by the resolver fails the step. Any other
        failure of the dry run (an old pip without --dry-run, a build that needs system packages)
        proves nothing about the pins, so the step passes as inconclusive and install and the
        tests decide, as they do for every group.
        """
        files = sorted({site["source"] for ch in changes or [] if ch.ecosystem == "PyPI"
                        for site in [{"source": ch.source}, *ch.also]
                        if Path(site["source"]).name.startswith("requirements") and site["source"].endswith(".txt")})
        if self.kind != "python" or not files:
            return None
        bad = self.ensure_venv()
        if bad is not None:
            return bad
        total, last = 0.0, None
        for f in files:
            last = _run("resolve", [self.python, "-m", "pip", "install", "--dry-run", "-q", "--disable-pip-version-check",
                                    "--no-input", "-r", f], self.project, 900)
            total += last.seconds
            if not last.ok:
                refused = [ln.strip() for ln in last.output.splitlines()
                           if "conflicting dependencies" in ln or "ResolutionImpossible" in ln]
                if refused:
                    last.detail = f"pip's resolver refuses the pins in {f}: {refused[0][:300]}"
                    break
                last.ok = True
                last.detail = f"inconclusive for {f} ({last.detail}); left to install and tests"
        last.seconds = round(total, 2)
        return last

    @property
    def python(self) -> str:
        sub = "Scripts/python.exe" if os.name == "nt" else "bin/python"
        return str(self.venv / sub)

    def ensure_venv(self) -> StepResult | None:
        """Create the project's virtual environment if it is missing. Returns a failed step when it cannot be made.

        Python never runs from the interpreter Rollguard itself runs in: with "install": false the
        environment is still created, just left empty, so a test command that installs packages
        writes into the workspace and not into the host.
        """
        if Path(self.python).exists():
            return None
        r = _run("venv", [sys.executable, "-m", "venv", str(self.venv)], self.project, 300)
        if r.ok and Path(self.python).exists():
            return None
        r.ok = False
        r.detail = ("could not create the virtual environment .rollguard-venv, and Rollguard does not fall back to "
                    f"the host interpreter; nothing was run ({r.detail})")
        return r

    def _uses_python(self) -> bool:
        cmds = [self.cfg.get("test_command") or [], self.cfg.get("behaviour_command") or []]
        return self.kind == "python" or any("{python}" in argv for argv in cmds)

    @contextlib.contextmanager
    def _activated(self):
        """Run project commands with the virtual environment first on PATH, so a bare `python`, `pip`
        or `pytest` in a test command resolves inside it and not in the host."""
        if not Path(self.python).exists():
            yield
            return
        saved = {k: os.environ.get(k) for k in ("PATH", "VIRTUAL_ENV", "PYTHONHOME")}
        os.environ["VIRTUAL_ENV"] = str(self.venv)
        os.environ["PATH"] = str(Path(self.python).parent) + os.pathsep + (saved["PATH"] or "")
        os.environ.pop("PYTHONHOME", None)
        try:
            yield
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def _expand(self, argv: list[str]) -> list[str]:
        if "{python}" in argv and not Path(self.python).exists():
            bad = self.ensure_venv()
            if bad is not None:
                raise IsolationError(bad.detail)
        return [self.python if a == "{python}" else self.npm if a == "{npm}" else a for a in argv]

    # ------------------------------------------------------------- npm sub-projects
    def npm_dir(self, ch) -> str | None:
        """Directory of an npm change that the root install and tests do not cover, or None.

        Apply installs and tests a package.json only at the root of a Node project. Any other one
        (a frontend below a Python project, a second package of a Node project) is a sub-project:
        its lock is regenerated in place and its own test command, when configured, verifies it.
        """
        if ch.ecosystem != "npm":
            return None
        d = Path(ch.source).parent.as_posix()
        return None if (self.kind == "node" and d == ".") else d

    def sub_config(self, d: str) -> dict:
        subs = self.cfg.get("subprojects") or {}
        return subs.get(d) or subs.get(d + "/") or {}

    def sublocks(self, changes) -> list[StepResult]:
        """Regenerate package-lock.json of every npm sub-project the changes edit, then run its tests.

        An override at the root of a Node project goes through the same lock step, because npm exits 0
        and leaves an old copy where another override or an alias names it; the root install and
        tests follow in run().

        `npm install --package-lock-only --ignore-scripts` rewrites the lock from the edited
        package.json without creating node_modules and without running any lifecycle script. The new
        lock must hold what the plan asked for (for an override: no copy at another version), or the
        step fails and the group is rolled back. With
        "subprojects": {"<dir>": {"test_command": [...]}} in rollguard.json the sub-project is then
        installed with `npm ci --ignore-scripts` and that command runs in its directory; without it
        nothing exercised the new lock and apply reports the group as applied, unverified.
        """
        self.sub_tested = set()
        by_dir: dict[str, list] = {}
        for ch in changes or []:
            d = "." if self.kind == "node" and ch.mode == "override" and self.npm_dir(ch) is None else self.npm_dir(ch)
            if d is not None and (self.project / d / "package-lock.json").is_file():
                by_dir.setdefault(d, []).append(ch)
        steps: list[StepResult] = []
        env = {**os.environ, "npm_config_ignore_scripts": "true", "npm_config_audit": "false", "npm_config_fund": "false"}
        quiet = ["--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"]
        for d, chs in sorted(by_dir.items()):
            where = self.project / d
            lock = (Path(d) / "package-lock.json").as_posix()
            if not shutil.which("npm"):
                steps.append(StepResult("sublock", False, 0.0, f"npm is not installed, so {lock} cannot be regenerated "
                                        f"to match the edited package.json; the change was not kept"))
                return steps
            r = _run("sublock", [self.npm, "install", "--package-lock-only", *quiet], where, 900, env=env)
            r.detail = f"{lock}: {r.detail}"
            steps.append(r)
            if not r.ok:
                return steps
            have: dict[str, set] = {}
            for c in sbom.parse_package_lock(where / "package-lock.json", self.project):
                if c.version:
                    have.setdefault(c.name, set()).add(c.version)
            for ch in chs:
                got = have.get(ch.package, set())
                old = sorted(v for v in got if versions.compare("npm", v, ch.target) < 0
                             or (ch.mode == "override" and versions.compare("npm", v, ch.target) > 0))
                if ch.mode == "override" and not old:
                    continue
                if ch.mode != "override" and any(versions.compare("npm", v, ch.target) >= 0 for v in got):
                    continue
                r.ok = False
                r.detail = (f"npm regenerated {lock} but left {ch.package} at {', '.join(old) or 'no version'} "
                            f"instead of {ch.target}")
                return steps
            if self.kind == "node" and d == ".":
                continue    # the root install and tests in run() exercise this lock
            sub = self.sub_config(d)
            argv = sub.get("test_command")
            if not argv:
                continue
            if not isinstance(argv, list):
                steps.append(StepResult("subtests", False, 0.0, f"{d}: subprojects test_command must be a list of "
                                        f"arguments, such as [\"npm\", \"test\"], not {argv!r}"))
                return steps
            if sub.get("install", True):
                r = _run("subinstall", [self.npm, "ci", *quiet], where, 900, env=env)
                r.detail = f"{d}: {r.detail}"
                steps.append(r)
                if not r.ok:
                    return steps
            with self._activated():
                r = _run("subtests", self._expand([str(a) for a in argv]), where, self.test_timeout)
            r.detail = f"{d}: {r.detail}"
            steps.append(r)
            if not r.ok:
                return steps
            self.sub_tested.add(d)
        return steps

    # ------------------------------------------------------------- steps
    def install(self) -> StepResult | None:
        if self._uses_python():
            bad = self.ensure_venv()   # also when "install" is false: tests must not reach the host interpreter
            if bad is not None:
                return bad
        if not self.cfg.get("install", True):
            return None
        if self.kind == "python":
            pip = [self.python, "-m", "pip", "install", "-q", "--disable-pip-version-check", "--no-input"]
            # one pip run per requirements file, in a stable order, so every file the plan changes is
            # really installed and two files that pin differently do not make the resolver give up
            batches = [["-r", f] for f in self.requirements]
            exported = self._uv_export()
            if isinstance(exported, StepResult):
                return exported
            if exported:
                batches.insert(0, ["-r", exported])   # the locked set stands in for the loose pyproject list
            elif batches:
                # pyproject.toml's declared dependencies are installed too, without building the project,
                # so a pin edited there is really installed and tested, next to requirements or alone
                batches[0] += self._pyproject_deps()
            elif self._pyproject_deps():
                batches = [self._pyproject_deps()]
            if not batches:
                return None
            total, last = 0.0, None
            for argv in batches:
                last = _run("install", pip + argv, self.project, 900)
                total += last.seconds
                if not last.ok:
                    last.detail += f" (while installing {argv[1] if argv[0] == '-r' else 'pyproject.toml dependencies'})"
                    break
            last.seconds = round(total, 2)
            if last.ok and len(batches) > 1:
                last.detail += f"; {len(batches)} passes: " + ", ".join(
                    "uv.lock" if b[1] == exported else b[1] for b in batches)
            return last
        if self.kind == "node":
            return _run("install", [self.npm, "install", "--no-audit", "--no-fund", "--loglevel=error"],
                        self.project, 900)
        return None

    def tests(self) -> StepResult | None:
        if self._uses_python():
            bad = self.ensure_venv()
            if bad is not None:
                return bad
        try:
            with self._activated():
                return self._tests()
        except IsolationError as e:
            return StepResult("isolation", False, 0.0, str(e))

    def _tests(self) -> StepResult | None:
        argv = self.cfg.get("test_command")
        if argv:
            return _run("tests", self._expand(argv), self.project, self.test_timeout)
        if self.kind == "python":
            start = "tests" if (self.project / "tests").is_dir() else "."
            return _run("tests", [self.python, "-m", "unittest", "discover", "-s", start, "-t", "."], self.project,
                        self.test_timeout)
        if self.kind == "node":
            import json
            pkg = json.loads((self.project / "package.json").read_text(encoding="utf-8"))
            if "test" in pkg.get("scripts", {}):
                return _run("tests", [self.npm, "test", "--silent"], self.project, self.test_timeout)
        return None

    def behaviour(self) -> tuple[StepResult | None, str | None]:
        if not self.cfg.get("behaviour_command"):
            return None, None
        try:
            with self._activated():
                return self._behaviour()
        except IsolationError as e:
            return StepResult("isolation", False, 0.0, str(e)), None

    def _behaviour(self) -> tuple[StepResult | None, str | None]:
        argv = self.cfg.get("behaviour_command")
        t0 = time.perf_counter()
        try:
            p = subprocess.run(self._expand(argv), cwd=self.project, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=600)
        except (OSError, subprocess.TimeoutExpired) as e:
            return StepResult("behaviour", False, round(time.perf_counter() - t0, 2), str(e)), None
        step = StepResult("behaviour", p.returncode == 0, round(time.perf_counter() - t0, 2),
                          f"exit {p.returncode}", scrub(p.stdout + p.stderr, self.project)[-TAIL:])
        return step, (p.stdout if step.ok else None)

    def smoke(self) -> StepResult | None:
        if not self.smoke_on:
            return None
        s = self.cfg["smoke"]
        t0 = time.perf_counter()
        tag = f"rollguard-smoke:{uuid.uuid4().hex[:10]}"
        build = _run("smoke-build", ["docker", "build", "-q", "-t", tag, "-f", s.get("dockerfile", "Dockerfile"), "."],
                     self.project, 1200)
        if not build.ok:
            build.name = "smoke"
            return build
        cid = ""
        try:
            run = subprocess.run(["docker", "run", "-d", "--rm", "--memory", "256m", "-p",
                                  f"127.0.0.1::{s['port']}", tag], capture_output=True, text=True, timeout=120)
            if run.returncode != 0:
                return StepResult("smoke", False, round(time.perf_counter() - t0, 2), "docker run failed", run.stderr[-TAIL:])
            cid = run.stdout.strip()
            mapped = subprocess.run(["docker", "port", cid, str(s["port"])], capture_output=True, text=True,
                                    timeout=30).stdout.strip().splitlines()
            if not mapped:
                logs = subprocess.run(["docker", "logs", cid], capture_output=True, text=True, timeout=30)
                return StepResult("smoke", False, round(time.perf_counter() - t0, 2),
                                  "container exited before its port was mapped", (logs.stdout + logs.stderr)[-TAIL:])
            port = mapped[0].rsplit(":", 1)[1]
            url = f"http://127.0.0.1:{port}{s['path']}"
            deadline = time.time() + s.get("timeout", 60)
            last = "no response"
            while time.time() < deadline:
                try:
                    with urllib.request.urlopen(url, timeout=3) as r:  # noqa: S310 (loopback only)
                        body = r.read(200).decode("utf-8", "replace")
                        if r.status == s.get("expect_status", 200):
                            return StepResult("smoke", True, round(time.perf_counter() - t0, 2),
                                              f"GET {s['path']} -> {r.status}", body)
                        last = f"status {r.status}"
                except (urllib.error.URLError, OSError) as e:
                    last = str(e)
                time.sleep(1)
            logs = subprocess.run(["docker", "logs", cid], capture_output=True, text=True, timeout=30)
            return StepResult("smoke", False, round(time.perf_counter() - t0, 2), f"GET {s['path']} failed: {last}",
                              (logs.stdout + logs.stderr)[-TAIL:])
        finally:
            if cid:
                subprocess.run(["docker", "stop", "-t", "2", cid], capture_output=True, timeout=60)
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, timeout=120)

    # ------------------------------------------------------------- all together
    def run(self, baseline_behaviour: str | None = None, with_smoke: bool = True, changes=None,
            resolve: bool = False) -> Verification:
        v = Verification(ok=True)
        self.group_lines |= {site["line"] for ch in changes or [] if ch.ecosystem == "PyPI"
                             for site in [{"source": ch.source, "line": ch.line}, *ch.also]
                             if site["source"] == "pyproject.toml"}
        if resolve:
            fit = self.resolve(changes)
            if fit is not None:
                v.steps.append(fit)
                if not fit.ok:
                    v.ok = False
                    return v
        lock = self.relock(changes or [])
        if lock is not None:
            v.steps.append(lock)
            if not lock.ok:
                v.ok = False
                return v
        # sub-project locks before the root install and tests: npm refusing a lock is found in seconds,
        # and a failure anywhere still rolls the whole group back
        for r in self.sublocks(changes):
            v.steps.append(r)
            if not r.ok:
                v.ok = False
                return v
        for step in (self.install, self.tests):
            r = step()
            if r is None:
                continue
            v.steps.append(r)
            if not r.ok:
                v.ok = False
                return v
        if with_smoke:
            r = self.smoke()
            if r is not None:
                v.steps.append(r)
                if not r.ok:
                    v.ok = False
                    return v
        r, out = self.behaviour()
        if r is not None:
            v.behaviour = out
            if baseline_behaviour is not None and out is not None and out != baseline_behaviour:
                v.behaviour_diff = "".join(difflib.unified_diff(
                    baseline_behaviour.splitlines(keepends=True), out.splitlines(keepends=True),
                    fromfile="before", tofile="after"))
                if self.cfg.get("behaviour_must_match"):
                    r = StepResult("behaviour", False, r.seconds, "behaviour output changed", v.behaviour_diff[-TAIL:])
            v.steps.append(r)
            if not r.ok:
                v.ok = False
        return v
