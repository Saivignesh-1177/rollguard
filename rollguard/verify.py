"""Verification: install, run the project's tests, smoke test the container,
and diff observable behaviour. Each step returns a StepResult with timing and
the tail of its output, which goes straight into the evidence report.
"""
from __future__ import annotations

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

from . import sbom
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
    except (OSError, subprocess.TimeoutExpired) as e:
        return StepResult(name, False, round(time.perf_counter() - t0, 2), f"{type(e).__name__}: {e}")


class Verifier:
    def __init__(self, project: Path, cfg: dict, use_docker: bool | None = None,
                 requirements: list[str] | None = None):
        self.project = Path(project)
        self.cfg = cfg
        self.kind = "python" if any(self.project.glob("requirements*.txt")) else \
            "node" if (self.project / "package.json").exists() else \
            "python" if self._pyproject_deps() else "other"
        self.venv = self.project / ".rollguard-venv"
        smoke = cfg["smoke"]
        dockerfile = self.project / smoke.get("dockerfile", "Dockerfile")
        want = smoke.get("enabled", "auto")
        self.smoke_on = dockerfile.exists() and (want is True or (want == "auto" and (
            use_docker if use_docker is not None else docker_available())))
        self.npm = shutil.which("npm") or "npm"
        self.requirements = self._requirement_files(requirements or [])
        if self.requirements and self.kind == "other":
            self.kind = "python"

    # ------------------------------------------------------------- helpers
    def _pyproject_deps(self) -> list[str]:
        """PEP 621 dependency strings (optional groups too, since tests often need them).

        Entries starting with "-" are dropped so none can be read by pip as an option.
        """
        path = self.project / "pyproject.toml"
        if not path.is_file():
            return []
        return [e.strip() for _, e, _ in sbom.pyproject_entries(path) if e.strip() and not e.strip().startswith("-")]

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

    @property
    def python(self) -> str:
        sub = "Scripts/python.exe" if os.name == "nt" else "bin/python"
        return str(self.venv / sub)

    def _expand(self, argv: list[str]) -> list[str]:
        py = self.python if Path(self.python).exists() else sys.executable
        return [py if a == "{python}" else self.npm if a == "{npm}" else a for a in argv]

    # ------------------------------------------------------------- steps
    def install(self) -> StepResult | None:
        if not self.cfg.get("install", True):
            return None
        if self.kind == "python":
            if not Path(self.python).exists():
                r = _run("venv", [sys.executable, "-m", "venv", str(self.venv)], self.project, 300)
                if not r.ok:
                    return r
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
        argv = self.cfg.get("test_command")
        if argv:
            return _run("tests", self._expand(argv), self.project, 1800)
        if self.kind == "python":
            start = "tests" if (self.project / "tests").is_dir() else "."
            py = self.python if Path(self.python).exists() else sys.executable
            return _run("tests", [py, "-m", "unittest", "discover", "-s", start, "-t", "."], self.project, 1800)
        if self.kind == "node":
            import json
            pkg = json.loads((self.project / "package.json").read_text(encoding="utf-8"))
            if "test" in pkg.get("scripts", {}):
                return _run("tests", [self.npm, "test", "--silent"], self.project, 1800)
        return None

    def behaviour(self) -> tuple[StepResult | None, str | None]:
        argv = self.cfg.get("behaviour_command")
        if not argv:
            return None, None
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
    def run(self, baseline_behaviour: str | None = None, with_smoke: bool = True, changes=None) -> Verification:
        v = Verification(ok=True)
        lock = self.relock(changes or [])
        if lock is not None:
            v.steps.append(lock)
            if not lock.ok:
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
