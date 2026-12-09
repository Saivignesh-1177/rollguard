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
    def __init__(self, project: Path, cfg: dict, use_docker: bool | None = None):
        self.project = Path(project)
        self.cfg = cfg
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

    # ------------------------------------------------------------- helpers
    def _pyproject_deps(self) -> list[str]:
        """PEP 621 dependency strings (optional groups too, since tests often need them).

        Entries starting with "-" are dropped so none can be read by pip as an option.
        """
        path = self.project / "pyproject.toml"
        if not path.is_file():
            return []
        return [e.strip() for _, e, _ in sbom.pyproject_entries(path) if e.strip() and not e.strip().startswith("-")]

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
            reqs = sorted(self.project.glob("requirements*.txt"))
            # pyproject.toml's declared dependencies are installed too, without building the project,
            # so a pin edited there is really installed and tested, next to requirements or alone
            argv = (["-r", reqs[0].name] if reqs else []) + self._pyproject_deps()
            if not argv:
                return None
            return _run("install", pip + argv, self.project, 900)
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
    def run(self, baseline_behaviour: str | None = None, with_smoke: bool = True) -> Verification:
        v = Verification(ok=True)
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
