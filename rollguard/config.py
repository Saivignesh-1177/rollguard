"""Per-project settings, read from rollguard.json in the project root."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

DEFAULTS: dict = {
    "name": None,
    "internet_facing": False,
    "scan": {
        "default_excludes": True, # leave out examples, docs, fixtures, vendored and package store directories
        "include": [],            # relative directories to scan although a default or "exclude" leaves them out
        "exclude": [],            # more directory names or relative paths to leave out
        "count_excluded": True,   # count the advisories in directories left out, for the report's scope section
    },
    "test_command": None,         # list of argv; auto-detected when null
    "test_timeout": 1800,         # seconds the test command may run before the step fails
    "install": True,              # install dependencies before running tests; false leaves the venv empty
    "smoke": {
        "enabled": "auto",        # auto: on when a Dockerfile exists and docker answers
        "dockerfile": "Dockerfile",
        "port": 8080,
        "path": "/health",
        "expect_status": 200,
        "timeout": 60,
    },
    "retry": {                    # a group of several packages that fails is split and its members retried
        "split": True,
        "max_attempts": 8,        # verification runs spent on retries, per failed group
        "max_seconds": 1800,      # no new retry starts after this many seconds, per failed group
    },
    "behaviour_command": None,    # argv whose stdout is compared before and after each change
    "behaviour_must_match": False,
    "install_requirements": None, # requirements files to install, in this order; null: the first
                                  # requirements*.txt in the root plus every one the plan changes
    "subprojects": {},            # npm sub-project directory -> {"test_command": argv, "install": true}: how to
                                  # verify a package.json that is not at the root of a Node project
    "constraints": {},            # package -> extra version specifier the fix must satisfy
    "policy": {
        "defer_unreachable_major": True,   # only for a package shown unused; reachability "unknown" is not deferred
        "dev_major": False,       # plan majors of packages nothing imports (test runners, linters, build tools)
                                  # as their own risky "dev-major" groups in place of deferring them
        "transitive_major": False,  # plan npm overrides that are a major jump for a transitive package, as
                                  # their own risky "transitive-major" group per package.json
        "allow_major": True,
        "co_upgrade": True,       # move the pins a fix depends on, or is blocked by, in the same group
        "co_upgrade_max": 4,      # most pins one such group may move, the fixed package included
        "scan_images": True,
        "allow_image_line_change": False,   # plan a base image move to a newer release line (3.12 -> 3.15) as risky
    },
    "ignore": [],                 # advisory ids to skip entirely
}


def _deep(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep(out[k], v)
        else:
            out[k] = v
    return out


LEGACY_CONFIG = "suture.json"    # name before the rename; read with a warning for one release
LEGACY_ENV_PREFIX = "SUTURE_"


def _warn(msg: str) -> None:
    print(f"rollguard: warning: {msg}", file=sys.stderr)


def legacy_env(env) -> dict:
    """Copy of `env` where each old SUTURE_* variable also sets its ROLLGUARD_* name, with a warning.

    A ROLLGUARD_* value that is already set wins over the old name."""
    out = dict(env)
    for k, v in env.items():
        if k.startswith(LEGACY_ENV_PREFIX):
            new = "ROLLGUARD_" + k[len(LEGACY_ENV_PREFIX):]
            _warn(f"{k} is deprecated and will be removed in the next release; use {new}")
            out.setdefault(new, v)
    return out


def load(root: Path, path: str | None = None) -> dict:
    p = Path(path) if path else Path(root) / "rollguard.json"
    if not path and not p.exists() and (Path(root) / LEGACY_CONFIG).exists():
        p = Path(root) / LEGACY_CONFIG
        _warn(f"{p} uses the old file name; rename it to rollguard.json (the old name is read for one more release)")
    cfg = _deep(DEFAULTS, json.loads(p.read_text(encoding="utf-8"))) if p.exists() else copy.deepcopy(DEFAULTS)
    cfg["name"] = cfg["name"] or Path(root).resolve().name
    return cfg
