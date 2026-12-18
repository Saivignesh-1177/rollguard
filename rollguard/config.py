"""Per-project settings, read from rollguard.json in the project root.

The file comes with the scanned repository, so it is input from outside: every value is checked
before anything uses it, and a file that fails a check raises ConfigError with one line of text.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath

from . import versions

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


MAX_BYTES = 1_000_000            # far above any real settings file
WEEK = 7 * 24 * 3600             # longest time limit, in seconds; subprocess overflows on absurd ones


class ConfigError(ValueError):
    """rollguard.json cannot be used. The text is one printable line that names the file and the setting."""


def _show(v) -> str:
    """A value for an error message: short, ASCII, on one line."""
    if v is None or isinstance(v, bool):
        return json.dumps(v)
    if isinstance(v, (int, float)):
        return str(v) if v != v or abs(v) < 1e15 else "a very large number"
    if isinstance(v, str):
        return json.dumps(v[:60]) + ("..." if len(v) > 60 else "")
    return "a list" if isinstance(v, list) else "an object"


def _need(ok: bool, where: str, what: str, v) -> None:
    if not ok:
        raise ConfigError(f"{where} must be {what}, not {_show(v)}")


def _bool(v, where: str) -> None:
    _need(isinstance(v, bool), where, "true or false", v)


def _text(v, where: str) -> None:
    # no operating system takes a NUL in an argument or a path, and half a surrogate pair cannot be written as UTF-8
    _need(isinstance(v, str) and not re.search("[\0\ud800-\udfff]", v), where, "text", v)


def _texts(v, where: str) -> None:
    _need(isinstance(v, list), where, "a list of text", v)
    for i, x in enumerate(v):
        _text(x, f"{where}[{i}]")


def _argv(v, where: str) -> None:
    _need(isinstance(v, list), where, 'a list of arguments, such as ["npm", "test"]', v)
    _texts(v, where)


def _number(low: int, high: int, kind=int):
    def check(v, where: str) -> None:
        _need(isinstance(v, kind) and not isinstance(v, bool) and low <= v <= high, where,
              f"a {'whole ' if kind is int else ''}number from {low} to {high}", v)
    return check


def _name(v, where: str) -> None:
    _need(isinstance(v, str) and len(v) <= 200 and v.isprintable(), where,
          "one line of at most 200 printable characters", v)


def _enabled(v, where: str) -> None:
    _need(isinstance(v, bool) or v == "auto", where, 'true, false or "auto"', v)


def _dockerfile(v, where: str) -> None:
    _text(v, where)
    parts = PureWindowsPath(v)       # splits on both kinds of slash
    _need(bool(v) and not parts.anchor and ".." not in parts.parts and not PurePosixPath(v).is_absolute(), where,
          "a path inside the project", v)


def _url_path(v, where: str) -> None:
    # joined to http://127.0.0.1:<port>; without the slash "@host/" would send the check to another machine
    _need(isinstance(v, str) and re.fullmatch("/[!-~]*", v) is not None, where,
          'a URL path that starts with "/" and has no spaces', v)


def _constraints(v, where: str) -> None:
    _need(isinstance(v, dict), where, "an object of package names and version specifiers", v)
    for k, spec in v.items():
        at = f"{where}[{_show(k)}]"
        if spec is None:
            continue
        _text(spec, at)
        _need(len(spec) <= 200, at, "at most 200 characters", spec)
        try:                          # the package can be from either ecosystem
            for part in spec.split(","):     # one at a time: a whole set stops at the part that settles it
                versions.pep440_satisfies("1.0.0", part)
                if part.strip().startswith("~=") and len(versions.pep440_release(part.strip()[2:])) < 2:
                    raise ValueError("~= needs two numbers")
            for part in spec.split("||"):
                versions.npm_satisfies("1.0.0", part)
        except (ValueError, IndexError, RecursionError):
            raise ConfigError(f"{at} must be a version specifier, such as \"<3\", not {_show(spec)}") from None


def _subprojects(v, where: str) -> None:
    _need(isinstance(v, dict), where, "an object of directories and their settings", v)
    for k, sub in v.items():
        at = f"{where}[{_show(k)}]"
        if sub is None:
            continue
        _need(isinstance(sub, dict), at, "an object", sub)
        if sub.get("test_command") is not None:
            _argv(sub["test_command"], at + ".test_command")
        if sub.get("install") is not None:
            _bool(sub["install"], at + ".install")


# settings whose default does not say enough; a true/false, list or section default is its own rule (see _merge)
RULES = {
    "name": _name,
    "test_command": _argv,
    "test_timeout": _number(0, WEEK, (int, float)),
    "smoke.enabled": _enabled,
    "smoke.dockerfile": _dockerfile,
    "smoke.port": _number(1, 65535),
    "smoke.path": _url_path,
    "smoke.expect_status": _number(100, 599),
    "smoke.timeout": _number(0, WEEK, (int, float)),
    "retry.max_attempts": _number(0, 10_000),
    "retry.max_seconds": _number(0, WEEK, (int, float)),
    "behaviour_command": _argv,
    "install_requirements": _texts,
    "subprojects": _subprojects,
    "constraints": _constraints,
    "policy.co_upgrade_max": _number(0, 1000),
}


def _merge(base: dict, over: dict, at: str = "") -> dict:
    """The defaults with every checked value of `over` on top. null keeps the default; unknown names are dropped."""
    out = copy.deepcopy(base)
    for k, default in base.items():
        v, where = over.get(k), at + k
        if v is None:
            continue
        if where in RULES:
            RULES[where](v, where)
        elif isinstance(default, dict):
            _need(isinstance(v, dict), where, "an object", v)
            v = _merge(default, v, where + ".")
        else:
            (_bool if isinstance(default, bool) else _texts)(v, where)
        out[k] = v
    return out


def _read(p: Path) -> dict:
    """The JSON object in the file. A UTF-8 byte order mark is accepted: PowerShell writes one."""
    try:
        if not p.is_file():          # also keeps a named pipe from blocking the read
            raise ConfigError("not a file")
        with p.open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ConfigError(f"larger than {MAX_BYTES // 1_000_000} MB")
        data = json.loads(raw.decode("utf-8-sig"))
    except OSError as e:
        raise ConfigError(f"cannot be read: {e.strerror or type(e).__name__}") from None
    except UnicodeDecodeError as e:
        raise ConfigError(f"not UTF-8 text (byte {e.start})") from None
    except json.JSONDecodeError as e:
        raise ConfigError(f"not valid JSON: {e.msg} (line {e.lineno}, column {e.colno})") from None
    except RecursionError:
        raise ConfigError("not valid: nested too deeply") from None
    except ConfigError:
        raise
    except ValueError:               # json refuses an integer of thousands of digits
        raise ConfigError("not valid: a number is too long") from None
    if not isinstance(data, dict):
        raise ConfigError(f"must hold a JSON object, not {_show(data)}")
    return data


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
    """The settings for a project. Raises ConfigError when the file is there (or was asked for) and cannot be used."""
    p = Path(path) if path else Path(root) / "rollguard.json"
    if not path and not p.exists() and (Path(root) / LEGACY_CONFIG).exists():
        p = Path(root) / LEGACY_CONFIG
        _warn(f"{p} uses the old file name; rename it to rollguard.json (the old name is read for one more release)")
    cfg = copy.deepcopy(DEFAULTS)
    if path or p.exists():
        try:
            cfg = _merge(DEFAULTS, _read(p))
        except ConfigError as e:
            raise ConfigError(f"{p if str(p).isprintable() else ascii(str(p))}: {e}") from None
    cfg["name"] = cfg["name"] or Path(root).resolve().name
    return cfg
