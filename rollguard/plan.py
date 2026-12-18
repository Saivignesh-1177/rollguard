"""plan: smallest version change that clears the advisories, grouped and diffed.

For each vulnerable, directly declared package:

1. Candidates are every "fixed" version named by any OSV record for the
   package, plus published versions from the registry when known. Anything
   not newer than the current version, any prerelease, and anything that
   breaks a declared constraint (rollguard.json "constraints", or a dependent's
   requires_dist specifier from PyPI metadata) is dropped.
2. The target is the *lowest* remaining candidate that no OSV record for the
   package marks as affected. Lowest first means patch beats minor beats
   major without a separate rule.
3. A target that is a major bump is flagged risky. A fallback is computed in
   the same major line: the lowest version that clears the most advisories.
   If the major bump fails verification, apply tries the fallback.

Patch and minor bumps in the same manifest form one low-risk group. Every
major bump and every base image bump gets its own group, so a failure rolls
back only that change.
"""
from __future__ import annotations

import difflib
import json
import re
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import coupgrade, dockerimg, osv, registry, versions
from .net import Fetcher
from .sbom import normalize_pypi
from .scan import ScanResult


@dataclass
class Change:
    ecosystem: str
    package: str
    source: str
    line: int
    current: str
    target: str
    bump: str
    clears: list[str]
    remaining: list[str]
    reason: str
    relock: list[str] = field(default_factory=list)   # uv.lock files to regenerate with `uv lock` after the edit
    partial: dict = field(default_factory=dict)       # when `remaining` is not empty: {"next_version", "bump",
                                                      # "why_not"}, the next version that clears them (see partial_fix)
    spec: str = ""
    mode: str = "pin"              # pin: edit the declared version; override: npm "overrides" entry;
                                   # arg: edit the default of the Dockerfile ARG a FROM line takes its tag from
    also: list[dict] = field(default_factory=list)   # other {"source", "line"} pinning the same version
    arg: str = ""                  # mode "arg": the new "NAME=value"; `spec` holds the old one
    lane: str = ""                 # "dev-major": a major upgrade of a package nothing imports, planned on request;
                                   # "transitive-major": an npm override across a major line, planned on request


@dataclass
class Group:
    id: str
    title: str
    risk: str                      # low | risky
    kind: str                      # deps | base-image | dev-major | transitive-major (opt-in lanes, see DEV_MAJOR
                                   # and TRANSITIVE_MAJOR)
    changes: list[Change]
    fallback: "Group | None" = None
    diff: str = ""
    score: int = 0
    verified_by: str = "tests"     # tests | smoke | none: what in apply can exercise this change (see unverified_note)
    coupled: bool = False          # the changes only work together: applied, verified and rolled back as one unit

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fallback"] = self.fallback.to_dict() if self.fallback else None
        return d


@dataclass
class Plan:
    groups: list[Group] = field(default_factory=list)
    deferred: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"groups": [g.to_dict() for g in self.groups], "deferred": self.deferred, "notes": self.notes}


DEV_MAJOR = ("dev-major lane: the import scan found no path from the application's code to this package, which is "
             "what linters, test runners and build tools look like, so a major upgrade cannot break an application "
             "import. It is still a major upgrade: it is planned only on request (policy.dev_major or --dev-major), "
             "in its own risky group, and only where the project's tests can judge it. It is kept when every "
             "verification step that runs passes with it (the install when that is on, then the tests); a failure "
             "rolls it back like any other group, and if no test step runs it is reported as applied, unverified")


TRANSITIVE_MAJOR = ("transitive-major lane: a package the project does not declare itself, whose only version clear of "
                    "its advisories is a major jump from an installed copy. An npm override forces that version on "
                    "every package that pulls it in, outside the range they declare, so a parent written for the old "
                    "major can break. It is planned only on request (policy.transitive_major or --transitive-major), "
                    "in its own risky group per package.json. npm regenerates the lock with scripts disabled and has "
                    "to accept the override, and no copy may stay at another version; the root project's install and "
                    "tests, or the sub-project's configured test command, then decide. A failure rolls the group "
                    "back, and if no test command runs it is reported as applied, unverified")

# why_not of a partial fix, and part of a deferral reason, when nothing was looked up; trials/run_trial.py reads it
UNREAD = "the registry's version list was not available, so it is not known whether a later version clears them"


# ------------------------------------------------------------------ version selection
def _affecting(recs, eco, name, version) -> list[str]:
    hits = [r for r in recs if osv.is_affected(r, eco, name, version)]
    return sorted(g[0]["id"] if len(g) == 1 else sorted(r["id"] for r in g)[0] for g in osv.group_advisories(hits))


def _ok_constraints(eco: str, version: str, specs: list[str]) -> bool:
    for s in specs:
        if not s:
            continue
        if eco == "PyPI" and not versions.pep440_satisfies(version, s):
            return False
        if eco == "npm" and not versions.npm_satisfies(version, s):
            return False
    return True


def choose_target(eco: str, name: str, current: str, recs: list[dict], published: list[str] | None,
                  specs: list[str]) -> dict:
    cands = {v for r in recs for v in osv.fixed_versions(r, eco, name)}
    if published:
        pub = set(published)
        cands = (cands & pub) | pub
    key = versions.sort_key(eco)
    cands = sorted((v for v in cands if versions.compare(eco, v, current) > 0
                    and not versions.is_prerelease(eco, v)), key=key)
    before = _affecting(recs, eco, name, current)
    excluded = [v for v in cands if not _ok_constraints(eco, v, specs)]
    cands = [v for v in cands if v not in excluded]
    full = next((v for v in cands if not _affecting(recs, eco, name, v)), None)
    out = {"before": before, "full": full, "fallback": None, "excluded_by_constraints": excluded[:5]}
    if full and versions.bump_kind(eco, current, full) == "major" or (full is None and cands):
        cur_major = versions.major_minor_patch(eco, current)
        same = [v for v in cands if versions.bump_kind(eco, current, v) != "major"]
        best, best_left = None, len(before)
        for v in same:
            left = len(_affecting(recs, eco, name, v))
            if left < best_left:
                best, best_left = v, left
        if best:
            out["fallback"] = best
        out["major_line"] = cur_major[0]
    return out


def partial_fix(eco: str, name: str, current: str, target: str, recs: list[dict], published: list[str] | None,
                specs: list[str], notes: list[str]) -> dict:
    """For a target that leaves advisories open: the next version that clears them, and why it was not chosen.

    {"next_version": lowest version newer than `target` that no advisory covers, or "" when none is
    known; "bump": its jump from the current version; "why_not": the reason in words}.
    """
    free = choose_target(eco, name, target, recs, published, [])
    nxt = free["full"]
    if not nxt:
        nxt, why = passed_over(eco, name, target, recs, published)
        return {"next_version": nxt, "bump": versions.bump_kind(eco, current, nxt) if nxt else "", "why_not": why}
    bump = versions.bump_kind(eco, current, nxt)
    if not _ok_constraints(eco, nxt, specs):
        held = [n for n in notes if n] or ["a constraint in rollguard.json"]
        why = "another pin or a declared constraint forbids it (" + "; ".join(held[:3]) + ")"
    elif bump == "major":
        why = "it is a major upgrade, which is planned as its own risky group or deferred by policy"
    else:
        why = "it was not selected by the planner"
    return {"next_version": nxt, "bump": bump, "why_not": why}


def passed_over(eco: str, name: str, current: str, recs: list[dict], published: list[str] | None) -> tuple[str, str]:
    """The lowest version newer than `current` that clears the advisories but that choose_target never
    offers, and why. ("", why) when no such version is known."""
    known = {v for r in recs for v in osv.fixed_versions(r, eco, name)} | set(published or [])
    clear = sorted((v for v in known if versions.compare(eco, v, current) > 0 and not _affecting(recs, eco, name, v)
                    and (versions.is_prerelease(eco, v) or (published is not None and v not in published))),
                   key=versions.sort_key(eco))
    if clear:
        return clear[0], ("it is a prerelease" if versions.is_prerelease(eco, clear[0]) else
                          "the registry does not list it, or marks it deprecated or yanked")
    return "", UNREAD if published is None else "no published version clears them yet"


def partial_text(c) -> str:
    """One sentence for a change (object or dict) that leaves advisories open; "" for a full fix."""
    get = c.get if isinstance(c, dict) else lambda k, d=None: getattr(c, k, d)
    left, p = get("remaining") or [], get("partial") or {}
    if not left:
        return ""
    nxt = (f"the next version that clears {'it' if len(left) == 1 else 'them'} is {p['next_version']} "
           f"({p['bump']} from {get('current')}); not chosen because {p['why_not']}") if p.get("next_version") else \
        (p.get("why_not") or "no version that clears them is known")
    return f"partial fix: {get('target')} still has {', '.join(left)}; {nxt}"


def poetry_available() -> bool:
    return shutil.which("poetry") is not None


# ------------------------------------------------------------------ edits
def edit_requirement(text: str, line: int, pkg: str, old: str, new: str) -> str:
    lines = text.splitlines(keepends=True)
    i = line - 1
    lines[i] = re.sub(rf"(===?\s*){re.escape(old)}(?=[\s;#,]|$)", rf"\g<1>{new}", lines[i], count=1)
    return "".join(lines)



_QUOTED = re.compile(r"""(["'])(.*?)\1""")


def edit_pyproject(text: str, line: int, pkg: str, old: str, new: str) -> str:
    """Change the exact pin of `pkg` from `old` to `new` in a pyproject.toml dependency string.

    Only the version characters change: quotes, extras, markers, trailing commas and comments stay.
    The entry is matched on the package name too, because one line can hold several strings.
    """
    lines = text.splitlines(keepends=True)
    i = line - 1
    want = normalize_pypi(pkg)
    done = False

    def sub(m: re.Match) -> str:
        nonlocal done
        q, body = m.group(1), m.group(2)
        name = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", body)
        if done or not name or normalize_pypi(name.group(1)) != want:
            return m.group(0)
        body, n = re.subn(rf"(===?\s*){re.escape(old)}(?=[\s;,]|$)", rf"\g<1>{new}", body, count=1)
        done = n == 1
        return f"{q}{body}{q}"

    if 0 <= i < len(lines):
        lines[i] = _QUOTED.sub(sub, lines[i])
    if not done:
        raise EditMiss(f"{pkg}=={old} not found on line {line}")
    return "".join(lines)


class EditMiss(ValueError):
    """An edit found nothing to change, so applying it would only pretend to fix something."""


def read_exact(path: Path) -> str:
    """The text with its own line endings. read_text turns CRLF into LF, so writing it back changed every line."""
    with path.open(encoding="utf-8", newline="") as f:
        return f.read()


def edit_miss(root: Path, ch: Change) -> str:
    """Why `ch` can't be rendered as a real edit, or "" when every declaration site changes."""
    try:
        new = render(root, [ch])
    except EditMiss as e:
        return str(e)
    for site in _sites(ch):
        p = root / site["source"]
        if p.exists() and new.get(site["source"]) == p.read_text(encoding="utf-8"):
            return f"{ch.package}=={ch.current} not changed in {site['source']}"
    return ""

def edit_package_json(text: str, pkg: str, spec: str, new: str) -> str:
    m = re.match(r"^\s*([\^~]|>=)?\s*v?(\d+\.\d+\.\d+\S*)\s*$", spec)
    op = (m.group(1) or "") if m else "^"
    new_spec = f"{op}{new}"
    pat = re.compile(rf'("{re.escape(pkg)}"\s*:\s*"){re.escape(spec)}(")')
    return pat.sub(rf"\g<1>{new_spec}\g<2>", text, count=1)


def edit_npm_override(text: str, pkg: str, version: str) -> str:
    data = json.loads(text)
    over = data.setdefault("overrides", {}) if isinstance(data, dict) else None
    if not isinstance(over, dict):
        raise EditMiss('"overrides" in package.json is not an object')
    if isinstance(over.get(pkg), dict) or str(over.get(pkg, "")).startswith("$"):
        raise EditMiss(f'package.json already has an "overrides" entry for {pkg} that is more than a version')
    over[pkg] = version
    out = json.dumps(data, indent=2) + "\n"
    return out.replace("\n", "\r\n") if "\r\n" in text else out


def edit_dockerfile(text: str, line: int, old_ref: str, new_ref: str) -> str:
    if "$" in old_ref:
        raise EditMiss(f"FROM {old_ref} takes its value from a build ARG; it is never replaced with a literal")
    lines = text.splitlines(keepends=True)
    lines[line - 1] = lines[line - 1].replace(old_ref, new_ref, 1)
    return "".join(lines)


_ARG_REF = re.compile(r"\$\{(\w+)\}|\$(\w+)")


def arg_edit(text: str, from_line: int, spec: str, current_tag: str, target_tag: str):
    """How to move a FROM line whose tag comes from a build ARG by editing the ARG default instead.

    Returns (line, name, old value, new value), or a string saying why that is not safe. The FROM
    line itself keeps its ${NAME} reference, so `--build-arg NAME=...` keeps working.
    """
    refs = list(_ARG_REF.finditer(spec))
    names = {m.group(1) or m.group(2) for m in refs}
    if len(refs) != 1:
        return f"it uses {len(names)} build ARGs ({', '.join(sorted(names))})"
    ref, name = refs[0].group(0), names.pop()
    repo, colon, tag_tpl = spec.rpartition(":")
    if not colon or ref not in tag_tpl or "$" in repo:
        return f"ARG {name} is not only the tag"
    prefix, suffix = tag_tpl.split(ref, 1)
    found = None
    for i, raw in enumerate(text.splitlines()[:from_line - 1], 1):
        m = re.match(rf"^\s*ARG\s+{re.escape(name)}=(\S+)", raw, re.I)
        if m:
            found = (i, m.group(1).strip("\"'"))
    if not found:
        return f"ARG {name} has no default in this file (it is set at build time)"
    line, old = found
    if prefix + old + suffix != current_tag:
        return f"ARG {name}={old} does not produce the tag {current_tag}"
    if not (target_tag.startswith(prefix) and target_tag.endswith(suffix)
            and len(target_tag) > len(prefix) + len(suffix)):
        return f"{target_tag} cannot be written as {tag_tpl}"
    return line, name, old, target_tag[len(prefix):len(target_tag) - len(suffix)]


def edit_dockerfile_arg(text: str, line: int, old: str, new: str) -> str:
    """Change `ARG NAME=old` to `ARG NAME=new` on `line`; `old` and `new` are "NAME=value"."""
    lines = text.splitlines(keepends=True)
    name, _, old_v = old.partition("=")
    new_v = new.partition("=")[2]
    pat = re.compile(rf"^(\s*ARG\s+{re.escape(name)}=[\"']?){re.escape(old_v)}(?=[\"']?\s*$)", re.I)
    if not (0 < line <= len(lines)):
        raise EditMiss(f"ARG {old} not found on line {line}")
    body = lines[line - 1].rstrip("\r\n")
    if re.match(rf"^\s*ARG\s+{re.escape(name)}=[\"']?{re.escape(new_v)}[\"']?\s*$", body, re.I):
        return text   # another FROM fed by the same ARG already moved it
    out, n = pat.subn(rf"\g<1>{new_v}", body, count=1)
    if n != 1:
        raise EditMiss(f"ARG {old} not found on line {line}")
    lines[line - 1] = out + lines[line - 1][len(body):]
    return "".join(lines)


def render(root: Path, changes: list[Change], exact: bool = False) -> dict[str, str]:
    """Return {relative file: new text} for a set of changes. exact: with each file's own line endings, to write back."""
    files: dict[str, str] = {}

    def text(rel: str) -> str:
        if rel not in files:
            files[rel] = read_exact(root / rel) if exact else (root / rel).read_text(encoding="utf-8")
        return files[rel]

    for ch in changes:
        if ch.ecosystem == "docker" and ch.mode == "arg":
            files[ch.source] = edit_dockerfile_arg(text(ch.source), ch.line, ch.spec, ch.arg)
        elif ch.ecosystem == "docker":
            files[ch.source] = edit_dockerfile(text(ch.source), ch.line, ch.spec, _new_ref(ch))
        elif ch.ecosystem == "npm" and ch.mode == "override":
            pj = (Path(ch.source).parent / "package.json").as_posix()
            files[pj] = edit_npm_override(text(pj), ch.package, ch.target)
        elif ch.ecosystem == "npm":
            # package.json carries the range; package-lock.json is regenerated by npm during verification
            pj = (Path(ch.source).parent / "package.json").as_posix()
            files[pj] = edit_package_json(text(pj), ch.package, ch.spec or ch.current, ch.target)
        else:
            for site in _sites(ch):
                rel = site["source"]
                edit = edit_pyproject if Path(rel).name == "pyproject.toml" else edit_requirement
                files[rel] = edit(text(rel), site["line"], ch.package, ch.current, ch.target)
    return files


def _sites(ch: Change) -> list[dict]:
    """Lines a change edits as text. A lock file is never edited by hand: mode "lock" changes only
    the input pins in `also`, and `uv lock` rewrites the lock itself (see Change.relock)."""
    return ([] if ch.mode == "lock" else [{"source": ch.source, "line": ch.line}]) + ch.also


def uv_available() -> bool:
    return shutil.which("uv") is not None


def _new_ref(ch: Change) -> str:
    repo = ch.package[len("library/"):] if ch.package.startswith("library/") else ch.package
    return f"{repo}:{ch.target}"


def unified_diff(root: Path, files: dict[str, str]) -> str:
    out = []
    for rel, new in sorted(files.items()):
        old, new = (root / rel).read_text(encoding="utf-8"), new.replace("\r\n", "\n")
        out += difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                    fromfile=f"a/{rel}", tofile=f"b/{rel}")
    return "".join(out)


# ------------------------------------------------------------------ docker tag families
_TAG = re.compile(r"^(\d+(?:\.\d+)*)(.*)$")


def tag_family(tag: str):
    m = _TAG.match(tag)
    if not m:
        return None
    nums = tuple(int(x) for x in m.group(1).split("."))
    return nums, m.group(2)


def choose_image_tag(current: str, tags: list[str]) -> dict:
    """Newest tag in the same release line and variant, plus the newest tag of a later line if one exists.

    The release line is the first two numbers (python 3.12, alpine 3.21, node 20.11). A floating
    tag such as `3.12` already follows its line, so it has no in-line target: `3.15` is a different
    release line, reported as `next_line` and never picked as the default target.
    """
    fam = tag_family(current)
    if not fam:
        return {"target": None, "reason": f"tag '{current}' has no version number to stay in family with"}
    nums, suffix = fam
    keep = 2 if len(nums) >= 2 else 1
    same, newer_lines = [], []
    for t in tags:
        tf = tag_family(t)
        if not tf or tf[1] != suffix or len(tf[0]) != len(nums):
            continue
        if tf[0][:keep] == nums[:keep] and tf[0] > nums:
            same.append(t)
        elif tf[0][:1] == nums[:1] and tf[0] > nums:
            newer_lines.append(t)
    same.sort(key=lambda t: tag_family(t)[0])
    newer_lines.sort(key=lambda t: tag_family(t)[0])
    return {"target": same[-1] if same else None,
            "next_line": newer_lines[-1] if newer_lines else None}


# ------------------------------------------------------------------ build the plan
def build_plan(scan: ScanResult, fetcher: Fetcher) -> Plan:
    root = Path(scan.root)
    cfg = scan.config
    plan = Plan()
    by_comp: dict[tuple, list] = {}
    for f in scan.findings:
        by_comp.setdefault((f.ecosystem, f.package, f.version, f.source, f.kind), []).append(f)
    registry_components = [c for c in scan.components if c.matches_registry_advisories]
    comps = {(c.ecosystem, c.name, c.version, c.source, c.kind): c for c in registry_components}

    # dependents' constraints from PyPI metadata (who requires what, at the pinned versions)
    py_specs: dict[str, list[tuple[str, str, str]]] = {}
    for c in registry_components:
        if c.ecosystem == "PyPI" and c.version:
            for dep, spec in registry.pypi_requires_specs(fetcher, c.name, c.version).items():
                py_specs.setdefault(dep, []).append((f"{c.name} {c.version}", spec, c.source))

    # exact pins a co-upgrade may edit: declared by hand in a file, not entries of a generated lock
    pins: dict[str, list] = {}
    for c in registry_components:
        if c.ecosystem == "PyPI" and c.version and c.direct and c.line and c.kind == "package" \
                and Path(c.source).name not in ("uv.lock", "poetry.lock"):
            pins.setdefault(normalize_pypi(c.name), []).append(c)
    together = installed_together(pins)
    blocked: list[dict] = []      # fixes no single pin move reaches; tried as co-upgrades after the loop
    leads: dict[int, dict] = {}   # id(planned Change) -> what the co-upgrade pass needs to know about it

    low: dict[str, list[Change]] = {}
    risky: list[tuple[Change, Change | None, int]] = []
    images: list[tuple[Change, int]] = []
    image_targets: dict[str, str] = {}
    arg_moves: dict[tuple[str, str], str] = {}

    for key, fs in sorted(by_comp.items(), key=lambda kv: -max(f.score for f in kv[1])):
        eco, name, ver, source, kind = key
        c = comps.get(key)
        ids = [f.id for f in fs]
        top = max(f.score for f in fs)
        if kind == "os-package":
            continue  # handled through base images below
        if kind == "base-image":
            continue
        lock = Path(source).name if Path(source).name in ("uv.lock", "poetry.lock") else ""
        origin = "a direct dependency of the project" if c.direct else \
            f"pulled in by {', '.join(c.parents[:3])}" if c.parents else "no parent recorded"
        if lock == "poetry.lock" and not poetry_available():
            plan.deferred.append({"package": name, "version": ver, "findings": ids, "source": source,
                                  "reason": f"locked in {source} ({origin}); the fix is `poetry update --lock {name}`, and "
                                            f"poetry is not installed here, so the lock cannot be regenerated; run it "
                                            f"yourself after raising the constraint that holds the package, if one does"})
            continue
        if not c.direct and not lock:
            why = transitive_npm_reason(scan, fetcher, source, name, origin) if eco == "npm" else \
                f"transitive dependency ({origin}); not declared in a file Rollguard edits, so upgrade the package that pulls it in"
            plan.deferred.append({"package": name, "version": ver, "findings": ids, "source": source, "reason": why})
            continue
        recs = scan.advisories.get(f"{eco}|{name}", [])
        published = registry.pypi_versions(fetcher, name) if eco == "PyPI" else \
            registry.npm_versions(fetcher, name) if eco == "npm" else None
        specs = [cfg.get("constraints", {}).get(name, "")]
        notes_c = []
        if eco == "PyPI":
            for who, spec, where in py_specs.get(normalize_pypi(name), []):
                if not together(where, source):
                    continue   # pinned in a manifest that cannot be installed with this one: another environment
                if spec and not versions.pep440_satisfies(ver, spec):
                    # the current pin already breaks it, so that dependent is not installed next to this
                    # pin (another requirements file); it cannot be what holds the upgrade back
                    continue
                specs.append(spec)
                notes_c.append(f"{who} requires {name}{spec or ' (any)'}")
        for decl in c.source_specs:
            # the input a compiled or locked pin comes from: a target outside it would be undone or refused
            specs.append(decl["spec"])
            notes_c.append(f"{decl['source']}:{decl['line']} declares {name}{decl['spec']}, and {source} is generated from it")
        pick = choose_target(eco, name, ver, recs, published, specs)
        # "unknown" counts as reachable, on purpose: only a package shown to be unused ("not-imported") is deferred
        # or sent to the dev-major lane. One whose use could not be established (unknown import names, a plugin, a
        # driver behind a URL) is planned like an imported one, and its VEX statement is `affected`.
        reachable = any(f.reach["status"] != "not-imported" for f in fs)
        if not pick["full"] and not pick["fallback"]:
            why = "no released version clears these advisories within the constraints" \
                  + (f" ({'; '.join(notes_c)})" if notes_c else "")
            entry = {"package": name, "version": ver, "findings": ids, "source": source, "reason": why}
            own = [cfg.get("constraints", {}).get(name, "")] + [d["spec"] for d in c.source_specs]
            free = choose_target(eco, name, ver, recs, published, own) if eco == "PyPI" and not lock else {}
            if (free.get("full") or free.get("fallback")) and cfg["policy"].get("co_upgrade", True):
                blocked.append({"entry": entry, "comp": c, "recs": recs, "before": free["before"], "top": top,
                                "target": free["full"] or free["fallback"], "reachable": reachable})
            else:
                plan.deferred.append(entry)
            continue

        def mk(target, why):
            left = _affecting(recs, eco, name, target)
            return Change(ecosystem=eco, package=name, source=source, line=c.line, current=ver, target=target,
                          bump=versions.bump_kind(eco, ver, target),
                          partial=partial_fix(eco, name, ver, target, recs, published, specs, notes_c) if left else {},
                          clears=sorted(set(pick["before"]) - set(left)), remaining=left, reason=why, spec=c.spec,
                          also=list(c.also_declared), mode="lock" if lock else "pin",
                          relock=[source] if lock else [])

        if lock == "poetry.lock" and pick["full"] and versions.bump_kind(eco, ver, pick["full"]) == "major":
            # `poetry update` stays inside the constraint pyproject.toml declares, and a major is outside a caret
            # constraint: only the best version in the current major line can be reached without editing it
            if not pick["fallback"]:
                plan.deferred.append({"package": name, "version": ver, "findings": ids, "source": source,
                                      "reason": f"locked in {source} ({origin}); the fix needs a major upgrade to "
                                                f"{pick['full']}, which `poetry update` does not make: raise the "
                                                f"constraint in pyproject.toml, then run `poetry update {name}`"})
                continue
            pick = {**pick, "full": None}
        if lock == "uv.lock" and not uv_available():
            plan.deferred.append({"package": name, "version": ver, "findings": ids, "source": source,
                                  "reason": f"locked in {source} ({origin}); the fix is `uv lock --upgrade-package "
                                            f"{name}=={pick['full'] or pick['fallback']}`"
                                            + (" after editing its pin in pyproject.toml" if c.also_declared else "")
                                            + ", and uv is not installed here, so the lock cannot be regenerated"})
            continue
        miss = edit_miss(root, mk(pick["full"] or pick["fallback"], ""))
        if miss:
            plan.deferred.append({"package": name, "version": ver, "findings": ids, "source": source,
                                  "reason": f"the pin could not be edited in place ({miss}); not planned"})
            continue
        if pick["full"]:
            ch = mk(pick["full"], "lowest version clean of every known advisory for this package")
            if ch.bump == "major":
                if not cfg["policy"].get("allow_major", True):
                    target = None
                elif not reachable and cfg["policy"].get("dev_major", False) and verified_by(
                        Group(id="", title="", risk="risky", kind="dev-major", changes=[ch]), cfg, root) == "tests":
                    # the lane rests on the tests judging the upgrade, so it takes only what apply can test
                    ch.lane = "dev-major"
                    ch.reason += "; major upgrade of a package nothing imports, tried in the opt-in dev-major lane"
                elif not reachable and cfg["policy"].get("defer_unreachable_major", True):
                    plan.deferred.append({"package": name, "version": ver, "findings": ids, "source": source,
                                          "reason": f"fix needs a major upgrade to {pick['full']} and the import scan found no "
                                                    f"path to the package; " + (
                                              f"the dev-major lane is on, but nothing in apply tests {source}, so the "
                                              f"upgrade stays deferred (see VEX not_affected)"
                                              if cfg["policy"].get("dev_major", False) else
                                              "deferred by policy (see VEX not_affected)")})
                    continue
                elif all(f.reach["status"] == "unknown" for f in fs):
                    ch.reason += "; a major upgrade, planned because the import scan could not show the package unused"
                fb = mk(pick["fallback"], f"best fix inside the {ver.split('.')[0]}.x line, used if the major upgrade fails") \
                    if pick["fallback"] else None
                risky.append((ch, fb, top))
            else:
                low.setdefault(source, []).append(ch)
            if eco == "PyPI" and not lock:
                leads[id(ch)] = {"change": ch, "top": top, "reachable": reachable}
        else:
            ch = mk(pick["fallback"], "no version clears every advisory; this one clears the most without a major upgrade")
            low.setdefault(source, []).append(ch) if ch.bump != "major" else risky.append((ch, None, top))

    # base images
    for c in [c for c in scan.components if c.kind == "base-image"]:
        tagsrc = c.version
        fam = tag_family(tagsrc)
        ref = dockerimg.image_ref(c)
        os_findings = [f for f in scan.findings if f.kind == "os-package" and f.image == ref]
        if not fam:
            continue
        nums = fam[0]
        line_filter = ".".join(str(x) for x in nums[:2]) + "." if len(nums) >= 3 else f"{nums[0]}"
        tags = list(registry.docker_tags(fetcher, c.name, line_filter) or [])
        tags += registry.docker_tags(fetcher, c.name, f"{nums[0]}.") or []
        pick = choose_image_tag(tagsrc, sorted(set(tags)))
        top = max((f.score for f in os_findings), default=0)
        cross = not pick["target"] and bool(pick.get("next_line")) and cfg["policy"].get("allow_image_line_change", False)
        target = pick["next_line"] if cross else pick["target"]
        if target:
            ch = Change(ecosystem="docker", package=c.name, source=c.source, line=c.line, current=c.version,
                        target=target, bump="major" if cross else "patch",
                        clears=[], remaining=[], spec=c.spec,
                        reason=("newer release line, planned because policy.allow_image_line_change is set; a release "
                                "line change can break the build or the application" if cross else
                                "newest tag in the same version line and variant") +
                               "; OS package fixes are measured by rescanning the new image")
            why_not = ""
            if "$" in c.spec:
                how = arg_edit((root / c.source).read_text(encoding="utf-8"), c.line, c.spec, c.version, target)
                if isinstance(how, str):
                    why_not = how
                else:
                    ch.line, ch.mode = how[0], "arg"
                    ch.spec, ch.arg = f"{how[1]}={how[2]}", f"{how[1]}={how[3]}"
                    ch.reason += f"; the FROM line keeps its ${{{how[1]}}} reference and the ARG default moves instead"
                    prior = arg_moves.setdefault((c.source, how[1]), ch.arg)
                    if prior != ch.arg:
                        why_not = f"ARG {how[1]} also feeds another FROM line that would need {prior}"
                    elif any(o.mode == "arg" and o.source == c.source and o.arg == ch.arg for o, _ in images):
                        ch = None   # the group that moves this ARG already covers this FROM line
            if why_not:
                plan.deferred.append({"package": c.name, "version": c.version, "findings": [f.id for f in os_findings],
                                      "source": c.source,
                                      "reason": f"FROM {c.spec} takes its tag from a build ARG and Rollguard never replaces "
                                                f"an ARG reference with a literal; {target} was not planned because {why_not}"})
            elif ch is not None:
                images.append((ch, top))
                image_targets[c.name] = target
        eol = registry.image_eol(fetcher, c.name, c.version, time.strftime("%Y-%m-%d"))
        if eol and eol["is_eol"]:
            plan.notes.append(f"{ref}: release line {eol['product']} {eol['cycle']} reached end of life on {eol['eol']} "
                              f"(endoflife.date). Advisory feeds stop tracking a line after EOL, so a clean rescan inside "
                              f"this line does not mean the image is free of known flaws.")
        if pick.get("next_line") and not cross:
            floating = len(nums) == 2
            plan.deferred.append({"package": c.name, "version": c.version, "findings": [f.id for f in os_findings],
                                  "source": c.source,
                                  "reason": f"newer release line {pick['next_line']} exists; changing release line is "
                                            f"outside the tag family and needs a human decision"
                                            + (f" (the floating tag {c.version} already follows its own line on every "
                                               f"rebuild)" if floating else "")
                                            + "; set policy.allow_image_line_change to plan it as a risky group"
                                            + (f". This line is end of life since {eol['eol']}, so that move is the real fix"
                                               if eol and eol["is_eol"] else "")})
        if not pick["target"] and not pick.get("next_line"):
            plan.deferred.append({"package": c.name, "version": c.version, "findings": [f.id for f in os_findings],
                                  "source": c.source, "reason": "no newer tag found in the same family"})

    coupled = []
    if cfg["policy"].get("co_upgrade", True):
        saved = ({src: list(chs) for src, chs in low.items()}, list(risky), list(plan.deferred))
        try:
            coupled = co_upgrade(plan, scan, fetcher, pins, blocked, leads, low, risky)
        except Exception as e:  # noqa: BLE001 - an optional pass must not take the whole plan down with it
            low, risky[:], plan.deferred[:] = saved    # undo what the pass took out before it failed
            done = {id(d) for d in plan.deferred}
            plan.deferred += [b["entry"] for b in blocked if id(b["entry"]) not in done]
            plan.notes.append(f"co-upgrade pass failed ({type(e).__name__}: {e}); the fixes it would have planned "
                              f"together with other pins stay as they were, planned alone or deferred")
    # after the pass, so a set takes the pin of its own environment and the same pin elsewhere keeps its own fix
    fold_same_pins(low, risky, together)

    # A pin in pyproject.toml is the input of the uv.lock next to it. Editing one without
    # regenerating the other leaves them disagreeing, so the lock is regenerated in the same group,
    # and a change that cannot do that (no uv) is not planned at all.
    def lock_of(ch: Change) -> str:
        for site in ch.also:
            lk = (Path(site["source"]).parent / "uv.lock").as_posix()
            if Path(site["source"]).name == "pyproject.toml" and (root / lk).is_file():
                return lk
        return ""

    planned = [ch for chs in low.values() for ch in chs] + [x for ch, fb, _ in risky for x in (ch, fb) if x] \
        + [x for cg in coupled for x in cg["changes"] + cg["fallback"]]
    twins: dict[tuple, list[Change]] = {}
    for ch in planned:
        if ch.mode == "lock":
            twins.setdefault((ch.source, normalize_pypi(ch.package), ch.current), []).append(ch)
    drop: set[int] = set()
    for ch in planned:
        lk = lock_of(ch) if ch.mode != "lock" else ""
        if not lk:
            continue
        if not uv_available():
            drop.add(id(ch))
            plan.deferred.append({"package": ch.package, "version": ch.current, "findings": ch.clears,
                                  "source": ch.source,
                                  "reason": f"{ch.package}=={ch.current} is also pinned in pyproject.toml, which {lk} locks; "
                                            f"uv is not installed here, so the lock cannot be regenerated to match and "
                                            f"the pin was left alone"})
            continue
        ch.relock = [lk]
        twin = twins.get((lk, normalize_pypi(ch.package), ch.current), [])
        drop.update(id(t) for t in twin)   # the lock entry moves with this change, not on its own
        ch.reason += f"; {lk} is regenerated in the same step"
    if drop:
        low = {src: [ch for ch in chs if id(ch) not in drop] for src, chs in low.items()}
        low = {src: chs for src, chs in low.items() if chs}
        risky = [(ch, fb if fb and id(fb) not in drop else None, top) for ch, fb, top in risky if id(ch) not in drop]
        for cg in coupled:
            gone = [ch.package for ch in cg["changes"] if id(ch) in drop]
            if gone:        # all of a set or none: the rest of the set is deferred too, so its advisories stay listed
                plan.deferred += [{"package": ch.package, "version": ch.current, "findings": ch.clears, "source": ch.source,
                                   "reason": f"moves in one set with {', '.join(gone)}, which could not be planned"}
                                  for ch in cg["changes"] if id(ch) not in drop]
        coupled = [cg for cg in coupled if not any(id(ch) in drop for ch in cg["changes"])]

    # assemble groups
    n = 0
    for source, chs in sorted(low.items()):
        n += 1
        manifest = ", ".join(sorted(set(render(root, chs)) | {lk for ch in chs for lk in ch.relock})) or source
        g = Group(id=f"G{n}", title=f"patch/minor bumps in {manifest}", risk="low", kind="deps", changes=chs,
                  score=max((f.score for f in scan.findings if f.source == source and f.package in {c.package for c in chs}), default=0))
        plan.groups.append(g)
    for cg in coupled:
        n += 1
        chs = cg["changes"]
        major = any(ch.bump == "major" for ch in chs)
        g = Group(id=f"G{n}", title="co-upgrade " + " + ".join(f"{c.package} {c.current} -> {c.target}" for c in chs)
                  + f" (coupled: {cg['why']})", risk="risky" if major else "low", kind="deps", changes=chs,
                  score=cg["top"], coupled=True)
        if cg["fallback"]:
            g.fallback = Group(id=f"G{n}b", title="fallback " + " + ".join(
                f"{c.package} {c.current} -> {c.target}" for c in cg["fallback"]), risk="low", kind="deps",
                changes=cg["fallback"], score=cg["top"])
        plan.groups.append(g)
    for ch, top in images:
        n += 1
        plan.groups.append(Group(id=f"G{n}", title=f"base image {ch.package}:{ch.current} -> {ch.target}"
                                 + (" (release line change)" if ch.bump == "major" else ""),
                                 risk="risky" if ch.bump == "major" else "low", kind="base-image", changes=[ch],
                                 score=top))
    sets = couple_risky(risky, fetcher, together)
    # the dev-major lane goes last, so changes to what the application imports are settled before the tooling moves
    sets = [x for x in sets if not all(m[0].lane for m in x[0])] + [x for x in sets if all(m[0].lane for m in x[0])]
    for members, why in sets:
        n += 1
        chs = [m[0] for m in members]
        fbs = [m[1] for m in members if m[1]]
        top = max(m[2] for m in members)
        title = "major upgrade " + " + ".join(f"{c.package} {c.current} -> {c.target}" for c in chs)
        g = Group(id=f"G{n}", title=title + (f" (coupled: {why})" if why else ""), risk="risky", kind="deps",
                  changes=chs, score=top, coupled=bool(why))
        if fbs:
            g.fallback = Group(id=f"G{n}b", title="fallback " + " + ".join(
                f"{c.package} {c.current} -> {c.target}" for c in fbs), risk="low", kind="deps", changes=fbs, score=top)
        if all(c.lane == "dev-major" for c in chs):
            g.kind, g.title = "dev-major", "dev-major " + g.title[len("major "):]
        plan.groups.append(g)
    for g in plan.groups:
        g.diff = unified_diff(root, render(root, g.changes))
        g.verified_by = verified_by(g, cfg, root)
        if g.fallback:
            g.fallback.diff = unified_diff(root, render(root, g.fallback.changes))
            g.fallback.verified_by = verified_by(g.fallback, cfg, root)
    return plan


def fold_same_pins(low: dict, risky: list, together) -> None:
    """One change for the same pin moving to the same target in manifests that are installed together.

    requirements-bootstrap.txt and requirements.txt both pin setuptools==80.10.1. As two groups the
    upgrade can be kept in one file and rolled back in the other, which leaves the two disagreeing and
    reports as verified a file the failing install shows is not. Folded, the later files become
    extra edit sites (`also`) of the first one's change: one group, kept or rolled back as a whole.
    """
    def fold(keep: Change, other: Change) -> None:
        keep.also += [s for s in [{"source": other.source, "line": other.line}, *other.also] if s not in keep.also]
        keep.clears = sorted(set(keep.clears) | set(other.clears))
        keep.reason += f"; {other.source} pins the same version and is installed with {keep.source}, so it moves too"

    def same(a: Change, b: Change) -> bool:
        return (a.ecosystem == b.ecosystem == "PyPI" and a.mode == b.mode == "pin" and a.source != b.source
                and normalize_pypi(a.package) == normalize_pypi(b.package)
                and (a.current, a.target) == (b.current, b.target)
                and all(together(src, b.source) for src in [a.source, *(x["source"] for x in a.also)]))

    entries = [(ch, None) for src in sorted(low) for ch in low[src]] + sorted(
        ((ch, fb) for ch, fb, _ in risky), key=lambda x: x[0].source)
    kept: list[tuple] = []
    gone: set[int] = set()
    for ch, fb in entries:
        first = next(((k, kfb) for k, kfb in kept if same(k, ch)), None)
        if first is None:
            kept.append((ch, fb))
            continue
        fold(first[0], ch)
        if first[1] is not None and fb is not None and same(first[1], fb):
            fold(first[1], fb)
        gone.add(id(ch))
    if gone:
        for src in list(low):
            low[src] = [ch for ch in low[src] if id(ch) not in gone]
            if not low[src]:
                del low[src]
        risky[:] = [r for r in risky if id(r[0]) not in gone]


def installed_together(pins: dict):
    """A test for two manifests: can they be installed into one environment?

    False when they pin some package at different versions: no installer accepts both, so they
    describe separate environments (requirements-docs.txt with its own old pytest next to
    requirements-dev.txt). A pin in one never holds back, or has to move with, a fix in the other.
    """
    file_pins: dict[str, dict[str, set]] = {}
    for n, cs in pins.items():
        for c in cs:
            file_pins.setdefault(c.source, {}).setdefault(n, set()).add(c.version)

    def together(a: str, b: str) -> bool:
        if a == b:
            return True
        fa, fb = file_pins.get(a, {}), file_pins.get(b, {})
        return all(fa[n] == fb[n] for n in fa.keys() & fb.keys())

    return together


def co_upgrade(plan: Plan, scan: ScanResult, fetcher: Fetcher, pins: dict, blocked: list, leads: dict,
               low: dict, risky: list) -> list[dict]:
    """Plan fixes that need other pins to move with them as coupled sets (see coupgrade.py).

    Looks at every fix another pin's constraint blocked, and at every planned PyPI change whose target
    requires more than another pin gives. Each is solved among the pins of its own environment: the
    manifest that holds it and every manifest that pins nothing differently (`together`). A manifest
    that pins some package at another version is a separate environment, so its pins do not move with
    the fix and do not block it. A set is one group in apply: installed, tested and rolled
    back together, low risk when every jump is a patch or minor and risky when any is a major. A
    planned change that becomes part of a set is taken out of its own group. Without a solution
    the fix is deferred with the constraint that blocks it.
    """
    cfg = scan.config
    policy = cfg["policy"]
    root = Path(scan.root)
    together = installed_together(pins)
    extra = {normalize_pypi(k): [v] for k, v in (cfg.get("constraints") or {}).items() if v}
    max_set = int(policy.get("co_upgrade_max", coupgrade.MAX_SET))
    out: list[dict] = []
    claimed: dict[tuple[str, str], str] = {}   # (package, manifest) -> target of the coupled set that moves it

    def planned_for(comp):
        for src, chs in low.items():
            for ch in chs:
                if (ch.source, ch.package, ch.current) == (comp.source, comp.name, comp.version):
                    return ch
        for ch, _, _ in risky:
            if (ch.source, ch.package, ch.current) == (comp.source, comp.name, comp.version):
                return ch
        return None

    def take_out(ch, keep_low: bool = False) -> "Change | None":
        """Remove a planned change from its own group; returns its fallback when it had one.

        keep_low: a companion's own low change still fixes on its own if the set fails, so it is its fallback.
        """
        was_low = any(x is ch for chs in low.values() for x in chs)
        for src in list(low):
            low[src] = [x for x in low[src] if x is not ch]
            if not low[src]:
                del low[src]
        leads.pop(id(ch), None)
        fb = next((f for c, f, _ in risky if c is ch), None)
        risky[:] = [r for r in risky if r[0] is not ch]
        if keep_low and was_low:
            ch.reason = ch.reason.split("; expect a conflict at install")[0]   # written while it shared an install
            return ch
        return fb

    def companion(comp, target: str, why: str) -> Change:
        recs = scan.advisories.get(f"PyPI|{comp.name}", [])
        before = _affecting(recs, "PyPI", comp.name, comp.version)
        left = _affecting(recs, "PyPI", comp.name, target)
        return Change(ecosystem="PyPI", package=comp.name, source=comp.source, line=comp.line, current=comp.version,
                      target=target, bump=versions.bump_kind("PyPI", comp.version, target),
                      clears=sorted(set(before) - set(left)), remaining=left, spec=comp.spec,
                      also=list(comp.also_declared),
                      reason=f"moves with the fix it is coupled to: {why}")

    def misfit(source: str, chs: list[Change], after) -> str:
        """Why the pins installed with `source` cannot take what `chs` moves in them, or ""."""
        moving = {(normalize_pypi(ch.package), ch.source, ch.current): ch.target for ch in chs}
        env = {n: [c for c in cs if together(c.source, source)] for n, cs in pins.items()}
        old = {n: {c.version for c in cs} for n, cs in env.items() if cs}
        view = {n: {moving.get((n, c.source, c.version)) or after(c, moved=False) for c in env[n]} for n in old}
        for n, to in sorted({(n, ch.target) for ch in chs for n in [normalize_pypi(ch.package)] if n in old}):
            needs, blocker = coupgrade.solve(fetcher, {**view, n: old[n]}, n, to, max_set)
            if needs is None:
                return blocker
            more = next((m.why for k, m in needs.items() if k != n), "")
            if more:
                return more
        return ""

    items = [{"kind": "blocked", **b} for b in blocked] + \
            [{"kind": "planned", **x} for x in sorted(leads.values(), key=lambda x: (x["change"].source, x["change"].package))]
    # blocked fixes first: a planned change can still go alone, a blocked one only as part of a set, and the set
    # it needs often takes a planned change along (filelock's fix needs the virtualenv major that is planned anyway)
    items.sort(key=lambda x: (x["kind"] != "blocked", -x["top"]))

    def planned_targets(home: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for ch in [c for chs in low.values() for c in chs] + [r[0] for r in risky]:
            if ch.ecosystem == "PyPI" and ch.mode == "pin" and together(ch.source, home):
                out.setdefault(normalize_pypi(ch.package), []).append(ch.target)
        return out

    for it in items:
        if it["kind"] == "planned":
            lead = it["change"]
            if not any(lead is ch for chs in low.values() for ch in chs) and not any(lead is r[0] for r in risky):
                continue   # already moved into an earlier set as a companion
            name, target, home, current = lead.package, lead.target, lead.source, lead.current
        else:
            comp = it["comp"]
            name, target, home, current = comp.name, it["target"], comp.source, comp.version
        me = normalize_pypi(name)
        moved_to = claimed.get((me, home))
        if it["kind"] == "blocked" and moved_to and versions.compare("PyPI", moved_to, target) >= 0:
            continue   # an earlier set already moves this very pin to the fix or past it, as a pin installed with its lead
        # only the manifests installed with this one: a file that pins anything differently is another environment
        mine = {n: [c for c in cs if together(c.source, home)] for n, cs in pins.items()}
        mine = {n: cs for n, cs in mine.items() if cs}
        pin_versions = {n: {c.version for c in cs} for n, cs in mine.items()}

        def defer(why: str) -> None:
            if it["kind"] == "blocked":
                pin = getattr(why, "pin", None)
                at = [f"{c.source}:{c.line}" for c in mine.get(pin[0], []) if c.version == pin[1]] if pin else []
                it["entry"]["reason"] += f"; co-upgrade not possible: {why}" + (
                    f"; the blocking pin is {pin[0]}=={pin[1]} in {', '.join(at)}" if at else "")
                plan.deferred.append(it["entry"])

        moves, blocker = coupgrade.solve(fetcher, pin_versions, name, target, max_set, extra, planned_targets(home))
        if moves is None:
            defer(blocker)
            if it["kind"] == "planned":
                lead.reason += f"; it is tried alone, because no set of pins could be worked out to move with it ({blocker})"
            continue
        others = {n: m for n, m in moves.items() if n != me}
        # a companion that already has its own, higher planned target keeps that target when the set still holds
        for n, m in list(others.items()):
            own = [planned_for(c) for c in mine[n] if c.version in m.current]
            higher = [ch.target for ch in own if ch and versions.compare("PyPI", ch.target, m.target) > 0]
            if higher:
                best = max(higher, key=versions.sort_key("PyPI"))
                again, _ = coupgrade.solve(fetcher, {**pin_versions, n: {best}}, name, target, max_set, extra)
                if again is not None and n not in again and len({me, *others, *again}) <= max_set:
                    m.target = best
                    for k, v in again.items():
                        if k != me and k not in others:
                            others[k] = v
        # The solver read what each pin requires at its current version. A pin with its own planned change is
        # about to be somewhere else, so the fix is checked once more against the versions the plan moves to.
        # shortcut: one more pass, not repeated until nothing changes; loop it if a trial shows a chain of these
        # Only a low planned change counts as where a pin is going: a major may be rolled back to its fallback,
        # and a fix must not be tied to it or given up for it.
        def after(c, moved: bool = True) -> str:
            m, own = others.get(normalize_pypi(c.name)) if moved else None, planned_for(c)
            settled = own is not None and not any(own is r[0] for r in risky)
            return m.target if m and c.version in m.current else own.target if settled else c.version
        view = {n: pin_versions[n] if n == me else {after(c) for c in cs} for n, cs in mine.items()}
        again, blocker = (moves, "") if view == pin_versions else coupgrade.solve(fetcher, view, name, target, max_set, extra)
        wider = dict(others)
        for n, m in (again or {}).items():
            real = {c.version for c in mine.get(n, ()) if after(c) in m.current}
            if n == me or not real:
                continue
            first = others.get(n)
            wider[n] = coupgrade.Move(n, m.target, (first.current if first else set()) | real, first.why if first else m.why)
        if again is not None and len(wider) + 1 > max_set:   # each solve counted only its own moves
            again, blocker = None, f"more than {max_set} pins would have to move together ({', '.join(sorted([me, *wider]))})"
        if again is None:
            clash = f"with the other planned upgrades in place, {name} {target} does not fit: {blocker}"
            if it["kind"] == "blocked":
                defer(clash)
                continue
            lead.reason += f"; expect a conflict at install: {clash}"   # still planned, with what it needs itself
        else:
            others = wider
        if not others:
            defer("no other pin has to move, yet no version fits the constraints")
            continue
        if it["kind"] == "planned" and any(lead is r[0] for r in risky) and all(
                (own := planned_for(c)) is not None and any(own is r[0] for r in risky)
                and versions.compare("PyPI", own.target, m.target) >= 0
                for m in others.values() for c in mine[m.name] if c.version in m.current):
            continue   # majors that are each planned already: couple_risky joins them and keeps both fallbacks
        # the same pin of the package being fixed in another manifest of this environment moves too
        twins = [c for c in sorted(mine.get(me, []), key=lambda c: (c.source, c.line))
                 if c.version == current and c.source != home]
        sites = [(me, home)] + [(me, c.source) for c in twins] + \
                [(n, c.source) for n, m in others.items() for c in mine[n] if c.version in m.current]
        taken = sorted({n for n, src in sites if (n, src) in claimed})
        if taken:
            defer(f"{', '.join(taken)} already moves in another coupled group")
            continue
        if it["kind"] == "blocked":
            if edit_miss(root, companion(comp, target, "")):
                defer("the pin could not be edited in place")
                continue
            left = _affecting(it["recs"], "PyPI", name, target)
            lead = Change(ecosystem="PyPI", package=name, source=comp.source, line=comp.line, current=comp.version,
                          target=target, bump=versions.bump_kind("PyPI", comp.version, target),
                          clears=sorted(set(it["before"]) - set(left)), remaining=left, spec=comp.spec,
                          also=list(comp.also_declared),
                          reason="lowest version clean of every known advisory for this package; other pins "
                                 "forbid it alone, so they move in the same step")
        chs = [lead] + [companion(c, target, f"{c.source} is installed with {home}, which pins the same "
                                             f"{name}=={current}") for c in twins] + \
              [companion(c, m.target, m.why) for n, m in sorted(others.items())
               for c in sorted(mine[n], key=lambda c: (c.source, c.line)) if c.version in m.current]
        why = "; ".join(dict.fromkeys(m.why for m in others.values() if m.why))
        # `together` is not transitive: a base file can be installed with a dev file and with a docs file that are
        # never installed with each other. One group editing both can pass no single install, so it is not built.
        files = sorted({ch.source for ch in chs})
        apart = next(((a, b) for i, a in enumerate(files) for b in files[i + 1:] if not together(a, b)), None)
        if apart:
            split = (f"the pins that have to move sit in {apart[0]} and {apart[1]}, which pin a package differently "
                     f"and so are never installed together; no single install can verify them as one group ({why})")
            defer(split)
            if it["kind"] == "planned":
                lead.reason += f"; planned alone: {split}"
            continue
        # the set was solved for the pins installed with `home`; a second file it edits can be installed with others
        refused = next(((f, b) for f in files if f != home for b in [misfit(f, chs, after)] if b), None)
        if refused:
            stuck = (f"{refused[0]} pins a package that has to move with it, and an environment that file is installed "
                     f"into cannot take the move: {refused[1]}; moving it in the other file alone would leave the two "
                     f"disagreeing")
            defer(stuck)
            if it["kind"] == "planned":
                lead.reason += f"; planned alone: {stuck}"
            continue
        if any(edit_miss(root, ch) for ch in chs[1:]):
            defer(f"a pin that has to move with it could not be edited in place ({why})")
            continue
        if any(ch.bump == "major" for ch in chs):
            # the lane rests on the tests judging the upgrade, here as for a single major: only a set apply can test
            testable = verified_by(Group(id="", title="", risk="risky", kind="deps", changes=chs), cfg, root) == "tests"
            stop = ""
            if not policy.get("allow_major", True):
                stop = "policy.allow_major is false"
            elif not it["reachable"] and policy.get("defer_unreachable_major", True) and not (policy.get("dev_major") and testable):
                stop = "the import scan found no path to the package; " + (
                    "the dev-major lane is on, but nothing in apply tests this set, so it stays deferred (see VEX not_affected)"
                    if policy.get("dev_major") else "deferred by policy (see VEX not_affected)")
            if stop:
                defer("it needs a major upgrade (" + ", ".join(f"{c.package} {c.current} -> {c.target}" for c in chs
                                                               if c.bump == "major") + f" because {why}) and {stop}")
                continue
            if not it["reachable"] and policy.get("dev_major") and testable:
                for ch in chs:      # with the dev-major lane present and on, its majors are labeled as such
                    fs = [f for f in scan.findings if normalize_pypi(f.package) == normalize_pypi(ch.package)]
                    # only a major the import scan saw as not imported; a companion without findings has no scan result
                    if ch.bump == "major" and fs and all(f.reach["status"] == "not-imported" for f in fs):
                        ch.lane = "dev-major"
        fallback = [take_out(lead)] if it["kind"] == "planned" else []
        for ch in chs[1:]:
            pin = next((c for c in mine[normalize_pypi(ch.package)] if (c.source, c.version) == (ch.source, ch.current)), None)
            old = planned_for(pin) if pin else None
            if old is not None:
                fallback.append(take_out(old, keep_low=True))
        fallback = [fb for fb in fallback if fb is not None]
        for ch in chs:
            claimed[(normalize_pypi(ch.package), ch.source)] = ch.target
        # a pin this set moves may have been deferred on its own turn, before the set was found
        covered = [b["entry"] for b in blocked for ch in chs
                   if (b["comp"].source, b["comp"].name, b["comp"].version) == (ch.source, ch.package, ch.current)
                   and versions.compare("PyPI", ch.target, b["target"]) >= 0]
        plan.deferred[:] = [d for d in plan.deferred if not any(d is e for e in covered)]
        out.append({"changes": chs, "fallback": fallback, "why": why, "top": it["top"]})
    return out


def verified_by(g: Group, cfg: dict, root: Path) -> str:
    """What apply can use to check a group: "tests", "smoke" (container smoke check only) or "none".

    Apply installs and tests the project at its root. A Dockerfile is exercised only by the
    container smoke check of `smoke.dockerfile`, and a package.json below the root by nothing.
    """
    smoke = cfg.get("smoke", {})
    worst = "tests"
    if any(Path(lk).name == "poetry.lock" for c in g.changes for lk in c.relock) and not tests_use_poetry(cfg):
        return "none"
    for ch in g.changes:
        if ch.ecosystem == "docker":
            on = smoke.get("enabled", "auto") is not False and ch.source == smoke.get("dockerfile", "Dockerfile")
            worst = "smoke" if on and worst != "none" else "none"
        elif ch.ecosystem == "npm" and (Path(ch.source).parent != Path(".") or any(root.glob("requirements*.txt"))):
            d = Path(ch.source).parent.as_posix()
            subs = cfg.get("subprojects") or {}
            if not (subs.get(d) or subs.get(d + "/") or {}).get("test_command"):
                worst = "none"
    return worst


def tests_use_poetry(cfg: dict) -> bool:
    """True when the configured test command runs `poetry install` or `poetry sync`, which install from poetry.lock.

    Rollguard's own install step reads requirements files, pyproject.toml and uv.lock, never
    poetry.lock, so only such a test command exercises a regenerated Poetry lock. `poetry run`
    alone installs nothing: the tests would run against the old environment.
    """
    args = [str(a) for a in (cfg.get("test_command") or [])]
    if any(Path(a).stem == "poetry" and b in ("install", "sync") for a, b in zip(args, args[1:])):
        return True
    return any(re.search(r"\bpoetry\s+(install|sync)\b", a) for a in args)


def unverified_note(g: Group) -> str:
    """Plan time warning for a group that apply may only be able to report as applied, unverified."""
    if g.verified_by == "none" and any(Path(lk).name == "poetry.lock" for c in g.changes for lk in c.relock):
        return ("poetry regenerates the lock, but the tests do not install from poetry.lock unless test_command runs "
                "`poetry install`, so the group will be reported as applied, unverified")
    if g.verified_by == "smoke":
        return ("checked only by the container smoke check; if that does not run (no docker, --no-docker), "
                "the group is reported as applied, unverified")
    if g.verified_by == "none":
        if any(c.ecosystem == "npm" for c in g.changes):
            return ("npm regenerates the sub-project's package-lock.json, but no test command is configured for it "
                    '("subprojects" in rollguard.json), so the group will be reported as applied, unverified')
        return "nothing in apply exercises this file, so the group will be reported as applied, unverified"
    return ""


# what npm accepts as a version; npm refuses numbers above 2**53 - 1, which has 16 digits
_PLAIN_NPM = re.compile(r"\d{1,15}\.\d{1,15}\.\d{1,15}(?:[-+][0-9A-Za-z.+-]+)?")


def override_held(root: Path, source: str, name: str, copies: list[str]) -> str:
    """Why no override can be written for `name` in the package.json next to the lock `source`, or ""."""
    odd = [v for v in copies if not _PLAIN_NPM.fullmatch(v)]
    if odd:
        return f"the lock holds a copy at {odd[0][:80]}, which is not a plain version"
    pj = (Path(source).parent / "package.json").as_posix()
    try:
        edit_npm_override((root / pj).read_text(encoding="utf-8"), name, copies[0])
    except EditMiss as e:
        return str(e)
    except (OSError, ValueError) as e:
        return f"{pj} could not be read ({type(e).__name__})"
    return ""


def override_outlook(scan: ScanResult, fetcher: Fetcher, source: str | None, name: str) -> dict:
    """What an npm override can do for the transitive package `name` of one lock file.

    An override names one version for every installed copy, so it cannot go below the highest copy.
    "inline": the best version that is no major jump for any copy (it may still leave advisories:
    "inline_left"). "cross": the lowest version at or above the highest copy that no advisory
    covers, when reaching it is a major jump for some copy; None when no published version is clean.
    "held": why no override can be written at all, with "inline" and "cross" left at None.
    """
    mine = (lambda x: x.source == source) if source else (lambda x: True)
    copies = [c for c in scan.components if c.ecosystem == "npm" and c.name == name and c.version and mine(c)]
    installed = sorted({c.version for c in copies})
    out = {"installed": installed, "inline": None, "inline_left": [], "cross": None, "before": [], "recs": [],
           "published": None, "held": ""}
    if not installed:
        return out
    out["held"] = override_held(Path(scan.root), copies[0].source, name, installed)
    if out["held"]:
        return out
    installed.sort(key=versions.sort_key("npm"))
    recs = scan.advisories.get(f"npm|{name}", [])
    published = registry.npm_versions(fetcher, name)
    hi = installed[-1]
    pick = choose_target("npm", name, hi, recs, published, [])
    clean = hi if not _affecting(recs, "npm", name, hi) else pick["full"]
    inline = next((v for v in (clean, pick["fallback"]) if v and not any(
        versions.bump_kind("npm", i, v) == "major" for i in installed)), None)
    before: set = set()
    for v in installed:
        before |= set(_affecting(recs, "npm", name, v))
    left = _affecting(recs, "npm", name, inline) if inline else []
    cross = clean if clean and clean != inline and (not inline or left) else None
    return out | {"inline": inline, "inline_left": left, "cross": cross, "before": sorted(before), "recs": recs,
                  "published": published}


def transitive_npm_reason(scan: ScanResult, fetcher: Fetcher, source: str, name: str, origin: str) -> str:
    """Plan time deferral reason for a vulnerable transitive npm package: what the overrides pass will do with it."""
    look = override_outlook(scan, fetcher, source, name)
    copies = ", ".join(look["installed"])
    base = f"transitive dependency ({origin})"
    if look["held"]:
        return f"{base}; no npm override is written for it because {look['held']}"
    hi, recs, published = look["installed"][-1], look["recs"], look["published"]
    lower, why = passed_over("npm", name, hi, recs, published)
    if look["cross"]:
        lane = ("tried after the direct bumps in the opt-in transitive-major lane, as an npm override in its own "
                "risky group") if scan.config["policy"].get("transitive_major") else \
            ("npm overrides stay inside the major line, so it is left as it is; policy.transitive_major or "
             "--transitive-major tries it as an npm override in its own risky group")
        part = f" (the best version inside the major line, {look['inline']}, clears only some)" if look["inline"] else ""
        if lower and versions.compare("npm", lower, look["cross"]) < 0:
            part += f" ({lower} is lower and clear too, but not selected because {why})"
        return (f"{base}; the lowest version clear of these advisories is {look['cross']}, a major jump from an "
                f"installed copy ({copies}){part}; {lane}")
    if look["inline"] and not look["inline_left"]:
        return f"{base}; re-checked after direct bumps, pinned with npm overrides if it survives them"
    if look["inline"]:
        return (f"{base}; re-checked after direct bumps, pinned with npm overrides if it survives them; that clears "
                f"only some, not {', '.join(look['inline_left'])}: "
                + (f"{lower} clears them, but is not selected because {why}" if lower else why))
    if lower:
        return (f"{base}; the lowest version clear of these advisories is {lower}, which is not selected because {why}, "
                f"so no npm override is written for it")
    if published is None:
        return f"{base}; the advisories name no version that clears them, and {why}"
    return (f"no fixed version: no published version of {name} at or above the installed {copies} is clear of these "
            f"advisories, so there is nothing to override it to ({base})")


def build_override_groups(scan: ScanResult, fetcher: Fetcher, first: int) -> list[Group]:
    """Override groups per package-lock.json that still has vulnerable transitive packages.

    Each npm project in the tree (the root, a frontend below a Python project) has its own
    package.json and lock, so its overrides are planned, applied, verified and rolled back on their
    own. Groups are numbered from `first` in the order of the lock file paths. With
    policy.transitive_major a second group per lock follows the first: the packages whose fix is a
    major jump (see TRANSITIVE_MAJOR), so their failure does not undo the overrides inside the major line.
    """
    locks = sorted({f.source for f in scan.findings if f.ecosystem == "npm" and not f.direct})
    out: list[Group] = []
    for lock in locks:
        for build in (build_override_group, build_transitive_major_group):
            g = build(scan, fetcher, f"G{first + len(out)}", source=lock)
            if g:
                out.append(g)
    return out


def _transitive(scan: ScanResult, source: str | None) -> dict[str, list]:
    """Findings on npm packages of one lock that the project does not declare itself, by package."""
    mine = (lambda x: x.source == source) if source else (lambda x: True)
    direct = {c.name for c in scan.components if c.ecosystem == "npm" and c.direct and mine(c)}
    by_pkg: dict[str, list] = {}
    for f in scan.findings:
        if f.ecosystem == "npm" and not f.direct and f.package not in direct and mine(f):
            by_pkg.setdefault(f.package, []).append(f)
    return by_pkg


def build_override_group(scan: ScanResult, fetcher: Fetcher, gid: str, source: str | None = None) -> Group | None:
    """Second pass for npm: transitive packages still vulnerable after the direct bumps.

    Adds an npm "overrides" entry (npm 8.3+) with the lowest clean version in
    the same major line as every installed copy. Overrides can step outside a
    parent's declared range, so the group is marked risky and verified like
    any other. With `source`, only the packages of that lock file are looked at.
    """
    by_pkg = _transitive(scan, source)
    changes = []
    for name, fs in sorted(by_pkg.items()):
        look = override_outlook(scan, fetcher, source, name)
        installed, target, recs = look["installed"], look["inline"], look["recs"]
        if not target:
            continue
        left = look["inline_left"]
        src = fs[0].source
        changes.append(Change(ecosystem="npm", package=name, source=src, line=0, current=",".join(installed),
                              target=target, bump=max((versions.bump_kind("npm", v, target) for v in installed),
                                                      key=["patch", "minor", "major"].index),
                              clears=sorted(set(look["before"]) - set(left)), remaining=left, mode="override",
                              partial=partial_fix("npm", name, installed[-1], target, recs, look["published"], [], [])
                              if left else {},
                              reason="transitive package still vulnerable after direct upgrades; npm override to the lowest clean version in the same major line"))
    if not changes:
        return None
    where = f" in {(Path(source).parent / 'package.json').as_posix()}" if source and Path(source).parent != Path(".") else ""
    g = Group(id=gid, title=f"npm overrides for transitive packages{where}: " + ", ".join(f"{c.package}@{c.target}" for c in changes),
              risk="risky", kind="deps", changes=changes, score=max(f.score for fs in by_pkg.values() for f in fs))
    g.verified_by = verified_by(g, scan.config, Path(scan.root))
    return g


def build_transitive_major_group(scan: ScanResult, fetcher: Fetcher, gid: str, source: str | None = None) -> Group | None:
    """The opt-in transitive-major lane for one lock: overrides that are a major jump for an installed copy.

    Planned only with policy.transitive_major, for the packages the overrides inside the major line
    cannot clear and for which a clean version is published. Every package is its own unit when a
    failed group is split, so one parent that breaks does not cost the others.
    """
    if not scan.config["policy"].get("transitive_major"):
        return None
    by_pkg = _transitive(scan, source)
    changes = []
    for name, fs in sorted(by_pkg.items()):
        look = override_outlook(scan, fetcher, source, name)
        target, installed = look["cross"], look["installed"]
        if not target:
            continue
        changes.append(Change(ecosystem="npm", package=name, source=fs[0].source, line=0, current=",".join(installed),
                              target=target, bump="major", clears=look["before"], remaining=[], mode="override",
                              lane="transitive-major",
                              reason=f"no version inside the major line of every installed copy clears its advisories; "
                                     f"npm override to {target}, the lowest version at or above the highest copy that "
                                     f"no advisory covers, tried in the opt-in transitive-major lane"))
    if not changes:
        return None
    where = f" in {(Path(source).parent / 'package.json').as_posix()}" if source and Path(source).parent != Path(".") else ""
    g = Group(id=gid, title=f"transitive-major npm overrides{where}: " + ", ".join(f"{c.package}@{c.target}" for c in changes),
              risk="risky", kind="transitive-major", changes=changes,
              score=max(f.score for n, fs in by_pkg.items() if n in {c.package for c in changes} for f in fs))
    g.verified_by = verified_by(g, scan.config, Path(scan.root))
    return g


def couple_risky(risky: list, fetcher: Fetcher, together) -> list[tuple[list, str]]:
    """Merge major upgrades that only work together.

    If upgrade A's target declares (PyPI requires_dist) a minimum for package B
    that B's current pin fails and B's planned target meets, A and B are
    applied and verified as one group. Applying A alone would just fail at
    install time and teach us nothing. Only upgrades in files that are installed together are merged.
    """
    by_pkg: dict[str, list[int]] = {}
    for i, r in enumerate(risky):
        if r[0].ecosystem == "PyPI":
            by_pkg.setdefault(normalize_pypi(r[0].package), []).append(i)
    parent = list(range(len(risky)))
    reasons: dict[int, list[str]] = {}

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def sources(i):
        return {risky[k][0].source for k in range(len(risky)) if find(k) == i}

    for i, (ch, _, _) in enumerate(risky):
        if ch.ecosystem != "PyPI":
            continue
        for dep, spec in registry.pypi_requires_specs(fetcher, ch.package, ch.target).items():
            for j in by_pkg.get(dep, []) if spec else []:
                other, a, b = risky[j][0], find(i), find(j)
                if versions.pep440_satisfies(other.current, spec) or not versions.pep440_satisfies(other.target, spec) \
                        or not all(together(x, y) for x in sources(a) for y in sources(b)):
                    continue
                parent[b] = a
                reasons.setdefault(a, []).append(f"{ch.package} {ch.target} requires {other.package}{spec}")
    groups: dict[int, list[int]] = {}
    for i in range(len(risky)):
        groups.setdefault(find(i), []).append(i)
    out = []
    for root_i, idxs in groups.items():
        why = "; ".join(r for k in idxs for r in reasons.get(k, []))
        out.append(([risky[k] for k in idxs], why))
    out.sort(key=lambda x: -max(m[2] for m in x[0]))
    return out


def plan_text(plan: Plan) -> str:
    out = []
    for g in plan.groups:
        out.append(f"{g.id} [{g.risk}] {g.title}")
        for c in g.changes:
            if c.ecosystem == "docker":
                out.append(f"   {c.package} {c.current} -> {c.target}; OS package fixes are measured by rescanning the new image")
            else:
                out.append(f"   {c.package} {c.current} -> {c.target} ({c.bump}); clears {len(c.clears)}, leaves {len(c.remaining)}")
            for lk in c.relock:
                out.append(f"      then {lk} is regenerated: " + (
                    f"poetry update --lock {c.package} (poetry picks the newest version pyproject.toml allows, at "
                    f"least {c.target})" if Path(lk).name == "poetry.lock" else
                    f"uv lock --upgrade-package {c.package}=={c.target}"))
            if partial_text(c):
                out.append(f"      {partial_text(c)}")
        if g.fallback:
            for c in g.fallback.changes:
                out.append(f"   fallback if it fails: {c.package} {c.current} -> {c.target} ({c.bump}); clears {len(c.clears)}, leaves {len(c.remaining)}")
        if unverified_note(g):
            out.append(f"   verification: {unverified_note(g)}")
        if g.kind == "dev-major":
            out.append(f"   {DEV_MAJOR}")
        if g.kind == "transitive-major":
            out.append(f"   {TRANSITIVE_MAJOR}")
        out.append(g.diff.rstrip() or "   (no textual diff)")
        out.append("")
    for d in plan.deferred:
        out.append(f"deferred: {d['package']} {d['version']}: {d['reason']}")
    for n in plan.notes:
        out.append(f"note: {n}")
    return "\n".join(out)


def load_plan(d: dict) -> Plan:
    def g(x):
        if not x:
            return None
        return Group(id=x["id"], title=x["title"], risk=x["risk"], kind=x["kind"],
                     changes=[Change(**c) for c in x["changes"]], fallback=g(x.get("fallback")), diff=x.get("diff", ""),
                     score=x.get("score", 0), verified_by=x.get("verified_by", "tests"),
                     coupled=x.get("coupled", False))
    return Plan(groups=[g(x) for x in d["groups"]], deferred=d.get("deferred", []), notes=d.get("notes", []))


def dumps(plan: Plan) -> str:
    return json.dumps(plan.to_dict(), indent=2)


def requirement_files(plan: Plan) -> list[str]:
    """Every requirements*.txt a group of the plan (or its fallback) edits, sorted."""
    out = set()
    for g in plan.groups:
        for grp in (g, g.fallback):
            for ch in (grp.changes if grp else []):
                if ch.ecosystem == "PyPI":
                    for site in _sites(ch):
                        name = Path(site["source"]).name
                        if name.startswith("requirements") and name.endswith(".txt"):
                            out.add(site["source"])
    return sorted(out)

