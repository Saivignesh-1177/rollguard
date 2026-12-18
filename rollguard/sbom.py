"""Inventory: turn a project directory into a list of components.

Built-in parsers cover requirements*.txt, poetry.lock, uv.lock, pyproject.toml
(every dependency array, when there is no poetry.lock or uv.lock), package-lock.json
(v1, v2, v3), package.json (when there is no lockfile), go.mod and
Dockerfile FROM lines. If `syft` is on PATH its CycloneDX output is merged
in, but the built-in parsers stay the source of truth for *where* a version
is declared, because the planner needs the file and line to edit.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import quote

from . import __version__

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", ".rollguard-venv", "__pycache__", ".tox", ".rollguard-cache",
             ".suture-venv", ".suture-cache", "dist", "build"}


@dataclass
class Component:
    name: str
    version: str | None
    ecosystem: str              # OSV ecosystem name, or "docker" for base images
    source: str                 # file it was found in, relative to the project root
    direct: bool = True
    spec: str = ""              # the declared constraint, e.g. "==2.2.2" or "^4.17.1"
    line: int = 0               # 1-based line of the declaration, 0 if not line based
    parents: list[str] = field(default_factory=list)
    kind: str = "package"       # package | base-image | os-package
    dev: bool = False
    image: str = ""             # for os-package: the image it lives in
    also_declared: list[dict] = field(default_factory=list)  # other {"source", "line"} pinning the same version
    source_kind: str = ""       # package origin recorded by uv.lock; empty means unknown and is checked like a registry package
    source_specs: list[dict] = field(default_factory=list)  # {"source", "line", "spec"}: what the input file
    # (requirements.in, pyproject.toml, setup.cfg) of a compiled or locked pin allows; see sources.py

    @property
    def matches_registry_advisories(self) -> bool:
        return self.source_kind in ("", "registry")

    @property
    def purl(self) -> str:
        eco = self.ecosystem.split(":")[0].lower()
        ver = f"@{quote(self.version, safe='')}" if self.version else ""
        if self.kind == "base-image":
            return f"pkg:docker/{self.name}{ver}"
        if eco == "pypi":
            return f"pkg:pypi/{normalize_pypi(self.name)}{ver}"
        if eco == "npm":
            n = self.name
            if n.startswith("@"):
                scope, _, rest = n.partition("/")
                return f"pkg:npm/{quote(scope, safe='')}/{rest}{ver}"
            return f"pkg:npm/{n}{ver}"
        if eco == "go":
            return f"pkg:golang/{self.name}{ver}"
        if eco == "alpine":
            return f"pkg:apk/alpine/{self.name}{ver}"
        if eco == "debian":
            return f"pkg:deb/debian/{self.name}{ver}"
        return f"pkg:generic/{self.name}{ver}"

    @property
    def key(self) -> str:
        key = f"{self.ecosystem}|{self.name.lower()}|{self.version}|{self.source}"
        return f"{key}|{self.source_kind}" if self.source_kind else key

    def to_dict(self) -> dict:
        d = asdict(self)
        d["purl"] = self.purl
        return d


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ------------------------------------------------------------------ Python
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;#]*)")


_DEV_WORDS = {"dev", "develop", "development", "test", "tests", "testing", "lint", "ci", "typing"}
_NOT_DEV_WORDS = {"no", "non", "not", "without", "and", "prod", "production", "runtime", "main", "base", "common", "all"}


def dev_name(name: str) -> bool:
    """Whether a requirements file or an extra is named for development work only.

    requirements-dev, dev-requirements and test are; requirements-no-dev and requirements-dev-and-prod are not.
    """
    words = set(re.split(r"[-_.]+", name.lower()))
    return bool(words & _DEV_WORDS) and not words & _NOT_DEV_WORDS


_INCLUDE = re.compile(r"(?:-r\s*|--requirement(?:\s+|\s*=\s*))(\S.*)")


def parse_requirements(path: Path, root: Path, seen: set | None = None, runtime: bool = False) -> list[Component]:
    """Components of a requirements file and the files it includes. runtime: a runtime file includes this one."""
    seen = seen if seen is not None else set()
    if path in seen:      # before the checks that read the disk: a file can repeat one include thousands of times
        return []
    seen.add(path)
    real = path.resolve()
    if real in seen and real != path or not path.is_file() or not path.is_relative_to(root):
        return []
    seen.add(real)
    out: list[Component] = []
    rel = path.relative_to(root).as_posix()
    dev = not runtime and dev_name(path.stem)
    for i, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if inc := _INCLUDE.match(line):
            out += parse_requirements(path.parent / inc.group(1), root, seen, not dev)
            continue
        if line.startswith("-") or "://" in line or line.startswith("."):
            continue
        m = _REQ.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        pin = re.fullmatch(r"===?\s*([^\s,*]+)", spec)
        out.append(Component(name=name, version=pin.group(1) if pin else None, ecosystem="PyPI",
                             source=rel, spec=spec, line=i, dev=dev))
    return out


def _toml_line(raw: str) -> tuple[str, list[str], bool]:
    """Split one TOML line into its text outside strings, its string values, and whether a ']' closes an array.

    Strings inside an inline table ({include-group = "test"} in a dependency group) are not
    requirement strings and are left out.
    """
    bare, strings, closed, i, depth = [], [], False, 0, 0
    while i < len(raw):
        ch = raw[i]
        if ch in "\"'":
            j, buf = i + 1, []
            while j < len(raw) and raw[j] != ch:
                if ch == '"' and raw[j] == "\\" and j + 1 < len(raw):
                    j += 1
                buf.append(raw[j])
                j += 1
            if not depth:
                strings.append("".join(buf))
            bare.append('""')
            i = j + 1
            continue
        if ch == "#":
            break
        if ch in "{}":
            depth = max(0, depth + (1 if ch == "{" else -1))
        if ch == "]":
            closed = True
        bare.append(ch)
        i += 1
    return "".join(bare), strings, closed


def _pep508(entry: str, rel: str, line: int, dev: bool) -> Component | None:
    if "://" in entry or re.search(r"\s@\s", entry):
        return None  # direct URL references have no registry version to compare
    m = _REQ.match(entry)
    if not m:
        return None
    spec = m.group(3).strip()
    pin = re.fullmatch(r"===?\s*([^\s,*]+)", spec)
    return Component(name=m.group(1), version=pin.group(1) if pin else None, ecosystem="PyPI",
                     source=rel, spec=spec, line=line, dev=dev)


def pyproject_entries(path: Path, groups: bool = True) -> list[tuple[int, str, bool]]:
    """(line, requirement string, in a group named for development?) for each dependency string in a pyproject.toml.

    Reads [project] dependencies, [project.optional-dependencies], [dependency-groups] (PEP 735)
    and the older `dev-dependencies` of [tool.uv] with a line parser, so Python 3.10 works without
    tomllib. The line is the one the string starts on. With groups=False the last two are left
    out: they are development groups a tool installs on request, not part of the package.
    """
    return [(line, entry, dev) for line, entry, dev, group in _pyproject_scan(path) if groups or not group]


def pyproject_group_lines(path: Path) -> set[int]:
    """Lines of the requirement strings in [dependency-groups] and [tool.uv] dev-dependencies."""
    return {line for line, _, _, group in _pyproject_scan(path) if group}


def _pyproject_scan(path: Path) -> list[tuple[int, str, bool, bool]]:
    out: list[tuple[int, str, bool, bool]] = []
    table, in_array, dev, group = "", False, False, False
    for i, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not in_array:
            bare, _, _ = _toml_line(raw)
            st = bare.strip()
            if st.startswith("["):
                table = st.strip("[] ")
                continue
            m = re.match(r'^\s*("?)([A-Za-z0-9_.-]+)\1\s*=\s*\[', bare)
            if not m:
                continue
            if table == "project" and m.group(2) == "dependencies":
                dev, group = False, False
            elif table == "project.optional-dependencies":
                # any other extra or group may be a feature or a deployment the project runs
                dev, group = dev_name(m.group(2)), False
            elif table == "dependency-groups":
                dev, group = dev_name(m.group(2)), True
            elif table == "tool.uv" and m.group(2) == "dev-dependencies":
                dev, group = True, True
            else:
                continue
            in_array = True
            raw = raw[raw.index("[", raw.index("=")) + 1:]
        _, strings, closed = _toml_line(raw)
        out += [(i, entry, dev, group) for entry in strings]
        if closed:
            in_array = False
    return out


def parse_pyproject(path: Path, root: Path) -> list[Component]:
    """Components for the dependency strings of a pyproject.toml. Those of a group named for development get dev=True."""
    rel = path.relative_to(root).as_posix()
    return [c for c in (_pep508(entry, rel, line, dev) for line, entry, dev in pyproject_entries(path)) if c]

def parse_poetry_lock(path: Path, root: Path) -> list[Component]:
    out, cur = [], None
    rel = path.relative_to(root).as_posix()
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if s == "[[package]]":
            cur = {"line": i}
            out.append(cur)
        elif s.startswith("[") and cur is not None:
            cur = None if s != "[[package]]" else cur
        elif cur is not None:
            m = re.match(r'^(name|version|category)\s*=\s*"([^"]*)"', s)
            if m:
                cur[m.group(1)] = m.group(2)
    return [Component(name=p["name"], version=p.get("version"), ecosystem="PyPI", source=rel, line=p["line"],
                      spec=f"=={p.get('version')}", direct=False, dev=p.get("category") == "dev")
            for p in out if "name" in p]


_UV_ROOT_SOURCE = re.compile(r'^source\s*=\s*\{\s*(editable|virtual)\s*=\s*"\."\s*\}')
_UV_SOURCE_KIND = re.compile(r"^source\s*=\s*\{\s*([\w-]+)\s*=")
_UV_DEP = re.compile(r'\{\s*name\s*=\s*"([^"]+)"')


def parse_uv_lock(path: Path, root: Path) -> list[Component]:
    """Read the [[package]] tables of a uv.lock with a line parser (no tomllib, so 3.10 works).

    The project's own entry (source = { editable = "." } or { virtual = "." }) is skipped, but its
    dependency lists decide which packages are direct. Every other package's `dependencies`
    give the parents of what it pulls in.
    """
    out, cur, pkg, table, in_deps = [], None, None, "", False
    rel = path.relative_to(root).as_posix()
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if pkg is not None and s != "[[package]]":
            if raw.startswith("["):
                table, in_deps = s.strip("[]"), False
            elif not table and re.match(r"^dependencies\s*=\s*\[", raw):
                in_deps = True
            if in_deps or table in ("package.optional-dependencies", "package.dev-dependencies"):
                pkg["deps"] += _UV_DEP.findall(raw)
            if in_deps and s.endswith("]"):
                in_deps = False
        if s == "[[package]]":
            cur = pkg = {"line": i, "deps": []}
            table, in_deps = "", False
            out.append(cur)
        elif raw.startswith("[") and cur is not None:
            cur = None  # [package.dependencies], [package.metadata], ... end the name/version part
        elif cur is not None:
            if _UV_ROOT_SOURCE.match(s):
                cur["root"] = True
                continue
            source_kind = _UV_SOURCE_KIND.match(s)
            if source_kind:
                cur["source_kind"] = source_kind.group(1)
            m = re.match(r'^(name|version)\s*=\s*"([^"]*)"', raw)
            if m and m.group(1) not in cur:
                cur[m.group(1)] = m.group(2)
    direct = {normalize_pypi(d) for p in out if p.get("root") for d in p["deps"]}
    parents: dict[str, set[str]] = {}
    for p in out:
        if "name" in p and not p.get("root"):
            for d in p["deps"]:
                parents.setdefault(normalize_pypi(d), set()).add(p["name"])
    return [Component(name=p["name"], version=p.get("version"), ecosystem="PyPI", source=rel, line=p["line"],
                      spec=f"=={p['version']}" if p.get("version") else "",
                      direct=normalize_pypi(p["name"]) in direct,
                      parents=sorted(parents.get(normalize_pypi(p["name"]), ())),
                      source_kind=p.get("source_kind", ""))
            for p in out if "name" in p and not p.get("root")]


# ------------------------------------------------------------------ npm
def _deps(entry: dict, key: str) -> dict:
    """A dependency table of a lock entry; one of another shape ([], a string) counts as empty."""
    return entry[key] if isinstance(entry.get(key), dict) else {}


def parse_package_lock(path: Path, root: Path) -> list[Component]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rel = path.relative_to(root).as_posix()
    out: list[Component] = []
    pkgs = data.get("packages")
    if isinstance(pkgs, dict) and pkgs:
        pkgs = {p: meta for p, meta in pkgs.items() if isinstance(meta, dict)
                and all(isinstance(meta.get(k), (str, type(None))) for k in ("name", "version"))}
        root_entry = pkgs.get("", {})
        direct = {**_deps(root_entry, "dependencies"), **_deps(root_entry, "optionalDependencies")}
        dev_direct = _deps(root_entry, "devDependencies")
        # a library lists its peers under devDependencies too, and npm then marks them dev
        peers = _deps(root_entry, "peerDependencies")
        # parents: which installed package depends on which name
        dependents: dict[str, list[str]] = {}
        for p, meta in pkgs.items():
            if not p:
                continue
            pname = meta.get("name") or p.rsplit("node_modules/", 1)[-1]
            # peers too: react-dom is nobody's dependency and is loaded by next, which names it as a peer
            for dep in {**_deps(meta, "dependencies"), **_deps(meta, "optionalDependencies"), **_deps(meta, "peerDependencies")}:
                dependents.setdefault(dep, []).append(pname)
        for p, meta in pkgs.items():
            if not p.startswith("node_modules/") and "/node_modules/" not in p:
                continue
            if meta.get("link"):
                continue
            name = meta.get("name") or p.rsplit("node_modules/", 1)[-1]
            top = p.count("node_modules/") == 1
            is_direct = top and (name in direct or name in dev_direct)
            out.append(Component(
                name=name, version=meta.get("version"), ecosystem="npm", source=rel,
                direct=is_direct, dev=bool(meta.get("dev")) and not (
                    top and {name, p.rsplit("node_modules/", 1)[-1]} & {*peers, *direct}),
                spec=direct.get(name) or dev_direct.get(name) or "",
                # a package installed under another name ("lodash4": "npm:lodash@4") is depended on by that name
                parents=sorted({*dependents.get(name, []), *dependents.get(p.rsplit("node_modules/", 1)[-1], [])}),
            ))
        return out

    def walk(deps: dict, parent: str | None):
        for name, meta in (deps or {}).items():
            out.append(Component(name=name, version=meta.get("version"), ecosystem="npm", source=rel,
                                 direct=parent is None, dev=bool(meta.get("dev")),
                                 parents=[parent] if parent else []))
            walk(meta.get("dependencies"), name)
    walk(data.get("dependencies"), None)
    return out


def parse_package_json(path: Path, root: Path) -> list[Component]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rel = path.relative_to(root).as_posix()
    out = []
    for section, dev in (("dependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            exact = re.fullmatch(r"=?v?(\d+\.\d+\.\d+(?:-[\w.]+)?)", spec.strip())
            out.append(Component(name=name, version=exact.group(1) if exact else None, ecosystem="npm",
                                 source=rel, spec=spec, dev=dev))
    return out


# ------------------------------------------------------------------ Go
def parse_go_mod(path: Path, root: Path) -> list[Component]:
    rel = path.relative_to(root).as_posix()
    out, in_block = [], False
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.split("//", 1)[0].strip()
        indirect = "// indirect" in raw
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block and s == ")":
            in_block = False
            continue
        m = None
        if in_block:
            m = re.match(r"^(\S+)\s+(v\S+)$", s)
        elif s.startswith("require "):
            m = re.match(r"^require\s+(\S+)\s+(v\S+)$", s)
        if m:
            out.append(Component(name=m.group(1), version=m.group(2), ecosystem="Go", source=rel,
                                 line=i, direct=not indirect, spec=m.group(2)))
    return out


# ------------------------------------------------------------------ Docker
def split_image(ref: str) -> tuple[str, str]:
    """'python:3.11-slim' -> ('library/python', '3.11-slim'). Digests are kept in the tag slot."""
    ref = ref.strip()
    if "@" in ref:
        name, digest = ref.split("@", 1)
        return _norm_repo(name.rsplit(":", 1)[0] if ":" in name.rsplit("/", 1)[-1] else name), "@" + digest
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = ref.rsplit(":", 1)
    else:
        name, tag = ref, "latest"
    return _norm_repo(name), tag


def _norm_repo(name: str) -> str:
    if "/" not in name:
        return f"library/{name}"
    return name


def parse_dockerfile(path: Path, root: Path) -> list[Component]:
    rel = path.relative_to(root).as_posix()
    out, stages, args = [], set(), {}
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        am = re.match(r"^ARG\s+(\w+)=(\S+)", s, re.I)
        if am:
            args[am.group(1)] = am.group(2).strip("\"'")
            continue
        m = re.match(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", s, re.I)
        if not m:
            continue
        ref = re.sub(r"\$\{?(\w+)\}?", lambda x: args.get(x.group(1), x.group(0)), m.group(1))
        if m.group(2):
            stages.add(m.group(2).lower())
        if ref.lower() == "scratch" or ref.lower() in stages or "$" in ref:
            continue
        repo, tag = split_image(ref)
        out.append(Component(name=repo, version=tag, ecosystem="docker", source=rel, line=i,
                             spec=m.group(1), kind="base-image"))
    return out


# ------------------------------------------------------------------ discovery
# Directories below the project root that hold code the project does not ship or run: example and
# demo apps, documentation, test fixtures, vendored copies and package manager stores. Their
# manifests are left out of a scan unless the scope says otherwise (see scope_exclusion).
DEFAULT_EXCLUDES = frozenset({
    "examples", "example", "samples", "sample", "demo", "demos", "docs", "doc",
    "fixtures", "testdata", "test_data", "test-data",
    "vendor", "vendored", "_vendor", "third_party", "third-party", "thirdparty",
    "bower_components", "jspm_packages", "site-packages", ".yarn", ".pnpm-store"})


def _under(rel: str, prefix: str) -> bool:
    return rel == prefix or rel.startswith(prefix + "/")


def scope_exclusion(parts: tuple[str, ...], scope: dict | None) -> str:
    """The directory (relative, posix) that puts a file with these path parts out of scope, or "".

    scope is the "scan" object of rollguard.json: {"default_excludes": true, "include": [], "exclude": []}.
    `exclude` adds directory names or relative paths. `include` brings back a relative directory
    that a default or an `exclude` entry would leave out, with everything below it. Only directories
    below the scan root count, so scanning examples/flask-app itself is never out of scope.
    """
    scope = scope or {}
    extra = [str(e).strip("/").replace("\\", "/") for e in scope.get("exclude") or []]
    keep = [str(e).strip("/").replace("\\", "/") for e in scope.get("include") or []]
    names = DEFAULT_EXCLUDES if scope.get("default_excludes", True) else frozenset()
    dirs = parts[:-1]
    for i, part in enumerate(dirs):
        here = "/".join(dirs[:i + 1])
        if part.lower() in names or part in extra or here in extra:
            full = "/".join(dirs)
            if any(_under(full, k) for k in keep):
                continue
            return here
    return ""


def discover(root: Path, scope: dict | None = None, excluded: dict | None = None) -> list[Path]:
    """Manifest files below root. Files a scope leaves out are recorded in `excluded`: {directory: [files]}."""
    found = []
    for p in sorted(root.rglob("*")):
        parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in parts):
            continue
        if not p.is_file():
            continue
        n = p.name
        if (n.startswith("requirements") and n.endswith(".txt")) or n in (
                "poetry.lock", "uv.lock", "pyproject.toml", "package-lock.json", "package.json", "go.mod") \
                or n == "Dockerfile" or n.endswith(".Dockerfile"):
            out = scope_exclusion(parts, scope)
            if out:
                if excluded is not None:
                    excluded.setdefault(out, []).append("/".join(parts))
                continue
            found.append(p)
    return found


def inventory(root: Path, use_syft: bool | None = None, scope: dict | None = None,
              excluded: dict | None = None) -> list[Component]:
    root = Path(root)
    comps: list[Component] = []
    excluded = excluded if excluded is not None else {}
    files = discover(root, scope, excluded)
    locks = {p.parent for p in files if p.name == "package-lock.json"}
    py_locks = {p.parent for p in files if p.name in ("poetry.lock", "uv.lock")}
    for p in files:
        n = p.name
        if n.startswith("requirements") and n.endswith(".txt"):
            comps += parse_requirements(p, root)
        elif n == "poetry.lock":
            comps += parse_poetry_lock(p, root)
        elif n == "uv.lock":
            comps += parse_uv_lock(p, root)
        elif n == "pyproject.toml":
            if p.parent not in py_locks:  # a lockfile pins exact versions, so it wins
                comps += parse_pyproject(p, root)
        elif n == "package-lock.json":
            comps += parse_package_lock(p, root)
        elif n == "package.json" and p.parent not in locks:
            comps += parse_package_json(p, root)
        elif n == "go.mod":
            comps += parse_go_mod(p, root)
        else:
            comps += parse_dockerfile(p, root)
    if _unread_runtime(root, files, comps):
        for c in comps:
            if c.ecosystem == "PyPI":
                c.dev = False
    if use_syft is not False and shutil.which("syft"):
        comps = merge(comps, syft_inventory(root, sorted(excluded)))
    # de-duplicate (requirements.txt -r includes can repeat a line)
    uniq: dict[str, Component] = {}
    for c in comps:
        first = uniq.setdefault(c.key, c)
        first.dev = first.dev and c.dev    # one runtime declaration makes it a runtime dependency
        if first is not c and Path(c.source).name == "pyproject.toml" and c.line != first.line:
            # the same pin twice in one pyproject.toml: one component, both lines edited together
            first.also_declared.append({"source": c.source, "line": c.line})
    out = fold_pyproject_pins(list(uniq.values()))
    from . import sources
    sources.link(root, out)
    return out


# A package, versions, a marker: a requirement that says no more than this brings in nothing the metadata does not list.
# An extra (fastapi[standard]), a URL, a path, an archive or any other spelling may, so those are not plain.
_PLAIN = re.compile(r"[A-Za-z0-9][\w.-]*\s*(?:\(?[<>=!~][^;@\[]*)?(?:;.*)?")
_ARCHIVE = re.compile(r"\.(?:whl|zip|tgz|tar|gz|bz2|xz)$", re.I)


def _plain(req: str) -> bool:
    req = req.strip()
    return bool(_PLAIN.fullmatch(req)) and not _ARCHIVE.search(req.split(";")[0].strip())


def _all_plain(p: Path, root: Path, seen: set) -> bool:
    """Whether a requirements file and those it includes hold plain requirements only, every one of them read."""
    if p.resolve() in seen:
        return True
    seen.add(p.resolve())
    for raw in dict.fromkeys(p.read_text(encoding="utf-8", errors="replace").splitlines()):
        line = raw.split(" #", 1)[0].strip()
        if inc := _INCLUDE.match(line):
            to = p.parent / inc.group(1)
            if not to.is_file() or not to.is_relative_to(root) or not _all_plain(to, root, seen):
                return False
        elif line.startswith(("-e", "--editable")) or line and line[0] not in "#-" and not _plain(line):
            return False
    return True


def _outside_project_table(text: str) -> bool:
    """Whether a pyproject.toml names its dependencies where the line parser does not look."""
    return bool("tool.poetry" in text or re.search(r"""^[ \t]*["']?project["']?[ \t]*[.=]""", text, re.M)
                or re.search(r"""^[ \t]*["']?dynamic["']?[ \t]*=""", text, re.M) and re.search(r"""["']dependencies["']""", text))


def _unread_runtime(root: Path, files: list[Path], comps: list[Component]) -> bool:
    """Whether the project may have Python runtime dependencies that the inventory does not read.

    Then a pin in requirements-dev.txt may be a runtime dependency too, and none is taken as development-only.
    """
    if not any(c.ecosystem == "PyPI" and not c.dev for c in comps):
        return True
    for p in {*files, *(root / c.source for c in comps if c.ecosystem == "PyPI")}:
        if p.suffix == ".txt" and not dev_name(p.stem) and p.is_file() and not _all_plain(p, root, set()):
            return True
    for d in {a for p in files for a in p.parents if a == root or root in a.parents}:
        def text(name: str) -> str:
            return (d / name).read_text(encoding="utf-8", errors="replace") if (d / name).is_file() else ""
        if re.search(r"requires|\*\*", text("setup.py")) or "install_requires" in text("setup.cfg") \
                or any((d / n).is_file() for n in ("Pipfile", "environment.yml", "environment.yaml")):
            return True
        if (d / "poetry.lock").is_file() or (d / "uv.lock").is_file():
            continue    # the lock holds what its pyproject.toml declares
        project = text("pyproject.toml")
        if project and (_outside_project_table(project)
                        or any(not dev and not _plain(entry) for _, entry, dev in pyproject_entries(d / "pyproject.toml"))):
            return True
    return False


def fold_pyproject_pins(comps: list[Component]) -> list[Component]:
    """One component per package and version when requirements*.txt and pyproject.toml pin the same thing.

    A pyproject.toml pin whose package and version are also pinned by a requirements*.txt in the
    same directory is folded into that component's `also_declared`, so it is matched and reported
    once, and the planner edits both declaration sites together. Different versions stay separate.
    """
    reqs: dict[tuple[str, str, str], Component] = {}
    for c in comps:
        name = Path(c.source).name
        if c.ecosystem == "PyPI" and c.version and name.startswith("requirements") and name.endswith(".txt"):
            reqs.setdefault((Path(c.source).parent.as_posix(), normalize_pypi(c.name), c.version), c)
    out = []
    for c in comps:
        if c.ecosystem == "PyPI" and c.version and Path(c.source).name == "pyproject.toml":
            twin = reqs.get((Path(c.source).parent.as_posix(), normalize_pypi(c.name), c.version))
            if twin is not None:
                twin.also_declared.append({"source": c.source, "line": c.line})
                twin.dev = twin.dev and c.dev    # one runtime declaration makes it a runtime dependency
                continue
        out.append(c)
    return out


_PURL_ECO = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "maven": "Maven", "cargo": "crates.io",
             "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist"}


def from_cyclonedx(doc: dict, source: str = "syft") -> list[Component]:
    out = []
    for c in doc.get("components", []):
        purl = c.get("purl", "")
        m = re.match(r"^pkg:([^/]+)/(.+?)@([^?#]+)", purl)
        if not m or m.group(1) not in _PURL_ECO:
            continue
        name = m.group(2).replace("%40", "@")
        if m.group(1) == "maven":
            name = name.replace("/", ":")
        out.append(Component(name=name, version=c.get("version") or m.group(3), ecosystem=_PURL_ECO[m.group(1)],
                             source=source, direct=False))
    return out


def syft_inventory(root: Path, exclude_dirs: list[str] | None = None) -> list[Component]:
    try:
        skip = [a for d in exclude_dirs or [] for a in ("--exclude", f"./{d}/**")]
        r = subprocess.run(["syft", "scan", f"dir:{root}", "-o", "cyclonedx-json", "-q", *skip],
                           capture_output=True, text=True, timeout=600, check=True)
        return from_cyclonedx(json.loads(r.stdout))
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def merge(ours: list[Component], theirs: list[Component]) -> list[Component]:
    have = {(c.ecosystem, c.name.lower(), c.version) for c in ours}
    return ours + [c for c in theirs if (c.ecosystem, c.name.lower(), c.version) not in have]


def to_cyclonedx(components: list[Component], project: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"tools": {"components": [{"type": "application", "name": "rollguard", "version": __version__}]},
                     "component": {"type": "application", "name": project}},
        "components": [
            {"type": "container" if c.kind == "base-image" else "library",
             "name": c.name, "version": c.version or "", "purl": c.purl,
             "properties": [{"name": "rollguard:source", "value": c.source},
                            {"name": "rollguard:direct", "value": str(c.direct).lower()}]}
            for c in components
        ],
    }
