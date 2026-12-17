"""Reachability hints from a static import scan.

This is deliberately simple and it says so in every explanation: it answers
"does any first-party, non-test source file import this package, directly or
through a package that is imported?". It does not build a call graph. When an
advisory names vulnerable symbols (Go vulndb does, a few others do) the scan
also checks whether any of those names appear as imported or called names.
"""
from __future__ import annotations

import ast
import functools
import json
import importlib.metadata as md
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .sbom import SKIP_DIRS, Component, normalize_pypi

# distribution name -> import names, used when no installed metadata says otherwise. A name missing
# here and from the metadata is unknown, never guessed: a wrong guess would turn into a false
# "not imported" verdict and a not_affected VEX statement.
PY_IMPORT_NAMES = {
    "djangorestframework": ["rest_framework"], "gunicorn": ["gunicorn"], "requests": ["requests"],
    "flask": ["flask"], "django": ["django"], "jinja2": ["jinja2"], "werkzeug": ["werkzeug"],
    "pytest": ["pytest", "_pytest", "py"], "pip": ["pip"], "virtualenv": ["virtualenv"],
    "black": ["black", "blackd", "blib2to3", "_black_version"],
    "pyjwt": ["jwt"], "pyyaml": ["yaml"], "beautifulsoup4": ["bs4"], "pillow": ["PIL"],
    "scikit-learn": ["sklearn"], "python-dateutil": ["dateutil"], "opencv-python": ["cv2"],
    "protobuf": ["google.protobuf"], "pycryptodome": ["Crypto"], "attrs": ["attr", "attrs"],
    "python-jose": ["jose"], "psycopg2-binary": ["psycopg2"], "setuptools": ["setuptools", "pkg_resources"],
    "dnspython": ["dns"], "pyopenssl": ["OpenSSL"], "gitpython": ["git"], "python-multipart": ["multipart"],
    "pymongo": ["pymongo", "bson", "gridfs"], "msgpack-python": ["msgpack"],
}

# What follows was read from the wheels PyPI served on 2026-12-17 and is used when the project has no installed
# metadata to say it. Entry point groups another package loads by name (a plugin): such a distribution runs
# with no import statement anywhere, so it is never shown unused.
PY_PLUGIN_GROUPS = {
    "black": ["validate_pyproject.tool_schema"], "gunicorn": ["paste.server_runner"], "jinja2": ["babel.extractors"],
    "setuptools": ["distutils.commands", "distutils.setup_keywords", "egg_info.writers"],
}
# commands a distribution installs under another name than its own: a run file calls these, not the package
PY_COMMANDS = {"pytest": ["py.test"], "django": ["django-admin"], "black": ["blackd"], "gunicorn": ["gunicornc"],
               "pip": ["pip3"]}
# Drivers a framework loads from a URL scheme or a dotted backend path that never names them: Django ENGINE
# "django.db.backends.postgresql", create_engine("postgresql://..."), a broker or cache URL. That value often
# exists only at run time (DATABASE_URL), so no search of the source can show such a driver unused.
IMPLICIT_DRIVERS = frozenset("""psycopg2 psycopg2-binary psycopg psycopg-binary psycopg-c asyncpg pg8000
mysqlclient pymysql aiomysql asyncmy mysql-connector-python cx-oracle oracledb pyodbc pymssql aioodbc aiosqlite
redis hiredis django-redis pymongo motor pymemcache python-memcached pylibmc kombu amqp pika""".split())

NODE_BUILTINS = set("""assert async_hooks buffer child_process cluster console constants crypto dgram dns domain
events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl
stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib test""".split())


def is_test_path(rel: Path) -> bool:
    parts = [p.lower() for p in rel.parts]
    return any(p in ("test", "tests", "__tests__", "spec") for p in parts[:-1]) or \
        re.match(r"^(test_.*|.*_test|.*\.test|.*\.spec)\.(py|js|mjs|cjs|ts)$", parts[-1]) is not None


@dataclass
class ImportIndex:
    py: dict[str, list[str]] = field(default_factory=dict)        # top-level module -> ["file:line"]
    js: dict[str, list[str]] = field(default_factory=dict)        # package -> ["file:line"]
    names: dict[str, set[str]] = field(default_factory=dict)      # module/package -> names used from it
    files_scanned: int = 0
    dynamic: dict[str, list[str]] = field(default_factory=dict)   # ecosystem -> "file:line" of imports by computed name
    py_dists: dict[str, list[str]] = field(default_factory=dict)  # normalized distribution -> top-level import names
    mentions: list[tuple[str, str]] = field(default_factory=list)  # ("file:line", text) of strings and run files that
                                                                    # can load a package by name (settings, CMD, URLs)
    py_versions: dict[str, set[str]] = field(default_factory=dict)  # normalized distribution -> versions the names are from
    py_plugins: dict[str, list[str]] = field(default_factory=dict)  # normalized distribution -> entry point groups
                                                                    # that another package loads by name
    commands: dict[str, list[str]] = field(default_factory=dict)  # package -> commands it installs (console scripts, npm bin)
    no_bins: list[str] = field(default_factory=list)              # npm locks that record no command names (version 1)


def _installed(paths: list[str] | None, read) -> None:
    """Call read(normalized name, distribution) for each installed distribution whose metadata can be read.

    One with damaged metadata (bytes that are not text, a missing file) is skipped whole: it then
    adds no names, and a package with no known names is reported as unknown, never as unused.
    """
    for d in md.distributions(**({"path": paths} if paths is not None else {})):
        try:
            name = d.metadata["Name"] if d.metadata else None
            if name:
                read(normalize_pypi(str(name)), d)
        except (UnicodeError, OSError, ValueError, KeyError, AttributeError, TypeError):
            continue


def installed_import_names(paths: list[str] | None = None) -> dict[str, list[str]]:
    """Distribution -> top-level import names from installed metadata (top_level.txt, else RECORD paths)."""
    out: dict[str, set[str]] = {}

    def read(n, d):
        tops = (d.read_text("top_level.txt") or "").split()
        if not tops:  # no top_level.txt (most wheels built by modern backends): take it from RECORD paths
            for f in d.files or []:
                first = f.parts[0] if f.parts else ""
                if first and first not in ("..", "__pycache__") and not first.endswith((".dist-info", ".egg-info", ".data", ".pth")) \
                        and not first.startswith(("__editable__", "_editable_impl_")):  # editable-install finders name no import
                    tops.append(first.split(".")[0])
        if tops:
            out.setdefault(n, set()).update(tops)
    _installed(paths, read)
    return {k: sorted(v) for k, v in out.items()}


def installed_entry_points(paths: list[str] | None = None) -> tuple[dict, dict, dict]:
    """Per normalized distribution: versions, commands it installs, and entry point groups a host loads by name.

    A group named after the distribution itself (virtualenv.create in virtualenv) is loaded by that
    distribution, whose own use is what is being judged, so it is left out. Any other group
    (pytest11, paste.server_runner) is a plugin hook: some other package loads it with no import.
    """
    versions: dict[str, set[str]] = {}
    commands: dict[str, set[str]] = {}
    plugins: dict[str, set[str]] = {}

    def read(n, d):
        eps = list(d.entry_points)       # read before anything is recorded: a failure then leaves no half of it
        versions.setdefault(n, set()).add(str(d.version))
        for ep in eps:
            if ep.group in ("console_scripts", "gui_scripts"):
                commands.setdefault(n, set()).add(ep.name)
            elif normalize_pypi(ep.group.split(".")[0]) != n:
                plugins.setdefault(n, set()).add(ep.group)
    _installed(paths, read)
    return versions, {k: sorted(v) for k, v in commands.items()}, {k: sorted(v) for k, v in plugins.items()}


def _site_packages(root: Path) -> list[list[str] | None]:
    """Where installed metadata may be read from: the project's own environments only.

    The interpreter running Rollguard counts only when it lives inside the project (Rollguard run from
    the project's venv). Any other interpreter holds other versions of the same distributions, whose
    names would be taken for the project's and could show a used package as unused.
    """
    own = [str(p) for v in (".venv", "venv", ".rollguard-venv") for p in
           [*(root / v).glob("lib/python*/site-packages"), root / v / "Lib" / "site-packages"] if p.is_dir()]
    try:
        Path(sys.prefix).resolve().relative_to(root.resolve())
        return [own, None]     # None: the running interpreter's own path
    except (ValueError, OSError):
        return [own]


@functools.cache
def _interpreter_metadata() -> tuple:
    return installed_import_names(), installed_entry_points()


def _walk(root: Path, exts: tuple[str, ...]):
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or p.suffix not in exts or not p.is_file():
            continue
        if is_test_path(rel):
            continue
        yield p, rel


def _literal(node: ast.Call) -> str | None:
    a = node.args[0] if node.args else None
    return a.value if isinstance(a, ast.Constant) and isinstance(a.value, str) else None


def _dynamic_import(node: ast.AST, loaders: set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    f = node.func
    return (isinstance(f, ast.Name) and f.id in loaders) or \
        (isinstance(f, ast.Attribute) and f.attr in ("import_module", "__import__"))


def scan_imports(root: Path) -> ImportIndex:
    idx = ImportIndex()
    for paths in _site_packages(root):
        names, (vers, cmds, plugs) = (installed_import_names(paths), installed_entry_points(paths)) \
            if paths is not None else _interpreter_metadata()
        # union, not override: an extra name can only make a package look used, never unused
        for into, got in ((idx.py_dists, names), (idx.py_versions, vers), (idx.commands, cmds), (idx.py_plugins, plugs)):
            for k, v in got.items():
                into[k] = sorted(set(into.get(k, [])) | set(v))
    for p, rel in _walk(root, ("", ".sh", ".yml", ".yaml", ".service", ".conf", ".json")):
        text = p.read_text(encoding="utf-8", errors="replace")
        if p.name == "package-lock.json":
            _lock_bins(text, rel.as_posix(), idx)
            continue
        if p.name == "package.json":
            try:
                text = "\n".join(map(str, (json.loads(text).get("scripts") or {}).values()))
            except (ValueError, AttributeError):
                pass   # unparseable: keep the whole text, a name in it still counts
        elif not RUN_FILE_RE.match(p.name):
            continue
        idx.mentions.append((rel.as_posix(), text))
    for p, rel in _walk(root, (".py", ".pyx", ".pxd", ".ipynb")):
        idx.files_scanned += 1
        text = p.read_text(encoding="utf-8", errors="replace")
        if p.suffix == ".ipynb":
            text = _notebook_code(text)
        try:
            tree = ast.parse(text)
        except SyntaxError:  # Cython, Python 2, notebook magics: fall back to import lines, never skip the file
            for m in re.finditer(r"^\s*(?:from|c?import)\s+([A-Za-z_][\w.]*)", text, re.M):
                where = f"{rel.as_posix()}:{text.count(chr(10), 0, m.start()) + 1}"
                idx.py.setdefault(m.group(1).split(".")[0], []).append(where)
                idx.py.setdefault(m.group(1), []).append(where)
            idx.mentions.append((rel.as_posix(), text))
            continue
        docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
        idx.mentions += [(f"{rel.as_posix()}:{n.lineno}", n.value) for n in ast.walk(tree) if isinstance(n, ast.Constant)
                         and isinstance(n.value, str) and id(n) not in docs]
        aliases: dict[str, str] = {}
        loaders = {"__import__", "import_module"} | {a.asname for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
                                                     and n.module in ("importlib", "builtins") for a in n.names
                                                     if a.name in ("import_module", "__import__") and a.asname}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    idx.py.setdefault(a.name.split(".")[0], []).append(f"{rel.as_posix()}:{node.lineno}")
                    idx.py.setdefault(a.name, []).append(f"{rel.as_posix()}:{node.lineno}")
                    aliases[a.asname or a.name.split(".")[0]] = a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".")[0]
                idx.py.setdefault(top, []).append(f"{rel.as_posix()}:{node.lineno}")
                idx.py.setdefault(node.module, []).append(f"{rel.as_posix()}:{node.lineno}")
                for a in node.names:
                    idx.names.setdefault(top, set()).add(a.name)
            elif _dynamic_import(node, loaders):
                spec = _literal(node)
                where = f"{rel.as_posix()}:{node.lineno}"
                if spec and not spec.startswith("."):
                    idx.py.setdefault(spec.split(".")[0], []).append(where)
                    idx.py.setdefault(spec, []).append(where)
                elif not spec:
                    idx.dynamic.setdefault("PyPI", []).append(where)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
                idx.names.setdefault(aliases[node.value.id], set()).add(node.attr)
    spec_re = re.compile(r"""(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['"]([^'"]+)['"]""")
    for p, rel in _walk(root, (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".svelte", ".astro")):
        idx.files_scanned += 1
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in spec_re.finditer(text):
            spec = m.group(1)
            if spec.startswith((".", "/", "node:")):
                continue
            parts = spec.split("/")
            pkg = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
            if pkg in NODE_BUILTINS:
                continue
            line = text.count("\n", 0, m.start()) + 1
            idx.js.setdefault(pkg, []).append(f"{rel.as_posix()}:{line}")
        for m in re.finditer(r"""\b(?:require|import)\s*\(\s*(?!['"])[^\s)]""", text):
            idx.dynamic.setdefault("npm", []).append(f"{rel.as_posix()}:{text.count(chr(10), 0, m.start()) + 1}")
        for m in re.finditer(r"\b(\w+)\s*=\s*require\(\s*['\"]([^'\"./][^'\"]*)['\"]\s*\)", text):
            var, pkg = m.group(1), m.group(2)
            for call in re.finditer(rf"\b{re.escape(var)}\.(\w+)", text):
                idx.names.setdefault(pkg, set()).add(call.group(1))
    return idx


# files that start the deployed program: a package they name (gunicorn in CMD) runs with no import statement.
# CI workflows are left out on purpose: tools they run are not in the product's execute path.
RUN_FILE_RE = re.compile(r"^(Dockerfile|Containerfile|Procfile)(\..*)?$|^(docker-)?compose.*\.ya?ml$|.*\.(sh|service|conf)$", re.I)


def _lock_bins(text: str, where: str, idx: ImportIndex) -> None:
    """Commands each locked npm package installs: `tsc` comes from typescript, and a script runs the command."""
    try:
        packages = json.loads(text).get("packages")
    except (ValueError, AttributeError):
        packages = None
    if not isinstance(packages, dict):   # a version 1 lock, or one that does not parse: no command names to go by
        idx.no_bins.append(where)
        return
    for key, entry in packages.items():
        bins = entry.get("bin") if isinstance(entry, dict) else None
        name = key.rpartition("node_modules/")[2]
        if not bins or not name:
            continue
        got = list(bins) if isinstance(bins, dict) else [name.rpartition("/")[2]]   # a bare path: named after the package
        idx.commands[name] = sorted(set(idx.commands.get(name, [])) | set(map(str, got)))


def _notebook_code(text: str) -> str:
    try:
        cells = json.loads(text).get("cells", [])
    except (ValueError, AttributeError):
        return text
    src = "\n".join("".join(c.get("source", [])) for c in cells if c.get("cell_type") == "code")
    return "\n".join("" if ln.lstrip().startswith(("%", "!")) else ln for ln in src.splitlines())


def _mentioned(names: list[str], idx: ImportIndex) -> str | None:
    pats = [re.compile(rf"(?<![\w.-]){re.escape(n)}(?![\w-])") for n in names if n]
    return next((where for where, text in idx.mentions if any(p.search(text) for p in pats)), None)


def _commands(c: Component, idx: ImportIndex) -> list[str]:
    k = _k(c)
    return sorted(set(idx.commands.get(k, [])) | set(PY_COMMANDS.get(k, []) if c.ecosystem == "PyPI" else []))


def _plugin_groups(name: str, idx: ImportIndex) -> list[str]:
    return sorted(set(idx.py_plugins.get(name, [])) | set(PY_PLUGIN_GROUPS.get(name, [])))


def import_names(c: Component, idx: ImportIndex | None = None) -> tuple[list[str], bool]:
    """Import names to look for, and whether they are known (metadata or table) rather than guessed."""
    if c.ecosystem == "PyPI":
        n = normalize_pypi(c.name)
        meta = set(idx.py_dists.get(n, [])) if idx else set()
        # installed names speak for the pinned version only when that is the version installed: a stale venv
        # holding another release may list other modules. Still searched for, just not taken as the full list.
        # shortcut: a parent from the dependency graph has no version here, so its installed names are trusted
        # as they are; pass the resolved version in when the graph carries one.
        same = not c.version or not idx or not idx.py_versions.get(n) or c.version in idx.py_versions[n]
        known = set(PY_IMPORT_NAMES.get(n, [])) | (meta if same else set())
        return (sorted(known | meta), True) if known else (sorted(meta | {n.replace("-", "_")}), False)
    return [c.name], True


@dataclass
class Reach:
    status: str                # imported | indirect | not-imported | unknown
    detail: str
    evidence: list[str] = field(default_factory=list)


def assess(c: Component, idx: ImportIndex, parents_of: dict[str, set[str]], symbols: list[str] | None = None,
           graph_known: bool = True) -> Reach:
    if c.kind in ("base-image", "os-package"):
        return Reach("unknown", "operating system package in the container image; import scanning does not apply")
    if c.ecosystem not in ("PyPI", "npm"):
        return Reach("unknown", f"no import scanner for {c.ecosystem} in phase 1")
    table = idx.py if c.ecosystem == "PyPI" else idx.js
    names, known = import_names(c, idx)
    unsure = [] if known else [c.name]
    for name in names:
        if name in table:
            ev = table[name][:5]
            used = idx.names.get(name.split(".")[0], set())
            if symbols:
                short = {s.split(".")[-1] for s in symbols}
                hit = sorted(short & used)
                if hit:
                    return Reach("imported", f"imported and calls the named vulnerable symbol(s) {', '.join(hit)}", ev)
                return Reach("imported", f"imported, but none of the advisory's named symbols ({', '.join(sorted(short))}) appear in calls", ev)
            return Reach("imported", f"imported by first-party code at {ev[0]}", ev)
    # walk up the dependency graph looking for an imported ancestor
    seen, frontier = set(), list(parents_of.get(_k(c), set()))
    while frontier:
        p = frontier.pop()
        if p in seen:
            continue
        seen.add(p)
        fake = Component(name=p, version=None, ecosystem=c.ecosystem, source="")
        names, known = import_names(fake, idx)
        if not known:
            unsure.append(p)
        for name in names:
            if name in table:
                return Reach("indirect", f"not imported directly, but its dependent '{p}' is imported at {table[name][0]}", table[name][:3])
        frontier.extend(parents_of.get(_k(fake), set()))
    if not graph_known:
        return Reach("unknown", "not imported directly and the dependency graph is unknown, so a transitive path cannot be ruled out")
    if idx.files_scanned == 0:
        return Reach("unknown", "no first-party source files found to scan")
    if unsure:
        return Reach("unknown", f"import use could not be established: the import name(s) of {', '.join(unsure)} are not "
                                "known from installed metadata or Rollguard's table, so a missing import proves nothing")
    # a package named in a string or run file, or depended on by one that is, may run with no import; so may
    # one whose command (py.test, tsc) is named there
    chain = [c, *(Component(name=p, version=None, ecosystem=c.ecosystem, source="") for p in sorted(seen))]
    named = {x for m in chain for x in (_k(m), *import_names(m, idx)[0], *_commands(m, idx))}
    if where := _mentioned(sorted(named), idx):
        return Reach("unknown", f"import use could not be established: {where} names {c.name} or a package that depends on it in a string or a run file "
                                "(settings, a server command, a URL), which can load it with no import statement")
    if c.ecosystem == "PyPI":
        for m in chain:
            if groups := _plugin_groups(_k(m), idx):
                return Reach("unknown", f"import use could not be established: {m.name} registers entry points "
                                        f"({', '.join(groups[:3])}) that another package loads by name, so it can run "
                                        "with no import statement")
            if _k(m) in IMPLICIT_DRIVERS:
                return Reach("unknown", f"import use could not be established: {m.name} is a driver that a framework "
                                        "loads from a URL scheme or a backend path (often set only at run time) "
                                        "without naming it, so no search of the source can show it unused")
    elif idx.no_bins:
        return Reach("unknown", f"import use could not be established: {idx.no_bins[0]} records no command names "
                                "(lock version 1), so a package run as a command from an npm script cannot be shown unused")
    if dyn := idx.dynamic.get(c.ecosystem):
        return Reach("unknown", f"import use could not be established: first-party code imports by a computed name at "
                                f"{dyn[0]}, so no package can be shown unused", dyn[:3])
    checked = sorted({*import_names(c, idx)[0], *_commands(c, idx)})
    return Reach("not-imported", f"no import in {idx.files_scanned} first-party source files and no imported package depends on it "
                                 f"(names searched for: {', '.join(checked)})")


def _k(c: Component) -> str:
    return normalize_pypi(c.name) if c.ecosystem == "PyPI" else c.name
