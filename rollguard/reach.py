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


def installed_import_names(paths: list[str] | None = None) -> dict[str, list[str]]:
    """Distribution -> top-level import names from installed metadata (top_level.txt, else RECORD paths)."""
    out: dict[str, set[str]] = {}
    for d in md.distributions(**({"path": paths} if paths is not None else {})):
        name = d.metadata["Name"] if d.metadata else None
        if not name:
            continue
        tops = (d.read_text("top_level.txt") or "").split()
        if not tops:  # no top_level.txt (most wheels built by modern backends): take it from RECORD paths
            for f in d.files or []:
                first = f.parts[0] if f.parts else ""
                if first and first not in ("..", "__pycache__") and not first.endswith((".dist-info", ".egg-info", ".data", ".pth")) \
                        and not first.startswith(("__editable__", "_editable_impl_")):  # editable-install finders name no import
                    tops.append(first.split(".")[0])
        if tops:
            out.setdefault(normalize_pypi(name), set()).update(tops)
    return {k: sorted(v) for k, v in out.items()}


@functools.cache
def _interpreter_import_names() -> dict[str, list[str]]:
    return installed_import_names()


def _project_site_packages(root: Path) -> list[str]:
    return [str(p) for v in (".venv", "venv", ".rollguard-venv") for p in
            [*(root / v).glob("lib/python*/site-packages"), root / v / "Lib" / "site-packages"] if p.is_dir()]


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
    # union, not override: the interpreter running Rollguard may hold another version with other names, and an
    # extra name can only make a package look used, never unused
    idx.py_dists = {k: sorted(set(v)) for k, v in _interpreter_import_names().items()}
    for k, v in installed_import_names(_project_site_packages(root)).items():
        idx.py_dists[k] = sorted(set(idx.py_dists.get(k, [])) | set(v))
    for p, rel in _walk(root, ("", ".sh", ".yml", ".yaml", ".service", ".conf", ".json")):
        text = p.read_text(encoding="utf-8", errors="replace")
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


def _notebook_code(text: str) -> str:
    try:
        cells = json.loads(text).get("cells", [])
    except (ValueError, AttributeError):
        return text
    src = "\n".join("".join(c.get("source", [])) for c in cells if c.get("cell_type") == "code")
    return "\n".join("" if ln.lstrip().startswith(("%", "!")) else ln for ln in src.splitlines())


def _mentioned(names: list[str], idx: ImportIndex) -> str | None:
    pats = [re.compile(rf"(?<![\w.-]){re.escape(n)}(?![\w-])") for n in names]
    return next((where for where, text in idx.mentions if any(p.search(text) for p in pats)), None)


def import_names(c: Component, idx: ImportIndex | None = None) -> tuple[list[str], bool]:
    """Import names to look for, and whether they are known (metadata or table) rather than guessed."""
    if c.ecosystem == "PyPI":
        n = normalize_pypi(c.name)
        known = sorted(set(idx.py_dists.get(n, []) if idx else []) | set(PY_IMPORT_NAMES.get(n, [])))
        return (known, True) if known else ([n.replace("-", "_")], False)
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
    # a package named in a string or run file, or depended on by one that is, may run with no import
    named = {_k(c), *import_names(c, idx)[0]}
    for p in seen:
        named |= {p, *import_names(Component(name=p, version=None, ecosystem=c.ecosystem, source=""), idx)[0]}
    if where := _mentioned(sorted(named), idx):
        return Reach("unknown", f"import use could not be established: {where} names {c.name} or a package that depends on it in a string or a run file "
                                "(settings, a server command, a URL), which can load it with no import statement")
    if dyn := idx.dynamic.get(c.ecosystem):
        return Reach("unknown", f"import use could not be established: first-party code imports by a computed name at "
                                f"{dyn[0]}, so no package can be shown unused", dyn[:3])
    return Reach("not-imported", f"no import in {idx.files_scanned} first-party source files and no imported package depends on it")


def _k(c: Component) -> str:
    return normalize_pypi(c.name) if c.ecosystem == "PyPI" else c.name
