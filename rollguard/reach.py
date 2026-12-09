"""Reachability hints from a static import scan.

This is deliberately simple and it says so in every explanation: it answers
"does any first-party, non-test source file import this package, directly or
through a package that is imported?". It does not build a call graph. When an
advisory names vulnerable symbols (Go vulndb does, a few others do) the scan
also checks whether any of those names appear as imported or called names.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .sbom import SKIP_DIRS, Component, normalize_pypi

# distribution name -> import names, for the common cases where they differ
PY_IMPORT_NAMES = {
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


def _walk(root: Path, exts: tuple[str, ...]):
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or p.suffix not in exts or not p.is_file():
            continue
        if is_test_path(rel):
            continue
        yield p, rel


def scan_imports(root: Path) -> ImportIndex:
    idx = ImportIndex()
    for p, rel in _walk(root, (".py",)):
        idx.files_scanned += 1
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        aliases: dict[str, str] = {}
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
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
                idx.names.setdefault(aliases[node.value.id], set()).add(node.attr)
    spec_re = re.compile(r"""(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['"]([^'"]+)['"]""")
    for p, rel in _walk(root, (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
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
        for m in re.finditer(r"\b(\w+)\s*=\s*require\(\s*['\"]([^'\"./][^'\"]*)['\"]\s*\)", text):
            var, pkg = m.group(1), m.group(2)
            for call in re.finditer(rf"\b{re.escape(var)}\.(\w+)", text):
                idx.names.setdefault(pkg, set()).add(call.group(1))
    return idx


def import_names(c: Component) -> list[str]:
    if c.ecosystem == "PyPI":
        n = normalize_pypi(c.name)
        return PY_IMPORT_NAMES.get(n, [n.replace("-", "_")])
    return [c.name]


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
    for name in import_names(c):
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
        for name in import_names(fake):
            if name in table:
                return Reach("indirect", f"not imported directly, but its dependent '{p}' is imported at {table[name][0]}", table[name][:3])
        frontier.extend(parents_of.get(_k(fake), set()))
    if not graph_known:
        return Reach("unknown", "not imported directly and the dependency graph is unknown, so a transitive path cannot be ruled out")
    if idx.files_scanned == 0:
        return Reach("unknown", "no first-party source files found to scan")
    return Reach("not-imported", f"no import in {idx.files_scanned} first-party source files and no imported package depends on it")


def _k(c: Component) -> str:
    return normalize_pypi(c.name) if c.ecosystem == "PyPI" else c.name
