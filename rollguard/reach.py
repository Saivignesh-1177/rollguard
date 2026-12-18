"""Reachability hints from a static import scan.

This is deliberately simple and it says so in every explanation: it answers
"does any first-party, non-test source file import this package, directly or
through a package that is imported?". It does not build a call graph. When an
advisory names vulnerable symbols (Go vulndb does, a few others do) the scan
also checks whether any of those names appear as imported or called names.
"""
from __future__ import annotations

import ast
import bisect
import functools
import json
import importlib.metadata as md
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .sbom import SKIP_DIRS, Component, dev_name, normalize_pypi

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
    "dnspython": ["dns"], "pyopenssl": ["OpenSSL"], "gitpython": ["git"], "python-multipart": ["multipart", "python_multipart"],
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
# exists only at run time (DATABASE_URL), so no search of the source can show such a driver unused. The npm list
# holds the drivers Sequelize, Knex and TypeORM require by dialect and the view engines Express requires by file
# extension.
IMPLICIT_DRIVERS = {"PyPI": frozenset("""psycopg2 psycopg2-binary psycopg psycopg-binary psycopg-c asyncpg pg8000
mysqlclient pymysql aiomysql asyncmy mysql-connector-python cx-oracle oracledb pyodbc pymssql aioodbc aiosqlite
redis hiredis django-redis pymongo motor pymemcache python-memcached pylibmc kombu amqp pika""".split()),
                    "npm": frozenset("""pg pg-native pg-hstore pg-query-stream mysql mysql2 mariadb sqlite3 better-sqlite3
sql.js tedious mssql oracledb odbc ibm_db snowflake-sdk mongodb redis ioredis
ejs pug jade hbs handlebars express-handlebars mustache nunjucks twig eta marko dustjs-linkedin""".split())}
# npm packages a compiler or bundler adds an import of to the code it writes (Babel, TypeScript's importHelpers, SWC,
# the JSX runtime, .vue and .svelte files): the import is in the output, never in the source. The last two lines are
# what Parcel puts in place of a Node module (`import "crypto"`), from @parcel/node-resolver-core 3.7.4.
COMPILER_IMPORTS = frozenset("""@babel/runtime @babel/runtime-corejs2 @babel/runtime-corejs3 babel-runtime regenerator-runtime
core-js core-js-pure tslib @swc/helpers @oxc-project/runtime react preact vue svelte solid-js react-compiler-runtime
@emotion/react styled-jsx vue-runtime-helpers @vue/babel-helper-vue-jsx-merge-props
assert buffer console-browserify constants-browserify crypto-browserify domain-browser events stream-http https-browserify os-browserify
path-browserify process punycode querystring-es3 stream-browserify string_decoder util timers-browserify tty-browserify url
vm-browserify browserify-zlib""".split())
# npm plugins a host loads under a short name (`presets: ["@babel/env"]`, `extends: "airbnb"`) or by searching
# node_modules (karma): no search for the package's own name can show one unused.
NPM_PLUGIN_RE = re.compile(r"(?:^|[/-])(?:preset|plugin|config|loader|transform|reporter)(?:-|$)|^(?:karma|gulp|grunt)-")

NODE_BUILTINS = set("""assert async_hooks buffer child_process cluster console constants crypto dgram dns domain
events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl
stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib test""".split())


def is_test_path(rel: Path) -> bool:
    parts = [p.lower() for p in rel.parts]
    # "spec" is where JavaScript keeps tests; elsewhere it is as often product code (api/spec/loader.py)
    dirs = ("test", "tests", "__tests__", *(("spec",) if rel.suffix in JS_SOURCE else ()))
    return any(p in dirs for p in parts[:-1]) or \
        re.match(r"^(test_.*|.*_test|.*\.test|.*\.spec)\.(py|js|mjs|cjs|ts)$", parts[-1]) is not None


@dataclass
class ImportIndex:
    py: dict[str, list[str]] = field(default_factory=dict)        # top-level module -> ["file:line"]
    js: dict[str, list[str]] = field(default_factory=dict)        # package -> ["file:line"]
    names: dict[str, set[str]] = field(default_factory=dict)      # module/package -> names used from it
    files_scanned: int = 0
    dynamic: dict[str, list[str]] = field(default_factory=dict)   # ecosystem -> "file:line" of imports by computed name
    py_dists: dict[str, list[str]] = field(default_factory=dict)  # normalized distribution -> top-level import names
    mentioned: dict[str, str] = field(default_factory=dict)       # name in a string or a file that can load a package
                                                                  # by name (settings, CMD, URLs) -> first "file:line"
    py_versions: dict[str, set[str]] = field(default_factory=dict)  # normalized distribution -> versions the names are from
    py_plugins: dict[str, list[str]] = field(default_factory=dict)  # normalized distribution -> entry point groups
                                                                    # that another package loads by name
    commands: dict[str, list[str]] = field(default_factory=dict)  # package -> commands it installs (console scripts, npm bin)
    bin_dirs: set[str] = field(default_factory=set)               # directories whose package-lock.json records command names
    aliases: dict[str, list[str]] = field(default_factory=dict)   # npm package -> other names it is installed under
    pins: dict[str, set[str]] = field(default_factory=dict)       # normalized PyPI distribution -> versions the project pins
    indexed: set[tuple[str, str]] = field(default_factory=set)    # what `mentioned` was built from, so each is done once
    unread: list[str] = field(default_factory=list)               # files that could not be opened
    too_large: list[str] = field(default_factory=list)            # files over MAX_TEXT that are not source
    closed: list[str] = field(default_factory=list)               # files that may hold secrets, never opened


def _installed(paths: list[str] | None, read) -> None:
    """Call read(normalized name, distribution) for each installed distribution whose metadata can be read.

    One with damaged metadata (bytes that are not text, a missing file, a RECORD the csv reader
    refuses) is skipped whole: it then adds no names, and a package with no known names is reported
    as unknown, never as unused. The files come from the scanned project, so any error is caught.
    """
    for d in md.distributions(**({"path": paths} if paths is not None else {})):
        try:
            name = d.metadata["Name"] if d.metadata else None
            if name:
                read(normalize_pypi(str(name)), d)
        except Exception:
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


SCRIPT_RE = re.compile(r"""^"?(?:\.\.|/|[A-Za-z]:)[^,\n]*[\\/](?:s?bin|scripts)[\\/]([^\\/,"\n]+)"?(?:,|$)""", re.M | re.I)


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
        try:
            files = (d.read_text("RECORD") or "") + "\n" + (d.read_text("installed-files.txt") or "")
            eps = list(d.entry_points)
            if not eps and (d.read_text("entry_points.txt") or "").strip():
                raise ValueError("entry_points.txt has text and no entry point")
        except Exception:                # it may be a plugin: say so rather than lose the fact with the file
            plugins.setdefault(n, set()).add("an entry_points.txt or RECORD that cannot be read")
            raise
        versions.setdefault(n, set()).add(str(d.version))
        for ep in eps:
            if ep.group in ("console_scripts", "gui_scripts"):
                commands.setdefault(n, set()).add(ep.name)
            elif normalize_pypi(ep.group.split(".")[0]) != n:
                plugins.setdefault(n, set()).add(ep.group)
        # a command shipped as a script file (awscli's aws) has no entry point, only a path next to site-packages
        for script in SCRIPT_RE.findall(files):
            commands.setdefault(n, set()).update((script, re.sub(r"\.(exe|cmd|bat|ps1|py|sh)$", "", script, flags=re.I)))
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


def _files(root: Path, idx: "ImportIndex") -> list[tuple[Path, Path]]:
    """First-party files that are not tests. A directory that cannot be listed is recorded as unread, and so is a
    link to something the scan does not open: outside the project, or a file or folder it leaves out. The link may
    be what starts the program (Dockerfile -> .devcontainer/Dockerfile)."""
    out, top = [], root.resolve()

    def unreadable(e: OSError) -> None:
        idx.unread.append(Path(e.filename).relative_to(root).as_posix() if e.filename else ".")
    for at, dirs, files in os.walk(root, onerror=unreadable):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f, is_dir in [*((f, False) for f in files), *((d, True) for d in dirs)]:
            p = Path(at, f)
            rel = p.relative_to(root)
            if f in SKIP_DIRS or is_test_path(rel):
                continue
            try:
                link = p.is_symlink() or getattr(os.path, "isjunction", lambda _: False)(p)     # Python 3.12 and later
                to = p.resolve().relative_to(top) if link else rel
            except (ValueError, OSError, RuntimeError):     # outside, a link to itself, or not ours to look at
                link, to = True, None
            if link and is_dir:
                dirs.remove(f)      # os.walk follows a junction; a target inside the project is walked where it is
            if to is None or (link and _left_out(to, is_dir)):
                if not _left_out(rel, is_dir):
                    idx.unread.append(f"{rel.as_posix()} (a link {'out of the project' if to is None else 'to what the scan leaves out'})")
                continue
            if not is_dir:
                out.append((p, rel))
    return sorted(out)


def _decode(data: bytes) -> str:
    """Text of a file: UTF-16 when it says so (PowerShell writes it), else UTF-8; newlines as Python reads them."""
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _line_of(text: str):
    """A function from a position in the text to its line number; counting from the start each time is quadratic."""
    ends = [m.start() for m in re.finditer("\n", text)]
    return lambda pos: bisect.bisect_left(ends, pos) + 1


ESCAPE_RE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(/)|[abfnrtv])")
MAX_DOTS = 8     # dotted prefixes kept per word; with no limit, a file of dots costs 60 MB of memory per MB


def _mention(idx: "ImportIndex", where: str, text: str) -> None:
    """Index every name the text could load, so that a verdict is a dictionary lookup.

    A name may be followed by a dot or a slash (flask.cli, bootstrap/scss) and not be the middle of a
    longer one (my-flask). Letter case does not count, nor does - against _ or . (`pip install PyYAML`).
    """
    if "\\" in text:     # as JSON and JavaScript write them: "cd /srv\nflask run", "@babel\/core"
        text += " " + ESCAPE_RE.sub(lambda m: chr(int(m[1] or m[2], 16)) if m[1] or m[2] else m[3] or " ", text)
    new = set(re.findall(r"(@[\w.-]+/)?([\w.-]+)", text.lower())) - idx.indexed
    idx.indexed |= new
    for scope, run in new:
        # joined to a flag: node -rdotenv/config, python -mflask, python -Imflask
        for word in {run, scope[1:-1], *(m[1] for m in (re.match(r"-\w(.+)", run), re.match(r"-[a-z]{1,4}?m(.+)", run)) if m)}:
            parts = word.split(".", MAX_DOTS)
            for prefix in {word, *(".".join(parts[:i]) for i in range(1, len(parts)))}:
                for name in (prefix, scope + prefix) if prefix else ():
                    idx.mentioned.setdefault(name, where)
                    idx.mentioned.setdefault(re.sub(r"[-_.]+", "-", name), where)


def _shebang(p: Path) -> str:
    """The language of a file with no extension (bin/fetch) from its first line: "py", "js" or ""."""
    with p.open("rb") as fh:
        first = fh.readline(200)
    return "" if not first.startswith(b"#!") else "py" if b"python" in first else "js" if b"node" in first else ""


def _saw(idx: "ImportIndex", module: str, where: str) -> None:
    """Record an import under every dotted prefix: `import google.protobuf.message` uses google.protobuf."""
    parts = module.split(".")
    for i in range(1, len(parts) + 1):
        idx.py.setdefault(".".join(parts[:i]), []).append(where)


def _literal(node: ast.Call) -> str | None:
    a = node.args[0] if node.args else None
    return a.value if isinstance(a, ast.Constant) and isinstance(a.value, str) else None


LOADERS = ("import_module", "__import__", "import_string", "resolve_name", "run_module")     # the last three: Django and
                                                                                     # Werkzeug, pkgutil, runpy


def _loader(node: ast.AST, loaders: set[str]) -> bool:
    """A reference to the import function, called or not: `map(__import__, names)`, `getattr(importlib, "import_module")`."""
    return (isinstance(node, ast.Name) and node.id in loaders) or (isinstance(node, ast.Attribute) and node.attr in LOADERS) \
        or (isinstance(node, ast.Constant) and node.value in LOADERS)


PY_SOURCE = {".py", ".pyw", ".pyx", ".pxd", ".ipynb", ".wsgi"}
JS_SOURCE = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".svelte", ".astro"}


def scan_imports(root: Path) -> ImportIndex:
    idx = ImportIndex()
    for paths in _site_packages(root):
        names, (vers, cmds, plugs) = (installed_import_names(paths), installed_entry_points(paths)) \
            if paths is not None else _interpreter_metadata()
        # union, not override: an extra name can only make a package look used, never unused
        for into, got in ((idx.py_dists, names), (idx.py_versions, vers), (idx.commands, cmds), (idx.py_plugins, plugs)):
            for k, v in got.items():
                into[k] = sorted(set(into.get(k, [])) | set(v))
    for p, rel in _files(root, idx):
        try:
            if not p.is_file():     # a broken link, a socket, a pipe (opening one waits forever)
                continue
            kind = "py" if p.suffix in PY_SOURCE else "js" if p.suffix in JS_SOURCE else ""
            if _left_out(rel, False):     # before any open: some of these hold secrets
                if _secret(rel):
                    idx.closed.append(rel.as_posix())
                continue
            kind = kind or ("" if p.suffix else _shebang(p))
            # the size is checked before the read: a project can hold very large data files
            if not kind and p.stat().st_size > MAX_TEXT:
                idx.too_large.append(rel.as_posix())
                continue
            data = p.read_bytes()
        except OSError:      # it may name any package
            idx.unread.append(rel.as_posix())
            continue
        if kind == "py":
            _scan_python(_decode(data), rel, idx)
        elif kind == "js":
            _scan_js(_decode(data), rel, idx)
        elif b"\0" not in data[:8192] or data[:2] in (b"\xff\xfe", b"\xfe\xff"):     # text, not an image or an archive
            _scan_text(_decode(data), rel, idx)
    return idx


def _scan_python(text: str, rel: Path, idx: ImportIndex) -> None:
    idx.files_scanned += 1
    at = rel.as_posix()
    if rel.suffix == ".ipynb":
        text, magics = _notebook_code(text)
        _mention(idx, at, magics)    # %load_ext pkg, !python -m pkg
    try:
        tree = ast.parse(text)
    # Cython, Python 2, notebook magics, a NUL byte, nesting too deep to parse: fall back to import lines,
    # never skip the file. [ \t], not \s: \s also eats newlines and makes a run of blank lines quadratic.
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        line = _line_of(text)
        for m in re.finditer(r"^[ \t]*(?:from|c?import)[ \t]+([A-Za-z_][\w.]*)", text, re.M):
            _saw(idx, m.group(1), f"{at}:{line(m.start())}")
        for m in re.finditer(rf"""\b(?:{"|".join(LOADERS)})\b(?![ \t]*\([ \t]*(['"])[\w.]+\1[ \t]*[,)])""", text):
            idx.dynamic.setdefault("PyPI", []).append(f"{at}:{line(m.start())}")
        _mention(idx, at, text)
        return
    nodes = list(ast.walk(tree))
    docs = {id(n.value) for n in nodes if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    for s, n in {n.value: n.lineno for n in reversed(nodes) if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes))
                 and id(n) not in docs}.items():
        _mention(idx, f"{at}:{n}", s if isinstance(s, str) else s.decode("utf-8", "replace"))     # run([b"flask"])
    aliases: dict[str, str] = {}
    loaders = {*LOADERS, *(a.asname for n in nodes if isinstance(n, ast.ImportFrom) for a in n.names
                           if a.name in LOADERS and a.asname)}
    literal = {}     # the import function in a call with a literal name -> that name
    for node in nodes:
        if isinstance(node, ast.Call) and _loader(node.func, loaders) and (spec := _literal(node)):
            literal[id(node.func)] = spec
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                _saw(idx, a.name, f"{at}:{node.lineno}")
                aliases[a.asname or a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            top = node.module.split(".")[0]
            _saw(idx, node.module, f"{at}:{node.lineno}")
            for a in node.names:
                idx.names.setdefault(top, set()).add(a.name)
                if a.name != "*":      # `from google import protobuf` imports the module google.protobuf
                    idx.py.setdefault(f"{node.module}.{a.name}", []).append(f"{at}:{node.lineno}")
        elif _loader(node, loaders) and id(node) not in docs:
            spec = literal.get(id(node))
            where = f"{at}:{node.lineno}"
            if spec and not spec.startswith("."):
                _saw(idx, spec, where)
            elif not spec:
                idx.dynamic.setdefault("PyPI", []).append(where)
    for node in nodes:
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
            top = aliases[node.value.id]
            idx.names.setdefault(top, set()).add(node.attr)
            idx.py.setdefault(f"{top}.{node.attr}", []).append(f"{at}:{node.lineno}")   # `import google; google.protobuf`


JS_IMPORT_RE = re.compile(r"""(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['"]([^'"]+)['"]""")
# a computed name, a name joined from parts, and require itself handed on (`names.map(require)`)
JS_DYNAMIC_RE = re.compile(r"""\b(?:require|import)\s*\(\s*(?:(?!['"])[^\s)]|(['"])[^'"\n]*\1\s*\+)|[=(,]\s*require\s*[,;)]""")


def _scan_js(text: str, rel: Path, idx: ImportIndex) -> None:
    idx.files_scanned += 1
    at, line = rel.as_posix(), _line_of(text)
    # npm packages are loaded by name as a matter of course (a view engine, a database client, a webpack
    # loader), so every name in the source counts, in a string or not
    _mention(idx, at, text)
    _mention(idx, at, " ".join(re.findall(r"""\w\.([\w-]+)['"`]""", text)))     # Express requires ejs for 'index.ejs'
    for m in JS_IMPORT_RE.finditer(text):
        spec = m.group(1)
        if spec.startswith((".", "/", "node:")):
            continue
        parts = spec.split("/")
        pkg = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
        if pkg not in NODE_BUILTINS:
            idx.js.setdefault(pkg, []).append(f"{at}:{line(m.start())}")
    for m in JS_DYNAMIC_RE.finditer(text):
        idx.dynamic.setdefault("npm", []).append(f"{at}:{line(m.start())}")
    bound = {m.group(1): m.group(2) for m in
             re.finditer(r"\b(\w+)\s*=\s*require\(\s*['\"]([^'\"./][^'\"]*)['\"]\s*\)", text)}
    if bound:    # one pass over the file for all of them, not one pass per require
        for call in re.finditer(r"\b(\w+)\.(\w+)", text):
            if call.group(1) in bound:
                idx.names.setdefault(bound[call.group(1)], set()).add(call.group(2))


def _scan_text(text: str, rel: Path, idx: ImportIndex) -> None:
    """Any other text file. One that starts or configures the program (gunicorn in a Dockerfile CMD, uvicorn in a
    Kubernetes manifest, a preset in .babelrc) runs the package it names with no import statement."""
    if rel.name == "package-lock.json":
        return _lock_bins(text, rel, idx)
    if rel.name in ("pyproject.toml", "Pipfile"):
        text = _task_tables(text)
    elif rel.name == "package.json":
        try:
            data = json.loads(text)
            # the rest of it configures tools (babel, jest, eslintConfig), which load packages by name
            text = "\n".join([*map(str, (data.get("scripts") or {}).values()),
                              json.dumps({k: v for k, v in data.items() if k not in PACKAGE_JSON_NOT_USE}, ensure_ascii=False)])
        except (ValueError, AttributeError, TypeError, RecursionError):
            pass   # unparseable: keep the whole text, a name in it still counts
    elif rel.name.lower().startswith("environment") and re.search(r"^dependencies[ \t]*:", text, re.M):
        return None      # a conda environment: a list of dependencies
    _mention(idx, rel.as_posix(), text)
    return None


PACKAGE_JSON_NOT_USE = {"scripts", "dependencies", "devDependencies", "peerDependencies", "peerDependenciesMeta",
                        "optionalDependencies", "bundledDependencies", "bundleDependencies", "overrides", "resolutions",
                        "name", "version", "description", "keywords", "author", "contributors", "license", "homepage",
                        "repository", "bugs", "engines", "packageManager"}
# Every text file counts except these, so that a kind of file nobody thought of gives "unknown", not a false
# "unused". Files that list the dependencies (every package is named there, which says nothing about its use) and
# what Rollguard writes; prose; CI and developer tooling, which is not in the product's execute path; secrets.
# The README lists them under "Files the scan does not search for names"; a test holds the two together.
NOT_RUN_DIRS = {".github", ".circleci", ".gitlab", ".devcontainer", ".vscode", ".idea"}
LOGIN_DIRS = {".aws", ".docker", ".kube"}     # only their config file: an ECS task or a Dockerfile may sit beside it
NOT_RUN_RE = re.compile(r"^(.*\.(txt|lock|lockb|lock\.ya?ml)|(requirements|constraints|base|dev|test|prod).*\.in|setup\.cfg|"
                        r"pnpm-lock\.yaml|pnpm-workspace\.yaml|npm-shrinkwrap\.json|(poetry|uv|Cargo)\.toml|"
                        r"rollguard\.json|evidence\.json|.*\.openvex\.json|.*\.(cdx|spdx)\.json|s?bom\.(json|xml)|"
                        r".*\.(md|rst|adoc|po|pot|patch|diff)|(README|CHANGELOG|CHANGES|HISTORY|NEWS|LICENSE|COPYING|NOTICE|AUTHORS)|"
                        r"tox\.ini|pytest\.ini|mypy\.ini|\.pre-commit-config\.ya?ml|\.gitlab-ci\.yml|\.travis\.yml|"
                        r"(azure|bitbucket)-pipelines.*\.yml|\.readthedocs\.ya?ml|mkdocs\.yml|\.?codecov\.yml|"
                        r"dependabot\.yml|renovate\.json|\.coveragerc|\.gitignore|\.gitattributes)$", re.I)
# may hold secrets: never opened, and a verdict that nothing uses a package names the first of them
SECRET_RE = re.compile(r"^(.*\.env|\.env[._-].*|\.envrc|\.npmrc|\.yarnrc(\.yml)?|\.pypirc|pip\.(conf|ini)|[._]netrc|"
                       r"\.git-credentials|\.pgpass|\.htpasswd|\.dockercfg|\.vault[_-]pass.*|(credentials?|secrets?)(\.(json|ya?ml|toml|ini))?|"
                       r".*\.tfvars(\.json)?|.*\.tfstate|service[_-]account.*\.json|id_[a-z0-9]+|"
                       r".*\.(pem|key|ppk|p12|pfx|jks|keystore|kdbx|keytab))(\.bak|\.backup|\.old|~)?$", re.I)
SECRET_DIRS = {".ssh", ".gnupg"}
MAX_TEXT = 2_000_000     # bytes; a larger file that is not source is data. The verdict says how many were left out.


def _secret(rel: Path) -> bool:
    return SECRET_RE.match(rel.name) is not None or bool(SECRET_DIRS & set(rel.parts)) or \
        (rel.parent.name in LOGIN_DIRS and rel.name in ("config", "config.json"))


def _may_load(rel: Path) -> bool:
    return not NOT_RUN_RE.match(rel.name) and not NOT_RUN_DIRS & set(rel.parts) and not _secret(rel)


def _left_out(rel: Path, is_dir: bool) -> bool:
    """Whether the scan passes over this file or folder. The patterns for file names say nothing about a folder."""
    if is_dir:
        return bool((SKIP_DIRS | NOT_RUN_DIRS | SECRET_DIRS) & set(rel.parts)) or is_test_path(rel / "_")
    return bool(SECRET_DIRS & set(rel.parts)) or rel.suffix not in PY_SOURCE | JS_SOURCE and not _may_load(rel)


def _task_tables(text: str) -> str:
    """The commands a pyproject.toml or Pipfile defines ([tool.poe.tasks], [tool.pdm.scripts], [scripts]).

    The rest of the file lists the dependencies. Read by line, not parsed: Python 3.10 has no TOML parser.
    """
    out, on = [], False
    for ln in text.splitlines():
        if head := re.match(r"""[ \t]*\[\[?([\w.\-"' ]+)\]\]?[ \t]*(?:#.*)?$""", ln):
            on = re.search(r"\b(scripts|tasks|entry-points)\b", head.group(1)) is not None
        elif on or re.match(r"[ \t]*(scripts|tasks)\b[^=]*=", ln):
            out.append(ln)
    return "\n".join(out)


def _lock_bins(text: str, rel: Path, idx: ImportIndex) -> None:
    """Commands each locked npm package installs (`tsc` comes from typescript, and a script runs the command),
    and the other names a package is installed under (`"lodash4": "npm:lodash@4"` is required as lodash4)."""
    try:
        packages = json.loads(text).get("packages")
    except (ValueError, AttributeError, TypeError, RecursionError):
        packages = None
    if not isinstance(packages, dict):   # a version 1 lock, or one that does not parse: no command names to go by
        return
    idx.bin_dirs.add(rel.parent.as_posix())
    aliases: dict[str, set[str]] = {}
    commands: dict[str, set[str]] = {}
    for key, entry in packages.items():
        if not isinstance(entry, dict):
            continue
        at = key.rpartition("node_modules/")[2]
        name = entry.get("name") if isinstance(entry.get("name"), str) and entry.get("name") else at
        if not name:
            continue
        if at and at != name:
            aliases.setdefault(name, set()).add(at)
        bins = entry.get("bin")
        if bins:
            got = list(bins) if isinstance(bins, dict) else [name.rpartition("/")[2]]   # a bare path: named after the package
            commands.setdefault(name, set()).update(map(str, got))
    for into, found in ((idx.aliases, aliases), (idx.commands, commands)):
        for k, v in found.items():
            into[k] = sorted(v | set(into.get(k, [])))


def _notebook_code(text: str) -> tuple[str, str]:
    """The code cells of a notebook and its % and ! lines; the raw text when it is not shaped like one."""
    try:
        src = "\n".join(c["source"] if isinstance(c["source"], str) else "".join(c["source"])
                        for c in json.loads(text)["cells"] if c.get("cell_type") == "code")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return text, ""
    magic = [ln.lstrip().startswith(("%", "!")) for ln in src.splitlines()]
    return ("\n".join("" if m else ln for m, ln in zip(magic, src.splitlines())),
            "\n".join(ln for m, ln in zip(magic, src.splitlines()) if m))


def _mentioned(names: list[str], idx: ImportIndex) -> str | None:
    """Where a string or a file that is not a list of dependencies names one of these."""
    for n in names:
        # a name of an odd shape counts as named when each of its parts is
        at = [idx.mentioned.get(x) for x in ([n.lower()] if re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", n) else re.findall(r"[\w.-]+", n.lower()))]
        if at and all(at):
            return at[0]
    return None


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
        # A parent from the dependency graph comes without a version: the project's own pins stand in for it.
        want = {c.version} if c.version else (idx.pins.get(n, set()) if idx else set())
        same = not want or not idx or not idx.py_versions.get(n) or want <= set(idx.py_versions[n])
        known = set(PY_IMPORT_NAMES.get(n, [])) | (meta if same else set())
        return (sorted(known | meta), True) if known else (sorted(meta | {n.replace("-", "_")}), False)
    return sorted({c.name, *(idx.aliases.get(c.name, []) if idx else [])}), True


@dataclass
class Reach:
    status: str                # imported | indirect | not-imported | unknown
    detail: str
    evidence: list[str] = field(default_factory=list)


def assess(c: Component, idx: ImportIndex, parents_of: dict[str, set[str]], symbols: list[str] | None = None,
           graph_known: bool = True, runtime: set[str] | None = None) -> Reach:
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
    for m in chain:
        if _k(m) in IMPLICIT_DRIVERS[c.ecosystem]:
            return Reach("unknown", f"import use could not be established: {m.name} is a driver or engine that a framework "
                                    "loads from a URL scheme, a backend path or a file extension (often set only at run "
                                    "time) without naming it, so no search of the source can show it unused")
        if c.ecosystem == "npm" and m.name in COMPILER_IMPORTS:
            return Reach("unknown", f"import use could not be established: {m.name} is imported by code that a compiler "
                                    "or bundler writes (Babel, TypeScript, SWC, the JSX transform, Parcel), not by the "
                                    "source, so no search of the source can show it unused")
    if c.ecosystem == "PyPI":
        for m in chain:
            if groups := _plugin_groups(_k(m), idx):
                return Reach("unknown", f"import use could not be established: {m.name} registers entry points "
                                        f"({', '.join(groups[:3])}) that another package loads by name, so it can run "
                                        "with no import statement")
    elif plug := next((m.name for m in chain if NPM_PLUGIN_RE.search(m.name)), None):
        return Reach("unknown", f"import use could not be established: {plug} is named like a plugin, which its host loads "
                                "under a short name or by searching node_modules")
    elif Path(c.source).parent.as_posix() not in idx.bin_dirs:
        return Reach("unknown", f"import use could not be established: no package-lock.json of version 2 or later "
                                f"sits next to {c.source}, so the commands its packages install are not known "
                                "(a version 1 lock records none), and a package run as a command from an npm "
                                "script cannot be shown unused")
    if dyn := idx.dynamic.get(c.ecosystem):
        return Reach("unknown", f"import use could not be established: first-party code imports by a computed name at "
                                f"{dyn[0]}, so no package can be shown unused", dyn[:3])
    # an imported library can load a declared runtime dependency itself for an optional feature (Pillow for a
    # Django ImageField); only a development-only package, or one that only such packages need, is shown unused
    if needed := next((m for m in chain if _k(m) in (runtime or ())), None):
        src = Path(needed.source)
        declared = src.suffix == ".txt" and not dev_name(src.stem)
        what = "is declared as a runtime dependency" if declared else "is not shown to be needed for development only"
        return Reach("unknown", f"import use could not be established: {needed.name} {what}, "
                                "and a library the code imports can load it for an optional feature without the "
                                "code naming it")
    if idx.unread:
        return Reach("unknown", f"import use could not be established: {idx.unread[0]} could not be read, and it may name "
                                f"{c.name}", idx.unread[:3])
    checked = sorted({*import_names(c, idx)[0], *_commands(c, idx)})
    return Reach("not-imported", f"no import in {idx.files_scanned} first-party source files and no imported package depends on it "
                                 f"(names searched for: {', '.join(checked)}"
                                 + _first(f"; taken as data and not read for being over {MAX_TEXT // 1_000_000} MB: ", idx.too_large)
                                 + _first("; not opened because it may hold secrets: ", idx.closed) + ")")


def _first(label: str, files: list[str]) -> str:
    return label + files[0] + (f" and {len(files) - 1} more" if files[1:] else "") if files else ""


def _k(c: Component) -> str:
    return normalize_pypi(c.name) if c.ecosystem == "PyPI" else c.name


def runtime_keys(comps: list[Component], ecosystem: str) -> set[str]:
    """The packages that may be needed at run time, for `assess`: every entry not marked development-only.

    An entry that is not direct counts too: an extra (fastapi[standard]), an npm alias or a peer brings in a
    package that no dependency list names as such. A uv.lock entry always counts; its groups are not read.
    """
    return {_k(c) for c in comps if c.ecosystem == ecosystem and not c.dev}
