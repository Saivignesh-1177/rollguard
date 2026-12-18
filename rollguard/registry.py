"""Registry metadata: published versions, dependency edges, image tags.

All calls go through the caching Fetcher, so offline runs use recorded data.
Every function degrades to "unknown" rather than failing the scan.
"""
from __future__ import annotations

import re
from urllib.parse import quote

from .net import Fetcher, OfflineMiss
from .sbom import Component, normalize_pypi

_ERR = (OfflineMiss, OSError, ValueError, KeyError)


def _shape_pypi(d: dict) -> dict:
    info = d.get("info", {})
    return {"info": {"version": info.get("version"), "requires_dist": info.get("requires_dist")},
            "releases": {v: [{"yanked": bool(files[0].get("yanked"))}] if files else []
                         for v, files in (d.get("releases") or {}).items()}}


def _shape_tags(d: dict) -> dict:
    return {"next": d.get("next"), "results": [{"name": t.get("name")} for t in d.get("results", [])]}


def _shape_npm(d: dict) -> dict:
    return {"name": d.get("name"),
            "versions": {v: ({"deprecated": m["deprecated"]} if m.get("deprecated") else {})
                         for v, m in (d.get("versions") or {}).items()}}


def pypi_versions(f: Fetcher, name: str) -> list[str] | None:
    try:
        data = f.json(f"https://pypi.org/pypi/{normalize_pypi(name)}/json", shape=_shape_pypi)
    except _ERR:
        return None
    if not data:
        return None
    return [v for v, files in data.get("releases", {}).items()
            if files and not all(x.get("yanked") for x in files)]


def pypi_requires(f: Fetcher, name: str, version: str | None, extras: set[str]) -> dict[str, set[str]] | None:
    """{dependency: extras asked of it} for name==version (None: the latest release) installed with `extras`."""
    try:
        data = f.json(f"https://pypi.org/pypi/{normalize_pypi(name)}/" + (f"{quote(version)}/json" if version else "json"),
                      shape=_shape_pypi)
    except _ERR:
        return None
    if not data:
        return None
    out: dict[str, set[str]] = {}
    for req in data.get("info", {}).get("requires_dist") or []:
        only = {normalize_pypi(x) for x in re.findall(r"""extra\s*==\s*["']([^"']+)""", req)}
        if only and not only & extras:
            continue
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?", req)
        if m:
            out.setdefault(normalize_pypi(m.group(1)), set()).update(
                normalize_pypi(x.strip()) for x in (m.group(2) or "").split(",") if x.strip())
    return out


def npm_versions(f: Fetcher, name: str) -> list[str] | None:
    try:
        data = f.json(f"https://registry.npmjs.org/{name.replace('/', '%2F')}", shape=_shape_npm)
    except _ERR:
        return None
    if not data:
        return None
    deprecated = {v for v, meta in data.get("versions", {}).items() if meta.get("deprecated")}
    return [v for v in data.get("versions", {}) if v not in deprecated]


def docker_tags(f: Fetcher, repo: str, name_filter: str) -> list[str] | None:
    """Docker Hub tag list for library/<repo> filtered by substring (Hub API v2)."""
    ns, _, r = repo.partition("/")
    url = f"https://hub.docker.com/v2/namespaces/{ns}/repositories/{r}/tags?page_size=100&name={quote(name_filter)}"
    tags: list[str] = []
    try:
        for _ in range(5):  # at most 500 tags, plenty for one family
            data = f.json(url, shape=_shape_tags)
            if not data:
                break
            tags += [t["name"] for t in data.get("results", [])]
            url = data.get("next")
            if not url:
                break
    except _ERR:
        return tags or None
    return tags


def pypi_parent_graph(f: Fetcher, comps: list[Component]) -> tuple[dict[str, set[str]], bool]:
    """child -> set(parents) among the declared PyPI packages. Second value: graph complete?"""
    parents: dict[str, set[str]] = {}
    complete = True
    pinned = {normalize_pypi(c.name): c.version for c in comps if c.ecosystem == "PyPI"}
    queue = [(n, v, 0) for n, v in pinned.items()]
    extras: dict[str, set[str]] = {}    # what the packages read so far ask of each one (uvicorn[standard])
    seen: dict[str, set[str]] = {}      # name -> the extras it was read with
    while queue:
        name, version, depth = queue.pop(0)
        want = set(extras.get(name, ()))
        if name in seen and want <= seen[name]:
            continue
        seen[name] = want
        # an undeclared transitive package has no version here: the latest release's metadata stands in
        reqs = pypi_requires(f, name, version, want)
        if reqs is None:
            complete = False
            continue
        for r, asked in reqs.items():
            if r != name:       # a package's own extra can name another one of its extras: app[all] -> app[a,b]
                parents.setdefault(r, set()).add(name)
            extras.setdefault(r, set()).update(asked)
            if depth < 4 and not (r in seen and extras[r] <= seen[r]):
                queue.append((r, pinned.get(r), depth + 1))
    return parents, complete


def npm_parent_graph(comps: list[Component]) -> dict[str, set[str]]:
    parents: dict[str, set[str]] = {}
    for c in comps:
        if c.ecosystem == "npm":
            parents.setdefault(c.name, set()).update(c.parents)
    return parents


def pypi_requires_specs(f: Fetcher, name: str, version: str) -> dict[str, str]:
    """{dependency: specifier} from requires_dist of name==version (markers dropped, extras skipped)."""
    try:
        data = f.json(f"https://pypi.org/pypi/{normalize_pypi(name)}/{quote(version)}/json", shape=_shape_pypi)
    except _ERR:
        return {}
    out: dict[str, str] = {}
    for req in ((data or {}).get("info", {}).get("requires_dist") or []):
        if "extra ==" in req.replace("extra==", "extra =="):
            continue
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*\(?([^;)]*)\)?", req)
        if m:
            out[normalize_pypi(m.group(1))] = m.group(2).strip()
    return out


_MARKER_CLAUSE = re.compile(
    r"""^\s*(python_version|python_full_version|sys_platform|platform_system|os_name|implementation_name|"""
    r"""platform_python_implementation)\s*(==|!=|<=|>=|<|>)\s*["']([^"']+)["']\s*$""")


def marker_applies(marker: str) -> bool:
    """False only when an environment marker surely excludes the interpreter Rollguard runs on.

    apply builds the project's virtual environment from this same interpreter, so a requirement
    marked for another Python version or platform is not installed there. Understands flat
    `and`/`or` chains of version and platform clauses; anything else (extras, nested forms it
    cannot read) counts as applying, which is the cautious answer.
    """
    import os
    import platform
    import sys
    env = {"python_version": "%d.%d" % sys.version_info[:2], "python_full_version": platform.python_version(),
           "sys_platform": sys.platform, "platform_system": platform.system(), "os_name": os.name,
           "implementation_name": sys.implementation.name, "platform_python_implementation": platform.python_implementation()}

    def clause(text: str) -> bool:
        m = _MARKER_CLAUSE.match(text.strip())
        if not m:
            return True
        key, op, want = m.groups()
        have = env[key]
        if key.startswith("python"):
            try:
                a = tuple(int(x) for x in re.findall(r"\d+", have)[:3])
                b = tuple(int(x) for x in re.findall(r"\d+", want)[:3])
            except ValueError:
                return True
            a = a[:len(b)] if key == "python_version" else a
        else:
            a, b = have, want
            if op not in ("==", "!="):
                return True
        return {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]

    if "(" in marker or ")" in marker:
        return True     # grouped clauses are not evaluated here
    return any(all(clause(c) for c in re.split(r"\s+and\s+", part)) for part in re.split(r"\s+or\s+", marker))


def pypi_requires_env(f: Fetcher, name: str, version: str) -> dict[str, str]:
    """Like pypi_requires_specs, minus requirements whose marker excludes this interpreter (see marker_applies)."""
    try:
        data = f.json(f"https://pypi.org/pypi/{normalize_pypi(name)}/{quote(version)}/json", shape=_shape_pypi)
    except _ERR:
        return {}
    out: dict[str, str] = {}
    for req in ((data or {}).get("info", {}).get("requires_dist") or []):
        head, _, marker = req.partition(";")
        if "extra ==" in req.replace("extra==", "extra ==") or (marker.strip() and not marker_applies(marker)):
            continue
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*\(?([^;)]*)\)?", head)
        if m:
            out[normalize_pypi(m.group(1))] = m.group(2).strip()
    return out


EOL_PRODUCTS = {"alpine": "alpine-linux", "python": "python", "node": "nodejs", "debian": "debian",
                "ubuntu": "ubuntu", "golang": "go", "postgres": "postgresql", "nginx": "nginx", "redis": "redis",
                "ruby": "ruby", "php": "php", "openjdk": "openjdk", "eclipse-temurin": "eclipse-temurin"}


def image_eol(f: Fetcher, repo: str, tag: str, today: str) -> dict | None:
    """End-of-life status of an image's release line from https://endoflife.date/api/<product>.json."""
    product = EOL_PRODUCTS.get(repo.split("/")[-1])
    m = re.match(r"^(\d+)(?:\.(\d+))?", tag)
    if not product or not m:
        return None
    try:
        cycles = f.json(f"https://endoflife.date/api/{product}.json")
    except _ERR:
        return None
    if not isinstance(cycles, list):
        return None
    wanted = [f"{m.group(1)}.{m.group(2)}" if m.group(2) else None, m.group(1)]
    for w in [x for x in wanted if x]:
        for c in cycles:
            if str(c.get("cycle")) == w:
                eol = c.get("eol")
                is_eol = eol is True or (isinstance(eol, str) and eol <= today)
                return {"product": product, "cycle": w, "eol": eol, "is_eol": bool(is_eol), "latest": c.get("latest")}
    return None
