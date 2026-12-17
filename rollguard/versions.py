"""Version parsing and comparison for the ecosystems Rollguard understands.

Stdlib only. Each comparator returns -1, 0 or 1. They are tolerant: an
unparseable version never raises, it sorts by a string fallback, because a
scanner that crashes on one odd version string is worse than one that is
slightly wrong about it.
"""
from __future__ import annotations

import functools
import re

# ---------------------------------------------------------------- PEP 440
_PEP440 = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?)?"
    r"(?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$",
    re.IGNORECASE,
)
_PRE_ORDER = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def _pep440_key(v: str):
    m = _PEP440.match(v)
    if not m:
        return (1, v)  # sorts after every valid version, deterministic
    release = tuple(int(x) for x in m.group("release").split("."))
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]
    epoch = int(m.group("epoch") or 0)
    inf = float("inf")
    if m.group("pre_l"):
        pre = (_PRE_ORDER[m.group("pre_l").lower()], int(m.group("pre_n") or 0))
    elif m.group("dev_l") and not (m.group("post_l") or m.group("post_n1")):
        pre = (-1, 0)  # 1.0.dev1 < 1.0a1
    else:
        pre = (inf, 0)
    post_n = m.group("post_n1") or m.group("post_n2")
    post = int(post_n) if (post_n is not None or m.group("post_l")) and post_n else (0 if m.group("post_l") else -1)
    dev = int(m.group("dev_n") or 0) if m.group("dev_l") else inf
    return (0, epoch, release, pre, post, dev)


def pep440_release(v: str) -> tuple[int, ...]:
    m = _PEP440.match(v)
    if not m:
        return (0,)
    return tuple(int(x) for x in m.group("release").split("."))


def pep440_is_prerelease(v: str) -> bool:
    m = _PEP440.match(v)
    return bool(m and (m.group("pre_l") or m.group("dev_l")))


# ---------------------------------------------------------------- SemVer
_SEMVER = re.compile(
    r"^\s*[v=]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$"
)


def _semver_key(v: str):
    m = _SEMVER.match(v)
    if not m:
        return (1, v)
    major, minor, patch = (int(m.group(i) or 0) for i in (1, 2, 3))
    pre = m.group(4)
    if pre is None:
        pre_key = (1,)
    else:
        parts = []
        for p in pre.split("."):
            parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
        pre_key = (0, tuple(parts))
    return (0, major, minor, patch, pre_key)


def semver_parts(v: str) -> tuple[int, int, int]:
    m = _SEMVER.match(v)
    if not m:
        return (0, 0, 0)
    return tuple(int(m.group(i) or 0) for i in (1, 2, 3))  # type: ignore[return-value]


def semver_is_prerelease(v: str) -> bool:
    m = _SEMVER.match(v)
    return bool(m and m.group(4))


# ---------------------------------------------------------------- dpkg
def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if not c:
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_cmp_part(a: str, b: str) -> int:
    ia = ib = 0
    while ia < len(a) or ib < len(b):
        first_diff = 0
        while (ia < len(a) and not a[ia].isdigit()) or (ib < len(b) and not b[ib].isdigit()):
            ac = _dpkg_order(a[ia]) if ia < len(a) else 0
            bc = _dpkg_order(b[ib]) if ib < len(b) else 0
            if ac != bc:
                return -1 if ac < bc else 1
            ia += 1
            ib += 1
        while ia < len(a) and a[ia] == "0":
            ia += 1
        while ib < len(b) and b[ib] == "0":
            ib += 1
        while ia < len(a) and a[ia].isdigit() and ib < len(b) and b[ib].isdigit():
            if not first_diff:
                first_diff = (a[ia] > b[ib]) - (a[ia] < b[ib])
            ia += 1
            ib += 1
        if ia < len(a) and a[ia].isdigit():
            return 1
        if ib < len(b) and b[ib].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def dpkg_compare(a: str, b: str) -> int:
    def split(v):
        epoch, _, rest = v.rpartition(":") if ":" in v else ("0", "", v)
        upstream, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(epoch or 0) if epoch.isdigit() else 0, upstream, rev

    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_cmp_part(ua, ub) or _dpkg_cmp_part(ra, rb)


# ---------------------------------------------------------------- apk
_APK = re.compile(r"^(?P<nums>\d+(?:\.\d+)*)(?P<letter>[a-z]?)(?P<suffixes>(?:_[a-z]+\d*)*)(?:-r(?P<rel>\d+))?$")
_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _apk_key(v: str):
    m = _APK.match(v.strip())
    if not m:
        return (1, v)
    nums = tuple(int(x) for x in m.group("nums").split("."))
    letter = m.group("letter") or ""
    sfx = []
    for s in re.findall(r"_([a-z]+)(\d*)", m.group("suffixes") or ""):
        sfx.append((_APK_SUFFIX.get(s[0], 0), int(s[1] or 0)))
    sfx.append((0, 0))  # no-suffix sentinel sorts between pre and post suffixes
    return (0, nums, letter, tuple(sfx), int(m.group("rel") or 0))


# ---------------------------------------------------------------- dispatch
def _cmp(a, b) -> int:
    try:
        return (a > b) - (a < b)
    except TypeError:
        return (str(a) > str(b)) - (str(a) < str(b))


def compare(ecosystem: str, a: str, b: str) -> int:
    eco = ecosystem.split(":")[0].lower()
    if eco == "pypi":
        return _cmp(_pep440_key(a), _pep440_key(b))
    if eco in ("debian", "ubuntu"):
        return dpkg_compare(a, b)
    if eco == "alpine":
        return _cmp(_apk_key(a), _apk_key(b))
    # npm, Go, crates.io, Packagist and friends: SemVer
    return _cmp(_semver_key(a), _semver_key(b))


def sort_key(ecosystem: str):
    return functools.cmp_to_key(lambda a, b: compare(ecosystem, a, b))


def major_minor_patch(ecosystem: str, v: str) -> tuple[int, int, int]:
    eco = ecosystem.split(":")[0].lower()
    if eco == "pypi":
        r = pep440_release(v) + (0, 0, 0)
        return r[0], r[1], r[2]
    return semver_parts(v)


def is_prerelease(ecosystem: str, v: str) -> bool:
    eco = ecosystem.split(":")[0].lower()
    if eco == "pypi":
        return pep440_is_prerelease(v)
    if eco in ("npm", "go"):
        return semver_is_prerelease(v)
    return False


def bump_kind(ecosystem: str, current: str, target: str) -> str:
    """patch, minor or major. Follows SemVer: in 0.x a minor bump is breaking."""
    c = major_minor_patch(ecosystem, current)
    t = major_minor_patch(ecosystem, target)
    if t[0] != c[0]:
        return "major"
    if c[0] == 0 and t[1] != c[1]:
        return "major"
    if t[1] != c[1]:
        return "minor"
    return "patch"


# ---------------------------------------------------------------- PEP 440 specifiers
_SPEC = re.compile(r"^\s*(===|==|!=|~=|<=|>=|<|>)\s*([^\s,;]+)\s*$")


def pep440_satisfies(version: str, spec: str) -> bool:
    """Evaluate a comma separated PEP 440 specifier set (no markers)."""
    spec = spec.strip()
    if not spec:
        return True
    for clause in spec.split(","):
        m = _SPEC.match(clause)
        if not m:
            continue
        op, want = m.groups()
        if op in ("==", "!=") and want.endswith(".*"):
            prefix = pep440_release(want[:-2])
            have = pep440_release(version)[: len(prefix)]
            ok = have == prefix
            if (op == "==") != ok:
                return False
            continue
        c = compare("PyPI", version, want)
        if op == "~=":
            rel = pep440_release(want)
            if len(rel) < 2:          # `~=1` is not a valid clause; like any other that does not parse, it decides nothing
                continue
            upper = list(rel[:-1])
            upper[-1] += 1
            if c < 0 or compare("PyPI", version, ".".join(map(str, upper))) >= 0:
                return False
            continue
        ok = {
            "==": c == 0, "===": version == want, "!=": c != 0,
            "<=": c <= 0, ">=": c >= 0, "<": c < 0, ">": c > 0,
        }[op]
        if not ok:
            return False
    return True


# ---------------------------------------------------------------- npm ranges
def _npm_desugar(token: str) -> list[tuple[str, str]]:
    token = token.strip()
    if token in ("", "*", "x", "latest"):
        return []
    m = re.match(r"^(\^|~|>=|<=|>|<|=)?\s*v?(.*)$", token)
    op, ver = m.group(1) or "", m.group(2)
    parts = ver.split(".")
    wild = [p in ("x", "X", "*") for p in parts]
    nums = [0 if w else int(re.match(r"\d+", p).group()) if re.match(r"\d+", p) else 0 for p, w in zip(parts, wild)]
    while len(nums) < 3:
        nums.append(0)
        wild.append(True)
    base = ".".join(map(str, nums[:3]))
    pre = ver.split("-", 1)[1] if "-" in ver else ""
    full = base + ("-" + pre if pre else "")
    major, minor, patch = nums[:3]
    if op == "^":
        if major > 0 or wild[1]:
            upper = f"{major + 1}.0.0"
        elif minor > 0 or wild[2]:
            upper = f"0.{minor + 1}.0"
        else:
            upper = f"0.0.{patch + 1}"
        return [(">=", full), ("<", upper + "-0")]
    if op == "~":
        upper = f"{major + 1}.0.0" if wild[1] else f"{major}.{minor + 1}.0"
        return [(">=", full), ("<", upper + "-0")]
    if op in ("", "=") and any(wild):
        if wild[0]:
            return []
        upper = f"{major + 1}.0.0" if wild[1] else f"{major}.{minor + 1}.0"
        return [(">=", base), ("<", upper + "-0")]
    return [(op or "=", full)]


def npm_satisfies(version: str, rng: str) -> bool:
    """A practical subset of node-semver ranges: ||, hyphen, ^, ~, x, comparators."""
    rng = rng.strip()
    if rng.startswith(("file:", "git", "http", "npm:", "link:", "workspace:")):
        return False
    for alt in rng.split("||"):
        alt = alt.strip()
        hy = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
        comps: list[tuple[str, str]] = []
        if hy:
            comps = [(">=", hy.group(1)), ("<=", hy.group(2))]
        else:
            alt = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", alt)
            for tok in alt.split():
                comps.extend(_npm_desugar(tok))
        ok = True
        for op, want in comps:
            c = compare("npm", version, want)
            if not {"=": c == 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0}[op]:
                ok = False
                break
        if ok and semver_is_prerelease(version) and not any(semver_is_prerelease(w) and not w.endswith("-0") for _, w in comps):
            ok = False  # node-semver excludes prereleases unless the range names one
        if ok:
            return True
    return False
