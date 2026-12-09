"""Co-upgrade: the smallest set of pins that has to move with a fix.

Two things stop a single pin from moving. Another pinned package requires the old version
(virtualenv 20 requires filelock<4, so filelock cannot reach its fixed 4.x alone), or the fixed
version requires more than another pin gives (aiohttp 3.14 requires yarl>=1.17 while yarl is pinned
at 1.9). In both cases the answer is to move the other pin in the same step.

solve() starts from one move and follows these two rules until nothing is violated:

  a. a pinned dependent whose requirement the target breaks moves to its lowest newer release that
     accepts the target;
  b. a pinned requirement of the target that is too old moves to its lowest release the target
     accepts.

Every added move is checked the same way, so the result is closed. Lowest first keeps every jump as
small as it can be, and nothing moves that no rule forces. One exception: a dependent the plan
already moves somewhere (virtualenv going to its own fixed 21.x) is tried at that version first. The set is bounded (`max_set`); past the
bound, or when no release satisfies a rule, solve() returns the exact constraint that blocks.

Only pins that are installed together count. A requirements file that pins some package at a
different version than the file being fixed cannot be installed next to it, so it describes another
environment: its pins neither block the fix nor move with it (plan.co_upgrade works that out and
passes solve() the pins of one environment).

This reads the same `requires_dist` metadata the installer's resolver reads, without installing or
running anything, so the plan stays read-only. Requirements whose environment marker excludes the
running interpreter (another Python version or platform) are skipped, as the installer skips them. The resolver itself has the last word in apply: a
coupled group is checked with a pip dry run in the isolated environment, then installed and tested
as one unit.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import registry, versions
from .sbom import normalize_pypi

MAX_SET = 6        # pins that may move together, the one being fixed included
MAX_LOOKUPS = 40   # releases of one dependent whose metadata is read, lowest first, while looking for one that
                   # fits; past it only the newest release is read, and a deferral says how many were not


@dataclass
class Move:
    name: str                      # normalized package name
    target: str
    current: set = field(default_factory=set)   # pinned versions that have to move
    why: str = ""                  # the constraint that forces the move; "" for the fix itself


class Blocker(str):
    """Why no set exists, as text; `pin` is the (name, version) of the pinned package that blocks, when one does."""
    pin: "tuple[str, str] | None" = None

    def __new__(cls, text: str, pin: "tuple[str, str] | None" = None):
        self = super().__new__(cls, text)
        self.pin = pin
        return self


def _newer(fetcher, name: str, than: str) -> list[str]:
    pub = registry.pypi_versions(fetcher, name) or []
    out = [v for v in pub if not versions.is_prerelease("PyPI", v) and versions.compare("PyPI", v, than) > 0]
    return sorted(out, key=versions.sort_key("PyPI"))


def solve(fetcher, pins: dict[str, set], name: str, target: str, max_set: int = MAX_SET,
          extra: dict[str, list[str]] | None = None,
          prefer: dict[str, list[str]] | None = None) -> tuple[dict[str, Move] | None, str]:
    """Moves needed so that `name` can be pinned at `target`, or (None, the blocking constraint).

    pins: normalized package name -> versions pinned in the manifests that are installed with the
    one being fixed (see plan.co_upgrade). extra: package -> specifiers
    from rollguard.json "constraints" that a moved version has to satisfy as well. prefer: package ->
    versions the plan already moves it to; a dependent that has to move is tried at those first, so
    the answer does not depend on how many releases lie between its pin and the planned target.
    """
    name = normalize_pypi(name)
    extra = extra or {}
    prefer = prefer or {}
    moves = {name: Move(name, target, set(pins.get(name, ())))}
    queue = [name]
    requires_cache: dict[tuple, dict] = {}

    def requires(pkg: str, ver: str) -> dict[str, str]:
        if (pkg, ver) not in requires_cache:
            requires_cache[(pkg, ver)] = registry.pypi_requires_env(fetcher, pkg, ver)
        return requires_cache[(pkg, ver)]

    def allowed(pkg: str, ver: str) -> bool:
        return all(versions.pep440_satisfies(ver, s) for s in extra.get(pkg, []) if s)

    while queue:
        n = queue.pop(0)
        tgt = moves[n].target
        # a. pinned packages that require n
        for dep_name in sorted(pins):
            if dep_name == n:
                continue
            moved = moves.get(dep_name)
            for pv in sorted(pins[dep_name], key=versions.sort_key("PyPI")):
                at = moved.target if moved and pv in moved.current else pv
                spec = requires(dep_name, at).get(n)
                if not spec or versions.pep440_satisfies(tgt, spec):
                    continue
                if at != pv:
                    return None, Blocker(f"{dep_name} {at}, which would move in the same step, requires {n}{spec}")
                if pins.get(n) and not any(versions.pep440_satisfies(v, spec) for v in pins[n]):
                    continue    # the current pin already breaks it: that dependent is installed somewhere else
                newer = _newer(fetcher, dep_name, pv)
                planned = sorted((v for v in set(prefer.get(dep_name, ())) if versions.compare("PyPI", v, pv) > 0),
                                 key=versions.sort_key("PyPI"))
                # the planned target first, then lowest first up to the bound, then the newest release
                order = planned + newer[:MAX_LOOKUPS] + newer[MAX_LOOKUPS:][-1:]
                fit = None
                for cand in dict.fromkeys(order):
                    cs = requires(dep_name, cand).get(n)
                    if (not cs or versions.pep440_satisfies(tgt, cs)) and allowed(dep_name, cand):
                        fit = cand
                        break
                if not fit:
                    unread = len(set(newer) - set(order))
                    scope = f"no newer {dep_name} release accepts {n} {tgt}" if not unread else \
                        (f"none of the {len(set(order))} newer {dep_name} releases that were checked accepts {n} {tgt} "
                         f"({unread} more were not checked)")
                    return None, Blocker(f"{dep_name} {pv} requires {n}{spec} and {scope}", (dep_name, pv))
                if moved and versions.compare("PyPI", moved.target, fit) >= 0:
                    moved.current.add(pv)
                    continue
                mv = moves.setdefault(dep_name, Move(dep_name, fit))
                mv.target, mv.why = fit, mv.why or f"{dep_name} {pv} requires {n}{spec}"
                mv.current.add(pv)
                queue.append(dep_name)
        # b. what n at its target requires of other pins
        for dep, spec in sorted(requires(n, tgt).items()):
            if not spec or dep not in pins or dep == n:
                continue
            if dep in moves:
                if not versions.pep440_satisfies(moves[dep].target, spec):
                    return None, f"{n} {tgt} requires {dep}{spec}, but {dep} has to be {moves[dep].target} in the same step"
                continue
            old = {v for v in pins[dep] if not versions.pep440_satisfies(v, spec)}
            if not old:
                continue
            low = min(pins[dep], key=versions.sort_key("PyPI"))
            fit = next((v for v in _newer(fetcher, dep, low) if versions.pep440_satisfies(v, spec) and allowed(dep, v)
                        and all(versions.compare("PyPI", v, o) > 0 for o in old)), None)
            if not fit:
                return None, Blocker(f"{n} {tgt} requires {dep}{spec} and no release of {dep} newer than the pin "
                                     f"satisfies it", (dep, low))
            moves[dep] = Move(dep, fit, old, f"{n} {tgt} requires {dep}{spec}")
            queue.append(dep)
        if len(moves) > max_set:
            return None, (f"more than {max_set} pins would have to move together ("
                          + ", ".join(f"{m.name} -> {m.target}" for m in moves.values()) + ")")
    return moves, ""
