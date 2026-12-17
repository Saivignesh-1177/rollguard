"""Turn matched advisories into scored, explained findings.

Score (0 to 100) is a sum of four parts, each reported in words:

  severity      up to 40   CVSS base score x 4
  exploitation  up to 35   35 if in CISA KEV, else 35 x min(1, EPSS x 5)
                           (EPSS of 0.2 or more already means "very likely")
  reachability  up to 15   imported 15, through an imported dependent 10,
                           unknown 7, not imported 0
  exposure      up to 10   10 when rollguard.json says internet_facing

When the import scan finds no path at all, the total is halved: the flaw may
still matter (dynamic imports, plugins), but it should not outrank code that
is plainly in use.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from . import intel
from .reach import Reach

REACH_POINTS = {"imported": 15, "indirect": 10, "unknown": 7, "not-imported": 0}
BANDS = [(70, "P1", "fix now"), (45, "P2", "fix in this cycle"), (25, "P3", "schedule"), (0, "P4", "track")]


@dataclass
class Finding:
    id: str
    ids: list[str]
    cves: list[str]
    summary: str
    ecosystem: str
    package: str
    version: str
    source: str
    purl: str
    direct: bool
    kind: str
    severity: dict
    kev: dict | None
    epss: dict | None
    reach: dict
    internet_facing: bool
    score: int = 0
    priority: str = ""
    explanation: list[str] = field(default_factory=list)
    fixed_in: list[str] = field(default_factory=list)
    image: str = ""
    also_declared: list[str] = field(default_factory=list)   # other files pinning the same version

    def to_dict(self) -> dict:
        return asdict(self)


def band(score: int) -> tuple[str, str]:
    for floor, name, words in BANDS:
        if score >= floor:
            return name, words
    return "P4", "track"


def score_finding(f: Finding) -> Finding:
    why = []
    sev = f.severity["score"]
    sev_pts = sev * 4
    if f.severity.get("vector"):
        why.append(f"Severity: CVSS base {sev:.1f} ({intel.rating(sev)}) computed from {f.severity['vector']}, "
                   f"{sev_pts:.0f} of 40 points.")
    else:
        why.append(f"Severity: {f.severity['source']}, treated as {sev:.1f} ({intel.rating(sev)}), {sev_pts:.0f} of 40 points.")

    if f.kev:
        exp_pts = 35.0
        why.append(f"Exploitation: in the CISA Known Exploited Vulnerabilities catalog since {f.kev.get('dateAdded', '?')}"
                   f"{' (used in ransomware campaigns)' if f.kev.get('knownRansomwareCampaignUse') == 'Known' else ''}, 35 of 35 points.")
    elif f.epss:
        exp_pts = 35 * min(1.0, f.epss["epss"] * 5)
        why.append(f"Exploitation: not in CISA KEV. FIRST EPSS (score date {f.epss.get('date') or 'not recorded'}) "
                   f"gives a {f.epss['epss'] * 100:.2f}% chance of exploitation "
                   f"activity in the next 30 days (higher than {f.epss['percentile'] * 100:.0f}% of all scored CVEs), "
                   f"{exp_pts:.1f} of 35 points.")
    else:
        exp_pts = 5.0
        why.append("Exploitation: not in CISA KEV and no EPSS score (no CVE id, or EPSS unavailable), "
                   "given a neutral 5 of 35 points.")

    r = f.reach
    reach_pts = REACH_POINTS[r["status"]]
    why.append(f"Reachability ({r['status']}): {r['detail']}, {reach_pts} of 15 points.")

    exp = 10 if f.internet_facing else 0
    why.append("Exposure: rollguard.json marks this service internet-facing, 10 of 10 points." if exp
               else "Exposure: not marked internet-facing, 0 of 10 points.")

    total = sev_pts + exp_pts + reach_pts + exp
    if r["status"] == "not-imported":
        total /= 2
        why.append("Halved because no import path was found.")
    f.score = int(round(min(100.0, total)))
    f.priority, words = band(f.score)
    why.append(f"Total {f.score}/100, {f.priority}: {words}.")
    f.explanation = why
    return f


def reach_dict(r: Reach) -> dict:
    return {"status": r.status, "detail": r.detail, "evidence": r.evidence}


def reconcile(before: list, after: list) -> tuple[list, list, list]:
    """Pair the findings of a scan with those of the rescan: (fixed, still open, new).

    A finding is one advisory on one package in one manifest. It is still open when the rescan
    has a finding for the same package in the same file that shares an advisory id; each rescan
    finding is paired at most once. So the same advisory in requirements.txt and in uv.lock is
    two findings, and fixing one of them counts as one fixed and one still open.

    Always: len(fixed) + len(still open) == len(before) and
    len(still open) + len(new) == len(after). `still open` holds the rescan's findings.
    """
    pool = list(after)
    fixed, still = [], []

    def same(f, r) -> bool:
        return (f.ecosystem.split(":")[0] == r.ecosystem.split(":")[0] and f.package.lower() == r.package.lower()
                and f.source == r.source and bool(set(f.ids) & set(r.ids)))

    left = []
    for f in before:   # first the copies that did not move at all, so a moved copy cannot take their place
        hit = next((r for r in pool if same(f, r) and r.version == f.version), None)
        if hit is None:
            left.append(f)
        else:
            pool.remove(hit)
            still.append(hit)
    for f in left:
        hit = next((r for r in pool if same(f, r)), None)
        if hit is None:
            fixed.append(f)
        else:
            pool.remove(hit)
            still.append(hit)
    return fixed, still, pool

