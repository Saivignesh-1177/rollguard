"""Threat intel inputs: CISA KEV, FIRST EPSS, CVSS.

CVSS 3.x base scores are computed from the vector with the formula in the
FIRST CVSS v3.1 specification, section 7.1. CVSS 4.0 vectors are parsed and
reported, but the v4 score needs the 270 entry macro-vector table from the
FIRST reference calculator, which phase 1 does not ship. When only a v4
vector exists, the advisory's own severity label is used and the report says
so.
"""
from __future__ import annotations

import math
from datetime import date

from .net import Fetcher, OfflineMiss

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

# ------------------------------------------------------------------ CVSS 3.x
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss3_base(vector: str) -> float | None:
    if not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["C"][m["I"]]) * (1 - _W["C"][m["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + expl), 10))
    return _roundup(min(impact + expl, 10))


def rating(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"


_LABEL = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}


def severity_of(records: list[dict]) -> dict:
    """Best available severity across a group of twin advisories."""
    v3 = v4 = None
    label = None
    for r in records:
        for s in r.get("severity", []) or []:
            if s.get("type") == "CVSS_V3" and v3 is None:
                v3 = s.get("score")
            elif s.get("type") == "CVSS_V4" and v4 is None:
                v4 = s.get("score")
        for a in r.get("affected", []):
            for s in a.get("severity", []) or []:
                if s.get("type") == "CVSS_V3" and v3 is None:
                    v3 = s.get("score")
        lab = (r.get("database_specific") or {}).get("severity")
        if isinstance(lab, str) and lab.upper() in _LABEL and label is None:
            label = lab.upper()
    if v3:
        score = cvss3_base(v3)
        if score is not None:
            return {"score": score, "source": "CVSS 3.x vector", "vector": v3, "cvss4_vector": v4}
    if label:
        return {"score": _LABEL[label], "source": f"advisory label {label}" + (" (CVSS 4.0 vector present, not scored in phase 1)" if v4 else ""),
                "vector": None, "cvss4_vector": v4}
    return {"score": 5.0, "source": "no severity data, assumed Medium", "vector": None, "cvss4_vector": v4}


# ------------------------------------------------------------------ KEV / EPSS
def _score_date(raw) -> str | None:
    """The score date FIRST sent, or None when it is missing or not a plain YYYY-MM-DD date."""
    try:
        return raw if date.fromisoformat(raw).isoformat() == raw else None
    except (TypeError, ValueError):
        return None


class Intel:
    def __init__(self, fetcher: Fetcher):
        self.fetcher = fetcher
        self._kev: dict[str, dict] | None = None
        self.notes: list[str] = []

    def kev(self) -> dict[str, dict]:
        if self._kev is None:
            try:
                data = self.fetcher.json(KEV_URL) or {}
                self._kev = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
                self.notes.append(f"CISA KEV catalog {data.get('catalogVersion', '?')} ({data.get('count', len(self._kev))} entries)")
            except (OfflineMiss, OSError, ValueError) as e:
                self._kev = {}
                self.notes.append(f"CISA KEV unavailable: {e}")
        return self._kev

    def epss(self, cves: list[str]) -> dict[str, dict]:
        out: dict[str, dict] = {}
        cves = sorted(set(cves))
        for i in range(0, len(cves), 80):
            chunk = cves[i:i + 80]
            try:
                data = self.fetcher.json(f"{EPSS_URL}?cve={','.join(chunk)}") or {}
            except (OfflineMiss, OSError, ValueError) as e:
                self.notes.append(f"EPSS unavailable for {len(chunk)} CVEs: {e}")
                continue
            rows = data.get("data") if isinstance(data, dict) else None
            if not isinstance(rows, list):
                self.notes.append(f"EPSS unavailable for {len(chunk)} CVEs: the answer has no list of scores")
                continue
            bad = 0
            for row in rows:
                try:
                    score, pct = float(row["epss"]), float(row["percentile"])
                    if not (0 <= score <= 1 and 0 <= pct <= 1):   # also refuses NaN
                        raise ValueError("not a probability")
                    out[row["cve"]] = {"epss": score, "percentile": pct, "date": _score_date(row.get("date"))}
                except (KeyError, TypeError, ValueError, OverflowError):
                    bad += 1
            if bad:
                self.notes.append(f"EPSS: unreadable rows skipped in the FIRST answer: {bad}")
        return out
