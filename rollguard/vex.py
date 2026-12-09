"""OpenVEX v0.2.0 output (https://github.com/openvex/spec).

- not_affected + vulnerable_code_not_in_execute_path when the import scan
  found no path to the package. The impact statement names the method, so a
  reader knows this is a static import check and not a call graph proof.
- fixed when a verified group upgraded the package (product = the new version).
  When the group was applied but nothing verified it, the statement carries a
  status_notes line saying so.
- affected + action_statement for everything else (deferred, rolled back).

to_csaf() maps the same statements onto an OASIS CSAF 2.0 document with the
VEX profile (csaf_vex, https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html
section 4.5): not_affected -> known_not_affected with the
vulnerable_code_not_in_execute_path flag and the impact statement as an
impact threat, fixed -> fixed, affected -> known_affected with the action
statement as a vendor_fix remediation.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import __version__
from .prioritize import reconcile
import time
import uuid

CONTEXT = "https://openvex.dev/ns/v0.2.0"


def build(project: str, findings: list, apply_result=None, residual=None) -> dict:
    """residual: ScanResult of the remediated workspace, the ground truth for 'fixed'."""
    fixed: dict[tuple[str, str], tuple[str, set]] = {}
    rolled: dict[str, str] = {}
    unverified: dict[str, str] = {}
    if apply_result is not None:
        for gr in apply_result.groups:
            for ch in gr.changes:
                if gr.outcome in ("kept", "unverified"):
                    fixed[(ch["package"], ch["current"])] = (ch["target"], set(ch["remaining"]))
                    if gr.outcome == "unverified":
                        unverified[ch["package"]] = gr.reason
                else:
                    rolled.setdefault(ch["package"], gr.reason)
    product = f"pkg:generic/{project}"
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    statements = []
    # the same pairing the report summary uses, so "fixed" here and "findings fixed" there agree
    gone_ids = {id(f) for f in reconcile(findings, residual.findings)[0]} if residual is not None else set()
    for f in findings:
        name = f.cves[0] if f.cves else f.id
        vuln = {"name": name, "aliases": [i for i in f.ids if i != name]}
        sub = f.purl
        st: dict = {"vulnerability": vuln, "timestamp": stamp}
        target, open_ids = fixed.get((f.package, f.version), (None, set()))
        gone = False
        if residual is not None:
            gone = id(f) in gone_ids
            if gone and not target:
                target = next((c.version for c in sorted(residual.components, key=lambda c: c.source != f.source)
                               if c.name == f.package and c.ecosystem == f.ecosystem), None)
        elif target:
            gone = not (open_ids & set(f.ids))
        if gone and target and target != f.version:
            st["products"] = [{"@id": product, "subcomponents": [{"@id": sub.replace("@" + f.version, "@" + target)}]}]
            st["status"] = "fixed"
            gap = unverified.get(f.package) or (f.kind == "os-package" and next(
                (why for pkg, why in unverified.items() if f.image.startswith(pkg.removeprefix("library/") + ":")), ""))
            if gap:
                st["status_notes"] = f"Applied, unverified: {gap}. The rescan no longer matches the advisory, but " \
                                     f"no test or smoke check exercised the change."
        elif f.reach["status"] == "not-imported":
            st["products"] = [{"@id": product, "subcomponents": [{"@id": sub}]}]
            st["status"] = "not_affected"
            st["justification"] = "vulnerable_code_not_in_execute_path"
            st["impact_statement"] = (f"Rollguard static import scan: {f.reach['detail']}. This is an import-level check, "
                                      f"not a call graph; revisit if the code starts importing {f.package}.")
        else:
            st["products"] = [{"@id": product, "subcomponents": [{"@id": sub}]}]
            st["status"] = "affected"
            why = rolled.get(f.package)
            st["action_statement"] = (f"Upgrade {f.package} to a fixed version ({', '.join(f.fixed_in[-3:]) or 'none published'})."
                                      + (f" Automatic upgrade was rolled back: {why}." if why else ""))
        statements.append(st)
    body = json.dumps(statements, sort_keys=True).encode()
    return {
        "@context": CONTEXT,
        "@id": f"urn:uuid:{uuid.UUID(hashlib.sha256(body).hexdigest()[:32])}",
        "author": "Rollguard automated remediation",
        "role": "Document Creator",
        "timestamp": stamp,
        "version": 1,
        "tooling": f"rollguard {__version__}",
        "statements": statements,
    }



CSAF_NAMESPACE = "https://github.com/Saivignesh-1177/rollguard"
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
_CSAF_BUCKET = {"not_affected": "known_not_affected", "fixed": "fixed", "affected": "known_affected"}


def _id_system(vid: str) -> str:
    prefix = vid.split("-", 1)[0].upper()
    return {"GHSA": "GitHub Security Advisory", "PYSEC": "PyPI Advisory Database", "GO": "Go Vulnerability Database",
            "RUSTSEC": "RustSec Advisory Database", "OSV": "OSV"}.get(prefix, f"OSV ({prefix})")


def _purl_name(purl: str) -> str:
    """"pkg:pypi/flask@2.2.2" -> "flask 2.2.2", for the product's display name."""
    body = purl.split(":", 1)[-1].split("?", 1)[0]
    path, _, version = body.partition("@")
    return f"{path.split('/', 1)[-1]} {version}".strip()


def _add_once(items: list, item: dict) -> None:
    """CSAF arrays are uniqueItems: the same package in two manifests must not repeat an entry."""
    if item not in items:
        items.append(item)


def to_csaf(openvex: dict, project: str) -> dict | None:
    """The OpenVEX document from build() as a CSAF 2.0 VEX (csaf_vex) document, or None.

    Every statement keeps its product (the package purl) and its bucket, so the two files say the
    same thing. Statements about the same vulnerability are merged into one vulnerabilities entry.
    None when there are no statements: the csaf_vex profile requires a product tree and at least
    one vulnerability, so a clean project gets no CSAF file rather than an invalid one. When two
    manifests disagree about one product (affected in one, not affected in another), the product is
    stated as known_affected only: a VEX document must not contradict itself, and the cautious
    statement wins.
    """
    if not openvex["statements"]:
        return None
    stamp = openvex["timestamp"]
    purls = sorted({s["products"][0]["subcomponents"][0]["@id"] for s in openvex["statements"]})
    pid = {purl: f"ROLLGUARD-{i:04d}" for i, purl in enumerate(purls, 1)}
    vulns: dict[str, dict] = {}
    for st in openvex["statements"]:
        name = st["vulnerability"]["name"]
        purl = st["products"][0]["subcomponents"][0]["@id"]
        product = pid[purl]
        v = vulns.setdefault(name, {"_ids": [], "product_status": {}, "notes": []})
        for alias in [name] + st["vulnerability"].get("aliases", []):
            if not _CVE.match(alias) and alias not in v["_ids"]:
                v["_ids"].append(alias)
        bucket = _CSAF_BUCKET[st["status"]]
        v["product_status"].setdefault(bucket, [])
        if product not in v["product_status"][bucket]:
            v["product_status"][bucket].append(product)
        if st["status"] == "not_affected":
            _add_once(v.setdefault("flags", []), {"label": st["justification"], "product_ids": [product]})
            _add_once(v.setdefault("threats", []), {"category": "impact", "details": st["impact_statement"],
                                                    "product_ids": [product]})
        elif st["status"] == "affected":
            _add_once(v.setdefault("remediations", []), {"category": "vendor_fix", "details": st["action_statement"],
                                                         "product_ids": [product]})
        if st.get("status_notes"):
            _add_once(v["notes"], {"category": "other", "title": f"Status of {_purl_name(purl)}",
                                   "text": st["status_notes"]})
    vulnerabilities = []
    for name in sorted(vulns):
        v = vulns[name]
        status = v["product_status"]
        both = set(status.get("known_affected", [])) & set(status.get("known_not_affected", []))
        if both:
            status["known_not_affected"] = [p for p in status["known_not_affected"] if p not in both]
            if not status["known_not_affected"]:
                del status["known_not_affected"]
            for key in ("flags", "threats"):
                kept = [x for x in v.get(key, []) if not set(x["product_ids"]) & both]
                if kept:
                    v[key] = kept
                else:
                    v.pop(key, None)
        out: dict = {}
        if _CVE.match(name):
            out["cve"] = name
        if v["_ids"]:
            out["ids"] = [{"system_name": _id_system(i), "text": i} for i in v["_ids"]]
        out["notes"] = [{"category": "description", "title": "Rollguard assessment",
                         "text": f"Status of {name} in {project} as found by Rollguard's scan, import check and "
                                 f"verified remediation."}] + v["notes"]
        out["product_status"] = v["product_status"]
        for key in ("flags", "threats", "remediations"):
            if key in v:
                out[key] = v[key]
        vulnerabilities.append(out)
    tracking_id = "rollguard-vex-" + openvex["@id"].rsplit(":", 1)[-1]
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "lang": "en",
            "title": f"Rollguard VEX for {project}",
            "publisher": {"category": "other", "name": openvex["author"], "namespace": CSAF_NAMESPACE},
            "notes": [{"category": "general", "title": "Reachability",
                       "text": "known_not_affected statements come from a static import scan: no import path to the "
                               "package was found. It is an import-level check, not a call graph proof."}],
            "tracking": {
                "id": tracking_id,
                "status": "final",
                "version": "1",
                "initial_release_date": stamp,
                "current_release_date": stamp,
                "revision_history": [{"date": stamp, "number": "1", "summary": "Initial version."}],
                "generator": {"date": stamp, "engine": {"name": "rollguard", "version": __version__}},
            },
        },
        "product_tree": {"full_product_names": [
            {"name": _purl_name(purl), "product_id": pid[purl],
             "product_identification_helper": {"purl": purl}} for purl in purls]},
        "vulnerabilities": vulnerabilities,
    }
