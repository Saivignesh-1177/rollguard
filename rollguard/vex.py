"""OpenVEX v0.2.0 output (https://github.com/openvex/spec).

- not_affected + vulnerable_code_not_in_execute_path when the import scan
  found no path to the package. The impact statement names the method, so a
  reader knows this is a static import check and not a call graph proof.
- fixed when a verified group upgraded the package (product = the new version).
  When the group was applied but nothing verified it, the statement carries a
  status_notes line saying so.
- affected + action_statement for everything else (deferred, rolled back).
"""
from __future__ import annotations

import hashlib
import json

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
            if gr.outcome == "split":
                continue   # its members follow as their own retried groups, kept or rolled back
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

