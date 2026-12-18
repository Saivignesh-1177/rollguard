"""OpenVEX v0.2.0 output (https://github.com/openvex/spec).

- not_affected + vulnerable_code_not_in_execute_path when the import scan
  found no path to the package. The impact statement names the method, so a
  reader knows this is a static import check and not a call graph proof.
- fixed when a verified group upgraded the package (product = the new version).
  When the group was applied but nothing verified it, the statement carries a
  status_notes line saying so.
- affected + action_statement for everything else (deferred, rolled back).
- A package upgraded in the opt-in dev-major lane (a major upgrade of a package
  nothing imports) is `fixed` with a status_notes line that names the lane and
  the verification steps that ran and passed (never a step that was off); one
  that was tried there and rolled back stays not_affected and its impact
  statement says the upgrade was tried.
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
    fixed: dict[tuple[str, str, str], tuple[str, set]] = {}
    # all keyed by (ecosystem, package, version before): two manifests can pin one package at two versions
    rolled: dict[tuple[str, str, str], str] = {}
    unverified: dict[tuple[str, str, str], str] = {}
    lane: dict[tuple[str, str, str], str] = {}      # outcome of its dev-major group
    lane_ran: dict[tuple[str, str, str], list[str]] = {}   # verification steps that ran and passed for a kept one
    if apply_result is not None:
        for gr in apply_result.groups:
            if gr.outcome == "split":
                continue   # its members follow as their own retried groups, kept or rolled back
            # an npm override moves several installed copies: its "current" joins their versions with commas
            for ch, version in ((ch, v) for ch in gr.changes for v in ch["current"].split(",")):
                key = (ch["ecosystem"], ch["package"], version)
                if ch.get("lane") == "dev-major" and lane.get(key) != "kept":
                    lane[key] = gr.outcome if gr.outcome != "rolled-back" else f"rolled-back: {gr.reason}"
                    lane_ran[key] = [s["name"] for s in (gr.verification or {}).get("steps", []) if s.get("ok")]
                if gr.outcome in ("kept", "unverified"):
                    fixed[key] = (ch["target"], set(ch["remaining"]))
                    if gr.outcome == "unverified":
                        unverified[key] = gr.reason
                else:
                    rolled.setdefault(key, gr.reason)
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
        key = (f.ecosystem, f.package, f.version)
        target, open_ids = fixed.get(key, (None, set()))
        moved_to = target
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
            gap = unverified.get(key) or (f.kind == "os-package" and next(
                (why for (_, pkg, _), why in unverified.items() if f.image.startswith(pkg.removeprefix("library/") + ":")), ""))
            ran = lane_ran.get(key, [])
            tested = {"tests", "subtests"} & set(ran)
            if gap:
                st["status_notes"] = f"Applied, unverified: {gap}. The rescan no longer matches the advisory" + (
                    "." if tested else ", but no test or smoke check exercised the change.")
            # "unverified" can have another cause (a lock the tests do not install from) while the tests still ran
            if lane.get(key) in ("kept", "unverified") and tested:
                st["status_notes"] = (st.get("status_notes", "") + " " if gap else "") + (
                    f"Major upgrade made in the opt-in dev-major lane: no application code imports {f.package}, "
                    f"and these verification steps ran and passed with the new version: {', '.join(ran)}. "
                    f"A failure would have rolled it back.")
            elif lane.get(key) in ("kept", "unverified"):
                st["status_notes"] = (st.get("status_notes", "") + " " if gap else "") + (
                    f"Major upgrade made in the opt-in dev-major lane: no application code imports {f.package}. "
                    f"No test step ran with the new version.")
        elif f.reach["status"] == "not-imported":
            st["products"] = [{"@id": product, "subcomponents": [{"@id": sub}]}]
            st["status"] = "not_affected"
            st["justification"] = "vulnerable_code_not_in_execute_path"
            st["impact_statement"] = (f"Rollguard static import scan: {f.reach['detail']}. This is an import-level check, "
                                      f"not a call graph; revisit if the code starts importing {f.package}.")
            if lane.get(key, "").startswith("rolled-back"):
                st["impact_statement"] += (f" A major upgrade was tried in the opt-in dev-major lane and rolled back "
                                           f"({lane[key].partition(': ')[2] or 'no reason recorded'}), "
                                           + (f"and the fallback {f.package} {moved_to}, which is still affected, was kept."
                                              if moved_to else f"so {f.package} stays at {f.version}."))
        else:
            st["products"] = [{"@id": product, "subcomponents": [{"@id": sub}]}]
            st["status"] = "affected"
            why = rolled.get(key)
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

