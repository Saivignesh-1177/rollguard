"""Field trial report: fix rate by category, before and after comparison, and the candidate opt-ins."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "trials"))

import report  # noqa: E402
import run_trial  # noqa: E402


def finding(pkg, version, fid, source="requirements.txt", fixed=("9.9.9",)):
    return {"id": fid, "ids": [fid], "package": pkg, "version": version, "source": source, "fixed_in": list(fixed)}


def change(pkg, current, target, remaining=()):
    return {"package": pkg, "current": current, "target": target, "remaining": list(remaining)}


def evidence():
    """One advisory for every category, in the shape of apply's evidence.json."""
    found = [finding("kept-lib", "1.0", "A-1"), finding("lock-lib", "1.0", "A-2", "frontend/package-lock.json"),
             finding("bad-lib", "1.0", "A-3"), finding("tool", "7.0", "A-4"), finding("held", "3.0", "A-5"),
             finding("locked", "2.0", "A-6", "uv.lock"), finding("orphan", "1.0", "A-7", fixed=()),
             finding("half", "3.20.1", "A-8"), finding("half", "3.20.1", "A-9"), finding("odd", "1.0", "A-10")]
    groups = [
        {"group": "G1", "outcome": "split", "changes": [change("kept-lib", "1.0", "1.1"), change("bad-lib", "1.0", "1.1")],
         "reason": "tests failed"},
        {"group": "G1.1", "outcome": "kept", "changes": [change("kept-lib", "1.0", "1.1")]},
        {"group": "G1.2", "outcome": "rolled-back", "changes": [change("bad-lib", "1.0", "1.1")], "culprit": ["bad-lib"],
         "reason": "tests failed: exit 1; failed on its own"},
        {"group": "G2", "outcome": "unverified", "changes": [change("lock-lib", "1.0,1.1", "1.2")]},
        {"group": "G3", "outcome": "kept", "changes": [change("half", "3.20.1", "3.20.3", ["A-9"])]},
    ]
    deferred = [
        {"package": "tool", "version": "7.0", "reason": "fix needs a major upgrade to 9.0.3 and the import scan found no "
                                                         "path to the package; deferred by policy (see VEX not_affected)"},
        {"package": "held", "version": "3.0", "reason": "no released version clears these advisories within the constraints "
                                                         "(venvtool 20 requires held<4); co-upgrade not possible: x"},
        {"package": "locked", "version": "2.0", "reason": "locked in uv.lock; uv is not installed here"},
        {"package": "orphan", "version": "1.0", "reason": "no released version clears these advisories within the constraints"},
    ]
    still = [f for f in found if f["id"] not in ("A-1", "A-2", "A-8")]
    return {"summary": {"findings": 10, "findings_fixed": 3, "new_findings_introduced": 0}, "findings": found,
            "residual_findings": still, "plan": {"deferred": deferred}, "apply": {"groups": groups},
            "scan_scope": {"excluded": {"examples": ["examples/app/package-lock.json"]}, "excluded_advisories": {"examples": 243}}}


class Categorize(unittest.TestCase):
    def test_every_advisory_lands_in_exactly_one_category(self):
        cat, culprits = run_trial.categorize(evidence())
        self.assertEqual({k: cat[k] for k, _ in report.CATEGORIES}, {
            "fixed": 3, "rolled_back": 1, "deferred_policy": 1, "blocked": 1, "transitive": 0, "unsupported": 1,
            "no_fixed_version": 1,
            "partial": 1, "other": 1})
        self.assertEqual(sum(cat[k] for k, _ in report.CATEGORIES), cat["advisories"])
        self.assertEqual(cat["fixed_unverified"], 1)          # lock-lib: fixed by a group nothing exercised
        self.assertEqual(cat["excluded"], 243)

    def test_the_culprit_of_a_split_group_is_reported_and_the_split_parent_is_not(self):
        _, culprits = run_trial.categorize(evidence())
        self.assertEqual(culprits, [{"group": "G1.2", "packages": ["bad-lib"], "reason": "tests failed: exit 1; failed on its own"}])

    def test_excluded_is_zero_without_left_out_folders_and_unknown_when_not_counted(self):
        ev = evidence()
        ev["scan_scope"] = {"excluded": {}}
        self.assertEqual(run_trial.categorize(ev)[0]["excluded"], 0)
        ev["scan_scope"] = {"excluded": {"examples": ["examples/a/requirements.txt"]}}
        self.assertIsNone(run_trial.categorize(ev)[0]["excluded"])

    def test_the_same_advisory_in_two_manifests_is_judged_per_manifest(self):
        ev = evidence()
        ev["findings"].append(finding("kept-lib", "1.0", "A-1", "uv.lock"))
        ev["residual_findings"].append(finding("kept-lib", "1.0", "A-1", "uv.lock"))
        cat, _ = run_trial.categorize(ev)
        self.assertEqual((cat["advisories"], cat["fixed"]), (11, 3))
        self.assertEqual(sum(cat[k] for k, _ in report.CATEGORIES), 11)


    def test_an_advisory_that_follows_the_package_to_its_new_version_is_not_fixed(self):
        ev = evidence()                              # half 3.20.1 -> 3.20.3 was kept; the rescan reports A-9 on 3.20.3
        ev["residual_findings"] = [dict(f, version="3.20.3") if f["id"] == "A-9" else f for f in ev["residual_findings"]]
        cat, _ = run_trial.categorize(ev)
        self.assertEqual((cat["fixed"], cat["partial"]), (3, 1))
        self.assertEqual(cat["fixed"], ev["summary"]["findings_fixed"])
        ev["apply"]["groups"][-1]["changes"][0]["remaining"] = []      # even when the plan did not foresee it
        cat, _ = run_trial.categorize(ev)
        self.assertEqual((cat["fixed"], cat["partial"]), (3, 1))
        self.assertEqual(sum(cat[k] for k, _ in report.CATEGORIES), cat["advisories"])


class TransitiveNpm(unittest.TestCase):
    """Third trial: 110 npm advisories were filed under "unsupported ecosystem" because the deferral
    reason of every transitive package matched there. They were never a lock that could not be
    regenerated: their clean version is a major jump, or nothing published is clean."""
    LOCK = "frontend/package-lock.json"

    def ev(self):
        found = [finding("yamlish", "3.14.1", "T-1", self.LOCK), finding("yamlish", "4.1.0", "T-2", self.LOCK),
                 finding("driver", "0.7.4", "T-3", self.LOCK), finding("router", "6.28.0", "T-4", self.LOCK),
                 finding("router", "6.28.0", "T-5", self.LOCK), finding("pydeep", "1.0", "T-6")]
        groups = [{"group": "G2", "outcome": "unverified", "changes": [
            dict(change("router", "6.28.0", "6.30.4", ["T-5"]), partial={"next_version": "", "bump": "", "why_not": "x"})]}]
        deferred = [
            {"package": "yamlish", "version": v, "reason": "transitive dependency (pulled in by lint); the lowest version "
             "clear of these advisories is 4.1.1, a major jump from an installed copy (3.14.1, 4.1.0); npm overrides stay "
             "inside the major line, so it is left as it is; policy.transitive_major or --transitive-major tries it as an "
             "npm override in its own risky group"} for v in ("3.14.1", "4.1.0")] + [
            {"package": "driver", "version": "0.7.4", "reason": "no fixed version: no published version of driver at or "
             "above the installed 0.7.4 is clear of these advisories, so there is nothing to override it to (transitive "
             "dependency (pulled in by sockjs))"},
            {"package": "pydeep", "version": "1.0", "reason": "transitive dependency (pulled in by flask); not declared in "
                                                              "a file Rollguard edits, so upgrade the package that pulls it in"}]
        still = [f for f in found if f["id"] != "T-4"]
        still = [dict(f, version="6.30.4") if f["id"] == "T-5" else f for f in still]
        return {"summary": {"findings": 6, "findings_fixed": 1, "new_findings_introduced": 0}, "findings": found,
                "residual_findings": still, "plan": {"deferred": deferred}, "apply": {"groups": groups}, "scan_scope": {}}

    def test_transitive_packages_are_not_an_unsupported_ecosystem(self):
        cat, _ = run_trial.categorize(self.ev())
        self.assertEqual({k: cat[k] for k, _ in report.CATEGORIES if cat[k]},
                         {"fixed": 1, "transitive": 3, "no_fixed_version": 2})    # yamlish twice and pydeep; driver, router
        self.assertEqual(cat["unsupported"], 0)
        self.assertEqual(sum(cat[k] for k, _ in report.CATEGORIES), cat["advisories"])

    def test_a_kept_override_that_leaves_an_advisory_with_a_fix_elsewhere_is_still_partial(self):
        ev = self.ev()
        ev["apply"]["groups"][0]["changes"][0]["partial"] = {"next_version": "7.1.0", "bump": "major", "why_not": "x"}
        cat, _ = run_trial.categorize(ev)
        self.assertEqual((cat["partial"], cat["no_fixed_version"]), (1, 1))

    def test_the_lane_is_a_candidate_opt_in(self):
        with tempfile.TemporaryDirectory() as td:
            y = Path(td) / "c.yml"
            y.write_text("candidates:\n  - repo: acme/web\n    dev_major: true\n    transitive_major: true\n", encoding="utf-8")
            c = report.load_candidates(y)[0]
            p = Path(td) / "rollguard.json"
            run_trial.write_config(c, p)
            self.assertEqual(json.loads(p.read_text(encoding="utf-8"))["policy"], {"dev_major": True, "transitive_major": True})
            self.assertEqual(report.matrix([c])[0]["transitive_major"], "true")
            y.write_text("candidates:\n  - repo: acme/web\n    transitive_major: maybe\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                report.load_candidates(y)
        cands = {c["repo"]: c for c in report.load_candidates(ROOT / "trials" / "candidates.yml")}
        self.assertEqual(cands["pennersr/django-allauth"]["transitive_major"], "true")
        self.assertEqual([r for r, c in cands.items() if c["transitive_major"] == "true"], ["pennersr/django-allauth"])


def result(repo, ev):
    cat, culprits = run_trial.categorize(ev)
    return {"repo": repo, "commit": "abc", "scan": {"findings": cat["advisories"]}, "categories": cat, "culprits": culprits,
            "apply": {"groups": [], "findings_fixed": cat["fixed"], "findings_remaining": cat["advisories"] - cat["fixed"]},
            "steps": {}, "rollguard_errors": []}


PREVIOUS = """# Rollguard field trial results

| project | commit | components | advisories | P1/P2/P3/P4 | groups planned | kept | rolled back | fixed (rescan) | still open | time (s) | outcome |
|---|---|---|---|---|---|---|---|---|---|---|---|
| acme/web | e347fb5e93 | 27 | 20 | 0/0/0/9 | 1 | 1 | 0 | 2 | 18 | 52.9 | all kept |
| acme/quiet | 1f88d8763c | 52 | 0 | 0/0/0/0 | 0 | 0 | 0 | 0 | 0 | 25.4 | nothing to apply |
| acme/gone | | | | | | | | | | | missing |

## acme/web

| not | a summary |
|---|---|
| acme/web | 999 |
"""


class Render(unittest.TestCase):
    def setUp(self):
        self.results = [result("acme/web", evidence())]
        self.cands = [{"repo": "acme/web", "include": "examples/app", "dev_major": "true"}, {"repo": "acme/quiet"}]

    def test_category_table_total_rate_and_culprits(self):
        md = report.render(self.results, self.cands)
        self.assertIn("## Fix rate by category", md)
        self.assertIn("| project | advisories | fixed | rolled back | deferred by policy | blocked by other pins | "
                      "transitive dependency | unsupported ecosystem | no fixed version | partial fix | other | fixed but unverified | "
                      "in excluded folders |", md)
        self.assertIn("| acme/web | 10 | 3 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 | 243 |", md)
        self.assertIn("| **total** | 10 | 3 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 | 243 |", md)
        self.assertIn("Fix rate: 3 of 10 advisories fixed (30.0%), 2 of them verified by tests.", md)
        self.assertIn("- acme/web G1.2: bad-lib: tests failed: exit 1; failed on its own", md)

    def test_before_and_after_against_a_saved_results_file(self):
        prev = report.parse_previous(PREVIOUS)
        self.assertEqual(prev["projects"], {"acme/web": {"advisories": 20, "fixed": 2, "open": 18},
                                            "acme/quiet": {"advisories": 0, "fixed": 0, "open": 0}})
        md = report.render(self.results, self.cands, prev, "RESULTS_round2.md")
        self.assertIn("## Before and after (RESULTS_round2.md)", md)
        self.assertIn("| acme/web | 20 | 2 | 10 | 3 | +1 |", md)
        self.assertNotIn("| acme/quiet | 0 | 0 |", md)
        self.assertIn("| **total** | 20 | 2 (10.0%) | 10 | 3 (30.0%) | +1 |", md)
        self.assertIn("The earlier file has no category table", md)

    def test_a_results_file_from_this_version_gives_category_numbers_for_the_next_comparison(self):
        earlier = report.render(self.results, self.cands)
        prev = report.parse_previous(earlier)
        self.assertEqual(prev["categories"]["rolled back"], 1)
        self.assertEqual(prev["categories"]["fixed"], 3)
        ev = evidence()
        ev["residual_findings"] = [f for f in ev["residual_findings"] if f["id"] != "A-3"]
        ev["apply"]["groups"][2]["outcome"] = "kept"
        md = report.render([result("acme/web", ev)], self.cands, prev, "earlier.md")
        self.assertIn("| fixed | 3 | 4 |", md)
        self.assertIn("| rolled back | 1 | 0 |", md)

    def test_cli_previous_flag(self):
        with tempfile.TemporaryDirectory() as td:
            art = Path(td) / "artifacts" / "trial-acme__web"
            art.mkdir(parents=True)
            (art / "result.json").write_text(json.dumps(self.results[0]), encoding="utf-8")
            (Path(td) / "prev.md").write_text(PREVIOUS, encoding="utf-8")
            out = Path(td) / "RESULTS.md"
            self.assertEqual(report.main(["render", str(Path(td) / "artifacts"), "--candidates", str(Path(td) / "none.yml"),
                                          "--previous", str(Path(td) / "prev.md"), "--out", str(out)]), 0)
            self.assertIn("## Before and after (prev.md)", out.read_text(encoding="utf-8"))


class OptIns(unittest.TestCase):
    def load(self, *extra):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.yml"
            p.write_text("\n".join(("candidates:", "  - repo: acme/web") + extra) + "\n", encoding="utf-8")
            return report.load_candidates(p)[0]

    def test_defaults_are_off(self):
        c = self.load()
        self.assertEqual((c["include"], c["dev_major"], c["tools"], c["retries"]), ("", "false", "", ""))
        self.assertEqual(c["transitive_major"], "false")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rollguard.json"
            run_trial.write_config(c, p)
            self.assertEqual(set(json.loads(p.read_text(encoding="utf-8"))), {"name", "install"})

    def test_opt_ins_reach_the_config_and_the_matrix(self):
        c = self.load("    include: examples/react-spa/frontend web", "    dev_major: true", "    tools: uv", "    retries: 12")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rollguard.json"
            run_trial.write_config(c, p)
            cfg = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(cfg["scan"], {"include": ["examples/react-spa/frontend", "web"]})
        self.assertEqual(cfg["policy"], {"dev_major": True})
        self.assertEqual(cfg["retry"], {"max_attempts": 12})
        row = report.matrix([c])[0]
        self.assertEqual((row["include"], row["dev_major"], row["tools"], row["retries"]),
                         ("examples/react-spa/frontend web", "true", "uv==0.13.17", "12"))

    def test_values_that_could_reach_a_shell_or_leave_the_checkout_are_rejected(self):
        for bad in ("    include: ../other", "    include: /etc", "    include: a;id", "    dev_major: yes",
                    "    tools: uv curl", "    tools: uv==1;id", "    retries: 0", "    retries: 500", "    retries: 1;id"):
            with self.assertRaises(ValueError, msg=bad):
                self.load(bad)

    def test_real_candidates_opt_in_where_the_second_run_showed_the_category(self):
        cands = {c["repo"]: c for c in report.load_candidates(ROOT / "trials" / "candidates.yml")}
        self.assertEqual(cands["pennersr/django-allauth"]["include"], "examples/react-spa/frontend")
        self.assertEqual(cands["Yelp/paasta"]["dev_major"], "true")
        self.assertEqual(cands["duo-labs/py_webauthn"]["tools"], "uv")
        self.assertEqual(cands["boto/boto3"]["dev_major"], "false")

    def test_workflow_installs_only_listed_tools_and_only_when_asked(self):
        wf = (ROOT / ".github" / "workflows" / "trials.yml").read_text(encoding="utf-8")
        self.assertIn("if: ${{ matrix.candidate.tools != '' }}", wf)
        self.assertIn("run: python -m pip install -q $TOOLS", wf)
        self.assertEqual(set(report.TOOLS), {"uv", "poetry"})
        self.assertTrue(all(v.count(".") == 2 for v in report.TOOLS.values()))   # pinned, not "latest"


if __name__ == "__main__":
    unittest.main()
