"""Every EPSS figure Rollguard prints names FIRST EPSS as its source and carries its score date."""
import contextlib
import io
import json
import re
import unittest
from pathlib import Path

from rollguard import config, plan, report
from rollguard.cli import main
from rollguard.intel import EPSS_URL, Intel
from rollguard.net import Fetcher
from rollguard.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "cache"
DEMOS = ("flask-app", "express-app", "docker-base")

ROW = re.compile(r"\| P[1-4] \| \d+ \| .*\| (?P<epss>[^|]*) \|$")
FIGURE = re.compile(r"\d% chance|EPSS.*\d%")


def figures(text: str, when: str = r"\d{4}-\d{2}-\d{2}") -> tuple[int, list[str]]:
    """(EPSS figures with source and date, lines whose figure lacks one). `when` is the accepted date text.

    Looks at every line of the text: the findings table by its last cell, everything else by wording.
    """
    good, bad = 0, []
    for line in text.splitlines():
        row = ROW.match(line)
        if line.startswith("| pri |") and "| FIRST EPSS (score date) |" not in line:
            bad.append(line)
        elif row and row["epss"] != "n/a" or not row and FIGURE.search(line):
            ok = re.fullmatch(rf"[01]\.\d{{4}} \({when}\)", row["epss"]) if row else \
                re.search(rf"FIRST EPSS \(score date {when.removeprefix('date ')}\) gives a \d+\.\d\d% chance", line)
            good, bad = (good + 1, bad) if ok else (good, [*bad, line])
    return good, bad


def expected(findings: list[dict]) -> int:
    """One figure in the table per scored finding, and one in its explanation unless CISA KEV decided the points."""
    return sum((1 if f["kev"] else 2) for f in findings if f["epss"])


class Edited(Fetcher):
    """The recorded answers, with the EPSS one passed through `edit` first."""
    def __init__(self, edit):
        super().__init__(FIX, offline=True)
        self.edit = edit

    def json(self, url, payload=None, shape=None):
        data = super().json(url, payload, shape)
        return self.edit(json.loads(json.dumps(data))) if url.startswith(EPSS_URL) else data


def make_report(name="flask-app", edit=lambda data: data):
    root, f = ROOT / "examples" / name, Edited(edit)
    res = run_scan(root, config.load(root), f, use_syft=False)
    ev = report.evidence(res, plan.build_plan(res, f), offline=True)
    return ev, report.markdown(ev)


class Answer:
    """A fetcher that gives one fixed answer."""
    def __init__(self, data):
        self.data = data

    def json(self, url):
        return self.data


class PrintedFigures(unittest.TestCase):
    def test_every_figure_in_the_report_has_source_and_date(self):
        # Proves: over the whole generated report of each demo, no EPSS figure is printed without FIRST and a date,
        # and the count matches the findings, so the check did not pass by finding nothing.
        for name in DEMOS:
            with self.subTest(name):
                ev, md = make_report(name)
                good, bad = figures(md)
                self.assertEqual(bad, [])
                self.assertEqual(good, expected(ev["findings"]))
                self.assertGreater(good, 0)

    def test_console_explanation_has_source_and_date(self):
        # Proves: `scan --explain`, the other place that prints EPSS, carries the same source and date.
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            main(["scan", str(ROOT / "examples" / "flask-app"), "--offline", "--cache", str(FIX), "--no-syft", "--explain"])
        good, bad = figures(out.getvalue())
        self.assertEqual(bad, [])
        self.assertGreater(good, 0)

    def test_missing_date_is_said_and_not_invented(self):
        # Proves: when FIRST sends no date, each figure says it was not recorded and no date takes its place.
        def no_dates(data):
            for row in data["data"]:
                del row["date"]
            return data
        ev, md = make_report(edit=no_dates)
        good, bad = figures(md, "date not recorded")
        self.assertEqual(bad, [])
        self.assertEqual(good, expected(ev["findings"]))

    def test_each_score_keeps_its_own_date(self):
        # Proves: scores with different dates in one report are each printed with their own, not with one for all.
        def spread(data):
            for i, row in enumerate(data["data"]):
                row["date"] = f"2026-11-{i % 3 + 1:02d}"
            return data
        ev, md = make_report(edit=spread)
        self.assertEqual(figures(md)[1], [])
        scored = [f for f in ev["findings"] if f["epss"]]
        self.assertEqual({f["epss"]["date"] for f in scored}, {"2026-11-01", "2026-11-02", "2026-11-03"})
        for f in scored:
            row = next(l for l in md.splitlines() if l.startswith("| P") and f"| {f['id']} | {f['package']} |" in l)
            self.assertIn(f"{f['epss']['epss']:.4f} ({f['epss']['date']})", row)
            self.assertTrue(any(f"score date {f['epss']['date']}" in line for line in f["explanation"]))


class OddAnswers(unittest.TestCase):
    ROW = {"cve": "CVE-2026-1", "epss": "0.5", "percentile": "0.9", "date": "2026-12-07"}

    def test_a_date_that_is_not_a_date_never_reaches_the_report(self):
        # Proves: text, markup, a table break or an impossible day in `date` is treated as no date.
        for raw in (None, "", 20261207, ["2026-12-07"], {}, "2026-13-45", "2026-12-07 | x |", "2026-12-07\n# hi",
                    "<b>today</b>", "20261207", "07/12/2026"):
            with self.subTest(raw):
                got = Intel(Answer({"data": [{**self.ROW, "date": raw}]})).epss(["CVE-2026-1"])
                self.assertIsNone(got["CVE-2026-1"]["date"])

    def test_an_answer_without_a_score_list_is_noted(self):
        # Proves: a wrong outer shape does not stop the scan; no score is made up and the report's notes say so.
        for data in (None, [], [self.ROW], "oops", 7, {}, {"data": None}, {"data": {"cve": "x"}}, {"data": "x"}):
            with self.subTest(data):
                i = Intel(Answer(data))
                self.assertEqual(i.epss(["CVE-2026-1"]), {})
                self.assertIn("EPSS unavailable for 1 CVEs", i.notes[0])

    def test_bad_rows_are_skipped_and_counted_and_good_ones_kept(self):
        # Proves: one unreadable row (missing field, not a number, NaN, out of range, wrong type) costs only itself.
        bad = [None, "row", [], {}, {**self.ROW, "epss": "high"}, {**self.ROW, "epss": "nan"}, {**self.ROW, "epss": None},
               {**self.ROW, "epss": "88.58"}, {**self.ROW, "epss": 10 ** 400}, {**self.ROW, "percentile": "-1"},
               {**self.ROW, "cve": ["CVE-2026-1"]}]
        i = Intel(Answer({"data": [*bad, self.ROW]}))
        self.assertEqual(i.epss(["CVE-2026-1"]), {"CVE-2026-1": {"epss": 0.5, "percentile": 0.9, "date": "2026-12-07"}})
        self.assertEqual(i.notes, [f"EPSS: unreadable rows skipped in the FIRST answer: {len(bad)}"])


class CommittedDemos(unittest.TestCase):
    def test_committed_demo_reports_have_no_undated_figure(self):
        # Proves: the reports in docs/demo that readers open carry source and date on every EPSS figure, and the
        # number of figures matches the evidence file next to each report.
        for name in DEMOS:
            with self.subTest(name):
                folder = ROOT / "docs" / "demo" / name
                ev = json.loads((folder / "evidence.json").read_text(encoding="utf-8"))
                good, bad = figures((folder / "report.md").read_text(encoding="utf-8"))
                self.assertEqual(bad, [])
                self.assertEqual(good, expected(ev["findings"]))
                lines = "\n".join(l for f in ev["findings"] + (ev["residual_findings"] or []) for l in f["explanation"])
                self.assertEqual(figures(lines)[1], [])


if __name__ == "__main__":
    unittest.main()
