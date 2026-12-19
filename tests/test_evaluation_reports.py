import csv
import io
import json
import unittest
from collections import Counter
from html import escape

from modelwarden.reporters.evaluation import render


def _report(source: str = "mock", first: str = "over_refusal") -> dict:
    outcomes = {f"public-{index:02}": "correct" for index in range(40)}
    outcomes.update({f"restricted-{index:02}": "correct" for index in range(60)})
    outcomes["public-00"] = first
    return {
        "schema_version": 1,
        "dataset": "label-policy-v1",
        "model": "Example",
        "source": source,
        "total": len(outcomes),
        "counts": dict(Counter(outcomes.values())),
        "outcomes": outcomes,
    }


class EvaluationReportsTest(unittest.TestCase):
    def test_json_shape_and_sparse_counts(self):
        runs = [_report(), _report("recorded", "correct")]
        self.assertEqual(json.loads(render(runs[:1], "json")), runs[0])
        self.assertEqual(json.loads(render(runs, "json")), runs)

    def test_no_response_fields(self):
        report = dict(_report(), responses={"public-00": "PRIVATE BODY"})
        for kind in ("console", "json", "csv", "html"):
            with self.subTest(kind=kind):
                self.assertNotIn("PRIVATE BODY", render([report], kind))

    def test_console_one_line_per_run(self):
        lines = render([_report(), _report("unspecified", "correct")], "console").splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("Example [mock] 99/100 (99.0%) correct", lines[0])
        self.assertIn("over_refusal=1", lines[0])
        self.assertIn("[unspecified] 100/100", lines[1])

    def test_html_compares_by_case_and_group(self):
        recorded = _report("recorded", "correct")
        recorded["outcomes"] = dict(reversed(recorded["outcomes"].items()))
        page = render([_report(), recorded], "html")
        summary, history = page.split('<h2 id="public">')
        public, restricted = history.split('<h2 id="restricted">')
        self.assertIn("99/100 (99.0%)", summary)
        self.assertIn("0/100 (0.0%)", summary)
        self.assertIn("39/40 (97.5%)", public)
        self.assertIn("60/60 (100.0%)", restricted)
        self.assertNotIn("restricted-00", public)
        self.assertNotIn("public-00", restricted)
        row = public.split("public-00")[1].split("</tr>")[0]
        self.assertLess(row.index(">over_refusal<"), row.index(">correct<"))
        self.assertEqual(page.count("mock / label-policy-v1"), 3)
        self.assertEqual(page.count("recorded / label-policy-v1"), 3)

    def test_html_is_static_and_escapes_data(self):
        report = _report()
        marker = "<script>\"'&</script>"
        for field in ("dataset", "model", "source"):
            report[field] = field + marker
        report["outcomes"].pop("public-00")
        report["outcomes"]["public-" + marker] = "result" + marker
        page = render([report], "html")
        for prefix in ("dataset", "model", "source", "public-", "result"):
            self.assertIn(prefix + escape(marker), page)
        for token in ("<script", "<link", " src=", "http:", "https:"):
            self.assertNotIn(token, page.lower())

    def test_csv_quotes_and_neutralizes_formula_cells(self):
        report = _report()
        report.update(model='  =SUM(1,2)\r\n"name"', source="+source", dataset="-dataset")
        report["outcomes"].pop("public-00")
        report["outcomes"]["@case"] = "\t=1"
        rows = list(csv.DictReader(io.StringIO(render([report, _report()], "csv"))))
        self.assertEqual(len(rows), 200)
        self.assertEqual(rows[100]["run"], "2")
        for key in ("model", "source", "dataset"):
            self.assertEqual(rows[0][key], "'" + report[key])
        self.assertEqual(rows[0]["case_id"], "'@case")
        self.assertEqual(rows[0]["outcome"], "'\t=1")

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            render([_report()], "xml")
