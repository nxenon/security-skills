"""Tests for benchmark/score.py."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent / "benchmark"
spec = importlib.util.spec_from_file_location("score", BENCH / "score.py")
score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score)

KEY = json.loads((BENCH / "expected.json").read_text())


class AnswerKeyTests(unittest.TestCase):
    def test_every_case_has_a_diff(self):
        for case in KEY["cases"]:
            self.assertTrue((BENCH / "cases" / case / "change.diff").is_file(), case)

    def test_every_anchor_is_in_its_file(self):
        for case, spec_ in KEY["cases"].items():
            lines = score.anchor_lines((BENCH / "cases" / case / "change.diff").read_text())
            for exp in spec_["findings"]:
                self.assertIn(exp["file"], lines, exp["id"])
                for anchor in exp["anchors"]:
                    hits = [n for n, text in lines[exp["file"]] if anchor in text]
                    self.assertTrue(hits, f"{exp['id']}: {anchor!r}")


class ScoringTests(unittest.TestCase):
    def run_case(self, case, report):
        return score.score_case(case, KEY["cases"][case], report, KEY["tolerance_lines"])

    def test_parse_report(self):
        found = score.parse_report(
            "### 1. Race on balance (High, Confirmed)\n**Where:** `wallet/views.py:30` and `wallet/models.py:4-9`\n"
            "### Hardening notes\n- x\n"
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "High")
        self.assertEqual(found[0]["where"], [("wallet/views.py", 30, None), ("wallet/models.py", 4, 9)])

    def test_two_findings_near_each_other_match_by_keyword(self):
        report = (
            "### 1. Negative amount accepted (Medium, Confirmed)\n**Where:** `wallet/views.py:24`\n"
            "### 2. Race condition on withdrawal (High, Confirmed)\n**Where:** `wallet/views.py:24`\n"
        )
        result = self.run_case("07-wallet-withdraw", report)
        by_id = {r["id"]: r for r in result["expected"]}
        self.assertIn("Race", by_id["07-race"]["reported_as"])
        self.assertIn("Negative", by_id["07-negative"]["reported_as"])
        self.assertEqual(result["extras"], [])

    def test_miss_and_low_severity(self):
        result = self.run_case("12-checkout", "### 1. Price from client (Low, Confirmed)\n**Where:** `api/checkout.js:14`\n")
        self.assertTrue(result["expected"][0]["found"])
        self.assertFalse(result["expected"][0]["severity_ok"])
        result = self.run_case("12-checkout", "### 1. Something else (High, Confirmed)\n**Where:** `api/other.js:3`\n")
        self.assertFalse(result["expected"][0]["found"])
        self.assertEqual(len(result["extras"]), 1)

    def test_clean_case_false_positive(self):
        result = self.run_case("14-project-members", "### 1. SQL injection (High, Likely)\n**Where:** `src/routes/projects.ts:30`\n")
        self.assertEqual(len(result["clean_false_positives"]), 1)
        result = self.run_case("14-project-members", "### 1. Missing rate limit (Low, Likely)\n**Where:** `src/routes/projects.ts:30`\n")
        self.assertEqual(result["clean_false_positives"], [])

    def test_main_reads_a_directory(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "15-token-middleware.md").write_text(
                "### 1. JWT no longer verified (Critical, Confirmed)\n**Where:** `src/middleware/auth.ts:25`\n"
            )
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(score.main(["score.py", d, "--json"]), 0)
            summary = json.loads(out.getvalue())["summary"]
            self.assertEqual(summary["found"], 1)
            self.assertEqual(summary["cases_scored"], 1)


if __name__ == "__main__":
    unittest.main()
