"""CSV export regressions using only synthetic snapshots."""
import copy
import csv
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cloud_posture_audit import __version__, audit_snapshot, load_snapshot
from cloud_posture_audit.report import CSV_COLUMNS, as_csv


ROOT = Path(__file__).resolve().parents[1]


def rows(text):
    return list(csv.DictReader(io.StringIO(text, newline="")))


class CsvTests(unittest.TestCase):
    def report(self, fixture="secure"):
        return audit_snapshot(load_snapshot(ROOT / "examples" / (fixture + ".json")))

    def test_every_check_is_retained_and_evidence_is_json(self):
        seen = set()
        for fixture in ("secure", "review", "partial"):
            report = self.report(fixture)
            original = copy.deepcopy(report)
            rendered = as_csv(report)
            self.assertEqual(rendered, as_csv(report))
            self.assertEqual(report, original)
            reader = csv.DictReader(io.StringIO(rendered))
            self.assertEqual(tuple(reader.fieldnames), CSV_COLUMNS)
            result = list(reader)
            self.assertEqual(len(result), len(report["checks"]))
            for row, check in zip(result, report["checks"]):
                for key in ("status", "severity", "rule_id", "resource", "title", "remediation"):
                    self.assertEqual(row[key], check[key])
                self.assertEqual(json.loads(row["evidence"]), check["evidence"])
                self.assertEqual(row["reference"], check["reference"] or "")
                seen.add(row["status"])
        self.assertEqual(seen, {"pass", "fail", "unknown", "not_applicable"})

    def test_formula_like_resource_names_are_prefixed(self):
        for name in ('=1+1', '+1', '-1', '@SUM(1)', '  =1', '\ufeff=1',
                     '\u200b+1', '\uff1d1', '  \uff0b1'):
            with self.subTest(name=name):
                snapshot = load_snapshot(ROOT / "examples/secure.json")
                snapshot["s3_buckets"][0]["name"] = name
                result = [r for r in rows(as_csv(audit_snapshot(snapshot)))
                          if r["rule_id"].startswith("CPA-S3")]
                self.assertEqual(len(result), 5)
                self.assertTrue(all(r["resource"] == "'" + name for r in result))

    def test_quotes_commas_and_unicode_preserve_field_boundaries(self):
        snapshot = load_snapshot(ROOT / "examples/secure.json")
        name = 'records, "quoted" café'
        snapshot["s3_buckets"][0]["name"] = name
        result = [r for r in rows(as_csv(audit_snapshot(snapshot)))
                  if r["rule_id"].startswith("CPA-S3")]
        self.assertEqual(len(result), 5)
        self.assertTrue(all(r["resource"] == name for r in result))
        self.assertTrue(all(None not in r for r in result))

    def test_report_version_matches_package(self):
        self.assertEqual(self.report()["tool_version"], __version__)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "cloud_posture_audit", *map(str, args)],
                              cwd=ROOT, text=True, encoding="utf-8", capture_output=True,
                              timeout=20)

    def test_cli_preserves_exit_codes_and_stdout(self):
        for fixture, code in (("secure", 0), ("review", 1), ("partial", 3)):
            result = self.run_cli("examples/" + fixture + ".json", "--format", "csv")
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(len(rows(result.stdout)), self.report(fixture)["summary"]["checks"])
        result = self.run_cli("examples/partial.json", "--format", "csv", "--allow-unknown")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any(r["status"] == "unknown" for r in rows(result.stdout)))

    def test_cli_output_file_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "review.csv"
            result = self.run_cli("examples/review.json", "--format", "csv", "--output", output)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, "")
            original = output.read_bytes()
            self.assertEqual(original.decode("utf-8"), as_csv(self.report("review")))
            result = self.run_cli("examples/secure.json", "--format", "csv", "--output", output)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(output.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
