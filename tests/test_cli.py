import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "cloud_posture_audit", *map(str, args)],
                              cwd=ROOT, text=True, capture_output=True, timeout=20)

    def test_secure_fixture_json_and_exit(self):
        result = self.run_cli("examples/secure.json", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["summary"]["fail"], 0)

    def test_findings_and_unknown_exit_codes(self):
        for fixture, expected in (("review", 1), ("partial", 3)):
            with self.subTest(fixture=fixture):
                result = self.run_cli(f"examples/{fixture}.json")
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn("# Cloud posture review", result.stdout)

    def test_missing_input_and_invalid_policy_return_two(self):
        for args in (("missing.json",), ("examples/secure.json", "--max-key-age-days", "0")):
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn("cloud-posture-audit:", result.stderr)

    def test_new_output_file_written_but_existing_file_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            result = self.run_cli("examples/secure.json", "--format", "json", "--output", report)
            self.assertEqual(result.returncode, 0, result.stderr)
            original = report.read_bytes()
            result = self.run_cli("examples/review.json", "--output", report)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(report.read_bytes(), original)

    def test_output_cannot_overwrite_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            snapshot = Path(tmp) / "snapshot.json"
            original = (ROOT / "examples/secure.json").read_bytes()
            snapshot.write_bytes(original)
            result = self.run_cli(snapshot, "--output", snapshot)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(snapshot.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
