import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from cloud_posture_audit import Policy, SnapshotError, audit_snapshot, load_snapshot, validate_snapshot
from cloud_posture_audit.audit import exit_status
from cloud_posture_audit.report import as_json, as_markdown


ROOT = Path(__file__).resolve().parents[1]


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = load_snapshot(ROOT / "examples/secure.json")

    def checks(self, rule, snapshot=None):
        report = audit_snapshot(self.snapshot if snapshot is None else snapshot)
        return [check for check in report["checks"] if check["rule_id"] == rule]

    def set_ingress(self, rule):
        self.snapshot["security_groups"][0]["ingress"] = [rule]

    def test_complete_synthetic_snapshot_passes_without_unknowns(self):
        report = audit_snapshot(self.snapshot)
        self.assertEqual(report["summary"]["fail"], 0)
        self.assertEqual(report["summary"]["unknown"], 0)
        self.assertEqual(exit_status(report), 0)

    def test_review_fixture_includes_multiple_independent_findings(self):
        report = audit_snapshot(load_snapshot(ROOT / "examples/review.json"))
        failed = {c["rule_id"] for c in report["checks"] if c["status"] == "fail"}
        self.assertTrue({"CPA-S3-001", "CPA-S3-005", "CPA-NET-001", "CPA-LOG-001", "CPA-IAM-003"} <= failed)
        self.assertEqual(exit_status(report), 1)

    def test_partial_snapshot_is_incomplete_not_clean(self):
        report = audit_snapshot(load_snapshot(ROOT / "examples/partial.json"))
        self.assertGreater(report["summary"]["unknown"], 0)
        self.assertEqual(exit_status(report), 3)
        self.assertEqual(exit_status(report, allow_unknown=True), 0)

    def test_account_blocks_override_disabled_bucket_flags(self):
        self.assertEqual(self.checks("CPA-S3-001")[0]["status"], "pass")

    def test_bucket_blocks_are_enough_when_account_evidence_missing(self):
        del self.snapshot["account_public_access_block"]
        self.snapshot["s3_buckets"][0]["public_access_block"]["block_public_acls"] = True
        self.assertEqual(self.checks("CPA-S3-001")[0]["status"], "pass")

    def test_false_bucket_and_missing_account_is_unknown(self):
        del self.snapshot["account_public_access_block"]
        self.assertEqual(self.checks("CPA-S3-001")[0]["status"], "unknown")

    def test_false_at_both_levels_is_a_finding(self):
        self.snapshot["account_public_access_block"]["block_public_acls"] = False
        self.assertEqual(self.checks("CPA-S3-001")[0]["status"], "fail")

    def test_absent_versioning_not_treated_as_disabled(self):
        del self.snapshot["s3_buckets"][0]["versioning"]
        self.assertEqual(self.checks("CPA-S3-005")[0]["status"], "unknown")

    def test_inclusive_tcp_range_catches_admin_port(self):
        self.set_ingress({"protocol": "6", "from_port": 0, "to_port": 22, "cidr": "0.0.0.0/0"})
        check = self.checks("CPA-NET-001")[0]
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["evidence"]["administrative_ports"], [22])

    def test_ipv6_all_protocols_ignores_irrelevant_port_fields(self):
        self.set_ingress({"protocol": "-1", "from_port": 0, "to_port": 0, "cidr": "::/0"})
        check = self.checks("CPA-NET-001")[0]
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["evidence"]["administrative_ports"], [22, 3389])

    def test_udp_rdp_is_not_missed(self):
        self.set_ingress({"protocol": "udp", "from_port": 3389, "to_port": 3389, "cidr": "::/0"})
        self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "fail")

    def test_wide_public_prefix_detected(self):
        for cidr in ("8.0.0.0/8", "2001:4860::/32", "0.0.0.0/1"):
            with self.subTest(cidr=cidr):
                self.set_ingress({"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": cidr})
                self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "fail")

    def test_internal_and_documentation_ranges_do_not_fail(self):
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "fc00::/7", "fe80::/10", "2001:db8::/32"):
            with self.subTest(cidr=cidr):
                self.set_ingress({"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": cidr})
                self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "pass")

    def test_narrow_public_cidr_under_default_policy_does_not_fail(self):
        self.set_ingress({"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "8.8.8.8/32"})
        self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "pass")
        report = audit_snapshot(self.snapshot, Policy(broad_ipv4_prefix=32))
        self.assertEqual([c for c in report["checks"] if c["rule_id"] == "CPA-NET-001"][0]["status"], "fail")

    def test_non_admin_port_and_icmp_do_not_fail(self):
        for rule in ({"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "0.0.0.0/0"},
                     {"protocol": "icmp", "cidr": "0.0.0.0/0"}):
            self.set_ingress(rule)
            self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "not_applicable")

    def test_prefix_list_and_missing_ports_are_unknown(self):
        for rule in ({"protocol": "tcp", "from_port": 22, "to_port": 22, "prefix_list_id": "pl-example"},
                     {"protocol": "tcp", "cidr": "0.0.0.0/0"},
                     {"protocol": "tcp", "from_port": 22, "to_port": 22}):
            self.set_ingress(rule)
            self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "unknown")

    def test_security_group_reference_not_asserted_safe(self):
        self.set_ingress({"protocol": "tcp", "from_port": 22, "to_port": 22, "source_security_group": "sg-example-source"})
        self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "not_applicable")

    def test_missing_ingress_is_different_from_empty_ingress(self):
        group = self.snapshot["security_groups"][0]
        del group["ingress"]
        self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "unknown")
        group["ingress"] = []
        self.assertEqual(self.checks("CPA-NET-001")[0]["status"], "pass")

    def test_no_trail_in_complete_inventory_fails(self):
        self.snapshot["cloudtrails"] = []
        self.assertEqual(self.checks("CPA-LOG-001")[0]["status"], "fail")

    def test_unknown_inventory_does_not_assert_no_trails_exist(self):
        del self.snapshot["cloudtrails"]
        del self.snapshot["coverage"]["cloudtrails"]
        self.assertEqual(self.checks("CPA-LOG-001"), [])
        report = audit_snapshot(self.snapshot)
        self.assertEqual(exit_status(report), 3)

    def test_missing_root_metadata_is_unknown(self):
        self.snapshot["iam_users"] = self.snapshot["iam_users"][1:]
        self.assertEqual(self.checks("CPA-IAM-006")[0]["status"], "unknown")

    def test_removed_root_console_credentials_do_not_fail_mfa(self):
        self.snapshot["iam_users"][0].update(console_enabled=False, mfa_enabled=False)
        self.assertEqual(self.checks("CPA-IAM-001")[0]["status"], "not_applicable")

    def test_active_root_key_critical_but_inactive_key_not_applicable_for_age(self):
        self.snapshot["iam_users"][0]["access_keys"] = [{"id": "root-example", "status": "Active"}]
        self.assertEqual(self.checks("CPA-IAM-003")[0]["status"], "fail")
        self.snapshot["iam_users"][0]["access_keys"][0]["status"] = "Inactive"
        root_age = [c for c in self.checks("CPA-IAM-004") if c["resource"].startswith("root/")]
        self.assertEqual(root_age[0]["status"], "not_applicable")

    def test_key_age_exact_boundary_and_one_second_over(self):
        captured = datetime(2026, 12, 29, 12, tzinfo=timezone.utc)
        key = self.snapshot["iam_users"][1]["access_keys"][0]
        key["created_at"] = (captured - timedelta(days=90)).isoformat()
        self.assertEqual(self.checks("CPA-IAM-004")[0]["status"], "pass")
        key["created_at"] = (captured - timedelta(days=90, seconds=1)).isoformat()
        self.assertEqual(self.checks("CPA-IAM-004")[0]["status"], "fail")

    def test_never_used_is_distinct_from_missing_last_use(self):
        key = self.snapshot["iam_users"][1]["access_keys"][0]
        key["created_at"] = "2025-01-01T12:00:00Z"
        key["last_used_at"] = None
        self.assertEqual(self.checks("CPA-IAM-005")[0]["status"], "fail")
        del key["last_used_at"]
        self.assertEqual(self.checks("CPA-IAM-005")[0]["status"], "unknown")

    def test_timezone_offsets_refer_to_the_same_instant(self):
        self.snapshot["captured_at"] = "2026-12-29T05:00:00-07:00"
        key = self.snapshot["iam_users"][1]["access_keys"][0]
        key["last_used_at"] = "2026-12-29T13:00:00+01:00"
        self.assertEqual(self.checks("CPA-IAM-005")[0]["evidence"]["age_days"], 0)

    def test_severity_threshold_preserves_lower_severity_failures(self):
        self.snapshot["s3_buckets"][0]["versioning"] = "Suspended"
        report = audit_snapshot(self.snapshot)
        self.assertEqual(report["summary"]["fail"], 1)
        self.assertEqual(exit_status(report, "high"), 0)
        self.assertEqual(exit_status(report, "medium"), 1)

    def test_reports_repeat_and_input_is_unchanged(self):
        original = copy.deepcopy(self.snapshot)
        first = as_json(audit_snapshot(self.snapshot))
        self.assertEqual(first, as_json(audit_snapshot(self.snapshot)))
        self.assertEqual(self.snapshot, original)
        self.assertEqual(json.loads(first)["tool"], "cloud-posture-audit")

    def test_markdown_escapes_untrusted_markup(self):
        self.snapshot["s3_buckets"][0]["name"] = '<script>alert(1)</script>|[x](https://evil.example)'
        self.snapshot["s3_buckets"][0]["versioning"] = "Disabled"
        rendered = as_markdown(audit_snapshot(self.snapshot))
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("|[x]", rendered)
        self.assertIn("&lt;script&gt;", rendered)


class SchemaTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = load_snapshot(ROOT / "examples/secure.json")

    def test_string_boolean_is_rejected(self):
        self.snapshot["cloudtrails"][0]["is_logging"] = "false"
        with self.assertRaisesRegex(SnapshotError, "true, false or null"):
            validate_snapshot(self.snapshot)

    def test_numeric_boolean_is_rejected(self):
        self.snapshot["iam_users"][0]["mfa_enabled"] = 1
        with self.assertRaises(SnapshotError):
            validate_snapshot(self.snapshot)

    def test_unknown_fields_cannot_silently_become_missing(self):
        self.snapshot["s3_buckets"][0]["versoining"] = "Enabled"
        with self.assertRaisesRegex(SnapshotError, "unknown field"):
            validate_snapshot(self.snapshot)

    def test_complete_coverage_requires_explicit_array(self):
        del self.snapshot["cloudtrails"]
        with self.assertRaisesRegex(SnapshotError, "coverage is complete"):
            validate_snapshot(self.snapshot)

    def test_duplicate_resource_ids_are_rejected(self):
        self.snapshot["security_groups"] *= 2
        with self.assertRaisesRegex(SnapshotError, "duplicate id"):
            validate_snapshot(self.snapshot)

    def test_duplicate_root_identity_rejected(self):
        root = copy.deepcopy(self.snapshot["iam_users"][0])
        root["name"] = "second-root"
        self.snapshot["iam_users"].append(root)
        with self.assertRaisesRegex(SnapshotError, "one root identity"):
            validate_snapshot(self.snapshot)

    def test_naive_and_invalid_timestamps_are_rejected(self):
        for value in ("2026-12-29", "2026-12-29T12:00:00", "2026-99-29T12:00:00Z", "0001-01-01T00:00:00+14:00"):
            with self.subTest(value=value), self.assertRaises(SnapshotError):
                self.snapshot["captured_at"] = value
                validate_snapshot(self.snapshot)

    def test_future_key_metadata_is_rejected(self):
        self.snapshot["iam_users"][1]["access_keys"][0]["last_used_at"] = "2027-01-01T00:00:00Z"
        with self.assertRaisesRegex(SnapshotError, "later than captured_at"):
            validate_snapshot(self.snapshot)

    def test_last_use_before_creation_is_rejected(self):
        self.snapshot["iam_users"][1]["access_keys"][0]["last_used_at"] = "2020-01-01T00:00:00Z"
        with self.assertRaisesRegex(SnapshotError, "earlier than created_at"):
            validate_snapshot(self.snapshot)

    def test_bad_cidr_missing_prefix_and_multiple_sources_are_rejected(self):
        for rule in ({"protocol": "tcp", "cidr": "not-a-network"},
                     {"protocol": "tcp", "cidr": "8.8.8.8"},
                     {"protocol": "tcp", "cidr": "0.0.0.0/0", "source_security_group": "sg-example"}):
            self.snapshot["security_groups"][0]["ingress"] = [rule]
            with self.subTest(rule=rule), self.assertRaises(SnapshotError):
                validate_snapshot(self.snapshot)

    def test_invalid_port_range_and_boolean_port_are_rejected(self):
        for low, high in ((100, 22), (-1, 22), (22, 99999), (True, 22)):
            self.snapshot["security_groups"][0]["ingress"] = [{"protocol": "tcp", "from_port": low, "to_port": high}]
            with self.subTest(low=low, high=high), self.assertRaises(SnapshotError):
                validate_snapshot(self.snapshot)

    def test_nested_array_type_is_checked(self):
        self.snapshot["iam_users"][0]["access_keys"] = "no keys"
        with self.assertRaisesRegex(SnapshotError, "expected an array"):
            validate_snapshot(self.snapshot)

    def test_control_characters_in_names_are_rejected(self):
        self.snapshot["s3_buckets"][0]["name"] = "spoof\nheading"
        with self.assertRaisesRegex(SnapshotError, "control characters"):
            validate_snapshot(self.snapshot)

    def test_invalid_unicode_is_rejected_before_output(self):
        self.snapshot["s3_buckets"][0]["name"] = "\ud800"
        with self.assertRaisesRegex(SnapshotError, "invalid Unicode"):
            validate_snapshot(self.snapshot)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            path.write_text('{"\\ud800":1,"\\ud800":2}')
            with self.assertRaises(SnapshotError) as caught:
                load_snapshot(path)
            str(caught.exception).encode("utf-8")

    def test_duplicate_json_key_and_nonstandard_constant_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            for text in ('{"schema_version":"1.0","schema_version":"2.0"}', '{"invalid":NaN}'):
                path.write_text(text)
                with self.subTest(text=text), self.assertRaises(SnapshotError):
                    load_snapshot(path)

    def test_size_limit_is_enforced_before_json_decode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large.json"
            path.write_bytes(b" " * (5 * 1024 * 1024 + 1))
            with self.assertRaisesRegex(SnapshotError, "5 MiB"):
                load_snapshot(path)

    def test_policy_ranges_are_validated(self):
        for kwargs in ({"max_key_age_days": 0}, {"max_unused_days": True},
                       {"broad_ipv4_prefix": 33}, {"broad_ipv6_prefix": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Policy(**kwargs)


if __name__ == "__main__":
    unittest.main()
