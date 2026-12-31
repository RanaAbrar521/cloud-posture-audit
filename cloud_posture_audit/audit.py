"""Deterministic policy checks over validated, explicitly scoped evidence."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import timedelta
import ipaddress

from . import __version__
from .schema import BLOCK_FLAGS, COLLECTIONS, timestamp, validate_snapshot


SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
REFERENCES = {
    "s3_block": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    "s3_versioning": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html",
    "security_groups": "https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html",
    "cloudtrail": "https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html",
    "iam": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    "root": "https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html",
}

# These explicit exclusions avoid labeling internal, documentation, loopback and
# multicast space as public solely because its prefix is short. This is a small
# configuration heuristic, not an authoritative IP reachability classifier.
NON_PUBLIC = tuple(ipaddress.ip_network(cidr) for cidr in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
))


@dataclass(frozen=True)
class Policy:
    """Local review thresholds. These are not AWS compliance requirements."""

    max_key_age_days: int = 90
    max_unused_days: int = 90
    broad_ipv4_prefix: int = 8
    broad_ipv6_prefix: int = 32

    def __post_init__(self) -> None:
        for field in ("max_key_age_days", "max_unused_days"):
            val = getattr(self, field)
            if type(val) is not int or not 1 <= val <= 36500:
                raise ValueError(f"{field} must be an integer between 1 and 36500")
        for field, maximum in (("broad_ipv4_prefix", 32), ("broad_ipv6_prefix", 128)):
            val = getattr(self, field)
            if type(val) is not int or not 0 <= val <= maximum:
                raise ValueError(f"{field} must be an integer between 0 and {maximum}")


def _broad_public(cidr: str, policy: Policy) -> bool:
    network = ipaddress.ip_network(cidr, strict=False)
    limit = policy.broad_ipv4_prefix if network.version == 4 else policy.broad_ipv6_prefix
    if network.prefixlen > limit:
        return False
    return not any(network.version == excluded.version and network.subnet_of(excluded)
                   for excluded in NON_PUBLIC)


def audit_snapshot(snapshot: dict, policy: Policy | None = None) -> dict:
    """Return every evaluated check, including incomplete evidence and passes."""
    snapshot = validate_snapshot(snapshot)
    policy = policy or Policy()
    captured = timestamp(snapshot["captured_at"], "$.captured_at")
    checks: list[dict] = []

    def add(rule: str, resource: str, status: str, severity: str, title: str,
            evidence: dict, remediation: str, reference: str | None = None) -> None:
        checks.append({
            "rule_id": rule, "resource": resource, "status": status,
            "severity": severity, "title": title, "evidence": evidence,
            "remediation": remediation, "reference": reference,
        })

    coverage = snapshot.get("coverage", {})
    for collection in COLLECTIONS:
        state = coverage.get(collection) or "unknown"
        add("CPA-DATA-001", collection, "pass" if state == "complete" else "unknown", "info",
            "Inventory coverage declaration", {"declared": state, "records": len(snapshot.get(collection, []))},
            "Confirm that collection covered all intended resources and regions; record complete only after verifying it.")

    account_block = snapshot.get("account_public_access_block") or {}
    for bucket in snapshot.get("s3_buckets", []):
        bucket_block = bucket.get("public_access_block") or {}
        for index, flag in enumerate(BLOCK_FLAGS, 1):
            values = (account_block.get(flag), bucket_block.get(flag))
            effective = True if True in values else False if all(v is False for v in values) else None
            status = "unknown" if effective is None else "pass" if effective else "fail"
            add(f"CPA-S3-00{index}", bucket["name"], status, "high", f"Effective {flag}",
                {"account": values[0], "bucket": values[1], "effective": effective},
                "Review public access requirements and enable the relevant block at the bucket or effective account level. A disabled flag alone does not prove the bucket is public.", REFERENCES["s3_block"])
        versioning = bucket.get("versioning")
        status = "unknown" if versioning is None else "pass" if versioning == "Enabled" else "fail"
        add("CPA-S3-005", bucket["name"], status, "medium", "S3 versioning enabled",
            {"versioning": versioning},
            "Assess recovery requirements and enable versioning where appropriate; review lifecycle cost and restore procedures. Versioning alone is not an immutable backup.", REFERENCES["s3_versioning"])

    for group in snapshot.get("security_groups", []):
        ingress = group.get("ingress")
        if ingress is None:
            add("CPA-NET-001", group["id"], "unknown", "high", "Broad administrative ingress",
                {"ingress": None}, "Collect all ingress rules before evaluating this group.", REFERENCES["security_groups"])
            continue
        if not ingress:
            add("CPA-NET-001", group["id"], "pass", "high", "Broad administrative ingress",
                {"ingress_rules": 0}, "No inbound rules were present in the supplied group.", REFERENCES["security_groups"])
        for i, rule in enumerate(ingress):
            protocol = rule.get("protocol")
            if protocol in ("icmp", "icmpv6", "1", "58"):
                status, ports, reason = "not_applicable", [], "ICMP is outside this administrative TCP/UDP port check."
            else:
                low, high = rule.get("from_port"), rule.get("to_port")
                ports = [22, 3389] if protocol in ("all", "-1") else (
                    [p for p in (22, 3389) if low <= p <= high] if low is not None and high is not None else None
                )
                if protocol is None or ports is None:
                    status, reason = "unknown", "Protocol or TCP/UDP port bounds are missing."
                elif not ports:
                    status, reason = "not_applicable", "The supplied range does not include ports 22 or 3389."
                elif rule.get("source_security_group"):
                    status, reason = "not_applicable", "A security group reference is not a broad CIDR source; its effective reachability is not evaluated."
                elif rule.get("prefix_list_id") or not rule.get("cidr"):
                    status, reason = "unknown", "The source CIDR is missing or a prefix list needs resolution."
                elif _broad_public(rule["cidr"], policy):
                    status, reason = "fail", "The source meets the configured broad public CIDR threshold."
                else:
                    status, reason = "pass", "The supplied CIDR does not meet this policy's broad public threshold."
            add("CPA-NET-001", f"{group['id']}/ingress/{i}", status, "high", "Broad administrative ingress",
                {"rule": rule, "administrative_ports": ports, "interpretation": reason},
                "Restrict administrative access to intended sources or a managed session path. Check routes, resource attachments, NACLs and application controls separately.", REFERENCES["security_groups"])

    trails = snapshot.get("cloudtrails", [])
    if not trails and coverage.get("cloudtrails") == "complete":
        add("CPA-LOG-001", "cloudtrails", "fail", "high", "No configured trail in complete inventory",
            {"trail_count": 0},
            "Review requirements for durable audit logs and configure an appropriate trail or document an alternative. Event history and event data stores are outside this check.", REFERENCES["cloudtrail"])
    for trail in trails:
        enabled = trail.get("is_logging")
        add("CPA-LOG-001", trail["name"], "unknown" if enabled is None else "pass" if enabled else "fail", "high",
            "CloudTrail logging state", {"is_logging": enabled},
            "Check the trail's status, delivery errors, event selectors and regional scope. A true logging flag does not establish delivery or comprehensive event coverage.", REFERENCES["cloudtrail"])

    if not any(user["type"] == "root" for user in snapshot.get("iam_users", [])):
        add("CPA-IAM-006", "root", "unknown", "info", "Root identity evidence",
            {"root_identity_supplied": False},
            "Include root credential metadata, including disabled or centrally removed credentials, to evaluate the root identity.", REFERENCES["root"])
    for user in snapshot.get("iam_users", []):
        name, console, mfa = user["name"], user.get("console_enabled"), user.get("mfa_enabled")
        state = "not_applicable" if console is False else "unknown" if console is None or mfa is None else "pass" if mfa else "fail"
        add("CPA-IAM-001", name, state, "critical" if user["type"] == "root" else "high", "Console credentials protected by MFA",
            {"identity_type": user["type"], "console_enabled": console, "mfa_enabled": mfa},
            "Prefer federation for human users and require MFA where console credentials remain. A root identity with removed console credentials is not failed by this check.", REFERENCES["iam"])
        keys = user.get("access_keys")
        if keys is None:
            add("CPA-IAM-002", name, "unknown", "high", "Access key inventory",
                {"access_keys": None}, "Collect the identity's key metadata; do not include any secret access key.", REFERENCES["iam"])
            continue
        if not keys:
            add("CPA-IAM-002", name, "pass", "high", "Access key inventory",
                {"access_keys": 0}, "No long-lived keys were supplied for this identity.", REFERENCES["iam"])
        for key in keys:
            resource, active = f"{name}/{key['id']}", key.get("status")
            if user["type"] == "root":
                add("CPA-IAM-003", resource, "unknown" if active is None else "fail" if active == "Active" else "pass", "critical",
                    "Active root access key", {"status": active},
                    "Replace root access key use with appropriate temporary role credentials and remove root keys after a controlled transition.", REFERENCES["root"])
            for rule_id, title, field, days in (
                ("CPA-IAM-004", "Active key age review", "created_at", policy.max_key_age_days),
                ("CPA-IAM-005", "Unused active key review", "last_used_at", policy.max_unused_days),
            ):
                age = None
                evidence = {"status": active, "threshold_days": days, "basis": field}
                if active == "Inactive":
                    state = "not_applicable"
                elif active is None:
                    state = "unknown"
                else:
                    raw = key.get(field)
                    if field == "last_used_at" and field in key and raw is None:
                        raw = key.get("created_at")
                        evidence["basis"] = "created_at (last_used_at explicitly null: never used)"
                    if raw is None:
                        state = "unknown"
                    else:
                        elapsed = captured - timestamp(raw, field)
                        age = round(elapsed.total_seconds() / 86400, 6)
                        state = "fail" if elapsed > timedelta(days=days) else "pass"
                evidence.update({"age_days": age, "created_at": key.get("created_at"),
                                 "last_used_at": key.get("last_used_at"), "last_used_recorded": "last_used_at" in key})
                add(rule_id, resource, state, "medium", title, evidence,
                    "Review ownership and use; remove unused credentials after checking dependencies and prefer temporary roles. Age limits are local review policy, not universal AWS requirements.", REFERENCES["iam"])

    counts = {state: sum(check["status"] == state for check in checks)
              for state in ("pass", "fail", "unknown", "not_applicable")}
    return {
        "report_version": "1.0", "tool": "cloud-posture-audit", "tool_version": __version__,
        "snapshot_captured_at": snapshot["captured_at"], "account_id": snapshot.get("account_id"),
        "policy": asdict(policy), "summary": {"checks": len(checks), **counts}, "checks": checks,
        "scope": "Offline review of supplied normalized evidence. No live AWS connection, reachability test, remediation or compliance attestation.",
    }


def exit_status(report: dict, fail_on: str = "high", allow_unknown: bool = False) -> int:
    """1: threshold finding; 3: incomplete; 0: no threshold finding/incompleteness."""
    if fail_on not in SEVERITY:
        raise ValueError(f"unknown severity threshold: {fail_on}")
    if any(c["status"] == "fail" and SEVERITY[c["severity"]] >= SEVERITY[fail_on] for c in report["checks"]):
        return 1
    if not allow_unknown and report["summary"]["unknown"]:
        return 3
    return 0
