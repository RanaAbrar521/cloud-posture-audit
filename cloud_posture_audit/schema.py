"""Strict input validation. Missing optional evidence remains unknown."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re


MAX_INPUT_BYTES = 5 * 1024 * 1024
COLLECTIONS = ("s3_buckets", "security_groups", "cloudtrails", "iam_users")
BLOCK_FLAGS = (
    "block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"
)


class SnapshotError(ValueError):
    """The input cannot be interpreted reliably."""


def _error(path: str, message: str) -> None:
    raise SnapshotError(f"{path}: {message}")


def _object(value: object, path: str, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        _error(path, "expected an object")
    extras = set(value) - allowed
    if extras:
        labels = [ascii(key[:80]) for key in sorted(extras)[:5]]
        _error(path, f"unknown field(s): {', '.join(labels)}")
    return value


def _text(value: object, path: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        _error(path, "expected a non-empty string of at most 256 characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        _error(path, "control characters are not allowed")
    try:
        value.encode("utf-8")
    except UnicodeError:
        _error(path, "invalid Unicode text")
    return value


def _bool(value: object, path: str) -> None:
    if value is not None and type(value) is not bool:
        _error(path, "expected true, false or null")


def _enum(value: object, choices: tuple[str, ...], path: str) -> None:
    if value is not None and (not isinstance(value, str) or value not in choices):
        _error(path, f"expected one of {', '.join(choices)}, or null")


def timestamp(value: object, path: str) -> datetime:
    _text(value, path)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", value):
        _error(path, "expected an ISO 8601 timestamp with seconds and a timezone")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        _error(path, "invalid timestamp")


def _block(value: object, path: str) -> None:
    if value is None:
        return
    obj = _object(value, path, set(BLOCK_FLAGS))
    for key, val in obj.items():
        _bool(val, f"{path}.{key}")


def _array(value: object, path: str) -> list:
    if not isinstance(value, list):
        _error(path, "expected an array")
    return value


def _unique(items: list, key: str, path: str) -> None:
    seen: set[str] = set()
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            _error(f"{path}[{i}]", "expected an object")
        name = _text(item.get(key), f"{path}[{i}].{key}")
        if name in seen:
            _error(path, f"duplicate {key}: {name}")
        seen.add(name)


def validate_snapshot(value: object) -> dict:
    """Validate without filling missing evidence or mutating the caller's data."""
    root = _object(value, "$", {
        "schema_version", "captured_at", "account_id", "coverage",
        "account_public_access_block", *COLLECTIONS,
    })
    if root.get("schema_version") != "1.0":
        _error("$.schema_version", 'expected "1.0"')
    captured = timestamp(root.get("captured_at"), "$.captured_at")
    if "account_id" in root:
        account = root["account_id"]
        if not isinstance(account, str) or not re.fullmatch(r"\d{12}", account):
            _error("$.account_id", "expected a 12-digit string")
    coverage = _object(root.get("coverage", {}), "$.coverage", set(COLLECTIONS))
    for name, status in coverage.items():
        _enum(status, ("complete", "partial", "unknown"), f"$.coverage.{name}")
        if status == "complete" and name not in root:
            _error(f"$.{name}", "array is required when coverage is complete")
    _block(root.get("account_public_access_block"), "$.account_public_access_block")
    for collection in COLLECTIONS:
        if collection in root:
            _array(root[collection], f"$.{collection}")
    buckets = root.get("s3_buckets", [])
    _unique(buckets, "name", "$.s3_buckets")
    for i, bucket in enumerate(buckets):
        path = f"$.s3_buckets[{i}]"
        _object(bucket, path, {"name", "public_access_block", "versioning"})
        _block(bucket.get("public_access_block"), f"{path}.public_access_block")
        _enum(bucket.get("versioning"), ("Enabled", "Suspended", "Disabled"), f"{path}.versioning")
    groups = root.get("security_groups", [])
    _unique(groups, "id", "$.security_groups")
    for i, group in enumerate(groups):
        path = f"$.security_groups[{i}]"
        _object(group, path, {"id", "ingress"})
        if group.get("ingress") is None:
            continue
        for j, rule in enumerate(_array(group["ingress"], f"{path}.ingress")):
            rp = f"{path}.ingress[{j}]"
            _object(rule, rp, {"protocol", "from_port", "to_port", "cidr", "source_security_group", "prefix_list_id"})
            proto = rule.get("protocol")
            _enum(proto, ("tcp", "udp", "icmp", "icmpv6", "all", "-1", "6", "17", "1", "58"), f"{rp}.protocol")
            ports = (rule.get("from_port"), rule.get("to_port"))
            for field, port in zip(("from_port", "to_port"), ports):
                if port is not None and (type(port) is not int or not 0 <= port <= 65535):
                    _error(f"{rp}.{field}", "expected an integer from 0 to 65535 or null")
            if all(p is not None for p in ports) and ports[0] > ports[1]:
                _error(rp, "from_port cannot exceed to_port")
            sources = [key for key in ("cidr", "source_security_group", "prefix_list_id") if rule.get(key) is not None]
            if len(sources) > 1:
                _error(rp, "provide exactly one source per normalized rule")
            for source in sources:
                _text(rule[source], f"{rp}.{source}")
            if "cidr" in sources:
                if "/" not in rule["cidr"]:
                    _error(f"{rp}.cidr", "CIDR prefix length is required")
                try:
                    ipaddress.ip_network(rule["cidr"], strict=False)
                except ValueError:
                    _error(f"{rp}.cidr", "invalid IPv4 or IPv6 CIDR")
    trails = root.get("cloudtrails", [])
    _unique(trails, "name", "$.cloudtrails")
    for i, trail in enumerate(trails):
        _object(trail, f"$.cloudtrails[{i}]", {"name", "is_logging"})
        _bool(trail.get("is_logging"), f"$.cloudtrails[{i}].is_logging")
    users = root.get("iam_users", [])
    _unique(users, "name", "$.iam_users")
    root_count = 0
    for i, user in enumerate(users):
        path = f"$.iam_users[{i}]"
        _object(user, path, {"name", "type", "console_enabled", "mfa_enabled", "access_keys"})
        if user.get("type") not in ("user", "root"):
            _error(f"{path}.type", 'expected "user" or "root"')
        root_count += user["type"] == "root"
        _bool(user.get("console_enabled"), f"{path}.console_enabled")
        _bool(user.get("mfa_enabled"), f"{path}.mfa_enabled")
        if user.get("access_keys") is None:
            continue
        keys = _array(user["access_keys"], f"{path}.access_keys")
        _unique(keys, "id", f"{path}.access_keys")
        for j, key in enumerate(keys):
            kp = f"{path}.access_keys[{j}]"
            _object(key, kp, {"id", "status", "created_at", "last_used_at"})
            _enum(key.get("status"), ("Active", "Inactive"), f"{kp}.status")
            dates: dict[str, datetime] = {}
            for field in ("created_at", "last_used_at"):
                if key.get(field) is not None:
                    dates[field] = timestamp(key[field], f"{kp}.{field}")
                    if dates[field] > captured:
                        _error(f"{kp}.{field}", "cannot be later than captured_at")
            if len(dates) == 2 and dates["last_used_at"] < dates["created_at"]:
                _error(kp, "last_used_at cannot be earlier than created_at")
    if root_count > 1:
        _error("$.iam_users", "only one root identity is allowed per account snapshot")
    return root


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotError(f"duplicate JSON key: {ascii(key[:80])}")
        result[key] = value
    return result


def load_snapshot(path: str | Path) -> dict:
    """Read a bounded UTF-8 JSON file, rejecting ambiguous duplicate keys."""
    try:
        with Path(path).open("rb") as handle:
            data = handle.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise SnapshotError("input exceeds the 5 MiB size limit")
        def invalid_constant(token: str) -> None:
            raise SnapshotError(f"invalid JSON constant: {token}")
        value = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_json_pairs,
                           parse_constant=invalid_constant)
        return validate_snapshot(value)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise SnapshotError(f"cannot read snapshot: {exc}") from exc
