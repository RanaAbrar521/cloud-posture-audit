"""Offline, evidence-based review of normalized AWS configuration snapshots."""

__version__ = "0.2.0"

from .audit import Policy, audit_snapshot
from .schema import SnapshotError, load_snapshot, validate_snapshot

__all__ = ["Policy", "SnapshotError", "audit_snapshot", "load_snapshot", "validate_snapshot"]
