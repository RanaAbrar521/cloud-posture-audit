"""Command-line entry point; no AWS SDK, network or credential access."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from . import __version__
from .audit import Policy, SEVERITY, audit_snapshot, exit_status
from .report import as_csv, as_json, as_markdown
from .schema import SnapshotError, load_snapshot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Review a normalized AWS JSON snapshot locally.")
    parser.add_argument("snapshot", type=Path, help="normalized snapshot JSON file")
    parser.add_argument("--version", action="version", version=f"cloud-posture-audit {__version__}")
    parser.add_argument("--format", choices=("json", "markdown", "csv"), default="markdown")
    parser.add_argument("--output", type=Path, help="new report file; refuses to overwrite an existing file")
    parser.add_argument("--fail-on", choices=tuple(SEVERITY), default="high")
    parser.add_argument("--allow-unknown", action="store_true", help="do not return code 3 for incomplete evidence")
    parser.add_argument("--max-key-age-days", type=int, default=90)
    parser.add_argument("--max-unused-days", type=int, default=90)
    parser.add_argument("--broad-ipv4-prefix", type=int, default=8)
    parser.add_argument("--broad-ipv6-prefix", type=int, default=32)
    args = parser.parse_args(argv)
    try:
        policy = Policy(args.max_key_age_days, args.max_unused_days,
                        args.broad_ipv4_prefix, args.broad_ipv6_prefix)
        report = audit_snapshot(load_snapshot(args.snapshot), policy)
        rendered = {"json": as_json, "markdown": as_markdown, "csv": as_csv}[args.format](report)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(rendered)
        else:
            sys.stdout.write(rendered)
        return exit_status(report, args.fail_on, args.allow_unknown)
    except (SnapshotError, ValueError, OSError) as exc:
        print(f"cloud-posture-audit: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
