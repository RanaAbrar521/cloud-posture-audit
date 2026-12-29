"""Report formatting; snapshot-controlled strings are escaped in Markdown."""

import html
import json


def _safe(value: object) -> str:
    text = html.escape(str(value), quote=True).replace("\n", " ").replace("\r", " ")
    for char in ("\\", "`", "*", "_", "[", "]", "|", "#", "!"):
        text = text.replace(char, "\\" + char)
    return text


def as_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def as_markdown(report: dict) -> str:
    summary = report["summary"]
    lines = ["# Cloud posture review", "", f"Snapshot: {_safe(report['snapshot_captured_at'])}", "",
             report["scope"], "",
             f"Checks: {summary['checks']} | Failed: {summary['fail']} | Unknown: {summary['unknown']} | Passed: {summary['pass']} | Not applicable: {summary['not_applicable']}", "",
             "The exit threshold is separate from the report. Lower-severity failures remain visible.", "",
             "## Review policy", "", "| Setting | Value |", "| --- | ---: |"]
    lines.extend(f"| {_safe(key)} | {value} |" for key, value in report["policy"].items())
    lines.extend(["", "## Check results", "", "| Status | Severity | Rule | Resource | Check |",
                  "| --- | --- | --- | --- | --- |"])
    lines.extend("| " + " | ".join(_safe(check[key]) for key in ("status", "severity", "rule_id", "resource", "title")) + " |"
                 for check in report["checks"])
    lines.extend(["", "## Findings and missing evidence", ""])
    attention = [c for c in report["checks"] if c["status"] in ("fail", "unknown")]
    if not attention:
        lines.extend(["No failed or unknown checks in the supplied snapshot under this policy.", ""])
    for check in attention:
        lines.extend([f"### {_safe(check['rule_id'])}: {_safe(check['resource'])}", "",
                      f"Status: {_safe(check['status'])}. Severity: {_safe(check['severity'])}.", "",
                      f"Evidence: {_safe(json.dumps(check['evidence'], ensure_ascii=True, sort_keys=True))}", "",
                      _safe(check["remediation"]), ""])
        if check["reference"]:
            lines.extend([f"[AWS documentation]({check['reference']})", ""])
    return "\n".join(lines).rstrip() + "\n"
