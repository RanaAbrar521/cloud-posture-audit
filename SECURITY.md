# Security

This tool reads a local snapshot and writes a local report. It has no AWS SDK,
credential loading, shell invocation, remediation, or network transport.

Configuration exports can still expose account identifiers, internal names,
network ranges and credential metadata. Keep real snapshots and reports private.
The `snapshots/` and `reports/` paths are ignored by Git; this does not protect a
file stored elsewhere or one already tracked. Never include secret access keys,
session tokens or passwords. The schema intentionally accepts metadata only.

The parser rejects duplicate keys, unknown fields, malformed types and input
larger than 5 MiB. It is designed for ordinary exported configuration, not as a
hostile-input sandbox. Run untrusted files in a separate low-privilege environment.

Reports display snapshot-derived evidence, so treat exported JSON as untrusted
data in any downstream viewer. Markdown output escapes markup from the input.
CSV output quotes fields and prefixes potentially formula-like text with an
apostrophe. Spreadsheet applications differ, and saving/reopening a CSV can
remove protective formatting. Import untrusted exports explicitly as text,
disable automatic formula evaluation where available, and retain JSON as the
canonical report. See [CSV review](docs/csv-review.md).
The CLI refuses to overwrite existing report files.

For a vulnerability, contact the maintainer through the contact options on
[the GitHub profile](https://github.com/RanaAbrar521). Send a minimal synthetic
reproduction and affected version. Do not open a public issue containing real
credentials or organization configuration. There is no guaranteed response SLA.
