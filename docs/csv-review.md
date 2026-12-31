# CSV review and safe import

CSV is a convenience export for filtering and assigning review work, not a
replacement for the full JSON evidence record. No AWS connection is involved.

From the repository root, using synthetic examples:

```bash
python -m cloud_posture_audit examples/review.json --format csv --output review.csv
python -m cloud_posture_audit examples/partial.json --format csv --output partial.csv
```

The commands intentionally exit 1 and 3 respectively under the default policy.
Both still produce their complete check tables. Use new output paths; existing
files are not overwritten.

## Columns

| Column | Meaning |
| --- | --- |
| status | pass, fail, unknown, or not_applicable |
| severity | The check's configured severity, even for passing checks |
| rule_id | Stable rule identifier |
| resource | Reviewed resource or inventory label |
| title | Check title |
| evidence | Compact JSON object containing the supplied evidence and interpretation |
| remediation | Guidance for human review |
| reference | Documentation URL, or empty if unavailable |

Rows follow the audit's original ordering. Filter by status before severity;
unknown evidence is not a passing check. The CSV does not include the top-level
account, capture timestamp, policy, report version or summary. Retain the
original JSON report for those details and exact unmodified cell values.

## Spreadsheet precautions

CSV quoting preserves commas, quotes and field boundaries, but does not by
itself stop formula interpretation. The exporter prefixes potentially
formula-like strings with an apostrophe, including common operators after
leading whitespace or Unicode format characters and compatibility variants.
It preserves original text after that prefix. This is defense in depth, not a
guarantee across spreadsheet programs, locales, importers or save/reopen cycles.

Import the file explicitly as text columns (UTF-8, comma separator, double-quote
qualifier), rather than double-clicking an untrusted CSV. Do not enable formulas,
macros or external connections for configuration exports. Use a plain-text
viewer or the JSON report for untrusted evidence. Keep real exports private.

## Validation

```bash
python -m unittest discover -s tests -v
```

The CSV tests check all statuses, deterministic output, CSV parsing, JSON
evidence, formula-like synthetic names, exit behavior and overwrite protection.
They do not claim to test behavior in every spreadsheet application.
