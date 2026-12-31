# Cloud Posture Audit

Review a saved AWS configuration snapshot and produce an evidence-backed list of
configuration issues, missing evidence and passing checks.

Built for an IT or security reviewer who needs a small, inspectable tool for an
exported snapshot. It runs locally with Python's standard library. The tool does
not connect to AWS, read credentials or modify infrastructure.

[Example review](examples/review-report.md) · [Input schema](docs/schema.md) ·
[Check definitions](docs/checks.md) · [Design decisions](docs/architecture.md)

## What it reviews

| Area | Checks | Important distinction |
| --- | --- | --- |
| S3 | Four public access block settings and versioning | Account-level protection can satisfy a bucket check; a disabled setting does not establish public exposure |
| Security groups | Broad IPv4/IPv6 ingress to ports 22 and 3389, including ranges and all-protocol rules | A configuration finding does not prove the host is reachable |
| CloudTrail | Supplied trail logging state | Logging enabled does not establish delivery, event selection or regional coverage |
| IAM | Console MFA, active root keys, active key age and unused-key review | Review thresholds are local policy; missing metadata is not a pass |
| Evidence | Collection coverage, missing fields and root metadata | The collector's coverage declaration is visible and cannot be verified offline |

Every check produces a stable rule ID, resource, status, severity, evidence,
remediation guidance and a primary AWS reference where applicable. Reports keep
lower-severity failures visible even when the command uses a higher failure threshold.

## Run the demo

Requires Python 3.11 or newer. No installation or cloud account is needed for a
checkout. On Windows, use `py` in place of `python` if that is your Python launcher.

```bash
git clone https://github.com/RanaAbrar521/cloud-posture-audit.git
cd cloud-posture-audit
python -m cloud_posture_audit examples/secure.json
python -m cloud_posture_audit examples/review.json
python -m cloud_posture_audit examples/partial.json
```

The review example intentionally returns exit code `1`; the partial example
returns `3`. They are synthetic demonstrations, not observations from an AWS account.

Save a JSON report:

```bash
python -m cloud_posture_audit examples/review.json --format json --output review.json
```

For spreadsheet triage, export one row per evaluated check:

```bash
python -m cloud_posture_audit examples/review.json --format csv --output review.csv
```

The CSV includes every status, severity, rule, resource, title, JSON-encoded
evidence, remediation and reference. It preserves finding and incomplete-evidence
exit codes. Formula-like cell text is prefixed with an apostrophe and fields
are quoted to reduce spreadsheet formula injection risk. See
[CSV review and safe import](docs/csv-review.md). Keep JSON as the complete
evidence record, including policy, account, capture time and summary.

`--output` requires a new path and refuses to overwrite an existing file, including
the input snapshot. If it is omitted, the report is written to standard output.

For an installed command, create a virtual environment and run `python -m pip install .`.
The package exposes `cloud-posture-audit` with the same arguments. Installation uses
setuptools; the audit itself has no third-party runtime dependencies.

## Use your own snapshot

Map your configuration export to the versioned [normalized schema](docs/schema.md).
The tool does not accept arbitrary AWS CLI responses or Terraform state files.
Start with [the complete example](examples/secure.json); keep unavailable fields
absent or `null` instead of inventing a passing value.

```bash
python -m cloud_posture_audit snapshots/account.json \
  --format markdown \
  --fail-on medium \
  --max-key-age-days 180 \
  --max-unused-days 90 \
  --output reports/account-review.md
```

Create the output directory first. Keep real snapshots and reports private.

### Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | No failure at or above the chosen threshold, and no unknown checks unless explicitly allowed |
| 1 | At least one finding meets the severity threshold |
| 2 | Invalid input, invalid options or a file I/O error |
| 3 | Incomplete evidence and no higher-priority threshold finding |

The default threshold is `high`. Use `--fail-on medium` to include key review and
versioning findings in the exit decision. `--allow-unknown` suppresses code `3`,
while the report still lists all unknown checks. A zero exit code is not a security
or compliance certification.

### Local review policy

Key age and inactivity defaults are 90 days, evaluated against `captured_at`, not
the computer's current clock. A check fails only when it is older than the threshold;
exactly 90 days is within it. These numbers are review preferences, not AWS mandates.

The default broad-source policy flags public IPv4 prefixes `/8` or shorter and
public IPv6 prefixes `/32` or shorter, including `0.0.0.0/0` and `::/0`. Internal,
loopback, link-local, documentation and multicast ranges listed in the code are
excluded. Use `--broad-ipv4-prefix 0 --broad-ipv6-prefix 0` to check only unrestricted
CIDRs. See [the check definitions](docs/checks.md) for the exact limits.

## Engineering choices

- Missing evidence is represented explicitly. Collection completeness, empty
  collections and absent fields have different meanings.
- A strict parser rejects duplicate JSON keys, unknown fields, invalid types,
  inconsistent timestamps and oversized input.
- Account and bucket S3 flags combine with three-state logic. One observed `true`
  is sufficient; two observed `false` values fail; incomplete evidence stays unknown.
- Reports are deterministic for the same snapshot and policy. No network or
  wall-clock state affects the result.
- Input-controlled text is escaped in Markdown. The source snapshot is never changed.
- Tests cover boundaries and false-positive cases, along with complete CLI runs.

## Verification

```bash
python -m unittest discover -s tests -v
```

The initial implementation was verified with 51 automated tests on Python 3.12.
Tests include inheritance, IPv4 and IPv6, inclusive port ranges, incomplete
collections, timezone normalization, exact age boundaries, malformed data,
report escaping and file overwrite protection. GitHub Actions is configured to
run on Python 3.11, 3.12 and 3.13. Its live result is available in the repository's
Actions tab after a workflow run.

The examples exercise behavior; they do not establish accuracy on real accounts.
There are no production deployment or compliance claims.

## Scope and limitations

This is a focused configuration review prototype. It does not evaluate effective
IAM policies, S3 ACLs or bucket policies, resource attachments, routes, NACLs, AWS
Organizations coverage, CloudTrail delivery health, log retention, event selectors
or event data stores. Prefix lists must be resolved before their source CIDRs can
be reviewed. Security group references are outside the CIDR check.

An account's effective public access block must already include inherited
organization controls in the normalized input. An incomplete or stale export can
change the conclusions. A known setting can still be misrepresented by the
collector, and this tool cannot verify that externally.

Use findings to guide a human review. Plan and validate configuration changes
through your normal change process.

## Project and provenance

Created for Muhammad Ibrar's security engineering portfolio, with AI assistance
for implementation and documentation. The included inputs are authored synthetic
fixtures. The repository contains no employer data or copied AWS configuration.
AWS documentation informs the checks and is linked in [docs/checks.md](docs/checks.md).

This project is independently maintained and is not an AWS product or certification.
Code is available under the [MIT license](LICENSE).
