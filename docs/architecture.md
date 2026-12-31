# Architecture and tradeoffs

## Data flow

```mermaid
flowchart TD
    A[Normalized JSON snapshot] --> B[Strict schema validation]
    B --> C[Configuration checks]
    B --> D[Evidence completeness checks]
    E[Local review policy] --> C
    C --> F[Structured report]
    D --> F
    F --> G[JSON, Markdown or CSV]
    F --> H[Exit decision]
```

The system boundary is a local file. There are no AWS calls, automatic changes,
subprocesses in application code or credential discovery. Test subprocesses run
only the local CLI against fixtures.

## Why normalized input

AWS export formats differ, and a raw API response often cannot establish collection
coverage. A small explicit schema makes the evidence model inspectable and easy to
test. The cost is a separate collector or manual mapping step. The tool cannot
validate the collector's truthfulness or completeness.

Unknown fields are rejected rather than ignored, so a typo such as `versoining`
does not silently become an absent field. Future incompatible schemas should use
a new version. Duplicate resource names and JSON keys are rejected to avoid
overwriting contradictory evidence.

## Four states

`pass` means the supplied evidence satisfied that check. `fail` means the supplied
evidence met a review condition. `unknown` means evidence was insufficient.
`not_applicable` means the known configuration was outside the check, such as ICMP
traffic for a TCP/UDP administrative port rule.

Incomplete collection is reported independently of checks on records that were
collected. A partial bucket inventory can therefore contain a passing bucket
without implying that the account's other buckets passed.

## Deterministic results

Checks use `captured_at` as the time reference and preserve supplied record order.
The tool does not embed the current clock or random IDs in its report. The same
input and policy produce identical serialized output. Equivalent inputs with
different record order can have different output ordering; semantic sorting is
not promised.

The CLI evaluates severity only after generating all check results. Code `1` takes
priority over code `3`, but unknown evidence remains visible. Code `2` represents
parsing, policy or output errors and does not create a misleading successful report.

## Spreadsheet review

CSV flattens all checks into a fixed-column table. It does not replace the
complete JSON report. Evidence objects are encoded as JSON within one field;
all fields are quoted and potentially formula-like text receives a leading
apostrophe. The renderer does not change the report or exit decision.
See [CSV review and safe import](csv-review.md).

## Small dependency surface

The runtime uses `json`, `datetime`, `ipaddress`, `argparse` and other standard
library modules. Packaging uses setuptools. CI uses GitHub-maintained checkout
and Python setup actions pinned to reviewed commit SHAs, with read-only repository
permissions and no persisted checkout credentials. Review pin updates when
maintaining the workflow; a pin does not establish the security of every dependency.

## Boundaries worth extending

Useful future work includes an authenticated read-only collector, explicit region
scope, evidence source identifiers, scoped exceptions with expiration dates, and
JSON Schema for independent input validation. These are proposals, not implemented
features. Automatic account remediation is deliberately outside the initial scope.
