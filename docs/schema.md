# Snapshot schema 1.0

The input is one UTF-8 JSON object of at most 5 MiB. Duplicate keys and unknown
fields are rejected. Do not pass raw AWS CLI or Terraform output without mapping
it to this schema. The complete [secure fixture](../examples/secure.json) is a
working reference.

## Common semantics

| Value | Meaning |
| --- | --- |
| A known boolean or enum value | Observed configuration at capture time |
| An absent optional field or `null` | Not collected or not known |
| `[]` for a collection | Explicitly no entries in that supplied collection |
| Coverage `complete` | The collector declares that all intended resources were collected |
| Coverage `partial`, `unknown`, absent or `null` | The collection may omit resources and creates an unknown result |

Missing optional evidence does not mean false. The only special case is an
explicit `last_used_at: null` on an access key, which means the collector knows
it has never been used; omission means last-use evidence is unavailable. Use that
distinction only when the source data supports it.

Names and IDs are non-empty strings of at most 256 characters. Control characters
are rejected. Timestamps use ISO 8601 with seconds and a timezone, such as
`2026-12-29T12:00:00Z` or `2026-12-29T05:00:00-07:00`. Naive timestamps are rejected.

## Top-level object

| Field | Type | Requirement |
| --- | --- | --- |
| `schema_version` | String, exactly `1.0` | Required |
| `captured_at` | Timestamp string | Required; reference time for key age |
| `account_id` | 12-digit string | Optional; metadata only |
| `coverage` | Object | Optional; keys are the four collection names, values are `complete`, `partial`, `unknown`, or null |
| `account_public_access_block` | Block object or null | Optional; effective account settings including inherited organization controls |
| `s3_buckets` | Array | Required when its coverage is `complete`; otherwise optional |
| `security_groups` | Array | Same |
| `cloudtrails` | Array | Same |
| `iam_users` | Array | Same; root credential metadata is also represented here |

Resource identifiers are unique within their collection. At most one IAM entry
can have type `root`. Leaving out root evidence creates an unknown result, even
if the IAM collection is declared complete.

## S3 buckets and block settings

Bucket entries contain `name` (required), `public_access_block` (block object or
null), and `versioning` (`Enabled`, `Suspended`, `Disabled`, or null).

A block object accepts these four optional boolean/null fields:

| Normalized field | AWS public access block field |
| --- | --- |
| `block_public_acls` | `BlockPublicAcls` |
| `ignore_public_acls` | `IgnorePublicAcls` |
| `block_public_policy` | `BlockPublicPolicy` |
| `restrict_public_buckets` | `RestrictPublicBuckets` |

Map an observed unversioned bucket to `Disabled`, a suspended bucket to `Suspended`,
and a collection failure to an absent field or null. An error collecting versioning
must not be mapped to `Disabled`.

## Security groups

Each group contains required `id` and optional `ingress` (array or null). Each rule
represents one source. Split a raw AWS permission containing multiple CIDRs or
references into separate normalized rules.

| Rule field | Accepted values |
| --- | --- |
| `protocol` | `tcp`, `udp`, `icmp`, `icmpv6`, `all`, or their string numeric forms `6`, `17`, `1`, `58`, `-1`; absent/null is unknown |
| `from_port`, `to_port` | Integers 0–65535, with lower ≤ upper; absent/null allowed |
| `cidr` | IPv4 or IPv6 CIDR string with explicit prefix length |
| `source_security_group` | A source group identifier |
| `prefix_list_id` | An unresolved prefix-list identifier |

At most one non-null source field is allowed. Missing source data is accepted and
reported as unknown when the rule can carry an administrative port. Prefix lists
are unknown for the CIDR check; group references are not applicable to it.

For all-protocol rules, ports are irrelevant and can be omitted. The check includes
both administrative ports regardless of supplied port fields. ICMP type and code
fields are not part of the normalized schema; omit raw `FromPort`/`ToPort` values
used as ICMP type/code. ICMP is outside this check. For TCP/UDP, missing port bounds
are unknown.

CIDRs with host bits are normalized during evaluation, consistent with CIDR
network meaning. For example, `8.8.8.8/8` is evaluated as `8.0.0.0/8`.

## CloudTrail

Each entry contains required `name` and optional `is_logging` (boolean or null).
Map the flag from `GetTrailStatus.IsLogging` for the scope you collected.
Use a distinct name or ARN for each trail; duplicate entries are rejected.

This schema does not represent event data stores, event selectors, regional
coverage or delivery errors. A complete empty `cloudtrails` array means no trails
in the declared scope and produces a finding, not a claim that Event history is absent.

## IAM

Each entry contains:

| Field | Meaning |
| --- | --- |
| `name` | Required unique label |
| `type` | Required `user` or `root` |
| `console_enabled` | Boolean/null, whether console credentials remain enabled |
| `mfa_enabled` | Boolean/null, observed MFA state |
| `access_keys` | Array/null of key metadata, no secrets |

Represent centrally removed root console credentials with `console_enabled: false`.
The console MFA check then becomes not applicable. Do not infer that absence from
an export means credentials were removed.

An access key entry contains required `id`, optional `status` (`Active`, `Inactive`,
or null), optional `created_at` (timestamp/null), and optional `last_used_at`
(timestamp/null). Use a harmless key label for shared samples. No private key,
secret access key, session token or password field is accepted.

Key timestamps cannot be later than capture time. Last use cannot precede creation.
Inactive keys do not run the active age/inactivity checks. Missing key status
keeps those checks unknown. When last use is explicitly null, inactivity is
measured from creation time, if creation time is known.

## Collector mapping notes

The repository does not supply a collector. A collector should retain collection
errors separately, normalize values deliberately and mark partial coverage when
permissions or regions are missing. Consult the current AWS response definitions
for your export source. Missing optional AWS response fields can have specific
service meanings; this tool does not guess those meanings.

The [check references](checks.md#primary-references) describe the service behavior
behind the normalized data. The input file is not a trusted attestation of that behavior.
