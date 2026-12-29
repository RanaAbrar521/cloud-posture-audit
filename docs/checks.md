# Check definitions

This is an explicit local review policy, not an implementation of a compliance
framework. Rule IDs are stable within input/report schema 1.0.

| Rule | Condition for failure | Severity |
| --- | --- | --- |
| `CPA-DATA-001` | No failure state; incomplete collection is unknown | Info |
| `CPA-S3-001` | Effective `block_public_acls` is false | High |
| `CPA-S3-002` | Effective `ignore_public_acls` is false | High |
| `CPA-S3-003` | Effective `block_public_policy` is false | High |
| `CPA-S3-004` | Effective `restrict_public_buckets` is false | High |
| `CPA-S3-005` | Versioning is `Disabled` or `Suspended` | Medium |
| `CPA-NET-001` | TCP/UDP or all-protocol ingress includes 22 or 3389 from a broad public CIDR under local policy | High |
| `CPA-LOG-001` | A supplied trail has `is_logging: false`, or complete trail inventory is empty | High |
| `CPA-IAM-001` | Enabled console credentials have MFA explicitly disabled | High; critical for root |
| `CPA-IAM-002` | No failure state; missing key inventory is unknown | High |
| `CPA-IAM-003` | An active root access key is present | Critical |
| `CPA-IAM-004` | An active key's age exceeds the review threshold | Medium |
| `CPA-IAM-005` | An active key's last use, or known-never-used creation time, exceeds the inactivity threshold | Medium |
| `CPA-IAM-006` | No failure state; omitted root identity metadata is unknown | Info |

## Evidence logic

S3 checks combine each observed bucket flag with the effective account flag:

| Account | Bucket | Effective review result |
| --- | --- | --- |
| True | Any value | Pass |
| Any value | True | Pass |
| False | False | Fail |
| False or unknown | Unknown or false, with at least one unknown | Unknown |

The account flag must include inherited organization protections. This models only
the supplied block settings. It does not analyze actual ACLs, bucket policies,
access points or cross-account grants. A failing flag warrants review but does not
establish that a bucket is public. AWS explains how the settings interact in its
[Block Public Access guide](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html).

Versioning is treated as a recovery capability worth reviewing. AWS describes how
it retains prior object versions, but versioning alone does not establish backup
isolation or prevent authorized permanent deletion. The preference to flag every
unversioned bucket is this tool's policy, and may be inappropriate for disposable
data. See [S3 Versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html).

## Administrative ingress

The check examines inclusive port ranges for SSH 22 and RDP 3389 in TCP, UDP and
all-protocol rules. Numeric string protocol aliases are recognized. All-protocol
rules include both ports regardless of supplied port fields. ICMP is not evaluated.
AWS recommends restricting administrative ingress to intended source ranges;
see [security group basics and best practices](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html).

The default policy defines broad as IPv4 prefix length ≤8 or IPv6 prefix length ≤32.
These are project-specific review thresholds. This intentionally catches very wide
external ranges as well as unrestricted sources. Internal, special-use and sample
ranges listed in `audit.py` are excluded only if the entire source network falls
inside an exclusion. A large source that merely includes some private addresses
still warrants review if it spans public space.

The exclusions are an inspectable heuristic, not a complete IANA allocation
database. This tool does not resolve prefix lists, security group membership,
routes, NACLs, endpoint configuration or host firewalls. Passing this check means
only that the supplied source did not meet the configured broad-CIDR policy.

## Logging and credentials

`IsLogging` is a trail status signal, not proof of event delivery or complete audit
coverage. An empty trail inventory does not rule out Event history or event data
stores. See [GetTrailStatus](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html)
and [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events-console.html).

IAM age/inactivity limits default to 90 days for a review workflow. AWS recommends
temporary credentials where possible, MFA for applicable identities, and reviewing
unused credentials. It does not make these project-specific 90-day thresholds a
universal requirement. An old active key is therefore a review item, not proof of
compromise. See [IAM best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html).

Root access keys receive higher priority because of the root identity's authority.
Root accounts with centrally removed console credentials are not failed merely
because MFA is absent. See [root user best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html).

## Primary references

References reviewed during the initial implementation on December 29, 2026:

- [S3 PublicAccessBlockConfiguration](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PublicAccessBlockConfiguration.html)
- [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [S3 Versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)
- [VPC security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)
- [CloudTrail GetTrailStatus](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html)
- [CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events-console.html)
- [IAM security best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [Root user best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)

The code and documentation paraphrase service behavior. AWS names and links
identify the reviewed services, not sponsorship or certification.
