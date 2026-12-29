# Cloud posture review

Snapshot: 2026-12-29T12:00:00Z

Offline review of supplied normalized evidence. No live AWS connection, reachability test, remediation or compliance attestation.

Checks: 18 | Failed: 13 | Unknown: 0 | Passed: 5 | Not applicable: 0

The exit threshold is separate from the report. Lower-severity failures remain visible.

## Review policy

| Setting | Value |
| --- | ---: |
| max\_key\_age\_days | 90 |
| max\_unused\_days | 90 |
| broad\_ipv4\_prefix | 8 |
| broad\_ipv6\_prefix | 32 |

## Check results

| Status | Severity | Rule | Resource | Check |
| --- | --- | --- | --- | --- |
| pass | info | CPA-DATA-001 | s3\_buckets | Inventory coverage declaration |
| pass | info | CPA-DATA-001 | security\_groups | Inventory coverage declaration |
| pass | info | CPA-DATA-001 | cloudtrails | Inventory coverage declaration |
| pass | info | CPA-DATA-001 | iam\_users | Inventory coverage declaration |
| fail | high | CPA-S3-001 | example-review-bucket | Effective block\_public\_acls |
| fail | high | CPA-S3-002 | example-review-bucket | Effective ignore\_public\_acls |
| fail | high | CPA-S3-003 | example-review-bucket | Effective block\_public\_policy |
| fail | high | CPA-S3-004 | example-review-bucket | Effective restrict\_public\_buckets |
| fail | medium | CPA-S3-005 | example-review-bucket | S3 versioning enabled |
| fail | high | CPA-NET-001 | sg-example-review/ingress/0 | Broad administrative ingress |
| fail | high | CPA-NET-001 | sg-example-review/ingress/1 | Broad administrative ingress |
| fail | high | CPA-LOG-001 | example-paused-trail | CloudTrail logging state |
| fail | critical | CPA-IAM-001 | root | Console credentials protected by MFA |
| fail | critical | CPA-IAM-003 | root/example-root-key | Active root access key |
| fail | medium | CPA-IAM-004 | root/example-root-key | Active key age review |
| fail | medium | CPA-IAM-005 | root/example-root-key | Unused active key review |
| fail | high | CPA-IAM-001 | example-console-user | Console credentials protected by MFA |
| pass | high | CPA-IAM-002 | example-console-user | Access key inventory |

## Findings and missing evidence

### CPA-S3-001: example-review-bucket

Status: fail. Severity: high.

Evidence: {&quot;account&quot;: false, &quot;bucket&quot;: false, &quot;effective&quot;: false}

Review public access requirements and enable the relevant block at the bucket or effective account level. A disabled flag alone does not prove the bucket is public.

[AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

### CPA-S3-002: example-review-bucket

Status: fail. Severity: high.

Evidence: {&quot;account&quot;: false, &quot;bucket&quot;: false, &quot;effective&quot;: false}

Review public access requirements and enable the relevant block at the bucket or effective account level. A disabled flag alone does not prove the bucket is public.

[AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

### CPA-S3-003: example-review-bucket

Status: fail. Severity: high.

Evidence: {&quot;account&quot;: false, &quot;bucket&quot;: false, &quot;effective&quot;: false}

Review public access requirements and enable the relevant block at the bucket or effective account level. A disabled flag alone does not prove the bucket is public.

[AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

### CPA-S3-004: example-review-bucket

Status: fail. Severity: high.

Evidence: {&quot;account&quot;: false, &quot;bucket&quot;: false, &quot;effective&quot;: false}

Review public access requirements and enable the relevant block at the bucket or effective account level. A disabled flag alone does not prove the bucket is public.

[AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

### CPA-S3-005: example-review-bucket

Status: fail. Severity: medium.

Evidence: {&quot;versioning&quot;: &quot;Suspended&quot;}

Assess recovery requirements and enable versioning where appropriate; review lifecycle cost and restore procedures. Versioning alone is not an immutable backup.

[AWS documentation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)

### CPA-NET-001: sg-example-review/ingress/0

Status: fail. Severity: high.

Evidence: {&quot;administrative\_ports&quot;: \[22\], &quot;interpretation&quot;: &quot;The source meets the configured broad public CIDR threshold.&quot;, &quot;rule&quot;: {&quot;cidr&quot;: &quot;0.0.0.0/0&quot;, &quot;from\_port&quot;: 0, &quot;protocol&quot;: &quot;tcp&quot;, &quot;to\_port&quot;: 1024}}

Restrict administrative access to intended sources or a managed session path. Check routes, resource attachments, NACLs and application controls separately.

[AWS documentation](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

### CPA-NET-001: sg-example-review/ingress/1

Status: fail. Severity: high.

Evidence: {&quot;administrative\_ports&quot;: \[22, 3389\], &quot;interpretation&quot;: &quot;The source meets the configured broad public CIDR threshold.&quot;, &quot;rule&quot;: {&quot;cidr&quot;: &quot;::/0&quot;, &quot;protocol&quot;: &quot;-1&quot;}}

Restrict administrative access to intended sources or a managed session path. Check routes, resource attachments, NACLs and application controls separately.

[AWS documentation](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)

### CPA-LOG-001: example-paused-trail

Status: fail. Severity: high.

Evidence: {&quot;is\_logging&quot;: false}

Check the trail&\#x27;s status, delivery errors, event selectors and regional scope. A true logging flag does not establish delivery or comprehensive event coverage.

[AWS documentation](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html)

### CPA-IAM-001: root

Status: fail. Severity: critical.

Evidence: {&quot;console\_enabled&quot;: true, &quot;identity\_type&quot;: &quot;root&quot;, &quot;mfa\_enabled&quot;: false}

Prefer federation for human users and require MFA where console credentials remain. A root identity with removed console credentials is not failed by this check.

[AWS documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

### CPA-IAM-003: root/example-root-key

Status: fail. Severity: critical.

Evidence: {&quot;status&quot;: &quot;Active&quot;}

Replace root access key use with appropriate temporary role credentials and remove root keys after a controlled transition.

[AWS documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/root-user-best-practices.html)

### CPA-IAM-004: root/example-root-key

Status: fail. Severity: medium.

Evidence: {&quot;age\_days&quot;: 727.0, &quot;basis&quot;: &quot;created\_at&quot;, &quot;created\_at&quot;: &quot;2025-01-01T12:00:00Z&quot;, &quot;last\_used\_at&quot;: null, &quot;last\_used\_recorded&quot;: true, &quot;status&quot;: &quot;Active&quot;, &quot;threshold\_days&quot;: 90}

Review ownership and use; remove unused credentials after checking dependencies and prefer temporary roles. Age limits are local review policy, not universal AWS requirements.

[AWS documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

### CPA-IAM-005: root/example-root-key

Status: fail. Severity: medium.

Evidence: {&quot;age\_days&quot;: 727.0, &quot;basis&quot;: &quot;created\_at (last\_used\_at explicitly null: never used)&quot;, &quot;created\_at&quot;: &quot;2025-01-01T12:00:00Z&quot;, &quot;last\_used\_at&quot;: null, &quot;last\_used\_recorded&quot;: true, &quot;status&quot;: &quot;Active&quot;, &quot;threshold\_days&quot;: 90}

Review ownership and use; remove unused credentials after checking dependencies and prefer temporary roles. Age limits are local review policy, not universal AWS requirements.

[AWS documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)

### CPA-IAM-001: example-console-user

Status: fail. Severity: high.

Evidence: {&quot;console\_enabled&quot;: true, &quot;identity\_type&quot;: &quot;user&quot;, &quot;mfa\_enabled&quot;: false}

Prefer federation for human users and require MFA where console credentials remain. A root identity with removed console credentials is not failed by this check.

[AWS documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
