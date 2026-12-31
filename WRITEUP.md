# Acme Health: GRC Engineering Capstone Write-up

## Primary framework

SOC 2 is used as the primary framework, for these reasons:

- Acme Health's platform is software as a service, which fits well into SOC 2's model.
- Enterprise customers are already asking for it. Achieving SOC 2 first before extending to other frameworks demonstrates business alignment.
- Out of the three frameworks, it is the one this GRC engineer most familiar with, resulting in higher implementation speed and greater effectiveness.

## Project plan

- [x] Orientation
- [x] New AWS account
- [x] Deploy and test
- [x] Design decisions
- [x] GRC basics
    - [x] Control selection (OSCAL)
    - [x] OSCAL component
    - [x] Policy suite scaffolding
    - [x] Evidence bucket
    - [x] Pipeline with plan, policy-check, apply-on-merge, sign, upload
    - [x] Verify an evidence bundle
- [x] Gap 1: S3 KMS
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Gap 2: DynamoDB KMS
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Gap 3: S3 HTTPS
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Gap 4: Bucket versioning
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Gap 5: Lambda VPC
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Gap 6: Lambda DLQ, tracing, concurrent executions
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Gap 7: Lambda IAM scope
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Implement CloudTrail
- [x] Gap 8: API Gateway
    - [x] Policy defined
    - [x] Policy tested (passing and failing tests)
    - [x] Policy generates warning
    - [x] Status update in writeup
    - [x] Switch policy to error
    - [x] Terraform change
    - [x] Evidence link in OSCAL
    - [x] Status update in OSCAL
    - [x] Status update in writeup
- [x] Remove gap comments
- [x] Use Terraform addresses for references in OSCAL
- [x] Reenable tfsec errors
- [ ] Add reflection to writeup
- [ ] Finish writeup
- [ ] Update readme
- [ ] Open green and red pull requests
- [ ] Double-check against submission checklist

## Control coverage

The following gaps were identified in the past. Here is their status and where they are fixed:

| ID | Gap | Where | Relevant SOC 2 control | Status (open/warn/closed) | Fixed in (Terraform/Rego/organisational) |
|---|---|---|---|---|---|
| GAP-01 | S3 uploads bucket relies on AWS-managed SSE-S3 (the 2023 default) instead of SSE-KMS with a customer CMK. PHI keys are not under customer custody. | `aws_s3_bucket.uploads` | CC6.1 *Logical access security measures* | closed | `modules/bucket/main.tf`, `s3_kms.rego` |
| GAP-02 | DynamoDB submissions table uses the AWS-owned default encryption key, not a CMK you control. | `aws_dynamodb_table.intake` | CC6.1 *Logical access security measures* | closed | `main.tf`, `dynamo_kms.rego` |
| GAP-03 | S3 uploads bucket has no policy denying non-TLS requests (no `aws:SecureTransport` deny). | `aws_s3_bucket.uploads` | CC6.7 *Data transmission protected* | closed | `modules/bucket/main.tf`, `s3_https.rego` |
| GAP-04 | S3 uploads bucket has no versioning. PHI overwrites are unrecoverable. | `aws_s3_bucket.uploads` | A1.2 *Environmental threats managed; backups tested* | closed | `modules/bucket/main.tf`, `s3_versioning.rego` |
| GAP-05 | Lambda runs in the default Lambda environment, not in the VPC the starter provisions. | `aws_lambda_function.intake` | CC6.6 *Logical access restricted from threats* | closed | `main.tf`, `lambda_compliant.rego` |
| GAP-06a | No DLQ, no X-Ray. | `aws_lambda_function.intake` | CC7.2 *Monitoring for security events* | closed | `main.tf`, `lambda_compliant.rego` |
| GAP-06b | No reserved concurrency. | `aws_lambda_function.intake` | CC7.2 *Monitoring for security events* | open (see below) | `main.tf`, `lambda_compliant.rego` |
| GAP-07 | Lambda IAM role has `dynamodb:*` and `s3:*` on the workload resources. Wildly over-broad. | `aws_iam_role_policy.lambda_inline` | CC6.3 *Termination / role change access removal* | closed | `main.tf#aws_iam_role_policy.lambda_inline`, `iam_role_policy_narrow.rego` |
| GAP-08a | API Gateway has no access logging, no throttling. | `aws_apigatewayv2_stage.default` | CC7.2 *Monitoring for security events* | closed | `main.tf#aws_apigatewayv2_stage.default`, `apigateway.rego` |
| GAP-08b | API Gateway has no WAF. | `aws_apigatewayv2_stage.default` | CC7.2 *Monitoring for security events* | open | — |

Additionally, the following controls are implemented:

- CC7.2 *Monitoring for security events* using AWS CloudTrail for logging administrative accesses. Implemented as `aws_cloudtrail.mgmt`, checked with `cloudtrail.rego`.

## Design decisions

Decision points, decisions made, and justifications.

### AWS region: `us-east-1`

Acme Health is US-based and processes healthcare data of US patients. The organisation is also pursuing US federal pilots, further motivating US-based operations. Within the US, `us-east-1` is chosen as the de-facto default region. Multi-region operation is out of scope for this project.

### Object Lock mode: `GOVERNANCE`

Soft-locking records in Governance mode is sufficient for this project. Deletion of locked records is only possible with special permission (`s3:BypassGovernanceRetention`) and is logged.

As the intake currently has no authentication, records can be inserted by anyone. A deletion option is necessary to clean up spurious records until intake authentication is implemented. Hard-locking records in Compliance mode would block that.

### Apply on merge (not after a manual approval gate)

Applying changes on merge is sufficient for the deployment workflow. Merging a change is already an active decision, giving developers control over when a change is merged. Four-eyes-approval of merge requests for non-emergency changes is assumed to be implemented a real deployment, giving control over what changes are merged.

### Single account (no separate evidence-vault account)

Having the intake workload and the evidence repository in one account is sufficient in this scenario. Access is controlled via IAM regardless of which accounts are used. Migrating to separate accounts is reserved as an option for when more workloads or administrators are added.

### <mark>Which gaps to close in Terraform versus enforce only in policy.</mark>

## How the pipeline produces evidence
<mark>Trace one run end to end: PR opened → gate → apply → sign → vault.
Name the run ID an assessor can verify.</mark>

## Trade-offs and what I'd do with another sprint
<mark>[Be specific and honest. This section earns more than a padded "everything works."]

## What I didn't get to

<mark>[Name it plainly. This costs nothing and signals judgment.]</mark>

<mark>- Patient data lifecycle, esp. retention, export for data subject access requests</mark>

### AWS Lambda concurrent execution limit

The AWS account in use has a limit of 10 concurrent executions for AWS Lambda, which also cannot be reserved for individual lambdas.
The respective Terraform configuration is commented out, and the policy gives a warning.

### Web Application Firewall (WAF)

The WAF pointed out by GAP-08 is not implemented.
Access logging and throttling are.

AWS WAF version 2, which the workload already uses, only supports REST APIs, not HTTP APIs like the workload.
Workarounds are possible but go beyond the remit of a GRC engineer (e.g. a CloudFront proxy, switching to a REST API, or downgrading the WAF version).
Support from the application team or a cloud security engineer would be needed.
