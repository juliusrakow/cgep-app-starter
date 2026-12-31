# Acme Health: GRC Engineering Capstone Write-up

## Primary framework

SOC 2 is used as the primary framework, for these reasons:

- Acme Health's platform is software as a service, which fits well into SOC 2's model.
- Enterprise customers are already asking for it. Achieving SOC 2 first before extending to other frameworks demonstrates business alignment.
- Out of the three frameworks, it is the one this GRC engineer is most familiar with, resulting in higher implementation speed and greater effectiveness.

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

- CC7.2 *Monitoring for security events* using AWS CloudTrail for logging administrative access. Implemented as `aws_cloudtrail.mgmt`, checked with `cloudtrail.rego`.

## Design decisions

Decision points, decisions made, and justifications.

### Tool choices

These tools were chosen as best in class and match what the lab uses:

- Terraform: Infrastructure as code gives change control where clicking in the console does not.
- GitHub Actions: Tests and deployments are run predictably on every code change, not just sometimes on individual laptops.
- Conftest: Tests OPA policies against data input, simpler to use.
- Tfsec: Scans Terraform configuration for common vulnerabilities. Good set of default policies.
- OPA: Declarative checking of policies against data input.
- Cosign: Signatures with a root of trust, timestamps, and a public ledger.
- Trestle: Structured OSCAL handling. The validation detects drift from the OSCAL schema.

If I would adjust the tools, I'd consider:

- Replacing Tfsec with Trivy.
- Upgrading OPA to use Rego version 2.
- Embracing Trestle's directory structure or looking for an alternative.
- Using cloud-provider-native policies like AWS's Service Control Policies before reaching for OPA.

The other tools are good enough.

### AWS region: `us-east-1`

Acme Health is US-based and processes healthcare data of US patients. The organisation is also pursuing US federal pilots, further motivating US-based operations. Within the US, `us-east-1` is chosen as the de-facto default region. Multi-region operation is out of scope for this project.

### Object Lock mode: `GOVERNANCE`

Soft-locking records in Governance mode is sufficient for this project. Deletion of locked records is only possible with special permission (`s3:BypassGovernanceRetention`).

### Apply on merge (not after a manual approval gate)

Applying changes on merge is sufficient for the deployment workflow. Merging a change is already an active decision, giving developers control over when a change is merged. Four-eyes approval of pull requests for non-emergency changes is assumed to be implemented in a real deployment, giving control over what changes are merged.

### Single account (no separate evidence-vault account)

Having the intake workload and the evidence repository in one account is sufficient in this scenario. Access is controlled via IAM regardless of which accounts are used. Migrating to separate accounts is reserved as an option for when more workloads or administrators are added.

### Which gaps to close in Terraform versus enforce only in policy

All closed gaps followed the same process:

1. Write a policy to generate warnings
2. Test the policy
3. Fix the findings in Terraform
4. Switch policy to error

Consequently, all completed gaps have both a continuously enforcing policy *and* the fix in Terraform.

## How the pipeline produces evidence

Let's use [this pull request](https://github.com/juliusrakow/cgep-app-starter/pull/1) with [this run](https://github.com/juliusrakow/cgep-app-starter/actions/runs/52998854918/job/164099691857) as an example.

The pipeline is executed for every push to main (pushes to main would be reserved for emergency changes in a real repository) and for every pull request, so for every relevant code change.

The following tests are executed:

1. Policies are tested with their own unit tests to spot broken policies: `PASS: 29/29`
2. Terraform files are validated and compared against the deployment: `Plan: 0 to add, 1 to change, 0 to destroy.`
3. The planned deployment state is checked against the policies: `conftest: PASS`
4. The planned deployment state is checked with a configuration vulnerability scanner: `No problems detected!`

Any test failure will later lead to a failing pipeline.
Warnings are acceptable.
The deployment is not changed at this stage.

The results from all tests (except the policy unit tests) are gathered.
The pipeline is authenticated by GitHub and Sigstore to sign the evidence file.
The signature is recorded in a public ledger at the signature time.
Together, these prove the authenticity, integrity, and timeliness of the evidence bundle.

The evidence bundle is then uploaded to an S3 bucket with object lock, meaning it can't be deleted for 30 days, giving preservation:

- s3://acme-health-intake-evidence-vault-3bf82f6c/runs/52998854918/evidence-52998854918-d22f2b3558d57a3bf0b09ac3714ade246c7986e0.tar.gz
- s3://acme-health-intake-evidence-vault-3bf82f6c/runs/52998854918/evidence-52998854918-d22f2b3558d57a3bf0b09ac3714ade246c7986e0.tar.gz.sha256
- s3://acme-health-intake-evidence-vault-3bf82f6c/runs/52998854918/evidence-52998854918-d22f2b3558d57a3bf0b09ac3714ade246c7986e0.tar.gz.sig.bundle

If all tests pass and the pipeline is executed on the main branch, Terraform changes the deployment to match the planned state (not part of a pull request run).

See [this pull request](https://github.com/juliusrakow/cgep-app-starter/pull/3) and [this run](https://github.com/juliusrakow/cgep-app-starter/actions/runs/53000148270/job/164104012862?pr=3) for a failing example.

## Trade-offs

### Policies before fixes: worthwhile

Setting up policies first to give warnings before fixing the findings and enforcing the policies is a worthwhile approach, even if it costs significant time.
The benefits are similar to test-driven development:

- There is more assurance that policies actually check what they are intended to check.
- Policies can be introduced gradually with remediation hints available from day one.
- All GRC-driven improvements can be traced back to a policy, which can be traced back to a control.

### Reimplementing common checks in custom policies: not worthwhile

State-of-the-art tools are available for Terraform configuration checking.
Tfsec covers most, if not all, the manually implemented checks in this repository.
Reimplementing the same checks manually, incompletely, and without prioritisation duplicates effort and is less effective (but helpful for learning).
Standard tools should be used for standard use cases.
Custom policies provide value when used for organisation-specific checks (OSCAL-Terraform correspondence with `oscal_terraform_links.rego`).

### Working alone instead of relying on cloud security engineers: Not worthwhile

Trying to implement AWS best practices without much AWS experience takes effort and leads to mistakes.
An organisation mature enough to use Terraform for their cloud deployments must have specialist cloud security engineers.
GRC engineers should focus on governance, risk, and compliance, collaborating with security engineers for actual cloud security controls.

GAP-08 is not completely closed because expertise with different versions of AWS's web application firewall was missing.

### Working like it's 2023: Not worthwhile

For this project, AI was used only for occasional debugging, snippets, and explanations.
All substantial changes were performed manually to ensure actual understanding.
Writing Terraform configurations, Rego policies, and deployment scripts is well within the range of current AI models.
Appropriately using AI makes GRC engineers more effective.

## What I'd do with another sprint

- Raise the Lambda concurrency quota and close GAP-06b.
- Add a WAF through CloudFront (ideally with a cloud security engineer).
- Move the evidence vault to a separate account and switch to COMPLIANCE mode.
- See what custom policies are covered by Tfsec and delete them. And switch to Trivy.
- Check policies not just against planned values on changes, but continuously against the deployed state.
- Improve policies on a fresh deploy (i.e. no Terraform state).

## What I didn't get to

### Patient data lifecycle

Patient data lifecycle management is a gap.
Personal data (especially special categories of it) needs to have not just a defined retention period but a whole managed lifecycle in line with data protection requirements (e.g. HIPAA, GDPR).
Support from the data owner is needed to determine the data lifecycle and e.g. treatment of data subject access requests.

### AWS Lambda concurrent execution limit

The AWS account in use has a limit of 10 concurrent executions for AWS Lambda, which also cannot be reserved for individual lambdas.
The respective Terraform configuration is commented out, and the policy gives a warning.

### Web Application Firewall (WAF)

The WAF pointed out by GAP-08 is not implemented.
Access logging and throttling are.

AWS WAF version 2 only supports REST APIs, not HTTP APIs like the workload.
Workarounds are possible but go beyond the remit of a GRC engineer (e.g. a CloudFront proxy, switching to a REST API, or downgrading the WAF version).
Support from the application team or a cloud security engineer would be needed.
