# cgep-app-starter

> Patient Intake API for "Acme Health". The completed project for my **CGE-P capstone**.

## What this is

A minimal AWS workload: VPC, Lambda, API Gateway, DynamoDB, S3. It ingests patient intake submissions over HTTPS.

This repository started out non-compliant on purpose but has been made compliant.
This is a fork from [GRCEngClub/cgep-app-starter](https://github.com/GRCEngClub/cgep-app-starter).

## Prerequisites

To deploy and test:

- An AWS sandbox account and an AWS CLI v2 profile with administrator access
- Terraform 1.10 or later
- `make`, `bash`, `curl`, and `python3`

To verify evidence, policies, and OSCAL files:

- Cosign (tested with 3.1.7)
- OPA (tested with 1.23.3) and Conftest (tested with 0.71.1)
- compliance-trestle (tested with 5.2.2)

## How to verify and grade

### 1. Know what to expect

Start with the write-up (WRITEUP.md) to:

- Get an overview
- See what is implemented and what is not
- Trace the design decisions and trade-offs

### 2. Sample the gaps and verify the check and the fix

Pick a gap from the table in the write-up and check that

- the given policy checks for the gap
- the policy is tested (`tests/*_test.rego` for `*.rego` in `policies/`)
- the Terraform resource has been changed and the gap is actually closed

### 3. Verify the pipeline design and passed and failed executions

Open `.github/workflows/grc-gate.yml` to check that the pipeline has the required stages for Plan, Check, Apply, Sign, and Upload.
Then find the passing and failing pull requests and their related pipeline runs in the write-up (or directly in the repository) and assess their pipeline logs.

### 4. Verify an evidence bundle

Pick a pipeline run from the last 30 days (e.g. the one for the passing pull request from the write-up).
Check the logs to find the evidence bundle.
Download and verify the evidence bundle from S3 using the `verify-evidence.sh` script:

```bash
bash scripts/verify-evidence.sh <run_id> --vault acme-health-intake-evidence-vault-3bf82f6c
```

If it says `CHAIN INTACT`, the evidence checks out.

Without access to the AWS account, download the `grc-evidence-<run_id>` artifact from the run (kept for 90 days) and check the hash and signature in its folder. Object Lock retention can only be checked with AWS access.

### 5. Verify the documentation in OSCAL

Open `oscal/components/component-definition.json` and verify that the components match the deployment.
A policy also checks for this.
Pick a component with an implemented control (e.g. for CloudTrail).
Verify the status by checking if it is implemented in the linked Terraform resources.
Verify the linked evidence bundle as described above.

Validate the OSCAL files with trestle after adding them to the trestle file structure (not committed as part of this repository).

### 6. Deploy and poke around as needed

Deploy the repository for any further assessment using the steps below:

```bash
git clone https://github.com/juliusrakow/cgep-app-starter
cd cgep-app-starter

# Confirm you're authenticated to the right account:
make creds AWS_PROFILE=<your-sandbox-profile>

# Use your local state instead of my S3 state bucket
printf 'terraform {\n  backend "local" {}\n}\n' > terraform/backend_override.tf

make deploy AWS_PROFILE=<your-sandbox-profile>
make test    AWS_PROFILE=<your-sandbox-profile>
```

Deploy fails if your account already has a GitHub OIDC provider.

Expected output of `make test`:

```json
{
    "submission_id": "f1e3...",
    "status": "received"
}
```

When you're done exploring: `make destroy`.
This will delete everything in the deployment except the protected or non-empty buckets.

## License

MIT.
