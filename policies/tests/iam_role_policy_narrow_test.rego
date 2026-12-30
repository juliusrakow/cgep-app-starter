package compliance.iam_role_policy_narrow_test
import rego.v1
import data.compliance.iam_role_policy_narrow

plan_pass.planned_values.root_module.resources := [
  {
    "address": "aws_iam_role_policy.gate",
    "type": "aws_iam_role_policy",
    "values": {
      "id": "cgep-grc-gate:gate",
      "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Action\":\"s3:PutObject\",\"Effect\":\"Allow\",\"Resource\":\"arn:aws:s3:::acme-health-intake-evidence-vault-3bf82f6c/runs/*\"},{\"Action\":[\"s3:PutObject\",\"s3:DeleteObject\"],\"Effect\":\"Allow\",\"Resource\":\"arn:aws:s3:::acme-health-intake-tfstate-744239592131/cgep-app-starter/terraform.tfstate.tflock\"}]}",
      "role": "cgep-grc-gate"
    }
  }
]
test_pass if { count(iam_role_policy_narrow.deny) == 0 with input as plan_pass }

plan_fail_too_broad.planned_values.root_module.resources := [
  {
    "address": "aws_iam_role_policy.lambda_inline",
    "type": "aws_iam_role_policy",
    "values": {
      "id": "acme-health-intake-lambda-3bf82f6c:intake-data-access",
      "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Action\":\"dynamodb:*\",\"Effect\":\"Allow\",\"Resource\":\"arn:aws:dynamodb:us-east-1:744239592131:table/acme-health-intake-submissions-3bf82f6c\"},{\"Action\":\"s3:*\",\"Effect\":\"Allow\",\"Resource\":[\"arn:aws:s3:::acme-health-intake-uploads-3bf82f6c\",\"arn:aws:s3:::acme-health-intake-uploads-3bf82f6c/*\"]},{\"Action\":[\"kms:Decrypt\",\"kms:GenerateDataKey\"],\"Effect\":\"Allow\",\"Resource\":\"arn:aws:kms:us-east-1:744239592131:key/e8c6659b-3ae8-441a-a7f2-2db276ff8eff\"}]}",
      "role": "acme-health-intake-lambda-3bf82f6c"
    }
  }
]
test_fail_too_broad if { some msg in iam_role_policy_narrow.deny with input as plan_fail_too_broad }
