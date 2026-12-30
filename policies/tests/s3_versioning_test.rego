package compliance.s3_versioning_test
import rego.v1
import data.compliance.s3_versioning

plan_pass := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
          }
        },
        {
          "address": "module.tfstate.aws_s3_bucket_versioning.main",
          "type": "aws_s3_bucket_versioning",
          "name": "main",
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
            "versioning_configuration": [
              { "mfa_delete": "", "status": "Enabled" }
            ]
          },
        }
      ]
    }
  }
}
test_pass if { count(s3_versioning.deny) == 0 with input as plan_pass }

plan_fail_no_versioning := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
          }
        }
      ]
    }
  }
}
test_fail_no_versioning if { some msg in s3_versioning.deny with input as plan_fail_no_versioning }

plan_fail_versioning_not_enabled := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
          }
        },
        {
          "address": "module.tfstate.aws_s3_bucket_versioning.main",
          "type": "aws_s3_bucket_versioning",
          "name": "main",
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
            "versioning_configuration": [
              { "mfa_delete": "", "status": "Disabled" }
            ]
          },
        }
      ]
    }
  }
}
test_fail_versioning_not_enabled if { some msg in s3_versioning.deny with input as plan_fail_versioning_not_enabled }
