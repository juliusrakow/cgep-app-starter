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
          "name": "main",
          "values": {
            "versioning": [{ "enabled": true, "mfa_delete": false }],
          }
        }
      ]
    }
  }
}
test_pass if { count(s3_versioning.warn) == 0 with input as plan_pass }

plan_fail_no_versioning := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {}
        }
      ]
    }
  }
}
test_fail_no_versioning if { some msg in s3_versioning.warn with input as plan_fail_no_versioning }

plan_fail_versioning_not_enabled := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {
            "versioning": [{ "enabled": false, "mfa_delete": false }],
          }
        }
      ]
    }
  }
}
test_fail_versioning_not_enabled if { some msg in s3_versioning.warn with input as plan_fail_versioning_not_enabled }
