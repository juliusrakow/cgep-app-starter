package compliance.s3_https_test
import rego.v1
import data.compliance.s3_https

plan_pass := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {
            "arn": "arn:aws:s3:::acme-health-intake-tfstate-744239592131",
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
          }
        },
        {
          "address": "module.tfstate.aws_s3_bucket_policy.main",
          "mode": "managed",
          "type": "aws_s3_bucket_policy",
          "name": "main",
          "provider_name": "registry.terraform.io/hashicorp/aws",
          "schema_version": 0,
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
            "policy": "{\"Statement\":[{\"Action\":\"s3:DeleteBucket\",\"Condition\":{\"StringNotEquals\":{\"aws:PrincipalArn\":\"arn:aws:iam::744239592131:root\"}},\"Effect\":\"Deny\",\"Principal\":\"*\",\"Resource\":\"arn:aws:s3:::acme-health-intake-tfstate-744239592131\",\"Sid\":\"DenyBucketDeletion\"},{\"Action\":\"s3:*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}},\"Effect\":\"Deny\",\"Principal\":\"*\",\"Resource\":[\"arn:aws:s3:::acme-health-intake-tfstate-744239592131\",\"arn:aws:s3:::acme-health-intake-tfstate-744239592131/*\"],\"Sid\":\"DenyInsecureTransport\"}],\"Version\":\"2012-10-17\"}"
          },
        }
      ]
    }
  }
}
test_pass if { count(s3_https.deny) == 0 with input as plan_pass }

plan_fail_no_policy := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {
            "arn": "arn:aws:s3:::acme-health-intake-tfstate-744239592131",
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
          }
        },
        {
          "address": "module.tfstate.aws_s3_bucket_policy.main",
          "mode": "managed",
          "type": "aws_s3_bucket_policy",
          "name": "main",
          "provider_name": "registry.terraform.io/hashicorp/aws",
          "schema_version": 0,
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
            "policy": "{\"Statement\":[{\"Action\":\"s3:DeleteBucket\",\"Condition\":{\"StringNotEquals\":{\"aws:PrincipalArn\":\"arn:aws:iam::744239592131:root\"}},\"Effect\":\"Deny\",\"Principal\":\"*\",\"Resource\":\"arn:aws:s3:::acme-health-intake-tfstate-744239592131\",\"Sid\":\"DenyBucketDeletion\"}],\"Version\":\"2012-10-17\"}"
          },
        }
      ]
    }
  }
}
test_fail_no_policy if { some msg in s3_https.deny with input as plan_fail_no_policy }

plan_fail_objects_not_covered := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {
            "arn": "arn:aws:s3:::acme-health-intake-tfstate-744239592131",
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
          }
        },
        {
          "address": "module.tfstate.aws_s3_bucket_policy.main",
          "mode": "managed",
          "type": "aws_s3_bucket_policy",
          "name": "main",
          "provider_name": "registry.terraform.io/hashicorp/aws",
          "schema_version": 0,
          "values": {
            "bucket": "acme-health-intake-tfstate-744239592131",
            "id": "acme-health-intake-tfstate-744239592131",
            "policy": "{\"Statement\":[{\"Action\":\"s3:DeleteBucket\",\"Condition\":{\"StringNotEquals\":{\"aws:PrincipalArn\":\"arn:aws:iam::744239592131:root\"}},\"Effect\":\"Deny\",\"Principal\":\"*\",\"Resource\":\"arn:aws:s3:::acme-health-intake-tfstate-744239592131\",\"Sid\":\"DenyBucketDeletion\"},{\"Action\":\"s3:*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}},\"Effect\":\"Deny\",\"Principal\":\"*\",\"Resource\":[\"arn:aws:s3:::acme-health-intake-tfstate-744239592131\"],\"Sid\":\"DenyInsecureTransport\"}],\"Version\":\"2012-10-17\"}"
          },
        }
      ]
    }
  }
}
test_fail_objects_not_covered if { some msg in s3_https.deny with input as plan_fail_objects_not_covered }
