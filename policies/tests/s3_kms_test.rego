package compliance.s3_kms_test

import data.compliance.s3_kms
import data.util.terraform
import rego.v1

plan_pass := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"type": "aws_s3_bucket",
					"address": "aws_s3_bucket.uploads",
					"name": "uploads",
					"values": {
						"bucket": "acme-health-intake-uploads-3bf82f6c",
					},
				},
				{
					"type": "aws_s3_bucket_server_side_encryption_configuration",
					"values": {
						"bucket": "acme-health-intake-uploads-3bf82f6c",
						"rule": [
							{
								"apply_server_side_encryption_by_default": [
									{
										"kms_master_key_id": "arn:aws:kms:us-east-1:744239592131:key/e9e40b61-0a14-40bc-9481-5a01980386c7",
										"sse_algorithm": "aws:kms",
									},
								],
								"bucket_key_enabled": true,
							},
						],
					},
				},
			],
		},
	},
}

test_valid_tag_passes if count(s3_kms.deny) == 0 with terraform as plan_pass

plan_fail_no_config := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"type": "aws_s3_bucket",
					"address": "aws_s3_bucket.uploads",
					"name": "uploads",
					"values": {
						"bucket": "acme-health-intake-uploads-3bf82f6c",
					},
				},
			],
		},
	},
}

test_plan_fail_no_config_fails if some msg in s3_kms.deny with terraform as plan_fail_no_config

plan_fail_keys_not_managed_by_kms := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"type": "aws_s3_bucket",
					"address": "aws_s3_bucket.vault",
					"name": "vault",
					"values": {
						"bucket": "acme-health-intake-evidence-vault-3bf82f6c",
					},
				},
				{
					"type": "aws_s3_bucket_server_side_encryption_configuration",
					"values": {
						"bucket": "acme-health-intake-evidence-vault-3bf82f6c",
						"rule": [
							{
								"apply_server_side_encryption_by_default": [
									{"kms_master_key_id": "", "sse_algorithm": "AES256"},
								],
								"bucket_key_enabled": false,
							},
						],
					},
				},
			],
		},
	},
}

test_keys_not_managed_by_kms_fails if some msg in s3_kms.deny with terraform as plan_fail_keys_not_managed_by_kms

plan_fail_unknown_name.planned_values.root_module.resources := [{"address": "aws_s3_bucket.new", "type": "aws_s3_bucket", "values": {}}]

test_fail_unknown_name if count(s3_kms.deny) == 1 with terraform as plan_fail_unknown_name
