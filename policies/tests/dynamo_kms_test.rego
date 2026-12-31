package compliance.dynamo_kms_test

import data.compliance.dynamo_kms
import data.util.terraform
import rego.v1

plan_pass := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_dynamodb_table.intake",
					"type": "aws_dynamodb_table",
					"name": "intake",
					"values": {
						"server_side_encryption": [
							{
								"enabled": true,
								"kms_key_arn": "arn:aws:kms:us-east-1:744239592131:key/e8c6659b-3ae8-441a-a7f2-2db276ff8eff",
							},
						],
					},
				},
			],
		},
	},
}

test_valid_tag_passes if count(dynamo_kms.deny) == 0 with terraform as plan_pass

plan_fail_no_config := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_dynamodb_table.intake",
					"type": "aws_dynamodb_table",
					"name": "intake",
					"values": {},
				},
			],
		},
	},
}

test_plan_fail_no_config_fails if some msg in dynamo_kms.deny with terraform as plan_fail_no_config

plan_fail_keys_not_managed_by_kms := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_dynamodb_table.intake",
					"type": "aws_dynamodb_table",
					"name": "intake",
					"values": {
						"server_side_encryption": [
							{
								"enabled": true,
							},
						],
					},
				},
			],
		},
	},
}

test_keys_not_managed_by_kms_fails if some msg in dynamo_kms.deny with terraform as plan_fail_keys_not_managed_by_kms
