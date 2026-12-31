package compliance.cloudtrail_test

import data.compliance.cloudtrail
import data.util.terraform
import rego.v1

plan_pass.planned_values.root_module.resources := [
	{
		"address": "aws_cloudtrail.mgmt",
		"type": "aws_cloudtrail",
		"values": {},
	},
]

test_pass if count(cloudtrail.deny) == 0 with terraform as plan_pass

plan_fail_no_cloud_trail.planned_values.root_module.resources := []
test_fail_no_cloud_trail if some msg in cloudtrail.deny with terraform as plan_fail_no_cloud_trail
