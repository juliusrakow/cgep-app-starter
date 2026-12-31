# METADATA
# title: Every DynamoDB table uses customer-managed keys
# description: "Every DynamoDB table uses customer-managed keys."
# custom:
#   control_id: cc6.1
#   framework: soc2
#   severity: high
#   remediation: "Add an `server_side_encryption_configuration` block using an AWS KMS key."

package compliance.dynamo_kms

import data.util.resources
import rego.v1

encryption_good(table) if {
	some sse in table.values.server_side_encryption
	sse.enabled
	sse.kms_key_arn != ""
}

deny contains msg if {
	some r in resources.aws_dynamodb_table
	not encryption_good(r)
	msg := sprintf(
		"Control CC6.1: aws_dynamodb_table `%s` has no `server_side_encryption_configuration` or it is misdefined. Remediation: add SSE configuration block.",
		[r.address],
	)
}
