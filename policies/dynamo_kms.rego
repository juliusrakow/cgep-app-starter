# METADATA
# title: Every DynamoDB table uses customer-managed keys
# description: "Every DynamoDB table uses customer-managed keys."
# custom:
#   control_id: cc6.1
#   framework: soc2
#   severity: high
#   remediation: "Add an `server_side_encryption_configuration` block using an AWS KMS key."

package compliance.dynamo_kms

import rego.v1

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

resources[r.type] contains r if {
    some r in all_resources
}

encryption_good(table) if {
    some sse in table.values.server_side_encryption
    sse.enabled
    sse.kms_key_arn != ""
}

# plan_pass := {
#   "planned_values": {
#     "root_module": {
#       "resources": [
#         {
#           "address": "aws_dynamodb_table.intake",
#           "type": "aws_dynamodb_table",
#           "name": "intake",
#           "values": {
#             "server_side_encryption": [
#               {
#                 "enabled": true,
#                 "kms_key_arn": "arn:aws:kms:us-east-1:744239592131:key/e8c6659b-3ae8-441a-a7f2-2db276ff8eff"
#               }
#             ]
#           }
#         }
#       ]
#     }
#   }
# }

warn contains msg if {
	some r in resources["aws_dynamodb_table"]
    not encryption_good(r)
	msg := sprintf(
		"aws_dynamodb_table `%s` has no `server_side_encryption_configuration` or it is misdefined. Remediation: add SSE configuration block.",
		[r.address],
	)
}
