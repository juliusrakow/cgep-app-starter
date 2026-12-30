# METADATA
# title: Every S3 bucket uses customer-managed keys
# description: "Every S3 bucket uses customer-managed keys."
# custom:
#   control_id: cc6.1
#   framework: soc2
#   severity: high
#   remediation: "Add an `aws_s3_bucket_server_side_encryption_configuration` resource using an AWS KMS key."

package compliance.s3_kms

import rego.v1

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

resources[r.type] contains r if {
    some r in all_resources
}

encryption_good(bucket_id) if {
    some conf in resources["aws_s3_bucket_server_side_encryption_configuration"]
    conf.values.bucket == bucket_id
    some rule in conf.values.rule
    some sse in rule.apply_server_side_encryption_by_default
    sse.kms_master_key_id != ""
    sse.sse_algorithm == "aws:kms"
}

deny contains msg if {
	some bucket in resources["aws_s3_bucket"]
    not encryption_good(bucket.values.bucket)
	msg := sprintf(
		"aws_s3_bucket `%s` has no `aws_s3_bucket_server_side_encryption_configuration` or it is misdefined. Remediation: add SSE configuration referencing this bucket.",
		[bucket.address],
	)
}
