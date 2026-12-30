# METADATA
# title: S3 bucket can only be used with HTTPS
# description: "S3 bucket can only be used with HTTPS."
# custom:
#   control_id: cc6.7
#   framework: soc2
#   severity: high
#   remediation: "Add a bucket policy that denies requests with insecure transport."

package compliance.s3_https

import rego.v1

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

resources[r.type] contains r if {
    some r in all_resources
}

policy_good(bucket_id) if {
    some policy in resources["aws_s3_bucket_policy"]
    policy.values.bucket == bucket_id
    some statement in json.unmarshal(policy.values.policy).Statement
    statement.Action == "s3:*"
    statement.Condition.Bool["aws:SecureTransport"] == "false"
    statement.Effect == "Deny"
    statement.Principal == "*"
    $"arn:aws:s3:::{bucket_id}" in statement.Resource
    $"arn:aws:s3:::{bucket_id}/*" in statement.Resource
}

deny contains msg if {
	some bucket in resources["aws_s3_bucket"]
    not policy_good(bucket.values.bucket)
	msg := sprintf(
		"aws_s3_bucket `%s` allows requests with insecure transport (or the bucket policy is not recognised). Remediation: add bucket policy denying requests with insecure transport.",
		[bucket.address],
	)
}
