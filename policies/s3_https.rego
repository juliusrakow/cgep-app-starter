# METADATA
# title: S3 bucket can only be used with HTTPS
# description: "S3 bucket can only be used with HTTPS."
# custom:
#   control_id: cc6.7
#   framework: soc2
#   severity: high
#   remediation: "Add a bucket policy that denies requests with insecure transport."

package compliance.s3_https

import data.util.resources
import rego.v1

policy_good(bucket_id) if {
	some policy in resources.aws_s3_bucket_policy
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
	some bucket in resources.aws_s3_bucket

	# The name is unknown on a plan without state: fail closed
	not policy_good(object.get(bucket.values, "bucket", ""))
	msg := sprintf(
		"Control CC6.7: aws_s3_bucket `%s` allows requests with insecure transport (or the bucket policy is not recognised). Remediation: add bucket policy denying requests with insecure transport.",
		[bucket.address],
	)
}
