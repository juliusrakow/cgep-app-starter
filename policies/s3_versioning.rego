# METADATA
# title: Every S3 bucket uses versioning
# description: "Every S3 bucket uses versioning."
# custom:
#   control_id: a1.2
#   framework: soc2
#   severity: high
#   remediation: "Add an aws_s3_bucket_versioning resource for the bucket."

package compliance.s3_versioning

import data.util.resources
import rego.v1

good(bucket_id) if {
	some vers in resources.aws_s3_bucket_versioning
	vers.values.bucket == bucket_id
	some conf in vers.values.versioning_configuration
	conf.status == "Enabled"
}

deny contains msg if {
	some bucket in resources.aws_s3_bucket

	# The name is unknown on a plan without state: fail closed
	not good(object.get(bucket.values, "bucket", ""))
	msg := sprintf(
		"Control A1.2: aws_s3_bucket `%s` has versioning disabled. Remediation: Enable versioning for this bucket.",
		[bucket.address],
	)
}
