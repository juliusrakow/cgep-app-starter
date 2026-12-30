# METADATA
# title: Every S3 bucket uses versioning
# description: "Every S3 bucket uses versioning."
# custom:
#   control_id: a1.2
#   framework: soc2
#   severity: high
#   remediation: "Add an aws_s3_bucket_versioning resource for the bucket."

package compliance.s3_versioning

import rego.v1

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

resources[r.type] contains r if {
    some r in all_resources
}


plan_pass := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "module.tfstate.aws_s3_bucket.main",
          "type": "aws_s3_bucket",
          "name": "main",
          "values": {
            "versioning": [{ "enabled": true, "mfa_delete": false }],
          }
        }
      ]
    }
  }
}

good(bucket) if {
    some versioning in bucket.values.versioning
    versioning.enabled
}

warn contains msg if {
	some bucket in resources["aws_s3_bucket"]
    not good(bucket)
	msg := sprintf(
		"aws_s3_bucket `%s` has versioning disabled. Remediation: Enable versioning for this bucket.",
		[bucket.address],
	)
}
