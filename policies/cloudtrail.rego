# METADATA
# title: CloudTrail is enabled
# description: "An AWS CloudTrail resource exists. Configuration is not checked further."
# custom:
#   control_id: cc7.2
#   framework: soc2
#   severity: high
#   remediation: "Add a CloudTrail resource."

package compliance.cloudtrail

import data.util.resources
import rego.v1

deny contains msg if {
	not resources.aws_cloudtrail
	msg := "Control CC7.2: No CloudTrail resource found."
}
