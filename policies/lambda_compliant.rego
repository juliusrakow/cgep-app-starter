# METADATA
# title: AWS Lambdas are secure by default is only reachable via a VPC
# description: "Every AWS Lambda is only reachable via a VPC."
# custom:
#   control_id: cc6.6
#   framework: soc2
#   severity: high
#   remediation: "Add a vpc_config block to the Lambda."

package compliance.lambda_compliant

import rego.v1

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

resources[r.type] contains r if {
    some r in all_resources
}

good(lambda) if {
  some vpc in lambda.values.vpc_config
  count(vpc.security_group_ids) > 0
  count(vpc.subnet_ids) > 0
}

deny contains msg if {
	some lambda in resources["aws_lambda_function"]
  not good(lambda)
	msg := sprintf(
		"aws_s3_lambda `%s` has no or empty vpc_config. Remediation: Enable vpc_config for this lambda.",
		[lambda.address],
	)
}
