# METADATA
# title: AWS Lambdas are secure by default
# description: "Every AWS Lambda is only reachable via a VPC, has a dead-letter queue, limited concurrency, and x-ray tracing."
# custom:
#   control_id: cc6.6, cc7.2
#   framework: soc2
#   severity: high
#   remediation: "Add a vpc_config block, a dead-letter queue, concurrency, and x-ray tracing to the lambda."

package compliance.lambda_compliant

import rego.v1
import future.keywords.not

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

resources[r.type] contains r if {
    some r in all_resources
}

# vpc_config
deny contains msg if {
	some lambda in resources["aws_lambda_function"]
	not {
		some vpc in lambda.values.vpc_config
		count(vpc.security_group_ids) > 0
		count(vpc.subnet_ids) > 0
	}
	msg := sprintf(
		"aws_s3_lambda `%s` has no or empty vpc_config. Remediation: Enable vpc_config for this lambda.",
		[lambda.address],
	)
}

# reserved_concurrent_executions
# Stays as warn because of account limitations. See WRITEUP.md for details.
warn contains msg if {
	some lambda in resources["aws_lambda_function"]
	not lambda.values.reserved_concurrent_executions > 0
	msg := sprintf(
		"aws_s3_lambda `%s` has no or zero reserved_concurrent_executions. Remediation: Set reserved_concurrent_executions for this lambda.",
		[lambda.address],
	)
}

# tracing_config
deny contains msg if {
	some lambda in resources["aws_lambda_function"]
	not {
		some config in lambda.values.tracing_config
		config.mode == "Active"
	}
	msg := sprintf(
		"aws_s3_lambda `%s` has no tracing. Remediation: Enable tracing for this lambda.",
		[lambda.address],
	)
}

# dead_letter_config
deny contains msg if {
	some lambda in resources["aws_lambda_function"]
	not {
		some config in lambda.values.dead_letter_config
		config.target_arn != ""
	}
	msg := sprintf(
		"aws_s3_lambda `%s` has no dead_letter_config. Remediation: Set dead_letter_config for this lambda.",
		[lambda.address],
	)
}
