# METADATA
# title: IAM role policies are narrow
# description: "IAM role policies specify the needed actions individually. Policies do not contain blanket allows for all actions of a service."
# custom:
#   control_id: cc6.3
#   framework: soc2
#   severity: high
#   remediation: "Individually list actions in aws_iam_role_policy."

package compliance.iam_role_policy_narrow

import rego.v1

import data.util.resources

actions(statement) := {statement.Action} if is_string(statement.Action)
actions(statement) := {a | some a in statement.Action} if is_array(statement.Action)

deny contains msg if {
	some policy in resources.aws_iam_role_policy

	some statement in json.unmarshal(policy.values.policy).Statement
	statement.Effect == "Allow"
	some action in actions(statement)
	contains(action, "*")

	msg := sprintf(
		"Control CC6.3: aws_iam_role_policy `%s` contains blanket allows for all actions of a service. Remediation: Specify the needed actions individually.",
		[policy.address],
	)
}

# The content is unknown on a plan without state: fail closed
deny contains msg if {
	some policy in resources.aws_iam_role_policy
	not policy.values.policy
	msg := sprintf("Control CC6.3: aws_iam_role_policy `%s` cannot be checked because its content is unknown until apply.", [policy.address])
}
