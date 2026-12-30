# METADATA
# title: IAM role policies are narrow
# description: "IAM role policies specifiy the needed actions invididually. Policies do not contain blanket allows for all actions of a service."
# custom:
#   control_id: cc6.3
#   framework: soc2
#   severity: high
#   remediation: "Individually list actions in aws_iam_role_policy."

package compliance.iam_role_policy_narrow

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

actions(statement) := {statement.Action} if is_string(statement.Action)
actions(statement) := {a | some a in statement.Action} if is_array(statement.Action)

warn contains msg if {
	some policy in resources["aws_iam_role_policy"]

	some statement in json.unmarshal(policy.values.policy).Statement
	statement.Effect == "Allow"
	some action in actions(statement)
	contains(action, "*")

	msg := sprintf(
		"aws_iam_role_policy `%s` contains blanket allows for all actions of a service. Remediation: Specifiy the needed actions invididually.",
		[policy.address],
	)
}
