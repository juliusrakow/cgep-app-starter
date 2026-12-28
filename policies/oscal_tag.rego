# METADATA
# title: Every resource links to OSCAL
# description: "Every AWS resource must have a tag `oscal` with a value `uuid` where the uuid links to a component in OSCAL."
# custom:
#   control_id: cc6.1
#   framework: soc2
#   severity: high
#   remediation: "Add an oscal:uuid tag (potentially after defining the component first)."

package compliance.oscal_tag

import rego.v1

warn contains msg if {
	resource := all_resources[_]
	not "oscal" in object.keys(resource.values.tags_all)
	msg := sprintf(
		"Resource %s: Required label `oscal` missing. Remediation: add a label `oscal` to the resource with an OSCAL component id as the value.",
		[resource.address],
	)
}

warn contains msg if {
	resource := all_resources[_]
	id := resource.values.tags_all.oscal
	users_by_id := {u.id: u | some u in input.users}
	not id in component_ids
	msg := sprintf(
		"Resource %s: OSCAL component id `%s` not found. Remediation: set the label `oscal` to an OSCAL component id.",
		[resource.address, id],
	)
}

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

component_ids contains id if {
	some component in input.oscal["component-definition"]["components"]
	id = component.uuid
}
