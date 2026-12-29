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

all_resources contains r if { some r in input.planned_values.root_module.resources }
all_resources contains r if {
	some child in input.planned_values.root_module.child_modules
	some r in child.resources
}

component_ids := { component.uuid | some component in input.oscal["component-definition"].components }

tag_good(resource) if {
	id := resource.values.tags_all.oscal
	id in component_ids
}

warn contains msg if {
	resource := all_resources[_]
	not tag_good(resource)
	msg := sprintf(
		"Resource %s: OSCAL tag missing or id not found. Remediation: set the label `oscal` to an OSCAL component id.",
		[resource.address],
	)
}
