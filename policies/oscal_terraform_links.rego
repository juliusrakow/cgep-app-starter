# METADATA
# title: OSCAL and Terraform are consistent
# description: "Every Terraform resource is mentioned in the OSCAL component definition. Every Terraform reference in the component definition exists."
# custom:
#   control_id: cc6.1
#   framework: soc2
#   severity: high
#   remediation: "Extend or fix the OSCAL component definition."

package compliance.oscal_terraform_links

import data.util.all_resources
import data.util.oscal

import future.keywords.not
import rego.v1

references contains {"type": "Component", "uuid": component.uuid, "value": prop.value} if {
	some component in oscal["component-definition"].components
	some prop in component.props
	prop.name == "terraform-resource"
}

references contains {"type": "Implemented requirement", "uuid": control.uuid, "value": prop.value} if {
	some component in oscal["component-definition"].components
	some ci in component["control-implementations"]
	some control in ci["implemented-requirements"]
	some prop in control.props
	prop.name == "terraform-resource"
}

# Strip off count/loop indices
base_address(address) := split(address, "[")[0]

deny contains msg if {
	some reference in references
	not {
		some resource in all_resources
		base_address(resource.address) == reference.value
	}

	msg := sprintf(
		"Control CC6.1: %s %s: prop \"terraform-resource\" does not resolve to a Terraform resource. Remediation: Use the prop to reference a Terraform resource or remove.",
		[reference.type, reference.uuid],
	)
}

deny contains msg if {
	some resource in all_resources
	not base_address(resource.address) in {reference.value | some reference in references}

	msg := sprintf(
		"Control CC6.1: Terraform resource %s: not referenced in OSCAL. Remediation: Document the resource in an OSCAL component.",
		[resource.address],
	)
}
