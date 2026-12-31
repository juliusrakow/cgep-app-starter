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

warn contains msg if {
	some reference in references
	not reference.value in {resource.address | some resource in all_resources}

	msg := sprintf(
		"%s %s: prop \"terraform-resource\" does not resolve to a Terraform resource. Remediation: Use the prop to reference a Terraform resource or remove.",
		[reference.type, reference.uuid],
	)
}

warn contains msg if {
	some resource in all_resources
	not resource.address in {reference.value | some reference in references}

	msg := sprintf(
		"Terraform resource %s: not referenced in OSCAL. Remediation: Document the resource in an OSCAL component.",
		[resource.address],
	)
}
