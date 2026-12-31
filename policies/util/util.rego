package util

terraform := file.contents if {
	some file in input
	file.path == "terraform/plan.json"
}

oscal := file.contents if {
	some file in input
	file.path == "oscal/components/component-definition.json"
}

all_resources contains r if some r in terraform.planned_values.root_module.resources

all_resources contains r if {
	some child in terraform.planned_values.root_module.child_modules
	some r in child.resources
}

resources[r.type] contains r if {
	some r in all_resources
}
