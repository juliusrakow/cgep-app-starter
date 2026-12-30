package compliance.oscal_terraform_links_test
import rego.v1
import data.compliance.oscal_terraform_links

oscal.oscal["component-definition"] := {
  "uuid": "de523807-6f01-4c0a-bfbb-1a1fbb03185c",
  "components": [
    {
      "uuid": "2d7e0d50-aaf7-4f76-921a-a5c5e885c525",
      "type": "software",
      "title": "Patient intake table",
      "props": [
        { "name": "terraform-resource", "value": "aws_dynamodb_table.table1" },
      ],
      "control-implementations": [
        {
          "uuid": "e7661e02-c59d-4a1a-996f-56f78decf989",
          "implemented-requirements": [
            {
              "uuid": "9cce2de8-5a1e-4c58-b546-10b7d42fe516",
              "control-id": "cc6-1",
              "description": "Table is encrypted with a customer-managed key. Encryption is checked with a policy.",
              "props": [
                { "name": "implementation-status", "value": "implemented" },
                { "name": "terraform-resource", "value": "aws_dynamodb_table.table2" },
              ]
            }
          ]
        }
      ]
    },
  ]
}

plan_pass.planned_values.root_module.resources := [
  {
    "address": "aws_dynamodb_table.table1",
  },
  {
    "address": "aws_dynamodb_table.table2",
  },
]
test_pass if { count(oscal_terraform_links.warn) == 0 with input as object.union(oscal, plan_pass) }

plan_fail_component_prop_invalid.planned_values.root_module.resources := [
  {
    "address": "aws_dynamodb_table.table2",
  },
]
test_fail_component_prop_invalid if { some msg in oscal_terraform_links.warn with input as object.union(oscal, plan_fail_component_prop_invalid) }

plan_fail_implementation_prop_invalid.planned_values.root_module.resources := [
  {
    "address": "aws_dynamodb_table.table1",
  },
]
test_fail_implementation_prop_invalid if { some msg in oscal_terraform_links.warn with input as object.union(oscal, plan_fail_implementation_prop_invalid) }

plan_fail_resource_not_referenced.planned_values.root_module.resources := [
  {
    "address": "aws_dynamodb_table.table1",
  },
  {
    "address": "aws_dynamodb_table.table2",
  },
  {
    "address": "aws_dynamodb_table.uploads",
  },
]
test_fail_resource_not_referenced if { some msg in oscal_terraform_links.warn with input as object.union(oscal, plan_fail_resource_not_referenced) }
