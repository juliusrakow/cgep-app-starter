package compliance.oscal_tag_test
import rego.v1
import data.compliance.oscal_tag

oscal := {
  "oscal": {
    "component-definition": {
      "uuid": "de523807-6f01-4c0a-bfbb-1a1fbb03185c",
      "components": [
        {
          "uuid": "b5d6dd63-fbf7-4b03-9bf7-990397bca493",
          "title": "Virtual Private Cloud",
        },
        {
          "uuid": "cd07e91a-5ebc-47f8-b74b-6c868c770965",
          "title": "Internet access to patient intake",
        }
      ]
    }
  }
}

plan_valid_tag_passes := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_apigatewayv2_api.intake",
          "values": {
            "tags_all": {
              "DataClass": "phi",
              "oscal": "cd07e91a-5ebc-47f8-b74b-6c868c770965",
            }
          }
        }
      ]
    }
  }
}
test_valid_tag_passes if { count(oscal_tag.warn) == 0 with input as object.union(plan_valid_tag_passes, oscal) }

plan_no_tag_fails := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_apigatewayv2_api.intake",
          "values": {
            "tags_all": {
              "DataClass": "phi"
            }
          }
        }
      ]
    }
  }
}
test_no_tag_fails if { some msg in oscal_tag.warn with input as object.union(plan_no_tag_fails, oscal) }

plan_unknown_id_fails := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_apigatewayv2_api.intake",
          "values": {
            "tags_all": {
              "DataClass": "phi",
              "oscal": "de523807-6f01-4c0a-bfbb-1a1fbb03185c"
            }
          }
        }
      ]
    }
  }
}
test_unknown_id_fails if { some msg in oscal_tag.warn with input as object.union(plan_unknown_id_fails, oscal) }
