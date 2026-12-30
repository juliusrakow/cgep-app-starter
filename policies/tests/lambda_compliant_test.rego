package compliance.lambda_compliant_test
import rego.v1
import data.compliance.lambda_compliant

plan_pass := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "type": "aws_lambda_function",
          "name": "intake",
          "values": {
            "arn": "arn:aws:lambda:us-east-1:744239592131:function:acme-health-intake-handler-3bf82f6c",
            "id": "acme-health-intake-handler-3bf82f6c",
            "vpc_config": [
              {
                "ipv6_allowed_for_dual_stack": false,
                "security_group_ids": ["sg-06feaf6129041bffd"],
                "subnet_ids": [
                  "subnet-07af89169e812b28c",
                  "subnet-0b401f6fc8b2489cc"
                ],
                "vpc_id": null
              }
            ],
            "reserved_concurrent_executions": 10,
            "tracing_config": [{ "mode": "Active" }],
            "dead_letter_config": [
              {
                "target_arn": "arn:aws:sqs:us-east-1:744239592131:lambda-failures-dlq"
              }
            ]
          }
        }
      ]
    }
  }
}
test_pass if { count(lambda_compliant.deny) == 0 with input as plan_pass }

plan_fail_no_vpc_config := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "type": "aws_lambda_function",
          "name": "intake",
          "values": {
            "arn": "arn:aws:lambda:us-east-1:744239592131:function:acme-health-intake-handler-3bf82f6c",
            "id": "acme-health-intake-handler-3bf82f6c",
            "vpc_config": [],
            "reserved_concurrent_executions": 10,
            "tracing_config": [{ "mode": "Active" }],
            "dead_letter_config": [
              {
                "target_arn": "arn:aws:sqs:us-east-1:744239592131:lambda-failures-dlq"
              }
            ]
          }
        }
      ]
    }
  }
}
test_fail_vpc_no_config if { some msg in lambda_compliant.deny with input as plan_fail_no_vpc_config }

plan_fail_vpc_config_empty := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "type": "aws_lambda_function",
          "name": "intake",
          "values": {
            "arn": "arn:aws:lambda:us-east-1:744239592131:function:acme-health-intake-handler-3bf82f6c",
            "id": "acme-health-intake-handler-3bf82f6c",
            "vpc_config": [
              {
                "ipv6_allowed_for_dual_stack": false,
                "security_group_ids": [],
                "subnet_ids": [],
                "vpc_id": null
              }
            ],
            "reserved_concurrent_executions": 10,
            "tracing_config": [{ "mode": "Active" }],
            "dead_letter_config": [
              {
                "target_arn": "arn:aws:sqs:us-east-1:744239592131:lambda-failures-dlq"
              }
            ]
          }
        }
      ]
    }
  }
}
test_fail_vpc_config_empty if { some msg in lambda_compliant.deny with input as plan_fail_vpc_config_empty }

plan_fail_no_reserved_concurrent_executions := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "type": "aws_lambda_function",
          "name": "intake",
          "values": {
            "arn": "arn:aws:lambda:us-east-1:744239592131:function:acme-health-intake-handler-3bf82f6c",
            "id": "acme-health-intake-handler-3bf82f6c",
            "vpc_config": [
              {
                "ipv6_allowed_for_dual_stack": false,
                "security_group_ids": ["sg-06feaf6129041bffd"],
                "subnet_ids": [
                  "subnet-07af89169e812b28c",
                  "subnet-0b401f6fc8b2489cc"
                ],
                "vpc_id": null
              }
            ],
            "tracing_config": [{ "mode": "Active" }],
            "dead_letter_config": [
              {
                "target_arn": "arn:aws:sqs:us-east-1:744239592131:lambda-failures-dlq"
              }
            ]
          }
        }
      ]
    }
  }
}
# Stays as warn because of account limitations. See WRITEUP.md for details.
test_fail_no_reserved_concurrent_executions if { some msg in lambda_compliant.warn with input as plan_fail_no_reserved_concurrent_executions }

plan_fail_no_dlq := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "type": "aws_lambda_function",
          "name": "intake",
          "values": {
            "arn": "arn:aws:lambda:us-east-1:744239592131:function:acme-health-intake-handler-3bf82f6c",
            "id": "acme-health-intake-handler-3bf82f6c",
            "vpc_config": [
              {
                "ipv6_allowed_for_dual_stack": false,
                "security_group_ids": ["sg-06feaf6129041bffd"],
                "subnet_ids": [
                  "subnet-07af89169e812b28c",
                  "subnet-0b401f6fc8b2489cc"
                ],
                "vpc_id": null
              }
            ],
            "reserved_concurrent_executions": 10,
            "tracing_config": [{ "mode": "Active" }],
          }
        }
      ]
    }
  }
}
test_fail_no_dlq if { some msg in lambda_compliant.deny with input as plan_fail_no_dlq }

plan_fail_no_tracing := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "type": "aws_lambda_function",
          "name": "intake",
          "values": {
            "arn": "arn:aws:lambda:us-east-1:744239592131:function:acme-health-intake-handler-3bf82f6c",
            "id": "acme-health-intake-handler-3bf82f6c",
            "vpc_config": [
              {
                "ipv6_allowed_for_dual_stack": false,
                "security_group_ids": ["sg-06feaf6129041bffd"],
                "subnet_ids": [
                  "subnet-07af89169e812b28c",
                  "subnet-0b401f6fc8b2489cc"
                ],
                "vpc_id": null
              }
            ],
            "reserved_concurrent_executions": 10,
            "dead_letter_config": [
              {
                "target_arn": "arn:aws:sqs:us-east-1:744239592131:lambda-failures-dlq"
              }
            ]
          }
        }
      ]
    }
  }
}
test_fail_no_tracing if { some msg in lambda_compliant.deny with input as plan_fail_no_tracing }
