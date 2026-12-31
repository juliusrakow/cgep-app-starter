# METADATA
# title: API gateway throttling and access logging
# description: "API gateway stages log requests to CloudWatch and are rate limited."
# custom:
#   control_id: cc7.2
#   framework: soc2
#   severity: high
#   remediation: "Add throttling and rate limiting."

package compliance.apigateway

import data.util.resources

import future.keywords.not
import rego.v1

deny contains msg if {
	some stage in resources.aws_apigatewayv2_stage
	not {
		some setting in stage.values.access_log_settings
		fields := json.unmarshal(setting.format)
		every field in {"httpMethod", "integrationErrorMessage", "protocol", "requestId", "requestTime", "resourcePath", "responseLength", "routeKey", "sourceIp", "status"} {
			field in object.keys(fields)
		}
	}

	msg := sprintf(
		"Control CC7.2: aws_apigatewayv2_stage `%s` is not logging access (completely). Remediation: Add access_log_settings and include all required fields.",
		[stage.address],
	)
}

deny contains msg if {
	some stage in resources.aws_apigatewayv2_stage
	not {
		some setting in stage.values.default_route_settings
		setting.throttling_burst_limit > 0
		setting.throttling_rate_limit > 0
	}

	msg := sprintf(
		"Control CC7.2: aws_apigatewayv2_stage `%s` is not rate limited. Remediation: Add rate-limiting (throttling_burst_limit, throttling_rate_limit) to the resource.",
		[stage.address],
	)
}
