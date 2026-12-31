package compliance.apigateway_test

import data.compliance.apigateway
import data.util.terraform
import rego.v1

plan_pass.planned_values.root_module.resources := [
	{
		"address": "aws_apigatewayv2_stage.default",
		"type": "aws_apigatewayv2_stage",
		"values": {
			"access_log_settings": [
				{
					"format": "{\"httpMethod\":\"$context.httpMethod\",\"integrationErrorMessage\":\"$context.integrationErrorMessage\",\"protocol\":\"$context.protocol\",\"requestId\":\"$context.requestId\",\"requestTime\":\"$context.requestTime\",\"resourcePath\":\"$context.resourcePath\",\"responseLength\":\"$context.responseLength\",\"routeKey\":\"$context.routeKey\",\"sourceIp\":\"$context.identity.sourceIp\",\"status\":\"$context.status\"}",
				},
			],
			"default_route_settings": [
				{
					"throttling_burst_limit": 500,
					"throttling_rate_limit": 1000,
				},
			],
		},
	},
]

test_pass if count(apigateway.deny) == 0 with terraform as plan_pass

plan_fail_access_log_missing.planned_values.root_module.resources := [
	{
		"address": "aws_apigatewayv2_stage.default",
		"type": "aws_apigatewayv2_stage",
		"values": {
			"default_route_settings": [
				{
					"throttling_burst_limit": 500,
					"throttling_rate_limit": 1000,
				},
			],
		},
	},
]

test_fail_access_log_missing if some msg in apigateway.deny with terraform as plan_fail_access_log_missing

plan_fail_tracing_disabled.planned_values.root_module.resources := [
	{
		"address": "aws_apigatewayv2_stage.default",
		"type": "aws_apigatewayv2_stage",
		"values": {
			"access_log_settings": [
				{
					"format": "{\"httpMethod\":\"$context.httpMethod\",\"integrationErrorMessage\":\"$context.integrationErrorMessage\",\"protocol\":\"$context.protocol\",\"requestId\":\"$context.requestId\",\"requestTime\":\"$context.requestTime\",\"resourcePath\":\"$context.resourcePath\",\"responseLength\":\"$context.responseLength\",\"routeKey\":\"$context.routeKey\",\"sourceIp\":\"$context.identity.sourceIp\",\"status\":\"$context.status\"}",
				},
			],
			"default_route_settings": [],
		},
	},
]

test_fail_tracing_disabled if some msg in apigateway.deny with terraform as plan_fail_tracing_disabled
