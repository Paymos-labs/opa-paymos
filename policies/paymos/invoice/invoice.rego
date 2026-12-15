# METADATA
# title: Paymos Invoice Creation Policy Guardrails
# description: >-
#   Policy-as-code guardrails for POST /v1/invoices requests: canonical host
#   pinning, Payment key enforcement, environment matching, all 45 fiat
#   currencies and 5 crypto assets with exact network matrix and decimal
#   precision, optional amount bounds, customer_fee_percent (0..100), and
#   strict header anti-spoofing checks.
package paymos.invoice

import data.paymos.catalog

# METADATA
# entrypoint: true
default allow := false

allow if {
	count(deny) == 0
	catalog.is_canonical_api_base_url(input.base_url)
	catalog.is_payment_key(input.api_key)
	is_object(input.body)
	catalog.is_valid_invoice_currency(input.body.currency)
	network_valid_for_currency
	catalog.is_valid_invoice_amount(input.body.amount, input.body.currency)
}

is_valid_invoice_method(method) if {
	is_string(method)
	upper(method) == "POST"
}

# Bound numeric inputs before calling round() to prevent big.Int DoS.
is_valid_customer_fee_percent(pct) if {
	is_number(pct)
	pct >= 0
	pct <= 100
	round(pct) == pct
}

has_network_field if {
	is_object(input.body)
	"network" in object.keys(input.body)
}

# Fiat invoice: network MUST be omitted.
network_valid_for_currency if {
	catalog.is_fiat_currency(input.body.currency)
	not has_network_field
}

# Crypto invoice without locked network (payer picks an enabled network on checkout).
network_valid_for_currency if {
	catalog.is_valid_asset(input.body.currency)
	not has_network_field
}

# Direct-network crypto invoice: (asset, network) MUST be in the canonical acceptance matrix.
network_valid_for_currency if {
	catalog.is_valid_asset(input.body.currency)
	has_network_field
	catalog.is_supported_deposit_pair(input.body.currency, input.body.network)
}

authorization_header_values := [v |
	is_object(input.headers)
	some k, v in input.headers
	lower(k) == "authorization"
]

timestamp_header_values := [v |
	is_object(input.headers)
	some k, v in input.headers
	lower(k) == "x-request-timestamp"
]

# Host pinning (single shared API host for both Production and Sandbox).

# METADATA
# entrypoint: true
deny contains "invalid_api_base_url" if {
	not catalog.is_canonical_api_base_url(input.base_url)
}

# Optional HTTP method and route enforcement.
deny contains "invalid_invoice_http_method" if {
	"method" in object.keys(input)
	not is_valid_invoice_method(input.method)
}

deny contains "invalid_invoice_path" if {
	"path" in object.keys(input)
	input.path != "/v1/invoices"
}

# Payment key enforcement (pk_live_* or pk_test_* only; rk_* payout keys are forbidden).
deny contains "payout_key_forbidden_for_invoices" if {
	catalog.is_payout_key(input.api_key)
}

deny contains "invalid_payment_api_key" if {
	not catalog.is_payment_key(input.api_key)
	not catalog.is_payout_key(input.api_key)
}

# Environment matching when expected_env is supplied.
deny contains "invalid_expected_env" if {
	"expected_env" in object.keys(input)
	not input.expected_env in catalog.valid_environments
}

deny contains "api_key_environment_mismatch" if {
	input.expected_env in catalog.valid_environments
	catalog.is_payment_key(input.api_key)
	catalog.key_environment(input.api_key) != input.expected_env
}

# Request body validation.
deny contains "missing_or_invalid_body" if {
	not is_object(input.body)
}

deny contains "unsupported_currency" if {
	is_object(input.body)
	not catalog.is_valid_invoice_currency(input.body.currency)
}

deny contains "network_forbidden_for_fiat_invoice" if {
	is_object(input.body)
	catalog.is_fiat_currency(input.body.currency)
	has_network_field
}

deny contains "unsupported_deposit_network" if {
	is_object(input.body)
	catalog.is_valid_asset(input.body.currency)
	has_network_field
	not catalog.is_valid_deposit_network(input.body.network)
}

deny contains "unsupported_asset_network_pair" if {
	is_object(input.body)
	catalog.is_valid_asset(input.body.currency)
	has_network_field
	catalog.is_valid_deposit_network(input.body.network)
	not catalog.is_supported_deposit_pair(input.body.currency, input.body.network)
}

deny contains "invalid_amount_format" if {
	is_object(input.body)
	not catalog.is_positive_decimal_string(input.body.amount)
}

deny contains "amount_precision_exceeded" if {
	is_object(input.body)
	catalog.is_valid_invoice_currency(input.body.currency)
	catalog.is_positive_decimal_string(input.body.amount)
	not catalog.is_valid_invoice_amount(input.body.amount, input.body.currency)
}

# Optional amount bounds (min_amount / max_amount).
deny contains "invalid_min_amount_policy" if {
	"min_amount" in object.keys(input)
	not catalog.parse_positive_limit(input.min_amount)
}

deny contains "invalid_max_amount_policy" if {
	"max_amount" in object.keys(input)
	not catalog.parse_positive_limit(input.max_amount)
}

deny contains "invalid_amount_bounds_policy" if {
	min_val := catalog.parse_positive_limit(input.min_amount)
	max_val := catalog.parse_positive_limit(input.max_amount)
	min_val > max_val
}

deny contains "amount_below_minimum" if {
	is_object(input.body)
	catalog.is_positive_decimal_string(input.body.amount)
	min_val := catalog.parse_positive_limit(input.min_amount)
	to_number(input.body.amount) < min_val
}

deny contains "amount_exceeds_maximum" if {
	is_object(input.body)
	catalog.is_positive_decimal_string(input.body.amount)
	max_val := catalog.parse_positive_limit(input.max_amount)
	to_number(input.body.amount) > max_val
}

# Optional customer_fee_percent must be an integer in 0..100.
deny contains "invalid_customer_fee_percent" if {
	is_object(input.body)
	"customer_fee_percent" in object.keys(input.body)
	not is_valid_customer_fee_percent(input.body.customer_fee_percent)
}

# Optional HTTP headers validation: reject spoofed headers, duplicates, malformed auth, and key substitution.
deny contains "invalid_headers_object" if {
	"headers" in object.keys(input)
	not is_object(input.headers)
}

deny contains "forbidden_spoofed_header" if {
	is_object(input.headers)
	some header_name, _ in input.headers
	catalog.is_forbidden_auth_header(header_name)
}

deny contains "duplicate_authorization_header" if {
	count(authorization_header_values) > 1
}

deny contains "duplicate_timestamp_header" if {
	count(timestamp_header_values) > 1
}

deny contains "forbidden_authorization_scheme" if {
	count(authorization_header_values) == 1
	not catalog.parse_canonical_authorization_header(authorization_header_values[0])
}

deny contains "authorization_header_key_mismatch" if {
	count(authorization_header_values) == 1
	is_string(input.api_key)
	parsed := catalog.parse_canonical_authorization_header(authorization_header_values[0])
	parsed.api_key != input.api_key
}

deny contains "invalid_request_timestamp_header" if {
	count(timestamp_header_values) == 1
	not catalog.is_valid_unix_timestamp_string(timestamp_header_values[0])
}
