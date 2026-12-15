# METADATA
# title: Paymos Withdrawal Governance Policy
# description: >-
#   Policy-as-code governance for POST /v1/withdrawals requests: canonical host
#   pinning, Payout key enforcement (rk_* only), per-asset withdrawal network
#   matrix (explicitly denying deposit-only NEAR and SUI), on-chain token
#   decimal precision, optional per-transaction ceiling, optional destination
#   allowlist, live vs sandbox key isolation, and strict header checks.
package paymos.withdrawal

import data.paymos.catalog

# METADATA
# entrypoint: true
default allow := false

allow if {
	count(deny) == 0
	catalog.is_canonical_api_base_url(input.base_url)
	catalog.is_payout_key(input.api_key)
	is_object(input.body)
	catalog.is_valid_asset(input.body.currency)
	catalog.is_supported_withdrawal_pair(input.body.currency, input.body.network)
	catalog.is_valid_withdrawal_amount(input.body.amount, input.body.currency, input.body.network)
	is_valid_destination_address(input.body.destination_address)
}

is_valid_withdrawal_method(method) if {
	is_string(method)
	upper(method) == "POST"
}

# Positive ASCII allowlist covering EVM, Tron, TON (raw and friendly), and Solana addresses.
is_valid_destination_address(addr) if {
	is_string(addr)
	regex.match(`^[A-Za-z0-9:_-]{16,128}$`, addr)
}

has_valid_destination_allowlist if {
	is_array(input.allowed_destinations)
	count(input.allowed_destinations) > 0
	every entry in input.allowed_destinations {
		is_valid_destination_address(entry)
	}
}

has_valid_destination_allowlist if {
	is_set(input.allowed_destinations)
	count(input.allowed_destinations) > 0
	every entry in input.allowed_destinations {
		is_valid_destination_address(entry)
	}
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
deny contains "invalid_withdrawal_http_method" if {
	"method" in object.keys(input)
	not is_valid_withdrawal_method(input.method)
}

deny contains "invalid_withdrawal_path" if {
	"path" in object.keys(input)
	input.path != "/v1/withdrawals"
}

# Payout key enforcement (rk_live_* or rk_test_* only; pk_* payment keys are forbidden).
deny contains "payment_key_forbidden_for_withdrawals" if {
	catalog.is_payment_key(input.api_key)
}

deny contains "invalid_payout_api_key" if {
	not catalog.is_payout_key(input.api_key)
	not catalog.is_payment_key(input.api_key)
}

# Live vs sandbox key isolation.
deny contains "invalid_expected_env" if {
	"expected_env" in object.keys(input)
	not input.expected_env in catalog.valid_environments
}

deny contains "api_key_environment_mismatch" if {
	input.expected_env in catalog.valid_environments
	catalog.is_payout_key(input.api_key)
	catalog.key_environment(input.api_key) != input.expected_env
}

# Request body validation.
deny contains "missing_or_invalid_body" if {
	not is_object(input.body)
}

deny contains "unsupported_asset" if {
	is_object(input.body)
	not catalog.is_valid_asset(input.body.currency)
}

# Explicitly deny deposit-only networks (NEAR and SUI) on withdrawals.
deny contains "deposit_only_network_forbidden_for_withdrawal" if {
	is_object(input.body)
	catalog.is_deposit_only_network(input.body.network)
}

deny contains "unsupported_withdrawal_network" if {
	is_object(input.body)
	not catalog.is_valid_withdrawal_network(input.body.network)
	not catalog.is_deposit_only_network(input.body.network)
}

deny contains "unsupported_asset_network_pair" if {
	is_object(input.body)
	catalog.is_valid_asset(input.body.currency)
	catalog.is_valid_withdrawal_network(input.body.network)
	not catalog.is_supported_withdrawal_pair(input.body.currency, input.body.network)
}

deny contains "invalid_amount_format" if {
	is_object(input.body)
	not catalog.is_positive_decimal_string(input.body.amount)
}

deny contains "amount_precision_exceeded" if {
	is_object(input.body)
	catalog.is_supported_withdrawal_pair(input.body.currency, input.body.network)
	catalog.is_positive_decimal_string(input.body.amount)
	not catalog.is_valid_withdrawal_amount(input.body.amount, input.body.currency, input.body.network)
}

# Optional per-transaction ceiling (max_amount).
deny contains "invalid_max_amount_policy" if {
	"max_amount" in object.keys(input)
	not catalog.parse_positive_limit(input.max_amount)
}

deny contains "withdrawal_exceeds_max_amount" if {
	is_object(input.body)
	catalog.is_positive_decimal_string(input.body.amount)
	max_val := catalog.parse_positive_limit(input.max_amount)
	to_number(input.body.amount) > max_val
}

# Destination address format and optional allowlist enforcement.
deny contains "invalid_destination_address" if {
	is_object(input.body)
	not is_valid_destination_address(input.body.destination_address)
}

deny contains "invalid_destination_allowlist" if {
	"allowed_destinations" in object.keys(input)
	not has_valid_destination_allowlist
}

deny contains "destination_address_not_allowlisted" if {
	has_valid_destination_allowlist
	is_object(input.body)
	is_valid_destination_address(input.body.destination_address)
	not input.body.destination_address in input.allowed_destinations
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
