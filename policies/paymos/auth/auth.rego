# METADATA
# title: Paymos Canonical Request Signing and Verification
# description: >-
#   Canonical Paymos Merchant API v1 HMAC-SHA256 request signing and fail-closed
#   verification (Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256},
#   X-Request-Timestamp). Empty request bodies always hash to the empty string,
#   never sha256(""). Asymmetric clock skew defaults to 300s past and 60s future.
package paymos.auth

import data.paymos.catalog

# METADATA
# entrypoint: true
default allow := false

allow if {
	count(deny) == 0
	credential_parts_valid
	timestamp_valid
	secret_valid
	route_authorized
	query_valid
	body_valid
	signature_matched
}

# Asymmetric anti-replay defaults matching Paymos Merchant API v1 (300s past, 60s future).
default_max_past_skew_seconds := 300

default_max_future_skew_seconds := 60

min_skew_seconds := 1

max_skew_seconds := 3600

hex_digits := {
	"0": 0,
	"1": 1,
	"2": 2,
	"3": 3,
	"4": 4,
	"5": 5,
	"6": 6,
	"7": 7,
	"8": 8,
	"9": 9,
	"a": 10,
	"b": 11,
	"c": 12,
	"d": 13,
	"e": 14,
	"f": 15,
}

b64_alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# Empty body ALWAYS yields empty string "" (never sha256("") = e3b0c442...).
body_hash("") := ""

body_hash(body) := crypto.sha256(body) if {
	is_string(body)
	count(body) > 0
}

# Builds canonical string: {ts}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}
canonical_string(timestamp, method, path, query, body) := result if {
	is_string(method)
	is_string(path)
	is_string(query)
	ts_str := format_timestamp(timestamp)
	digest := body_hash(body)
	result := $"{ts_str}\n{upper(method)}\n{path}\n{query}\n{digest}"
}

format_timestamp(ts) := ts if {
	catalog.is_valid_unix_timestamp_string(ts)
}

# Always bound numeric inputs before calling round() and format cleanly with format_int().
format_timestamp(ts) := format_int(ts, 10) if {
	is_number(ts)
	ts >= 1
	ts <= catalog.max_unix_timestamp
	round(ts) == ts
}

# Encodes a 64-character lowercase hex SHA-256 digest (32 bytes) into standard Base64 (44 chars).
hex32_to_base64(hex_str) := encoded if {
	is_string(hex_str)
	regex.match(`^[0-9a-f]{64}$`, hex_str)
	main_chunks := [encode_hex_block(hex_str, idx * 6) | some idx in numbers.range(0, 9)]
	tail := encode_hex_tail(hex_str)
	encoded := $"{concat("", main_chunks)}{tail}"
}

nibble(hex_str, pos) := hex_digits[substring(hex_str, pos, 1)]

b64_char(idx) := substring(b64_alphabet, idx, 1)

encode_hex_block(hex_str, offset) := concat("", [
	b64_char(bits.or(bits.lsh(nibble(hex_str, offset), 2), bits.rsh(nibble(hex_str, offset + 1), 2))),
	b64_char(bits.or(bits.lsh(bits.and(nibble(hex_str, offset + 1), 3), 4), nibble(hex_str, offset + 2))),
	b64_char(bits.or(bits.lsh(nibble(hex_str, offset + 3), 2), bits.rsh(nibble(hex_str, offset + 4), 2))),
	b64_char(bits.or(bits.lsh(bits.and(nibble(hex_str, offset + 4), 3), 4), nibble(hex_str, offset + 5))),
])

encode_hex_tail(hex_str) := concat("", [
	b64_char(bits.or(bits.lsh(nibble(hex_str, 60), 2), bits.rsh(nibble(hex_str, 61), 2))),
	b64_char(bits.or(bits.lsh(bits.and(nibble(hex_str, 61), 3), 4), nibble(hex_str, 62))),
	b64_char(bits.lsh(nibble(hex_str, 63), 2)),
	"=",
])

# Signs a canonical Paymos Merchant API v1 request and returns the Base64 HMAC-SHA256 signature.
sign_request(api_secret, timestamp, method, path, query, body) := sig if {
	is_string(api_secret)
	count(api_secret) > 0
	canonical := canonical_string(timestamp, method, path, query, body)
	hex_mac := crypto.hmac.sha256(canonical, api_secret)
	sig := hex32_to_base64(hex_mac)
}

# Builds the exact Authorization header value: "HMAC-SHA256 {api_key}:{base64_hmac_sha256}".
signed_authorization_header(api_key, api_secret, timestamp, method, path, query, body) := header if {
	catalog.is_valid_api_key(api_key)
	sig := sign_request(api_secret, timestamp, method, path, query, body)
	header := $"HMAC-SHA256 {api_key}:{sig}"
}

# Resolve Authorization and X-Request-Timestamp from direct fields or canonical input.headers.
# Unconditionally rejects duplicate header keys and conflicting direct vs header values.
header_authorization_values := [v |
	is_object(input.headers)
	some k, v in input.headers
	lower(k) == "authorization"
]

has_duplicate_auth_header if {
	count(header_authorization_values) > 1
}

has_conflicting_auth_header if {
	"authorization" in object.keys(input)
	count(header_authorization_values) == 1
	input.authorization != header_authorization_values[0]
}

raw_authorization := input.authorization if {
	"authorization" in object.keys(input)
	not has_duplicate_auth_header
	not has_conflicting_auth_header
} else := header_authorization_values[0] if {
	not "authorization" in object.keys(input)
	count(header_authorization_values) == 1
}

ts_header_candidates := [v |
	is_object(input.headers)
	some k, v in input.headers
	lower(k) == "x-request-timestamp"
]

has_duplicate_ts_header if {
	count(ts_header_candidates) > 1
}

has_conflicting_ts_header if {
	"timestamp" in object.keys(input)
	count(ts_header_candidates) == 1
	ts_direct := format_timestamp(input.timestamp)
	ts_direct != ts_header_candidates[0]
}

raw_timestamp := input.timestamp if {
	"timestamp" in object.keys(input)
	not has_duplicate_ts_header
	not has_conflicting_ts_header
} else := ts_header_candidates[0] if {
	not "timestamp" in object.keys(input)
	count(ts_header_candidates) == 1
}

parsed_credential := catalog.parse_canonical_authorization_header(raw_authorization) if {
	not has_duplicate_auth_header
	not has_conflicting_auth_header
}

has_api_key_input if {
	is_string(input.api_key)
	count(input.api_key) > 0
}

credential_parts_valid if {
	has_api_key_input
	parsed_credential.api_key == input.api_key
}

formatted_timestamp := format_timestamp(raw_timestamp) if {
	not has_duplicate_ts_header
	not has_conflicting_ts_header
}

parsed_timestamp := to_number(formatted_timestamp)

is_valid_skew(val) if {
	is_number(val)
	val >= min_skew_seconds
	val <= max_skew_seconds
	round(val) == val
}

effective_max_past_skew := input.max_past_skew_seconds if {
	"max_past_skew_seconds" in object.keys(input)
} else := input.tolerance_seconds if {
	"tolerance_seconds" in object.keys(input)
} else := default_max_past_skew_seconds

effective_max_future_skew := input.max_future_skew_seconds if {
	"max_future_skew_seconds" in object.keys(input)
} else := input.tolerance_seconds if {
	"tolerance_seconds" in object.keys(input)
} else := default_max_future_skew_seconds

tolerance_valid if {
	is_valid_skew(effective_max_past_skew)
	is_valid_skew(effective_max_future_skew)
}

now_unix_valid if {
	is_number(input.now_unix)
	input.now_unix >= 1
	input.now_unix <= catalog.max_unix_timestamp
	round(input.now_unix) == input.now_unix
}

timestamp_valid if {
	formatted_timestamp != ""
	now_unix_valid
	tolerance_valid
	input.now_unix - parsed_timestamp <= effective_max_past_skew
	parsed_timestamp - input.now_unix <= effective_max_future_skew
}

secret_valid if {
	is_string(input.api_secret)
	count(input.api_secret) > 0
	not regex.match(`^[\s\x00-\x1f\x7f]+$`, input.api_secret)
}

effective_query := "" if {
	not "query" in object.keys(input)
} else := input.query

query_valid if {
	effective_query == ""
}

query_valid if {
	is_string(effective_query)
	startswith(effective_query, "?")
	count(effective_query) >= 2
	count(effective_query) <= 4096
	not regex.match(`[\s#\x00-\x1f\x7f]`, effective_query)
}

effective_body := "" if {
	not "body" in object.keys(input)
} else := input.body

body_valid if {
	is_string(effective_body)
}

route_authorized if {
	allowed_kinds := catalog.route_allowed_key_kinds(input.method, input.path)
	catalog.key_kind(parsed_credential.api_key) in allowed_kinds
	not sandbox_route_with_live_key
}

sandbox_route_with_live_key if {
	catalog.is_sandbox_route(input.path)
	catalog.key_environment(parsed_credential.api_key) == "live"
}

# Compute expected HMAC strictly as a local variable (never exported at package root).
signature_matched if {
	credential_parts_valid
	timestamp_valid
	secret_valid
	route_authorized
	query_valid
	body_valid
	expected := sign_request(
		input.api_secret,
		formatted_timestamp,
		input.method,
		input.path,
		effective_query,
		effective_body,
	)
	crypto.hmac.equal(expected, parsed_credential.signature)
}

# Safe, non-oracle deny diagnostics (never expose secrets, expected MACs, or raw signatures).

# METADATA
# entrypoint: true
deny contains "invalid_api_base_url" if {
	"base_url" in object.keys(input)
	not catalog.is_canonical_api_base_url(input.base_url)
}

deny contains "duplicate_authorization_header" if {
	has_duplicate_auth_header
}

deny contains "conflicting_authorization_header" if {
	has_conflicting_auth_header
}

deny contains "invalid_authorization_header" if {
	not has_duplicate_auth_header
	not has_conflicting_auth_header
	not parsed_credential
}

deny contains "missing_api_key" if {
	not has_api_key_input
}

deny contains "api_key_mismatch" if {
	key := parsed_credential.api_key
	has_api_key_input
	input.api_key != key
}

deny contains "duplicate_timestamp_header" if {
	has_duplicate_ts_header
}

deny contains "conflicting_timestamp_header" if {
	has_conflicting_ts_header
}

deny contains "invalid_request_timestamp" if {
	not has_duplicate_ts_header
	not has_conflicting_ts_header
	not formatted_timestamp
}

deny contains "invalid_now_unix" if {
	not now_unix_valid
}

deny contains "invalid_tolerance_seconds" if {
	"tolerance_seconds" in object.keys(input)
	not is_valid_skew(input.tolerance_seconds)
}

deny contains "invalid_max_past_skew_seconds" if {
	"max_past_skew_seconds" in object.keys(input)
	not is_valid_skew(input.max_past_skew_seconds)
}

deny contains "invalid_max_future_skew_seconds" if {
	"max_future_skew_seconds" in object.keys(input)
	not is_valid_skew(input.max_future_skew_seconds)
}

deny contains "request_timestamp_expired" if {
	formatted_timestamp != ""
	now_unix_valid
	tolerance_valid
	input.now_unix - parsed_timestamp > effective_max_past_skew
}

deny contains "request_timestamp_in_future" if {
	formatted_timestamp != ""
	now_unix_valid
	tolerance_valid
	parsed_timestamp - input.now_unix > effective_max_future_skew
}

deny contains "invalid_api_secret" if {
	not secret_valid
}

deny contains "unsupported_route" if {
	not catalog.is_canonical_route(input.method, input.path)
}

deny contains "wrong_api_key_kind_for_route" if {
	allowed_kinds := catalog.route_allowed_key_kinds(input.method, input.path)
	not catalog.key_kind(parsed_credential.api_key) in allowed_kinds
}

deny contains "live_key_forbidden_on_sandbox_route" if {
	sandbox_route_with_live_key
}

deny contains "invalid_query_string" if {
	not query_valid
}

deny contains "invalid_request_body" if {
	not body_valid
}

deny contains "invalid_headers_object" if {
	"headers" in object.keys(input)
	not is_object(input.headers)
}

deny contains "forbidden_spoofed_header" if {
	is_object(input.headers)
	some header_name, _ in input.headers
	catalog.is_forbidden_auth_header(header_name)
}

deny contains "request_signature_mismatch" if {
	credential_parts_valid
	timestamp_valid
	secret_valid
	route_authorized
	query_valid
	body_valid
	not signature_matched
}
