# METADATA
# title: Paymos Webhook Signature Verification
# description: >-
#   Fail-closed X-Webhook-Signature verification using OPA crypto.hmac.sha256
#   and constant-time crypto.hmac.equal, with strict replay-window enforcement
#   and dual-secret key rotation support.
package paymos.webhook

import data.paymos.catalog

# METADATA
# entrypoint: true
default allow := false

allow if {
	count(deny) == 0
	header_valid
	body_valid
	secrets_valid
	timestamp_valid
	tolerance_valid
	signature_matched
}

# Maximum accepted X-Webhook-Signature header length and segment count.
max_header_length := 2048

max_header_segments := 16

default_tolerance_seconds := 300

min_tolerance_seconds := 1

max_tolerance_seconds := 3600

# Resolve X-Webhook-Signature from input.signature_header or canonical input.headers.
# Never accepts alternate header aliases, duplicate header keys, or conflicting sources.
signature_header_candidates := [v |
	is_object(input.headers)
	some k, v in input.headers
	lower(k) == "x-webhook-signature"
]

has_duplicate_header_in_map if {
	count(signature_header_candidates) > 1
}

has_conflicting_header if {
	"signature_header" in object.keys(input)
	count(signature_header_candidates) == 1
	input.signature_header != signature_header_candidates[0]
}

raw_signature_header := input.signature_header if {
	"signature_header" in object.keys(input)
	not has_duplicate_header_in_map
	not has_conflicting_header
} else := signature_header_candidates[0] if {
	not "signature_header" in object.keys(input)
	count(signature_header_candidates) == 1
}

has_header_present if {
	"signature_header" in object.keys(input)
}

has_header_present if {
	count(signature_header_candidates) > 0
}

header_string_valid if {
	not has_duplicate_header_in_map
	not has_conflicting_header
	is_string(raw_signature_header)
	count(raw_signature_header) > 0
	count(raw_signature_header) <= max_header_length
	regex.match(`^[!-~]+$`, raw_signature_header)
}

header_segments := split(raw_signature_header, ",") if {
	header_string_valid
}

segments_within_limit if {
	count(header_segments) >= 2
	count(header_segments) <= max_header_segments
}

is_valid_t_segment(seg) if {
	startswith(seg, "t=")
	catalog.is_valid_unix_timestamp_string(trim_prefix(seg, "t="))
}

is_valid_v1_segment(seg) if {
	regex.match(`^v1=[0-9a-f]{64}$`, seg)
}

has_malformed_segment if {
	some seg in header_segments
	not is_valid_t_segment(seg)
	not is_valid_v1_segment(seg)
}

timestamp_segments := [seg |
	some seg in header_segments
	is_valid_t_segment(seg)
]

v1_signatures contains trim_prefix(seg, "v1=") if {
	some seg in header_segments
	is_valid_v1_segment(seg)
}

raw_timestamp_string := trim_prefix(timestamp_segments[0], "t=") if {
	count(timestamp_segments) == 1
}

parsed_timestamp := to_number(raw_timestamp_string)

header_valid if {
	header_string_valid
	segments_within_limit
	not has_malformed_segment
	count(timestamp_segments) == 1
	count(v1_signatures) >= 1
}

body_valid if {
	is_string(input.raw_body)
	count(input.raw_body) > 0
}

primary_secret_valid if {
	is_string(input.secret)
	count(input.secret) > 0
	not regex.match(`^[\s\x00-\x1f\x7f]+$`, input.secret)
}

has_secondary_secret_field if {
	"secondary_secret" in object.keys(input)
}

secondary_secret_valid if {
	has_secondary_secret_field
	is_string(input.secondary_secret)
	count(input.secondary_secret) > 0
	not regex.match(`^[\s\x00-\x1f\x7f]+$`, input.secondary_secret)
}

secrets_valid if {
	primary_secret_valid
	not has_secondary_secret_field
}

secrets_valid if {
	primary_secret_valid
	secondary_secret_valid
}

effective_tolerance := default_tolerance_seconds if {
	not "tolerance_seconds" in object.keys(input)
} else := input.tolerance_seconds

# Always bound numeric inputs before calling round() to avoid big.Int DoS.
tolerance_valid if {
	is_number(effective_tolerance)
	effective_tolerance >= min_tolerance_seconds
	effective_tolerance <= max_tolerance_seconds
	round(effective_tolerance) == effective_tolerance
}

now_unix_valid if {
	is_number(input.now_unix)
	input.now_unix >= 1
	input.now_unix <= catalog.max_unix_timestamp
	round(input.now_unix) == input.now_unix
}

timestamp_valid if {
	now_unix_valid
	header_valid
	tolerance_valid
	abs(input.now_unix - parsed_timestamp) <= effective_tolerance
}

# Build signed payload from the exact validated raw t= digit string and raw body.
build_signed_payload(ts_str, raw_body) := $"{ts_str}.{raw_body}"

matched_primary_secret if {
	header_valid
	body_valid
	primary_secret_valid
	payload := build_signed_payload(raw_timestamp_string, input.raw_body)
	expected := crypto.hmac.sha256(payload, input.secret)
	some sig in v1_signatures
	crypto.hmac.equal(expected, sig)
}

matched_secondary_secret if {
	header_valid
	body_valid
	secondary_secret_valid
	payload := build_signed_payload(raw_timestamp_string, input.raw_body)
	expected := crypto.hmac.sha256(payload, input.secondary_secret)
	some sig in v1_signatures
	crypto.hmac.equal(expected, sig)
}

signature_matched if {
	matched_primary_secret
}

signature_matched if {
	matched_secondary_secret
}

# Safe, non-oracle deny diagnostics (never expose secrets, expected MACs, or raw signature bytes).

# METADATA
# entrypoint: true
deny contains "invalid_headers_object" if {
	"headers" in object.keys(input)
	not is_object(input.headers)
}

deny contains "forbidden_spoofed_header" if {
	is_object(input.headers)
	some header_name, _ in input.headers
	catalog.is_forbidden_auth_header(header_name)
}

deny contains "missing_signature_header" if {
	not has_header_present
}

deny contains "duplicate_signature_header" if {
	has_duplicate_header_in_map
}

deny contains "conflicting_signature_header" if {
	has_conflicting_header
}

deny contains "invalid_signature_header_type" if {
	has_header_present
	not has_duplicate_header_in_map
	not has_conflicting_header
	not is_string(raw_signature_header)
}

deny contains "empty_signature_header" if {
	not has_duplicate_header_in_map
	not has_conflicting_header
	is_string(raw_signature_header)
	count(raw_signature_header) == 0
}

deny contains "signature_header_too_large" if {
	not has_duplicate_header_in_map
	not has_conflicting_header
	is_string(raw_signature_header)
	count(raw_signature_header) > max_header_length
}

deny contains "signature_header_contains_forbidden_chars" if {
	not has_duplicate_header_in_map
	not has_conflicting_header
	is_string(raw_signature_header)
	count(raw_signature_header) > 0
	count(raw_signature_header) <= max_header_length
	not regex.match(`^[!-~]+$`, raw_signature_header)
}

deny contains "too_many_signature_segments" if {
	header_string_valid
	count(header_segments) > max_header_segments
}

deny contains "malformed_signature_header" if {
	header_string_valid
	count(header_segments) <= max_header_segments
	has_malformed_segment
}

deny contains "missing_signature_timestamp" if {
	header_string_valid
	count(header_segments) <= max_header_segments
	count(timestamp_segments) == 0
}

deny contains "duplicate_signature_timestamp" if {
	header_string_valid
	count(header_segments) <= max_header_segments
	count(timestamp_segments) > 1
}

deny contains "missing_v1_signature" if {
	header_string_valid
	count(header_segments) <= max_header_segments
	count(v1_signatures) == 0
}

deny contains "invalid_raw_body" if {
	not body_valid
}

deny contains "invalid_webhook_secret" if {
	not primary_secret_valid
}

deny contains "invalid_secondary_webhook_secret" if {
	has_secondary_secret_field
	not secondary_secret_valid
}

deny contains "invalid_now_unix" if {
	not now_unix_valid
}

deny contains "invalid_tolerance_seconds" if {
	not tolerance_valid
}

deny contains "webhook_timestamp_expired" if {
	now_unix_valid
	header_valid
	tolerance_valid
	input.now_unix - parsed_timestamp > effective_tolerance
}

deny contains "webhook_timestamp_in_future" if {
	now_unix_valid
	header_valid
	tolerance_valid
	parsed_timestamp - input.now_unix > effective_tolerance
}

deny contains "webhook_signature_mismatch" if {
	header_valid
	body_valid
	secrets_valid
	timestamp_valid
	not signature_matched
}
