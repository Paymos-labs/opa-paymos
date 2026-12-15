package paymos.webhook_test

import data.paymos.webhook

sample_body := concat("", [
	`{"event_id":"evt_123","event_type":"invoice.paid","version":1,`,
	`"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}`,
])

sample_sig := "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"

sample_secret := "whsec_test_secret"

valid_webhook_input := {
	"signature_header": $"t=1700000000,v1={sample_sig}",
	"raw_body": sample_body,
	"secret": sample_secret,
	"now_unix": 1700000000,
	"tolerance_seconds": 300,
}

test_valid_webhook_allowed if {
	webhook.allow with input as valid_webhook_input
	count(webhook.deny) == 0 with input as valid_webhook_input
}

test_valid_webhook_via_headers_map if {
	req := {
		"headers": {"X-Webhook-Signature": $"t=1700000000,v1={sample_sig}"},
		"raw_body": sample_body,
		"secret": sample_secret,
		"now_unix": 1700000100,
	}
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
}

test_dual_v1_rotation_with_secondary_secret_accepted if {
	dual_header := concat("", [
		"t=1700000000,",
		"v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,",
		$"v1={sample_sig}",
	])
	req := {
		"signature_header": dual_header,
		"raw_body": sample_body,
		"secret": "whsec_new_rotated_secret",
		"secondary_secret": sample_secret,
		"now_unix": 1700000000,
	}
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
}

test_forged_mac_rejected if {
	forged := object.union(valid_webhook_input, {
		"signature_header": concat("", [
			"t=1700000000,",
			"v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		]),
	})
	not webhook.allow with input as forged
	"webhook_signature_mismatch" in webhook.deny with input as forged
}

test_wrong_timestamp_invalidates_mac if {
	wrong_ts := object.union(valid_webhook_input, {
		"signature_header": $"t=1700000001,v1={sample_sig}",
	})
	not webhook.allow with input as wrong_ts
	"webhook_signature_mismatch" in webhook.deny with input as wrong_ts
}

test_expired_timestamp_rejected if {
	expired := object.union(valid_webhook_input, {"now_unix": 1700000301})
	not webhook.allow with input as expired
	"webhook_timestamp_expired" in webhook.deny with input as expired
}

test_future_timestamp_rejected if {
	future := object.union(valid_webhook_input, {"now_unix": 1699999699})
	not webhook.allow with input as future
	"webhook_timestamp_in_future" in webhook.deny with input as future
}

test_boundary_tolerance_accepted if {
	edge_past := object.union(valid_webhook_input, {"now_unix": 1700000300})
	webhook.allow with input as edge_past
	edge_future := object.union(valid_webhook_input, {"now_unix": 1699999700})
	webhook.allow with input as edge_future
}

test_duplicate_t_segment_rejected if {
	dup_t := object.union(valid_webhook_input, {
		"signature_header": $"t=1700000000,t=1700000000,v1={sample_sig}",
	})
	not webhook.allow with input as dup_t
	"duplicate_signature_timestamp" in webhook.deny with input as dup_t
}

test_uppercase_hex_rejected if {
	upper_hdr := object.union(valid_webhook_input, {
		"signature_header": $"t=1700000000,v1={upper(sample_sig)}",
	})
	not webhook.allow with input as upper_hdr
	"malformed_signature_header" in webhook.deny with input as upper_hdr
}

test_whitespace_and_control_chars_rejected if {
	with_space := object.union(valid_webhook_input, {
		"signature_header": $"t=1700000000, v1={sample_sig}",
	})
	not webhook.allow with input as with_space
	"signature_header_contains_forbidden_chars" in webhook.deny with input as with_space

	with_newline := object.union(valid_webhook_input, {
		"signature_header": $"t=1700000000,v1={sample_sig}\n",
	})
	not webhook.allow with input as with_newline
	"signature_header_contains_forbidden_chars" in webhook.deny with input as with_newline
}

test_malformed_timestamp_sign_and_leading_zero_rejected if {
	plus_t := object.union(valid_webhook_input, {
		"signature_header": $"t=+1700000000,v1={sample_sig}",
	})
	not webhook.allow with input as plus_t
	"malformed_signature_header" in webhook.deny with input as plus_t

	zero_t := object.union(valid_webhook_input, {
		"signature_header": $"t=001700000000,v1={sample_sig}",
	})
	not webhook.allow with input as zero_t
	"malformed_signature_header" in webhook.deny with input as zero_t
}

test_empty_and_invalid_secrets_rejected if {
	empty_sec := object.union(valid_webhook_input, {"secret": ""})
	not webhook.allow with input as empty_sec
	"invalid_webhook_secret" in webhook.deny with input as empty_sec

	empty_secondary := object.union(valid_webhook_input, {"secondary_secret": ""})
	not webhook.allow with input as empty_secondary
	"invalid_secondary_webhook_secret" in webhook.deny with input as empty_secondary
}

test_invalid_now_unix_and_tolerance_rejected if {
	neg_now := object.union(valid_webhook_input, {"now_unix": 0})
	not webhook.allow with input as neg_now
	"invalid_now_unix" in webhook.deny with input as neg_now

	extreme_now := object.union(valid_webhook_input, {"now_unix": 1e300})
	not webhook.allow with input as extreme_now
	"invalid_now_unix" in webhook.deny with input as extreme_now

	zero_tol := object.union(valid_webhook_input, {"tolerance_seconds": 0})
	not webhook.allow with input as zero_tol
	"invalid_tolerance_seconds" in webhook.deny with input as zero_tol

	huge_tol := object.union(valid_webhook_input, {"tolerance_seconds": 3601})
	not webhook.allow with input as huge_tol
	"invalid_tolerance_seconds" in webhook.deny with input as huge_tol
}

test_oversized_duplicate_and_conflicting_headers_rejected if {
	long_segment := concat("", [$"v1={sample_sig}," | some _ in numbers.range(1, 35)])
	oversized := object.union(valid_webhook_input, {
		"signature_header": $"t=1700000000,{long_segment}",
	})
	not webhook.allow with input as oversized
	"signature_header_too_large" in webhook.deny with input as oversized

	dup_with_direct := object.union(valid_webhook_input, {
		"headers": {
			"X-Webhook-Signature": $"t=1700000000,v1={sample_sig}",
			"x-webhook-signature": $"t=1700000000,v1={sample_sig}",
		},
	})
	not webhook.allow with input as dup_with_direct
	"duplicate_signature_header" in webhook.deny with input as dup_with_direct

	conflicting := object.union(valid_webhook_input, {
		"headers": {
			"X-Webhook-Signature": "t=1700000000,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
	})
	not webhook.allow with input as conflicting
	"conflicting_signature_header" in webhook.deny with input as conflicting
}

test_spoofed_webhook_header_alias_rejected if {
	spoofed := {
		"headers": {
			"X-Paymos-Signature": $"t=1700000000,v1={sample_sig}", # never accepted
		},
		"raw_body": sample_body,
		"secret": sample_secret,
		"now_unix": 1700000000,
	}
	not webhook.allow with input as spoofed
	"forbidden_spoofed_header" in webhook.deny with input as spoofed
	"missing_signature_header" in webhook.deny with input as spoofed
}
