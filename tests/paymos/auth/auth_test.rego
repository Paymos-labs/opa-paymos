package paymos.auth_test

import data.paymos.auth

test_empty_body_hash_and_numeric_timestamp_formatting if {
	auth.body_hash("") == ""
	auth.body_hash(`{"amount":"10.00"}`) == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
	auth.format_timestamp(1700000000) == "1700000000"
	auth.format_timestamp(1700000000.0) == "1700000000"
	not auth.format_timestamp(1e300)
	not auth.format_timestamp("01700000000")
}

test_sign_and_verify_via_headers_map if {
	ts := "1700000000"
	body := `{"amount":"10.00"}`
	hdr := auth.signed_authorization_header("pk_test_key", "sk_test_secret", ts, "POST", "/v1/invoices", "", body)
	hdr == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="

	req := {
		"base_url": "https://api.paymos.io",
		"headers": {
			"Authorization": hdr,
			"X-Request-Timestamp": ts,
		},
		"method": "POST",
		"path": "/v1/invoices",
		"query": "",
		"body": body,
		"api_key": "pk_test_key",
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}
	auth.allow with input as req
	count(auth.deny) == 0 with input as req
}

test_missing_api_key_emits_deny_and_never_fails_open if {
	req := {
		"authorization": "HMAC-SHA256 pk_test_key:BS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
		"timestamp": "1700000000",
		"method": "POST",
		"path": "/v1/invoices",
		"query": "",
		"body": `{"amount":"10.00"}`,
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}
	not auth.allow with input as req
	count(auth.deny) > 0 with input as req
	"missing_api_key" in auth.deny with input as req
}

test_forged_signature_and_wrong_secret_rejected if {
	req := {
		"authorization": "HMAC-SHA256 pk_test_key:BS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
		"timestamp": "1700000000",
		"method": "POST",
		"path": "/v1/invoices",
		"query": "",
		"body": `{"amount":"10.00"}`,
		"api_key": "pk_test_key",
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}
	not auth.allow with input as req
	"request_signature_mismatch" in auth.deny with input as req
}

test_wrong_key_kind_for_route_and_public_time_route if {
	sig := auth.signed_authorization_header(
		"pk_test_key",
		"sk_test_secret",
		"1700000000",
		"POST",
		"/v1/withdrawals",
		"",
		"",
	)
	req := {
		"authorization": sig,
		"timestamp": "1700000000",
		"method": "POST",
		"path": "/v1/withdrawals",
		"query": "",
		"body": "",
		"api_key": "pk_test_key",
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}
	not auth.allow with input as req
	"wrong_api_key_kind_for_route" in auth.deny with input as req

	time_sig := auth.signed_authorization_header(
		"rk_test_payout01",
		"sk_test_secret",
		"1700000000",
		"GET",
		"/v1/time",
		"",
		"",
	)
	time_req := {
		"authorization": time_sig,
		"timestamp": "1700000000",
		"method": "GET",
		"path": "/v1/time",
		"query": "",
		"body": "",
		"api_key": "rk_test_payout01",
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}
	auth.allow with input as time_req
}

test_live_key_blocked_on_sandbox_route if {
	path := "/v1/sandbox/invoices/inv_123/simulate-payment"
	sig := auth.signed_authorization_header("pk_live_key", "sk_live_secret", "1700000000", "POST", path, "", "")
	req := {
		"authorization": sig,
		"timestamp": "1700000000",
		"method": "POST",
		"path": path,
		"query": "",
		"body": "",
		"api_key": "pk_live_key",
		"api_secret": "sk_live_secret",
		"now_unix": 1700000000,
	}
	not auth.allow with input as req
	"live_key_forbidden_on_sandbox_route" in auth.deny with input as req
}

test_asymmetric_default_skew_and_bounds_enforced if {
	hdr := "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
	base := {
		"authorization": hdr,
		"timestamp": "1700000000",
		"method": "POST",
		"path": "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
		"query": "",
		"body": "",
		"api_key": "pk_test_key",
		"api_secret": "sk_test_secret",
	}

	auth.allow with input as object.union(base, {"now_unix": 1700000300})
	not auth.allow with input as object.union(base, {"now_unix": 1700000301})
	"request_timestamp_expired" in auth.deny with input as object.union(base, {"now_unix": 1700000301})

	auth.allow with input as object.union(base, {"now_unix": 1699999940})
	not auth.allow with input as object.union(base, {"now_unix": 1699999939})
	"request_timestamp_in_future" in auth.deny with input as object.union(base, {"now_unix": 1699999939})

	extreme_now := object.union(base, {"now_unix": 1e300})
	not auth.allow with input as extreme_now
	"invalid_now_unix" in auth.deny with input as extreme_now
}

test_duplicate_conflicting_headers_and_bad_query_rejected if {
	hdr := "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
	base := {
		"authorization": hdr,
		"timestamp": "1700000000",
		"method": "POST",
		"path": "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
		"query": "",
		"body": "",
		"api_key": "pk_test_key",
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}

	dup_auth := object.union(base, {
		"headers": {
			"Authorization": hdr,
			"authorization": hdr,
		},
	})
	not auth.allow with input as dup_auth
	"duplicate_authorization_header" in auth.deny with input as dup_auth

	conflicting_auth := object.union(base, {
		"headers": {
			"Authorization": "HMAC-SHA256 pk_test_key:BS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
		},
	})
	not auth.allow with input as conflicting_auth
	"conflicting_authorization_header" in auth.deny with input as conflicting_auth

	bare_query := object.union(base, {"query": "?"})
	not auth.allow with input as bare_query
	"invalid_query_string" in auth.deny with input as bare_query

	frag_query := object.union(base, {"query": "?limit=10#frag"})
	not auth.allow with input as frag_query
	"invalid_query_string" in auth.deny with input as frag_query
}

test_deny_reasons_never_leak_secrets_or_signatures if {
	req := {
		"authorization": "HMAC-SHA256 pk_test_key:BS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
		"timestamp": "1700000000",
		"method": "POST",
		"path": "/v1/invoices",
		"query": "",
		"body": `{"amount":"10.00"}`,
		"api_key": "pk_test_key",
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}
	reasons := auth.deny with input as req
	count(reasons) > 0
	every msg in reasons {
		not contains(msg, "sk_test_secret")
		not contains(msg, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
		not contains(msg, "BS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
	}
}

test_non_hmac_auth_header_rejected if {
	req := {
		"headers": {
			"Authorization": "Bearer pk_test_key", # never accepted
			"X-Request-Timestamp": "1700000000",
		},
		"method": "GET",
		"path": "/v1/time",
		"query": "",
		"body": "",
		"api_key": "pk_test_key",
		"api_secret": "sk_test_secret",
		"now_unix": 1700000000,
	}
	not auth.allow with input as req
	"invalid_authorization_header" in auth.deny with input as req
}
