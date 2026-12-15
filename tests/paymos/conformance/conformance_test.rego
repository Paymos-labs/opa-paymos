package paymos.conformance_test

import data.paymos.auth
import data.paymos.catalog
import data.paymos.fixtures
import data.paymos.webhook

# Verifies all 20/20 cryptographic conformance vectors from tests/fixtures/contract.json:
# - 3 API request signing vectors (post_signing, post_empty_body_signing, get_query_signing)
# - 1 multi-v1 webhook signature rotation vector
# - 16 TON webhook vectors (raw, friendly, v1, v2 across invoice/withdrawal/refund/channel_deposit)

resolve_path(obj, path) := obj[path[0]] if {
	count(path) == 1
}

resolve_path(obj, path) := obj[path[0]][path[1]] if {
	count(path) == 2
}

ton_request(vec, secret, now_unix) := {
	"signature_header": vec.header,
	"raw_body": vec.raw_body,
	"secret": secret,
	"now_unix": now_unix,
}

ton_payload_matches(vec) if {
	parsed := json.unmarshal(vec.raw_body)
	parsed.event_id == vec.event_id
	parsed.event_type == vec.event_type
	parsed.version == vec.version
	every expectation in vec.expect {
		resolve_path(parsed.data, expectation.path) == expectation.value
	}
}

test_contract_base_url_and_all_routes_canonical if {
	fixtures.base_url == catalog.api_base_url
	every _, ops in fixtures.resources {
		every op in ops {
			sample_path := replace(op.path, "{id}", "res_sample_1")
			catalog.is_canonical_route(op.method, sample_path)
		}
	}
}

test_contract_invoice_payment_urls_allowlisted if {
	count(fixtures.invoice_payment_urls) == 4
	every url in fixtures.invoice_payment_urls {
		catalog.is_valid_payment_url(url)
	}
}

test_vector_01_post_signing if {
	vec := fixtures.post_signing
	auth.body_hash(vec.body) == vec.body_sha256
	sig := auth.sign_request(vec.api_secret, vec.timestamp, vec.method, vec.path, vec.query, vec.body)
	sig == vec.signature
	sig == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="

	hdr := auth.signed_authorization_header(
		vec.api_key,
		vec.api_secret,
		vec.timestamp,
		vec.method,
		vec.path,
		vec.query,
		vec.body,
	)
	hdr == vec.authorization

	req := {
		"base_url": fixtures.base_url,
		"authorization": vec.authorization,
		"timestamp": vec.timestamp,
		"method": vec.method,
		"path": vec.path,
		"query": vec.query,
		"body": vec.body,
		"api_key": vec.api_key,
		"api_secret": vec.api_secret,
		"now_unix": to_number(vec.timestamp),
	}
	auth.allow with input as req
	count(auth.deny) == 0 with input as req
}

test_vector_02_post_empty_body_signing if {
	vec := fixtures.post_empty_body_signing
	auth.body_hash(vec.body) == ""
	auth.body_hash(vec.body) == vec.body_sha256
	sig := auth.sign_request(vec.api_secret, vec.timestamp, vec.method, vec.path, vec.query, vec.body)
	sig == vec.signature
	sig == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="

	hdr := auth.signed_authorization_header(
		vec.api_key,
		vec.api_secret,
		vec.timestamp,
		vec.method,
		vec.path,
		vec.query,
		vec.body,
	)
	hdr == vec.authorization

	req := {
		"base_url": fixtures.base_url,
		"authorization": vec.authorization,
		"timestamp": vec.timestamp,
		"method": vec.method,
		"path": vec.path,
		"query": vec.query,
		"body": vec.body,
		"api_key": vec.api_key,
		"api_secret": vec.api_secret,
		"now_unix": to_number(vec.timestamp),
	}
	auth.allow with input as req
	count(auth.deny) == 0 with input as req
}

test_vector_03_get_query_signing if {
	vec := fixtures.query_signing_vector
	auth.body_hash(vec.body) == ""
	sig := auth.sign_request(vec.api_secret, vec.timestamp, vec.method, vec.path, vec.query, vec.body)
	sig == vec.signature
	sig == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

	hdr := auth.signed_authorization_header(
		vec.api_key,
		vec.api_secret,
		vec.timestamp,
		vec.method,
		vec.path,
		vec.query,
		vec.body,
	)

	req := {
		"base_url": fixtures.base_url,
		"authorization": hdr,
		"timestamp": vec.timestamp,
		"method": vec.method,
		"path": vec.path,
		"query": vec.query,
		"body": vec.body,
		"api_key": vec.api_key,
		"api_secret": vec.api_secret,
		"now_unix": to_number(vec.timestamp),
	}
	auth.allow with input as req
	count(auth.deny) == 0 with input as req
}

test_vector_04_multi_v1_webhook_signing if {
	vec := fixtures.webhook_vector
	vec.signature == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
	req := {
		"signature_header": vec.header,
		"raw_body": vec.raw_body,
		"secret": vec.secret,
		"now_unix": vec.now,
		"tolerance_seconds": vec.tolerance_seconds,
	}
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
}

test_vector_05_ton_invoice_raw if {
	vec := fixtures.ton_vectors.invoice_raw
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_06_ton_withdrawal_raw if {
	vec := fixtures.ton_vectors.withdrawal_raw
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_07_ton_refund_raw if {
	vec := fixtures.ton_vectors.refund_raw
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_08_ton_channel_deposit_raw if {
	vec := fixtures.ton_vectors.channel_deposit_raw
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_09_ton_invoice_friendly if {
	vec := fixtures.ton_vectors.invoice_friendly
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_10_ton_withdrawal_friendly if {
	vec := fixtures.ton_vectors.withdrawal_friendly
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_11_ton_refund_friendly if {
	vec := fixtures.ton_vectors.refund_friendly
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_12_ton_channel_deposit_friendly if {
	vec := fixtures.ton_vectors.channel_deposit_friendly
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_13_ton_invoice_v1 if {
	vec := fixtures.ton_vectors.invoice_v1
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_14_ton_withdrawal_v1 if {
	vec := fixtures.ton_vectors.withdrawal_v1
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_15_ton_refund_v1 if {
	vec := fixtures.ton_vectors.refund_v1
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_16_ton_channel_deposit_v1 if {
	vec := fixtures.ton_vectors.channel_deposit_v1
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_17_ton_invoice_v2 if {
	vec := fixtures.ton_vectors.invoice_v2
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_18_ton_withdrawal_v2 if {
	vec := fixtures.ton_vectors.withdrawal_v2
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_19_ton_refund_v2 if {
	vec := fixtures.ton_vectors.refund_v2
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_vector_20_ton_channel_deposit_v2 if {
	vec := fixtures.ton_vectors.channel_deposit_v2
	req := ton_request(vec, fixtures.ton_secret, fixtures.ton_now)
	webhook.allow with input as req
	count(webhook.deny) == 0 with input as req
	ton_payload_matches(vec)
}

test_all_16_ton_vectors_covered if {
	count(fixtures.ton_vectors) == 16
}
