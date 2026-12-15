# METADATA
# title: Paymos Conformance Core Fixtures
# description: Self-contained Rego copy of tests/fixtures/contract.json core signing and webhook vectors.
package paymos.fixtures

base_url := "https://api.paymos.io"

resources := {
	"system": [
		{"method": "GET", "path": "/v1/time", "operation": "time"},
	],
	"invoices": [
		{"method": "POST", "path": "/v1/invoices", "operation": "create"},
		{"method": "GET", "path": "/v1/invoices/{id}", "operation": "get"},
		{"method": "GET", "path": "/v1/invoices", "operation": "list"},
		{"method": "POST", "path": "/v1/invoices/{id}/cancel", "operation": "cancel"},
		{"method": "POST", "path": "/v1/invoices/{id}/confirm-payment", "operation": "confirm_payment"},
		{
			"method": "POST",
			"path": "/v1/sandbox/invoices/{id}/simulate-payment",
			"operation": "simulate_payment",
		},
	],
	"withdrawals": [
		{"method": "POST", "path": "/v1/withdrawals", "operation": "create"},
		{"method": "GET", "path": "/v1/withdrawals/{id}", "operation": "get"},
		{"method": "GET", "path": "/v1/withdrawals", "operation": "list"},
		{"method": "POST", "path": "/v1/withdrawals/{id}/cancel", "operation": "cancel"},
		{
			"method": "POST",
			"path": "/v1/sandbox/withdrawals/{id}/simulate-completion",
			"operation": "simulate_completion",
		},
	],
	"refunds": [
		{"method": "POST", "path": "/v1/refunds", "operation": "create"},
		{"method": "GET", "path": "/v1/refunds", "operation": "list"},
		{"method": "GET", "path": "/v1/refunds/{id}", "operation": "get"},
		{"method": "POST", "path": "/v1/sandbox/refunds/{id}/simulate", "operation": "simulate"},
	],
	"balances": [
		{"method": "GET", "path": "/v1/balances", "operation": "get"},
	],
	"payment_channels": [
		{"method": "POST", "path": "/v1/payment-channels", "operation": "create"},
		{"method": "GET", "path": "/v1/payment-channels/{id}", "operation": "get"},
		{"method": "GET", "path": "/v1/payment-channels", "operation": "list"},
		{"method": "POST", "path": "/v1/payment-channels/{id}/block", "operation": "block"},
		{"method": "POST", "path": "/v1/payment-channels/{id}/unblock", "operation": "unblock"},
		{
			"method": "POST",
			"path": "/v1/sandbox/payment-channels/{id}/simulate-deposit",
			"operation": "simulate_deposit",
		},
	],
	"payment_channel_deposits": [
		{"method": "GET", "path": "/v1/payment-channel-deposits", "operation": "list"},
		{"method": "GET", "path": "/v1/payment-channel-deposits/{id}", "operation": "get"},
	],
}

invoice_payment_urls := [
	"https://pay.paymos.io/i/inv_prod_1",
	"https://pay.paymos.io/i/inv_prod_2",
	"https://pay.paymos.io/i/inv_legacy_1",
	"https://pay.paymos.io/i/inv_null_1",
]

invoice_create_requests := {
	"create_single_product": {
		"method": "POST",
		"path": "/v1/invoices",
		"body": {
			"project_id": "prj_1",
			"amount": "47.00",
			"currency": "USD",
			"external_order_id": "order-product-single",
			"products": [
				{
					"title": "Studio Pro",
					"description": "One-month access",
					"quantity": 2,
					"unit_amount": "24.50",
				},
			],
		},
	},
	"create_multi_product": {
		"method": "POST",
		"path": "/v1/invoices",
		"body": {
			"project_id": "prj_1",
			"amount": "59.00",
			"currency": "USD",
			"external_order_id": "order-product-multi",
			"products": [
				{
					"title": "Studio Pro",
					"description": "One-month access",
					"quantity": 2,
					"unit_amount": "24.50",
				},
				{
					"title": "Priority Support",
					"quantity": 1,
					"unit_amount": "12.00",
				},
			],
		},
	},
	"legacy_without_products": {
		"method": "POST",
		"path": "/v1/invoices",
		"body": {
			"project_id": "prj_1",
			"amount": "30.00",
			"currency": "USD",
			"external_order_id": "order-legacy-1",
		},
	},
	"null_products": {
		"method": "POST",
		"path": "/v1/invoices",
		"body": {
			"project_id": "prj_1",
			"amount": "30.00",
			"currency": "USD",
			"external_order_id": "order-null-products-1",
			"products": null,
		},
	},
}

post_signing := {
	"api_key": "pk_test_key",
	"api_secret": "sk_test_secret",
	"timestamp": "1700000000",
	"method": "POST",
	"path": "/v1/invoices",
	"query": "",
	"body": "{\"amount\":\"10.00\"}",
	"body_sha256": "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
	"signature": "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
	"authorization": "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
}

post_empty_body_signing := {
	"note": concat("", [
		"POST with NO body: bodyHash is the empty string, never sha256(\"\"",
		"). Pins the fork a method-based shortcut (\"only GET is empty\") w",
		"ould miss.",
	]),
	"api_key": "pk_test_key",
	"api_secret": "sk_test_secret",
	"timestamp": "1700000000",
	"method": "POST",
	"path": "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
	"query": "",
	"body": "",
	"body_sha256": "",
	"signature": "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
	"authorization": "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
}

query_signing_vector := {
	"api_key": "pk_test_key",
	"api_secret": "sk_test_secret",
	"timestamp": "1700000000",
	"method": "GET",
	"path": "/v1/invoices",
	"query": "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
	"body": "",
	"signature": "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
}

webhook_vector := {
	"secret": "whsec_test_secret",
	"timestamp": 1700000000,
	"now": 1700000000,
	"tolerance_seconds": 300,
	"raw_body": concat("", [
		"{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"o",
		"ccurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}",
	]),
	"signature": "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
	"header": concat("", [
		"t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffff",
		"ffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003",
		"cbbc11f131485348005b",
	]),
}

ton_secret := "whsec_sdk_fixture"

ton_now := 1700000000

ton_vectors := object.union(ton_vectors_part1, ton_vectors_part2)
