package paymos.invoice_test

import data.paymos.fixtures
import data.paymos.invoice

valid_sig := "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="

valid_invoice_input := {
	"base_url": "https://api.paymos.io",
	"method": "POST",
	"path": "/v1/invoices",
	"api_key": "pk_test_merchant01",
	"expected_env": "sandbox",
	"min_amount": "1.00",
	"max_amount": "10000.00",
	"headers": {
		"Authorization": $"HMAC-SHA256 pk_test_merchant01:{valid_sig}",
		"X-Request-Timestamp": "1700000000",
	},
	"body": {
		"currency": "USDT",
		"network": "TRC20",
		"amount": "49.95",
		"customer_fee_percent": 50,
	},
}

test_valid_stablecoin_invoice_allowed if {
	invoice.allow with input as valid_invoice_input
	count(invoice.deny) == 0 with input as valid_invoice_input
}

test_valid_crypto_invoices_with_matrix_pairs_and_optional_network if {
	xaut_erc20 := object.union(valid_invoice_input, {
		"api_key": "pk_live_merchant01",
		"expected_env": "live",
		"min_amount": "0.000001",
		"headers": {
			"Authorization": $"HMAC-SHA256 pk_live_merchant01:{valid_sig}",
			"X-Request-Timestamp": "1700000000",
		},
		"body": {
			"currency": "XAUT",
			"network": "ERC20",
			"amount": "0.123456",
			"customer_fee_percent": 100,
		},
	})
	invoice.allow with input as xaut_erc20
	count(invoice.deny) == 0 with input as xaut_erc20

	usdt_near := object.union(valid_invoice_input, {
		"body": {
			"currency": "USDT",
			"network": "NEAR",
			"amount": "25.00",
			"customer_fee_percent": 0,
		},
	})
	invoice.allow with input as usdt_near

	usdc_sui := object.union(valid_invoice_input, {
		"body": {
			"currency": "USDC",
			"network": "SUI",
			"amount": "25.00",
		},
	})
	invoice.allow with input as usdc_sui

	crypto_no_network := object.union(valid_invoice_input, {
		"body": {
			"currency": "USDT",
			"amount": "42.00",
		},
	})
	invoice.allow with input as crypto_no_network
}

test_valid_fiat_invoices_including_contract_fixtures if {
	every _, fx in fixtures.invoice_create_requests {
		req := {
			"base_url": "https://api.paymos.io",
			"method": fx.method,
			"path": fx.path,
			"api_key": "pk_test_merchant01",
			"expected_env": "sandbox",
			"body": fx.body,
		}
		invoice.allow with input as req
		count(invoice.deny) == 0 with input as req
	}

	jpy_req := {
		"base_url": "https://api.paymos.io",
		"api_key": "pk_live_merchant01",
		"body": {"currency": "JPY", "amount": "1500"},
	}
	invoice.allow with input as jpy_req

	bhd_req := {
		"base_url": "https://api.paymos.io",
		"api_key": "pk_live_merchant01",
		"body": {"currency": "BHD", "amount": "12.345"},
	}
	invoice.allow with input as bhd_req
}

test_fiat_invoice_rejects_network_and_bad_minor_units if {
	fiat_with_network := object.union(valid_invoice_input, {
		"body": {"currency": "USD", "network": "TRC20", "amount": "47.00"},
	})
	not invoice.allow with input as fiat_with_network
	"network_forbidden_for_fiat_invoice" in invoice.deny with input as fiat_with_network

	jpy_decimals := object.union(valid_invoice_input, {
		"body": {"currency": "JPY", "amount": "100.5"},
	})
	not invoice.allow with input as jpy_decimals
	"amount_precision_exceeded" in invoice.deny with input as jpy_decimals

	usd_3_decimals := object.union(valid_invoice_input, {
		"body": {"currency": "USD", "amount": "23.345"},
	})
	not invoice.allow with input as usd_3_decimals
	"amount_precision_exceeded" in invoice.deny with input as usd_3_decimals
}

test_impossible_asset_network_pairs_rejected if {
	xaut_near := object.union(valid_invoice_input, {
		"min_amount": "0.000001",
		"body": {"currency": "XAUT", "network": "NEAR", "amount": "0.10"},
	})
	not invoice.allow with input as xaut_near
	"unsupported_asset_network_pair" in invoice.deny with input as xaut_near

	usdt_base := object.union(valid_invoice_input, {
		"body": {"currency": "USDT", "network": "BASE", "amount": "10.00"},
	})
	not invoice.allow with input as usdt_base
	"unsupported_asset_network_pair" in invoice.deny with input as usdt_base

	usdc_trc20 := object.union(valid_invoice_input, {
		"body": {"currency": "USDC", "network": "TRC20", "amount": "10.00"},
	})
	not invoice.allow with input as usdc_trc20
	"unsupported_asset_network_pair" in invoice.deny with input as usdc_trc20
}

test_non_canonical_host_rejected if {
	bad_host := object.union(valid_invoice_input, {"base_url": "https://evil.example.com"})
	not invoice.allow with input as bad_host
	"invalid_api_base_url" in invoice.deny with input as bad_host

	plain_http := object.union(valid_invoice_input, {"base_url": "http://api.paymos.io"})
	not invoice.allow with input as plain_http
	"invalid_api_base_url" in invoice.deny with input as plain_http
}

test_payout_key_and_env_mismatch_rejected if {
	rk_req := object.union(valid_invoice_input, {
		"api_key": "rk_test_merchant01",
		"headers": {"Authorization": $"HMAC-SHA256 rk_test_merchant01:{valid_sig}"},
	})
	not invoice.allow with input as rk_req
	"payout_key_forbidden_for_invoices" in invoice.deny with input as rk_req

	mismatch := object.union(valid_invoice_input, {
		"api_key": "pk_live_merchant01",
		"expected_env": "sandbox",
		"headers": {"Authorization": $"HMAC-SHA256 pk_live_merchant01:{valid_sig}"},
	})
	not invoice.allow with input as mismatch
	"api_key_environment_mismatch" in invoice.deny with input as mismatch
}

test_xaut_seven_decimals_and_usdt_three_decimals_rejected if {
	xaut_7 := object.union(valid_invoice_input, {
		"min_amount": "0.000001",
		"body": {
			"currency": "XAUT",
			"network": "ERC20",
			"amount": "0.1234567",
		},
	})
	not invoice.allow with input as xaut_7
	"amount_precision_exceeded" in invoice.deny with input as xaut_7

	usdt_3 := object.union(valid_invoice_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "10.123",
		},
	})
	not invoice.allow with input as usdt_3
	"amount_precision_exceeded" in invoice.deny with input as usdt_3
}

test_amount_bounds_and_customer_fee_percent_rejected if {
	too_low := object.union(valid_invoice_input, {
		"body": {"currency": "USDT", "network": "TRC20", "amount": "0.50"},
	})
	not invoice.allow with input as too_low
	"amount_below_minimum" in invoice.deny with input as too_low

	too_high := object.union(valid_invoice_input, {
		"body": {"currency": "USDT", "network": "TRC20", "amount": "10000.01"},
	})
	not invoice.allow with input as too_high
	"amount_exceeds_maximum" in invoice.deny with input as too_high

	bad_fee := object.union(valid_invoice_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "25.00",
			"customer_fee_percent": 101,
		},
	})
	not invoice.allow with input as bad_fee
	"invalid_customer_fee_percent" in invoice.deny with input as bad_fee

	extreme_fee := object.union(valid_invoice_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "25.00",
			"customer_fee_percent": 1e300,
		},
	})
	not invoice.allow with input as extreme_fee
	"invalid_customer_fee_percent" in invoice.deny with input as extreme_fee
}

test_spoofed_duplicate_crlf_and_key_substitution_headers_rejected if {
	paymos_key_hdr := object.union(valid_invoice_input, {
		"headers": {
			"X-Paymos-Key": "pk_test_merchant01", # never accepted
		},
	})
	not invoice.allow with input as paymos_key_hdr
	"forbidden_spoofed_header" in invoice.deny with input as paymos_key_hdr

	api_key_hdr := object.union(valid_invoice_input, {
		"headers": {
			"X-Api-Key": "pk_test_merchant01", # never accepted
		},
	})
	not invoice.allow with input as api_key_hdr
	"forbidden_spoofed_header" in invoice.deny with input as api_key_hdr

	bearer_hdr := object.union(valid_invoice_input, {
		"headers": {
			"Authorization": "Bearer secret_token", # never accepted
		},
	})
	not invoice.allow with input as bearer_hdr
	"forbidden_authorization_scheme" in invoice.deny with input as bearer_hdr

	dup_auth := object.union(valid_invoice_input, {
		"headers": {
			"Authorization": $"HMAC-SHA256 pk_test_merchant01:{valid_sig}",
			"authorization": $"HMAC-SHA256 pk_test_merchant01:{valid_sig}",
		},
	})
	not invoice.allow with input as dup_auth
	"duplicate_authorization_header" in invoice.deny with input as dup_auth

	crlf_auth := object.union(valid_invoice_input, {
		"headers": {
			"Authorization": $"HMAC-SHA256 pk_test_merchant01:{valid_sig}\r\nX-Injected: 1",
		},
	})
	not invoice.allow with input as crlf_auth
	"forbidden_authorization_scheme" in invoice.deny with input as crlf_auth

	key_sub := object.union(valid_invoice_input, {
		"headers": {
			"Authorization": $"HMAC-SHA256 pk_test_other:{valid_sig}",
		},
	})
	not invoice.allow with input as key_sub
	"authorization_header_key_mismatch" in invoice.deny with input as key_sub

	bad_ts := object.union(valid_invoice_input, {
		"headers": {
			"Authorization": $"HMAC-SHA256 pk_test_merchant01:{valid_sig}",
			"X-Request-Timestamp": "01700000000",
		},
	})
	not invoice.allow with input as bad_ts
	"invalid_request_timestamp_header" in invoice.deny with input as bad_ts
}
