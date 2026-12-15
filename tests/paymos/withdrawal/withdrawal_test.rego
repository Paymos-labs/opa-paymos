package paymos.withdrawal_test

import data.paymos.withdrawal

tron_treasury := "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"

eth_treasury := "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"

ton_raw_treasury := "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"

valid_sig := "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="

valid_withdrawal_input := {
	"base_url": "https://api.paymos.io",
	"method": "POST",
	"path": "/v1/withdrawals",
	"api_key": "rk_live_payout01",
	"expected_env": "live",
	"max_amount": "5000.00",
	"allowed_destinations": [tron_treasury, eth_treasury, ton_raw_treasury],
	"headers": {
		"Authorization": $"HMAC-SHA256 rk_live_payout01:{valid_sig}",
		"X-Request-Timestamp": "1700000000",
	},
	"body": {
		"currency": "USDT",
		"network": "TRC20",
		"amount": "250.00",
		"destination_address": tron_treasury,
	},
}

test_valid_withdrawal_and_onchain_decimals_allowed if {
	withdrawal.allow with input as valid_withdrawal_input
	count(withdrawal.deny) == 0 with input as valid_withdrawal_input

	usdt_trc20_6dec := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "10.123456",
			"destination_address": tron_treasury,
		},
	})
	withdrawal.allow with input as usdt_trc20_6dec

	usdt_bep20_18dec := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "BEP20",
			"amount": "10.123456789012345678",
			"destination_address": eth_treasury,
		},
	})
	withdrawal.allow with input as usdt_bep20_18dec

	usdt_ton_raw := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "TON",
			"amount": "10.50",
			"destination_address": ton_raw_treasury,
		},
	})
	withdrawal.allow with input as usdt_ton_raw
}

test_valid_xaut_erc20_and_usdt_plasma_withdrawals_allowed if {
	xaut_erc20 := {
		"base_url": "https://api.paymos.io",
		"api_key": "rk_test_payout01",
		"expected_env": "sandbox",
		"max_amount": "2.000000",
		"body": {
			"currency": "XAUT",
			"network": "ERC20",
			"amount": "1.250000",
			"destination_address": eth_treasury,
		},
	}
	withdrawal.allow with input as xaut_erc20
	count(withdrawal.deny) == 0 with input as xaut_erc20

	usdt_plasma := {
		"base_url": "https://api.paymos.io",
		"api_key": "rk_test_payout01",
		"expected_env": "sandbox",
		"body": {
			"currency": "USDT",
			"network": "PLASMA",
			"amount": "45.123456",
			"destination_address": eth_treasury,
		},
	}
	withdrawal.allow with input as usdt_plasma
}

test_payment_key_rejected_on_withdrawal if {
	pk_req := object.union(valid_withdrawal_input, {
		"api_key": "pk_live_payment01",
		"headers": {"Authorization": $"HMAC-SHA256 pk_live_payment01:{valid_sig}"},
	})
	not withdrawal.allow with input as pk_req
	"payment_key_forbidden_for_withdrawals" in withdrawal.deny with input as pk_req
}

test_near_sui_and_unsupported_asset_network_pairs_blocked if {
	near_req := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "NEAR",
			"amount": "10.00",
			"destination_address": tron_treasury,
		},
	})
	not withdrawal.allow with input as near_req
	"deposit_only_network_forbidden_for_withdrawal" in withdrawal.deny with input as near_req

	sui_req := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDC",
			"network": "SUI",
			"amount": "10.00",
			"destination_address": tron_treasury,
		},
	})
	not withdrawal.allow with input as sui_req
	"deposit_only_network_forbidden_for_withdrawal" in withdrawal.deny with input as sui_req

	xaut_plasma := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "XAUT",
			"network": "PLASMA",
			"amount": "1.00",
			"destination_address": eth_treasury,
		},
	})
	not withdrawal.allow with input as xaut_plasma
	"unsupported_asset_network_pair" in withdrawal.deny with input as xaut_plasma

	usdc_trc20 := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDC",
			"network": "TRC20",
			"amount": "10.00",
			"destination_address": tron_treasury,
		},
	})
	not withdrawal.allow with input as usdc_trc20
	"unsupported_asset_network_pair" in withdrawal.deny with input as usdc_trc20
}

test_max_amount_ceiling_enforced if {
	over_limit := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "5000.01",
			"destination_address": tron_treasury,
		},
	})
	not withdrawal.allow with input as over_limit
	"withdrawal_exceeds_max_amount" in withdrawal.deny with input as over_limit
}

test_destination_allowlist_and_unicode_address_rejected if {
	unlisted := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "100.00",
			"destination_address": "TUnlistedAddress999999999999999999",
		},
	})
	not withdrawal.allow with input as unlisted
	"destination_address_not_allowlisted" in withdrawal.deny with input as unlisted

	zwsp_addr := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "100.00",
			"destination_address": $"{tron_treasury}\u200b",
		},
	})
	not withdrawal.allow with input as zwsp_addr
	"invalid_destination_address" in withdrawal.deny with input as zwsp_addr

	empty_list := object.union(valid_withdrawal_input, {"allowed_destinations": []})
	not withdrawal.allow with input as empty_list
	"invalid_destination_allowlist" in withdrawal.deny with input as empty_list
}

test_live_vs_sandbox_isolation_enforced if {
	sandbox_on_live := object.union(valid_withdrawal_input, {
		"api_key": "rk_test_payout01",
		"expected_env": "live",
		"headers": {"Authorization": $"HMAC-SHA256 rk_test_payout01:{valid_sig}"},
	})
	not withdrawal.allow with input as sandbox_on_live
	"api_key_environment_mismatch" in withdrawal.deny with input as sandbox_on_live

	live_on_sandbox := object.union(valid_withdrawal_input, {
		"api_key": "rk_live_payout01",
		"expected_env": "sandbox",
	})
	not withdrawal.allow with input as live_on_sandbox
	"api_key_environment_mismatch" in withdrawal.deny with input as live_on_sandbox
}

test_precision_host_and_header_hardening_rejected if {
	xaut_7 := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "XAUT",
			"network": "ERC20",
			"amount": "0.1234567",
			"destination_address": eth_treasury,
		},
	})
	not withdrawal.allow with input as xaut_7
	"amount_precision_exceeded" in withdrawal.deny with input as xaut_7

	usdt_trc20_7 := object.union(valid_withdrawal_input, {
		"body": {
			"currency": "USDT",
			"network": "TRC20",
			"amount": "10.1234567",
			"destination_address": tron_treasury,
		},
	})
	not withdrawal.allow with input as usdt_trc20_7
	"amount_precision_exceeded" in withdrawal.deny with input as usdt_trc20_7

	bad_host := object.union(valid_withdrawal_input, {"base_url": "https://evil.example.com"})
	not withdrawal.allow with input as bad_host
	"invalid_api_base_url" in withdrawal.deny with input as bad_host

	dup_auth := object.union(valid_withdrawal_input, {
		"headers": {
			"Authorization": $"HMAC-SHA256 rk_live_payout01:{valid_sig}",
			"authorization": $"HMAC-SHA256 rk_live_payout01:{valid_sig}",
		},
	})
	not withdrawal.allow with input as dup_auth
	"duplicate_authorization_header" in withdrawal.deny with input as dup_auth

	key_sub := object.union(valid_withdrawal_input, {
		"headers": {
			"Authorization": $"HMAC-SHA256 rk_live_other:{valid_sig}",
		},
	})
	not withdrawal.allow with input as key_sub
	"authorization_header_key_mismatch" in withdrawal.deny with input as key_sub
}
