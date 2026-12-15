package paymos.catalog_test

import data.paymos.catalog

test_canonical_hosts_and_payment_urls if {
	catalog.api_base_url == "https://api.paymos.io"
	catalog.checkout_host == "checkout.paymos.io"
	catalog.is_canonical_api_base_url("https://api.paymos.io")
	not catalog.is_canonical_api_base_url("http://api.paymos.io")
	not catalog.is_canonical_api_base_url("https://api.paymos.io/")
	not catalog.is_canonical_api_base_url("https://evil.example.com")

	catalog.is_valid_payment_url("https://checkout.paymos.io/invoice/inv_123")
	catalog.is_valid_payment_url("https://pay.paymos.io/i/inv_123")
	not catalog.is_valid_payment_url("https://paymos.io/pricing")
	not catalog.is_valid_payment_url("https://evil.example.com/invoice/inv_123")
	not catalog.is_valid_payment_url("http://checkout.paymos.io/invoice/inv_123")
	not catalog.is_valid_payment_url("https://checkout.paymos.io@evil.example/invoice/inv_123")
	not catalog.is_valid_payment_url("https://checkout.paymos.io/../admin")
	not catalog.is_valid_payment_url("https://checkout.paymos.io/%2e%2e/admin")
	not catalog.is_valid_payment_url("https://checkout.paymos.io/invoice/")
	not catalog.is_valid_payment_url("https://checkout.paymos.io/arbitrary")
	not catalog.is_valid_payment_url(`https://checkout.paymos.io/invoice/inv_1\evil`)
	not catalog.is_valid_payment_url("https://checkout.paymos.io/invoice/inv_1?next=evil")
	not catalog.is_valid_payment_url("https://checkout.paymos.io/?next=evil")
	not catalog.is_valid_payment_url("https://checkout.paymos.io/")
}

test_strict_asset_separation_and_fiat_currencies if {
	count(catalog.stablecoins) == 4
	catalog.stablecoins == {"USDT", "USDC", "USD1", "DAI"}
	catalog.gold_backed_assets == {"XAUT"}
	count(catalog.crypto_assets) == 5

	not "XAUT" in catalog.stablecoins
	not catalog.is_stablecoin("XAUT") # XAUT is gold-backed, never a stablecoin
	catalog.is_gold_backed_asset("XAUT")
	catalog.is_valid_asset("XAUT")
	catalog.max_decimals_for_asset("XAUT") == 6

	every coin in catalog.stablecoins {
		catalog.is_stablecoin(coin)
		not catalog.is_gold_backed_asset(coin)
		catalog.max_decimals_for_asset(coin) == 2
	}

	count(catalog.fiat_currencies) == 45
	catalog.max_decimals_for_invoice_currency("USD") == 2
	catalog.max_decimals_for_invoice_currency("JPY") == 0
	catalog.max_decimals_for_invoice_currency("KRW") == 0
	catalog.max_decimals_for_invoice_currency("VND") == 0
	catalog.max_decimals_for_invoice_currency("CLP") == 0
	catalog.max_decimals_for_invoice_currency("BHD") == 3
	catalog.max_decimals_for_invoice_currency("KWD") == 3

	not catalog.is_valid_asset("BTC")
	not catalog.is_valid_asset("ETH")
	not catalog.is_fiat_currency("VES")
}

test_network_sets_and_asset_network_matrix if {
	count(catalog.deposit_networks) == 13
	count(catalog.withdrawal_networks) == 11
	catalog.deposit_only_networks == {"NEAR", "SUI"}

	count(catalog.supported_deposit_networks.USDT) == 11
	count(catalog.supported_withdrawal_networks.USDT) == 10
	count(catalog.supported_deposit_networks.USDC) == 10
	count(catalog.supported_withdrawal_networks.USDC) == 8
	catalog.supported_deposit_networks.XAUT == {"ERC20"}
	catalog.supported_withdrawal_networks.XAUT == {"ERC20"}
	catalog.supported_deposit_networks.DAI == {"ERC20"}
	catalog.supported_withdrawal_networks.DAI == {"ERC20"}
	catalog.supported_deposit_networks.USD1 == {"ERC20", "SOL"}
	catalog.supported_withdrawal_networks.USD1 == {"ERC20", "SOL"}

	catalog.is_supported_deposit_pair("USDT", "NEAR")
	catalog.is_supported_deposit_pair("USDC", "SUI")
	catalog.is_supported_deposit_pair("USDT", "PLASMA")
	catalog.is_supported_deposit_pair("XAUT", "ERC20")
	not catalog.is_supported_deposit_pair("XAUT", "NEAR")
	not catalog.is_supported_deposit_pair("USDT", "BASE")
	not catalog.is_supported_deposit_pair("USDT", "SUI")
	not catalog.is_supported_deposit_pair("USDC", "TRC20")
	not catalog.is_supported_deposit_pair("USDC", "TON")
	not catalog.is_supported_deposit_pair("USDC", "PLASMA")

	catalog.is_supported_withdrawal_pair("USDT", "TRC20")
	catalog.is_supported_withdrawal_pair("USDT", "PLASMA")
	catalog.is_supported_withdrawal_pair("USDC", "BASE")
	catalog.is_supported_withdrawal_pair("XAUT", "ERC20")
	not catalog.is_supported_withdrawal_pair("USDT", "NEAR")
	not catalog.is_supported_withdrawal_pair("USDC", "SUI")
	not catalog.is_supported_withdrawal_pair("XAUT", "PLASMA")
}

test_api_key_classification if {
	catalog.is_payment_key("pk_live_abc123")
	catalog.is_payment_key("pk_test_key")
	not catalog.is_payment_key("rk_live_abc123")
	catalog.is_payout_key("rk_live_abc123")
	catalog.is_payout_key("rk_test_key")
	not catalog.is_payout_key("pk_test_key")

	catalog.key_kind("pk_live_abc123") == "payment"
	catalog.key_kind("rk_test_abc123") == "payout"
	catalog.key_environment("pk_live_abc123") == "live"
	catalog.key_environment("rk_live_abc123") == "live"
	catalog.key_environment("pk_test_abc123") == "sandbox"
	catalog.key_environment("rk_test_abc123") == "sandbox"

	not catalog.is_valid_api_key("pk_live_")
	not catalog.is_valid_api_key("sk_live_abc123")
	not catalog.is_valid_api_key("pk_test_with space")
}

test_canonical_routes if {
	catalog.is_canonical_route("GET", "/v1/time")
	catalog.is_public_route("GET", "/v1/time")
	catalog.route_allowed_key_kinds("GET", "/v1/time") == {"payment", "payout"}
	catalog.is_canonical_route("POST", "/v1/invoices")
	catalog.is_canonical_route("POST", "/v1/invoices/inv_123/cancel")
	catalog.is_canonical_route("POST", "/v1/invoices/inv_123/confirm-payment")
	catalog.is_canonical_route("POST", "/v1/payment-channels")
	catalog.is_canonical_route("POST", "/v1/refunds")
	catalog.is_canonical_route("POST", "/v1/withdrawals")
	catalog.route_required_key_kind("POST", "/v1/withdrawals") == "payout"
	catalog.is_canonical_route("GET", "/v1/balances")
	catalog.route_required_key_kind("GET", "/v1/balances") == "payout"
	catalog.is_canonical_route("POST", "/v1/sandbox/invoices/inv_123/simulate-payment")
	catalog.is_sandbox_route("/v1/sandbox/invoices/inv_123/simulate-payment")

	not catalog.is_canonical_route("GET", "/v1/system/time")
	not catalog.is_canonical_route("POST", "/v1/invoices/../withdrawals")
	not catalog.is_canonical_route("DELETE", "/v1/invoices/inv_123")
}

test_amount_decimal_validation if {
	catalog.is_valid_invoice_amount("10", "USDT")
	catalog.is_valid_invoice_amount("10.50", "USDT")
	not catalog.is_valid_invoice_amount("10.505", "USDT")
	not catalog.is_valid_invoice_amount("0.00", "USDT")
	not catalog.is_valid_invoice_amount("-10.00", "USDT")
	not catalog.is_valid_invoice_amount("01.00", "USDT")
	not catalog.is_valid_invoice_amount("1e2", "USDT")

	catalog.is_valid_invoice_amount("0.000001", "XAUT")
	catalog.is_valid_invoice_amount("1.123456", "XAUT")
	not catalog.is_valid_invoice_amount("1.1234567", "XAUT")

	catalog.is_valid_invoice_amount("23", "JPY")
	not catalog.is_valid_invoice_amount("23.01", "JPY")
	catalog.is_valid_invoice_amount("12.345", "BHD")
	not catalog.is_valid_invoice_amount("12.3456", "BHD")

	catalog.is_valid_withdrawal_amount("10.123456", "USDT", "TRC20")
	not catalog.is_valid_withdrawal_amount("10.1234567", "USDT", "TRC20")
	catalog.is_valid_withdrawal_amount("10.123456789012345678", "USDT", "BEP20")
	not catalog.is_valid_withdrawal_amount("10.1234567890123456789", "USDT", "BEP20")
}
