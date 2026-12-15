# METADATA
# title: Paymos Canonical Catalog
# description: >-
#   Canonical host pinning, strict asset separation (4 stablecoins and 1
#   gold-backed asset), 45 ISO 4217 fiat currencies with minor units,
#   per-asset deposit and withdrawal network matrices, on-chain withdrawal
#   decimals, API key classification, and documented Paymos Merchant API v1
#   routes.
package paymos.catalog

# Single canonical API host for both Production and Sandbox.
# Environment selection is determined strictly by API key prefix and route.
api_base_url := "https://api.paymos.io"

# Canonical hosted checkout host and payment_url allowlist.
checkout_host := "checkout.paymos.io"

payment_url_hosts := {
	"checkout.paymos.io",
	"pay.paymos.io",
}

# Canonical HTTP request and webhook header names.
authorization_header := "Authorization"

timestamp_header := "X-Request-Timestamp"

webhook_signature_header := "X-Webhook-Signature"

# Upper bound for Unix timestamps (9999-12-31T23:59:59Z) to prevent big.Int DoS.
max_unix_timestamp := 253402300799

# Strict crypto asset separation:
# - 4 stablecoins (2 invoice decimal places)
# - 1 gold-backed asset: XAUT (6 invoice decimal places)
stablecoins := {
	"USDT",
	"USDC",
	"USD1",
	"DAI",
}

gold_backed_assets := {"XAUT"}

crypto_assets := stablecoins | gold_backed_assets

# Invoice decimal precision for crypto-priced invoices.
asset_decimals := {
	"USDT": 2,
	"USDC": 2,
	"USD1": 2,
	"DAI": 2,
	"XAUT": 6,
}

# 13 mainnet deposit networks (all supported across the Paymos acceptance matrix).
deposit_networks := {
	"TRC20",
	"ERC20",
	"BEP20",
	"POLYGON",
	"ARBITRUM",
	"OPTIMISM",
	"BASE",
	"TON",
	"AVAX",
	"SOL",
	"NEAR",
	"SUI",
	"PLASMA",
}

# NEAR and SUI are strictly deposit-only and cannot be used for withdrawals.
deposit_only_networks := {
	"NEAR",
	"SUI",
}

# 11 mainnet withdrawal networks (deposit_networks minus NEAR and SUI).
withdrawal_networks := deposit_networks - deposit_only_networks

# Canonical Merchant API v1 route prefixes.
canonical_route_prefixes := {
	"/v1/time",
	"/v1/invoices",
	"/v1/payment-channels",
	"/v1/payment-channel-deposits",
	"/v1/refunds",
	"/v1/withdrawals",
	"/v1/balances",
	"/v1/sandbox/",
}

# Canonical live and sandbox API environments.
valid_environments := {
	"live",
	"sandbox",
}

# Forbidden spoofed header names (lowercase).
# Paymos Merchant API v1 accepts only HMAC-SHA256 Authorization and X-Request-Timestamp.
forbidden_auth_headers := {
	"x-paymos-key", # never accepted by Paymos Merchant API v1
	"x-paymos-timestamp", # never accepted by Paymos Merchant API v1
	"x-paymos-signature", # never accepted by Paymos Merchant API v1
	"x-paymos-webhook", # never accepted by Paymos Merchant API v1
	"x-api-key", # never accepted by Paymos Merchant API v1
}

is_canonical_api_base_url(url) if {
	is_string(url)
	url == api_base_url
}

# Strictly allowlists canonical hosted checkout invoice URLs only.
is_valid_payment_url(url) if {
	is_string(url)
	regex.match(`^https://(checkout\.paymos\.io/invoice|pay\.paymos\.io/i)/[A-Za-z0-9_-]{1,128}$`, url)
}

is_valid_asset(asset) if {
	is_string(asset)
	asset in crypto_assets
}

is_fiat_currency(currency) if {
	is_string(currency)
	currency in fiat_currencies
}

is_valid_invoice_currency(currency) if {
	is_valid_asset(currency)
}

is_valid_invoice_currency(currency) if {
	is_fiat_currency(currency)
}

is_stablecoin(asset) if {
	is_string(asset)
	asset in stablecoins
}

is_gold_backed_asset(asset) if {
	is_string(asset)
	asset in gold_backed_assets
}

max_decimals_for_asset(asset) := decimals if {
	is_string(asset)
	decimals := asset_decimals[asset]
}

max_decimals_for_invoice_currency(currency) := decimals if {
	is_string(currency)
	decimals := asset_decimals[currency]
}

max_decimals_for_invoice_currency(currency) := decimals if {
	is_string(currency)
	decimals := fiat_currency_decimals[currency]
}

withdrawal_decimals_for_pair(asset, network) := decimals if {
	is_string(asset)
	is_string(network)
	decimals := withdrawal_token_decimals[asset][network]
}

is_valid_deposit_network(network) if {
	is_string(network)
	network in deposit_networks
}

is_valid_withdrawal_network(network) if {
	is_string(network)
	network in withdrawal_networks
}

is_deposit_only_network(network) if {
	is_string(network)
	network in deposit_only_networks
}

is_supported_deposit_pair(asset, network) if {
	is_string(asset)
	is_string(network)
	network in supported_deposit_networks[asset]
}

is_supported_withdrawal_pair(asset, network) if {
	is_string(asset)
	is_string(network)
	network in supported_withdrawal_networks[asset]
}

is_valid_api_key(api_key) if {
	is_string(api_key)
	regex.match(`^(pk|rk)_(live|test)_[A-Za-z0-9_-]{1,128}$`, api_key)
}

is_payment_key(api_key) if {
	is_valid_api_key(api_key)
	startswith(api_key, "pk_")
}

is_payout_key(api_key) if {
	is_valid_api_key(api_key)
	startswith(api_key, "rk_")
}

key_kind(api_key) := "payment" if {
	is_payment_key(api_key)
}

key_kind(api_key) := "payout" if {
	is_payout_key(api_key)
}

key_environment(api_key) := "live" if {
	is_valid_api_key(api_key)
	regex.match(`^(pk|rk)_live_`, api_key)
}

key_environment(api_key) := "sandbox" if {
	is_valid_api_key(api_key)
	regex.match(`^(pk|rk)_test_`, api_key)
}

is_sandbox_route(path) if {
	is_string(path)
	startswith(path, "/v1/sandbox/")
}

# GET /v1/time is public/unauthenticated on Paymos and accepts either key kind if signed.
is_public_route(method, path) if {
	is_string(method)
	is_string(path)
	upper(method) == "GET"
	path == "/v1/time"
}

route_allowed_key_kinds(method, path) := {"payment", "payout"} if {
	is_public_route(method, path)
}

route_allowed_key_kinds(method, path) := {"payment"} if {
	is_string(method)
	is_string(path)
	is_payment_route(upper(method), path)
}

route_allowed_key_kinds(method, path) := {"payout"} if {
	is_string(method)
	is_string(path)
	is_payout_route(upper(method), path)
}

route_required_key_kind(method, path) := "any" if {
	is_public_route(method, path)
}

route_required_key_kind(method, path) := "payment" if {
	is_string(method)
	is_string(path)
	is_payment_route(upper(method), path)
}

route_required_key_kind(method, path) := "payout" if {
	is_string(method)
	is_string(path)
	is_payout_route(upper(method), path)
}

is_canonical_route(method, path) if {
	is_string(method)
	is_string(path)
	_ := route_allowed_key_kinds(method, path)
}

is_payment_route("POST", "/v1/invoices")

is_payment_route("GET", "/v1/invoices")

is_payment_route("GET", path) if {
	regex.match(`^/v1/invoices/[A-Za-z0-9_-]{1,128}$`, path)
}

is_payment_route("POST", path) if {
	regex.match(`^/v1/invoices/[A-Za-z0-9_-]{1,128}/(cancel|confirm-payment)$`, path)
}

is_payment_route("POST", path) if {
	regex.match(`^/v1/sandbox/invoices/[A-Za-z0-9_-]{1,128}/simulate-payment$`, path)
}

is_payment_route("POST", "/v1/payment-channels")

is_payment_route("GET", "/v1/payment-channels")

is_payment_route("GET", path) if {
	regex.match(`^/v1/payment-channels/[A-Za-z0-9_-]{1,128}$`, path)
}

is_payment_route("POST", path) if {
	regex.match(`^/v1/payment-channels/[A-Za-z0-9_-]{1,128}/(block|unblock)$`, path)
}

is_payment_route("POST", path) if {
	regex.match(`^/v1/sandbox/payment-channels/[A-Za-z0-9_-]{1,128}/simulate-deposit$`, path)
}

is_payment_route("GET", "/v1/payment-channel-deposits")

is_payment_route("GET", path) if {
	regex.match(`^/v1/payment-channel-deposits/[A-Za-z0-9_-]{1,128}$`, path)
}

is_payment_route("POST", "/v1/refunds")

is_payment_route("GET", "/v1/refunds")

is_payment_route("GET", path) if {
	regex.match(`^/v1/refunds/[A-Za-z0-9_-]{1,128}$`, path)
}

is_payment_route("POST", path) if {
	regex.match(`^/v1/sandbox/refunds/[A-Za-z0-9_-]{1,128}/simulate$`, path)
}

is_payout_route("POST", "/v1/withdrawals")

is_payout_route("GET", "/v1/withdrawals")

is_payout_route("GET", path) if {
	regex.match(`^/v1/withdrawals/[A-Za-z0-9_-]{1,128}$`, path)
}

is_payout_route("POST", path) if {
	regex.match(`^/v1/withdrawals/[A-Za-z0-9_-]{1,128}/cancel$`, path)
}

is_payout_route("POST", path) if {
	regex.match(`^/v1/sandbox/withdrawals/[A-Za-z0-9_-]{1,128}/simulate-completion$`, path)
}

is_payout_route("GET", "/v1/balances")

# Exact positive decimal string validation (bounded length, <=18 integer digits, <=18 fractional digits).
is_positive_decimal_string(amount) if {
	is_string(amount)
	count(amount) <= 64
	regex.match(`^(0|[1-9][0-9]{0,17})(\.[0-9]{1,18})?$`, amount)
	to_number(amount) > 0
}

decimal_places(amount) := 0 if {
	is_string(amount)
	not contains(amount, ".")
}

decimal_places(amount) := count(parts[1]) if {
	is_string(amount)
	contains(amount, ".")
	parts := split(amount, ".")
	count(parts) == 2
}

is_valid_amount_for_asset(amount, asset) if {
	is_positive_decimal_string(amount)
	decimals := max_decimals_for_asset(asset)
	decimal_places(amount) <= decimals
}

is_valid_invoice_amount(amount, currency) if {
	is_positive_decimal_string(amount)
	decimals := max_decimals_for_invoice_currency(currency)
	decimal_places(amount) <= decimals
}

is_valid_withdrawal_amount(amount, asset, network) if {
	is_positive_decimal_string(amount)
	decimals := withdrawal_decimals_for_pair(asset, network)
	decimal_places(amount) <= decimals
}

# Parses either a positive number or a positive decimal string into a number for limit checks.
parse_positive_limit(val) := val if {
	is_number(val)
	val > 0
}

parse_positive_limit(val) := n if {
	is_positive_decimal_string(val)
	n := to_number(val)
}

# Strictly parses a canonical Paymos Authorization header: "HMAC-SHA256 {api_key}:{base64_hmac_sha256}".
parse_canonical_authorization_header(val) := {"api_key": parts[0], "signature": parts[1]} if {
	is_string(val)
	startswith(val, "HMAC-SHA256 ")
	credential := trim_prefix(val, "HMAC-SHA256 ")
	parts := split(credential, ":")
	count(parts) == 2
	is_valid_api_key(parts[0])
	regex.match(`^[A-Za-z0-9+/]{43}=$`, parts[1])
}

# Validates a strict Unix timestamp string (plain positive digits, no leading zeros, <= 9999-12-31).
is_valid_unix_timestamp_string(ts) if {
	is_string(ts)
	regex.match(`^[1-9][0-9]{0,11}$`, ts)
	to_number(ts) <= max_unix_timestamp
}

# Checks whether an HTTP header name is a forbidden spoofed auth header.
is_forbidden_auth_header(name) if {
	is_string(name)
	lower(name) in forbidden_auth_headers
}

is_forbidden_auth_header(name) if {
	is_string(name)
	startswith(lower(name), "x-paymos-")
}
