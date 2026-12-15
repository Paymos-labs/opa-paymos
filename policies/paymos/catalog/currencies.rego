# Canonical Paymos fiat currencies, per-asset network matrices, and on-chain withdrawal decimals.
package paymos.catalog

# All 45 canonical ISO 4217 fiat currencies and their minor-unit decimal counts.
fiat_currency_decimals := {
	# 0-decimal currencies (4)
	"JPY": 0,
	"KRW": 0,
	"VND": 0,
	"CLP": 0,
	# 3-decimal currencies (2)
	"BHD": 3,
	"KWD": 3,
	# 2-decimal currencies (39)
	"USD": 2,
	"EUR": 2,
	"GBP": 2,
	"CHF": 2,
	"CAD": 2,
	"AUD": 2,
	"NZD": 2,
	"PLN": 2,
	"CZK": 2,
	"DKK": 2,
	"SEK": 2,
	"NOK": 2,
	"HUF": 2,
	"RUB": 2,
	"UAH": 2,
	"GEL": 2,
	"CNY": 2,
	"HKD": 2,
	"INR": 2,
	"IDR": 2,
	"MYR": 2,
	"PHP": 2,
	"THB": 2,
	"PKR": 2,
	"SGD": 2,
	"BRL": 2,
	"MXN": 2,
	"ARS": 2,
	"TRY": 2,
	"AED": 2,
	"ILS": 2,
	"NGN": 2,
	"ZAR": 2,
	"BDT": 2,
	"BMD": 2,
	"LKR": 2,
	"MMK": 2,
	"SAR": 2,
	"TWD": 2,
}

fiat_currencies := object.keys(fiat_currency_decimals)

# Canonical (asset -> supported deposit networks) acceptance matrix.
supported_deposit_networks := {
	"USDT": {
		"TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
		"TON", "AVAX", "SOL", "NEAR", "PLASMA",
	},
	"USDC": {
		"ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE",
		"AVAX", "SOL", "NEAR", "SUI",
	},
	"XAUT": {"ERC20"},
	"DAI": {"ERC20"},
	"USD1": {"ERC20", "SOL"},
}

# Canonical (asset -> supported withdrawal networks) payout matrix (excludes NEAR and SUI).
supported_withdrawal_networks := {
	"USDT": {
		"TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
		"TON", "AVAX", "SOL", "PLASMA",
	},
	"USDC": {
		"ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE",
		"AVAX", "SOL",
	},
	"XAUT": {"ERC20"},
	"DAI": {"ERC20"},
	"USD1": {"ERC20", "SOL"},
}

# On-chain token decimal precision for each valid (asset, withdrawal_network) pair.
withdrawal_token_decimals := {
	"USDT": {
		"TRC20": 6,
		"ERC20": 6,
		"BEP20": 18,
		"POLYGON": 6,
		"ARBITRUM": 6,
		"OPTIMISM": 6,
		"TON": 6,
		"AVAX": 6,
		"SOL": 6,
		"PLASMA": 6,
	},
	"USDC": {
		"ERC20": 6,
		"BEP20": 18,
		"POLYGON": 6,
		"ARBITRUM": 6,
		"OPTIMISM": 6,
		"BASE": 6,
		"AVAX": 6,
		"SOL": 6,
	},
	"XAUT": {"ERC20": 6},
	"DAI": {"ERC20": 18},
	"USD1": {
		"ERC20": 18,
		"SOL": 6,
	},
}
