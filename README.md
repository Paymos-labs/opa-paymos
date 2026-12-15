# opa-paymos

Official zero-dependency **[Open Policy Agent (OPA)](https://www.openpolicyagent.org/)** Rego v1 policy pack for **[Paymos](https://paymos.io)** — providing fail-closed webhook signature verification, canonical HMAC-SHA256 request signing and verification, invoice creation guardrails, withdrawal governance, and canonical Paymos Merchant API v1 catalog rules.

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are strictly deposit-only), settled into unified double-entry merchant balances per asset kept separately in the Paymos ledger.

- Website: [paymos.io](https://paymos.io)
- API Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Webhook Verification: [paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- Supported Currencies & Networks: [paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Sandbox Testing: [paymos.io/docs/testing](https://paymos.io/docs/testing)
- Pricing: [paymos.io/pricing](https://paymos.io/pricing) — `1.0%` standard incoming processing fee (configurable `0–100%` `customer_fee_percent` pass-through; reduced down to `0.3%` on request for high-volume merchants) and `0%` Paymos withdrawal commission (disclosed subsidised network fee only). Self-serve onboarding has no KYC/KYB gating Sandbox or Production at sign-up.
- Legal: [Privacy Policy](https://paymos.io/privacy) · [Terms of Service](https://paymos.io/terms)

## Policies Included

| Package | File | Purpose |
| --- | --- | --- |
| `paymos.catalog` | [`policies/paymos/catalog/catalog.rego`](policies/paymos/catalog/catalog.rego) | Single API host (`https://api.paymos.io`), strict checkout `payment_url` validation (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), strict asset separation (4 stablecoins + gold-backed `XAUT`), all 45 ISO 4217 fiat currencies with exact minor units, canonical per-asset deposit & withdrawal network matrices (`NEAR`/`SUI` deposit-only), per-network on-chain withdrawal decimals, API key classification (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`), and canonical `/v1/...` route allowlists. |
| `paymos.webhook` | [`policies/paymos/webhook/webhook.rego`](policies/paymos/webhook/webhook.rego) | Fail-closed `X-Webhook-Signature` (`t=<unix>,v1=<64-lower-hex>[,v1=...]`) verification via `crypto.hmac.sha256` and constant-time `crypto.hmac.equal`, dual-secret rotation (`secret` + optional `secondary_secret`), duplicate/conflicting header rejection, and strict replay-window enforcement (`1..3600s`, default `300s`). |
| `paymos.invoice` | [`policies/paymos/invoice/invoice.rego`](policies/paymos/invoice/invoice.rego) | Policy-as-code guardrails for `POST /v1/invoices`: API host pinning, Payment key enforcement (`pk_*` only, rejecting `rk_*`), `expected_env` matching, all 45 fiat currencies (requiring `network` omitted and matching ISO minor units), crypto invoices with optional `network` or exact `(asset, deposit_network)` pairs (`2` decimals for stablecoins, `6` for `XAUT`), optional `min_amount`/`max_amount` bounds, optional `customer_fee_percent` (`0..100`), and strict header anti-spoofing/key-binding checks. |
| `paymos.withdrawal` | [`policies/paymos/withdrawal/withdrawal.rego`](policies/paymos/withdrawal/withdrawal.rego) | Policy-as-code governance for `POST /v1/withdrawals`: Payout key enforcement (`rk_*` only, rejecting `pk_*`), canonical per-asset withdrawal network matrix (explicitly blocking deposit-only `NEAR` and `SUI`), exact on-chain withdrawal token decimals per `(asset, network)` (e.g. `6` for `USDT` on `TRC20` and `XAUT` on `ERC20`; `18` for `USDT`/`USDC` on `BEP20`, `DAI` on `ERC20`, and `USD1` on `ERC20`), optional `max_amount` ceiling, optional `allowed_destinations` allowlist, live vs sandbox key isolation, and strict header checks. |
| `paymos.auth` | [`policies/paymos/auth/auth.rego`](policies/paymos/auth/auth.rego) | Pure Rego v1 canonical request signing and fail-closed verification for `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp` (`{ts}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}`, where an empty body always hashes to `""`). Asymmetric anti-replay defaults to `300s` past and `60s` future (never exports expected digests at package root). |

## Quick Start

Requires **OPA v1.0+** (Rego v1). Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) use the single canonical API host `https://api.paymos.io`.

### 1. Verify a Paymos Webhook (`paymos.webhook`)

Always query only explicit `.allow` / `.deny` entrypoints (rather than whole package documents):

```bash
opa eval -d policies -i - '{"allow": data.paymos.webhook.allow, "deny": data.paymos.webhook.deny}' <<'EOF'
{
  "signature_header": "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
  "raw_body": "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}",
  "secret": "whsec_test_secret",
  "now_unix": 1700000000,
  "tolerance_seconds": 300
}
EOF
```

During webhook secret rotation, pass `secondary_secret` alongside `secret` — `paymos.webhook.allow` succeeds if any valid `v1=` signature matches either secret in constant time without ever exposing secrets or expected digests in `deny`.

### 2. Enforce Invoice Creation Guardrails (`paymos.invoice`)

```rego
package myservice.payments

import data.paymos.invoice

allow_invoice_creation if {
	invoice.allow with input as {
		"base_url": "https://api.paymos.io",
		"method": "POST",
		"path": "/v1/invoices",
		"api_key": input.api_key,
		"expected_env": "live",
		"min_amount": "1.00",
		"max_amount": "25000.00",
		"headers": input.headers,
		"body": input.body,
	}
}
```

`paymos.invoice` supports all three canonical `POST /v1/invoices` forms: fiat-priced invoices across all 45 ISO 4217 currencies (requiring `network` omitted), crypto-priced invoices without a locked `network`, and direct-network crypto invoices validated against the exact `(asset, network)` matrix. It rejects non-canonical hosts, Payout keys (`rk_*`), environment mismatches, unsupported pairs, excessive decimal precision, out-of-range `customer_fee_percent`, duplicate/spoofed headers, and `Authorization` key substitution (never accepting alternate API-key or non-HMAC-SHA256 authorization schemes).

### 3. Govern Outgoing Withdrawals (`paymos.withdrawal`)

```rego
package myservice.treasury

import data.paymos.withdrawal

allow_payout if {
	withdrawal.allow with input as {
		"base_url": "https://api.paymos.io",
		"method": "POST",
		"path": "/v1/withdrawals",
		"api_key": input.api_key,
		"expected_env": "live",
		"max_amount": "5000.00",
		"allowed_destinations": [
			"T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
		],
		"body": input.body,
	}
}
```

`paymos.withdrawal` enforces Payout keys (`rk_*`), blocks Payment keys (`pk_*`), explicitly denies deposit-only `NEAR` and `SUI` networks (`deposit_only_network_forbidden_for_withdrawal`), validates exact `(asset, network)` payout pairs and on-chain token decimals, enforces an optional `max_amount` ceiling and optional `allowed_destinations` allowlist, and isolates `live` vs `sandbox` keys.

### 4. Sign or Verify Canonical Merchant API Requests (`paymos.auth`)

```rego
package myservice.gateway

import data.paymos.auth

# Compute the exact Authorization header in pure Rego v1:
# HMAC-SHA256 {api_key}:{base64_hmac_sha256}
signed_authorization := auth.signed_authorization_header(
	input.api_key,
	input.api_secret,
	input.timestamp,
	input.method,
	input.path,
	input.query,
	input.body,
)

# Verify an incoming or outgoing signed request fail-closed
# (query data.paymos.auth.allow and data.paymos.auth.deny explicitly):
allow_signed_request if {
	auth.allow
}
```

Empty request bodies (including `POST` endpoints such as `/v1/invoices/{id}/cancel` with no body) always hash to `""`, never `sha256("")`. Request timestamp anti-replay defaults to Paymos's asymmetric window (`300s` behind / `60s` ahead), customizable via `max_past_skew_seconds`, `max_future_skew_seconds`, or symmetric `tolerance_seconds`.

## Building an OPA Bundle

```bash
opa build -b policies -o paymos-bundle.tar.gz
```

## Testing & Linting

This repository embeds the self-contained Paymos conformance fixture ([`tests/fixtures/contract.json`](tests/fixtures/contract.json)) and verifies all **20/20** cryptographic conformance vectors (3 API request signing vectors + 16 TON webhook vectors + 1 dual-`v1=` webhook rotation vector) alongside negative security tests:

```bash
opa fmt --fail --list policies tests
opa check --strict policies tests
opa test -v policies tests
regal lint policies tests
```

## Security

Every policy defaults to `allow := false` (fail-closed), never exports expected HMAC digests or secrets at package root, and returns safe, non-oracle reason codes in `deny` without leaking secrets, expected HMACs, or raw signature bytes. See [SECURITY.md](SECURITY.md) for responsible disclosure (`security@paymos.io`).

## License

Apache License 2.0 — Copyright 2026 Paymos Labs. See [LICENSE](LICENSE).
