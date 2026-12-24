# Operator Metering Rail (`metering/`)

Status: Draft v1.0 · License: Apache-2.0

## Contract

Metering adapters are strictly opt-in for hosted API or MCP operators. Offline local verification never requires metering.

Every adapter nested under `rails/metering/<adapter>/adapter.mjs` exports:

- `describe()`: neutral metadata (`id`, `unsignedOnly: true`, `noSpendKeys: true`).
- `buildChallenge(params)`: builds a canonical `dover.metering-challenge/1` object and HTTP `402` headers without holding keys or initiating payments.
- `verifyReceipt(receipt, challenge)`: verifies zero-PII settlement receipt binding offline.

## Nested Adapters

- `x402`: HTTP `402` challenge (`PAYMENT-REQUIRED`) and canonical receipt verification.
- `l402`: HTTP `402` challenge (`WWW-Authenticate: L402`) and SHA-256 payment-hash/preimage verification.
