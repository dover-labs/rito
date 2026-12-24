# Content-Addressed and Verifiable Storage Rail (`storage/`)

Status: Draft v1.0 · License: Apache-2.0

## Contract

Storage adapters bind immutable artifacts (evidence bundles, statutory corpora, AI model weight manifests, zk receipts) to cryptographic `sha256:<hex>` digests without trusting any storage network or gateway.

Every adapter nested under `rails/storage/<adapter>/adapter.mjs` exports:

- `describe()`: neutral capability metadata (`id`, `airGapCompatible`, `network`, `unsignedOnly`).
- `preparePutIntent(bytes, opts)`: returns a deterministic unsigned publication intent (`contentSha256`, `byteLength`, `locator`, `unsignedOnly: true`). Never signs, pays, or transmits in offline mode.
- `buildReceipt(params)`: builds a canonical `dover.storage-receipt/1` object with `receiptDigest`.
- `verifyReceipt(receipt)`: verifies structural integrity, adapter-specific cryptographic locator/digest binding, and `receiptDigest` completely offline.
- `verifyBlob(bytes, receipt)`: checks `sha256(bytes) === receipt.contentSha256` and `bytes.length === receipt.byteLength`, plus `verifyReceipt(receipt)`.

## Nested Adapters

Adapters are opt-in and discovered through `rails/storage/registry.mjs`:

- `local-cas`: air-gap-safe local filesystem content-addressed store (`sha256/<prefix>/<hash>`).
- `walrus`: blob/quilt SHA-256 binding, unsigned certification/publication intent, and epoch availability receipt verifier.
- `ipfs`: deterministic raw SHA-256 CIDv1 (`b...`) derivation and offline CID-to-SHA-256 verification.
- `arweave`: SHA-256 data-item digest binding, unsigned upload intent, and transaction receipt verifier.
