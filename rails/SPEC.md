# Dover Labs Neutral Rails Specification (`dover.rail/1`)

Status: Draft v1.0 · License: Apache-2.0

## 1. Purpose

Dover Labs repositories publish deterministic, offline verification cores (Rust crates, zero-import WebAssembly, ISO C99 headers, Lean 4 proofs). This specification defines an **opt-in** `rails/` layer that exposes those cores through modular, vendor-neutral infrastructure without adding dependencies or runtime side effects to any core verifier.

## 2. Non-Negotiable Invariants

1. **Core isolation.** Core crates, C99 headers, Wasm builds, and formal proofs MUST NOT import from `rails/`. Deleting `rails/` leaves every core test, parity check, and artifact scan unchanged.
2. **Category-first organization.** Top-level paths and public interfaces name only neutral architectural categories (`agentic`, `api`, `chain`, `storage`, `attestation`, `metering`). Specific chains, storage networks, or transports (`evm`, `sui`, `walrus`, `ipfs`, `arweave`, `local-cas`, `x402`, `l402`) are nested inside their category as swappable adapters.
3. **Zero-idle, on-demand execution.** Rails schedule no background timers, polling loops, or telemetry. Work happens only on an explicit call.
4. **Offline and air-gap first.** Every MCP server and CLI supports `--offline` / `--air-gap`. In offline mode, network-bound tools refuse with a deterministic error and zero sockets are opened.
5. **Read-only by default.** MCP servers default to `--read-only`. Read/verify tools use safe verb prefixes (`verify_*`, `eval_*`, `inspect_*`, `list_*`, `get_*`, `check_*`, `digest_*`, `meter_*`, `replay_*`, `diff_*`, `oracle_*`, `prepare_*`) with MCP `readOnlyHint: true`. Mutating or network-writing tools use explicit mutating verbs (`anchor_*`, `store_*`, `publish_*`, `submit_*`, `commit_*`, `broadcast_*`, `deploy_*`) with `readOnlyHint: false` and remain disabled unless explicitly unlocked.
6. **Unsigned-only boundary.** Chain and storage write rails NEVER generate keys, NEVER store private keys or seed phrases, and NEVER sign or broadcast transactions inside an agentic tool. They construct deterministic **unsigned transaction / publication intents** for an external signer and verify finalized receipts offline.
7. **Deterministic canonical JSON.** All CLI, MCP, and HTTP outputs use RFC 8785 sorted-key UTF-8 JSON with `sha256:<hex>` digests, zero ANSI escapes, and zero PII.
8. **Host neutrality.** Rails publish open JSON Schema 2020-12 contracts and standard MCP annotations. Repositories carry zero brand links or coupling to external commercial hosts.

## 3. Standard Directory Layout

Every participating repository adopts the same opt-in `rails/` structure:

```text
rails/
├── README.md
├── SPEC.md
├── manifest.json                 # dover.rail/1 capability descriptor
├── schemas/
│   ├── rail-manifest.schema.json
│   ├── chain-intent.schema.json
│   ├── storage-receipt.schema.json
│   └── metering-challenge.schema.json
├── lib/
│   ├── canonical.mjs             # RFC 8785 canonical JSON, SHA-256, Ed25519
│   ├── keccak256.mjs             # Pure-JS Keccak-256 + EVM ABI encoder
│   ├── mcp-core.mjs              # Zero-dep MCP 2025-03-26 (stdio + loopback HTTP)
│   ├── http-core.mjs             # Zero-dep stateless loopback HTTP/JSON server
│   └── opsec-scan.mjs            # 0-hit isolation and invariant scanner
├── agentic/
│   ├── mcp-server.mjs
│   └── cli.mjs
├── api/
│   ├── http-server.mjs
│   └── openapi.json
├── chain/
│   ├── INTERFACE.md
│   ├── registry.mjs
│   ├── evm/                      # Solidity ^0.8.24 + ABI + unsigned intent adapter
│   └── sui/                      # Sui Move 2024 + unsigned PTB intent adapter
├── storage/
│   ├── INTERFACE.md
│   ├── registry.mjs
│   ├── local-cas/                # Air-gap-safe local content-addressed store
│   ├── walrus/                   # Blob/quilt digest binding + availability verifier
│   ├── ipfs/                     # Pure-JS CIDv1 raw-sha256 encoder + verifier
│   └── arweave/                  # Data-item digest binding + receipt verifier
├── attestation/                  # Hardware / TEE / compute provenance router (where applicable)
├── metering/                     # Strictly opt-in operator metering router (x402, l402)
└── tests/
    └── rails.test.mjs
```

## 4. Category Interfaces

### 4.1 `agentic/` (`dover.rail/1`)
- **`manifest.json`**: Machine-readable capability descriptor with `schema: "dover.rail/1"`, `id`, `slug`, `version`, `license`, `entrypoints`, `capabilities` (`readOnlyDefault`, `network`, `airGapCompatible`, `backgroundWork: "none"`, `touchesCrypto`, `unsignedOnly`, `noSpendKeys`, `inAppKeyGeneration: false`, `writeRequiresApproval`, `mutatingVerbs`, `approvalLockFor`), `categories`, `tools[]`, and canonical `digestSha256`.
- **`mcp-server.mjs`**: JSON-RPC 2.0 MCP server (`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`) over `stdio` (default) or loopback HTTP (`--http 127.0.0.1:<port>`).
- **`cli.mjs`**: Bare-binary JSON-in / JSON-out CLI with `--json` and `--offline`.

### 4.2 `api/`
- **`http-server.mjs`**: Stateless loopback-first (`127.0.0.1`) HTTP/JSON server. Sets `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Content-Type: application/json; charset=utf-8`. Exposes `GET /health`, `GET /openapi.json`, `GET /rails/manifest.json`, and protocol-specific read/verify endpoints.

### 4.3 `chain/`
- Extends `envelope/spec/v1.md` §7.5 (Chain Anchor & Enclave Registry) and `rito` §13 (Dispute Finality).
- Every adapter implements `describe()`, `prepareIntent(action, params)`, and `verifyReceipt(receipt, policy)`.
- Intents conform to `dover.chain-intent/1` and carry `unsignedOnly: true`, target contract/package ID, deterministic encoded calldata or PTB arguments, and `intentDigest`.

### 4.4 `storage/`
- Binds arbitrary blobs (legal corpora, evidence bundles, AI weight shards, zk receipts) to cryptographic digests (`sha256:<hex>`) independent of storage-provider trust.
- Every adapter implements `describe()`, `preparePutIntent(bytes, opts)`, `verifyBlob(bytes, expectedSha256, receipt)`, and `verifyReceipt(receipt)`.
- Receipts conform to `dover.storage-receipt/1` and attach cleanly to `envelope.sidecar/1` or OSG `model_manifest` artifacts.

### 4.5 `metering/`
- Strictly opt-in for hosted API/MCP operators; never required for local offline verification.
- Adapters (`x402`, `l402`) build deterministic unsigned HTTP `402` challenge headers and verify canonical zero-PII settlement receipts offline.
