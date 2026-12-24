# Rito Opt-In Rails

Optional, zero-dependency infrastructure adapters for Rito core-v1. Core Rust, `wasm-det/1`, C99, and Lean 4 verifiers do not depend on anything in this directory.

## Categories

- `agentic/`: `dover.rail/1` capability descriptor (`manifest.json`), MCP server (`mcp-server.mjs`), and JSON CLI (`cli.mjs`).
- `api/`: Stateless loopback HTTP/JSON server (`http-server.mjs`) and OpenAPI 3.1.0 spec (`openapi.json`).
- `chain/`: Neutral dispute-window and single-use consequence adapters (`INTERFACE.md`, `registry.mjs`).
- `storage/`: Content-addressed blob storage adapters (`INTERFACE.md`, `registry.mjs`) for procedures, guests, and zk receipts.
- `metering/`: Strictly opt-in operator HTTP 402 adapters (`INTERFACE.md`, `registry.mjs`).

## Verification

```bash
node --test rails/tests/rails.test.mjs
```
