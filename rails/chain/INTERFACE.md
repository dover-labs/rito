# Dispute Finality Chain Rail (`chain/`)

Status: Draft v1.0 · License: Apache-2.0

Neutral chain binding for Rito bounded dispute windows (`E0`–`E4`) and single-use consequence consumption.

- `evm/`: `RitoDisputeGate.sol` (`^0.8.24`), ABI JSON, unsigned calldata builder, and event receipt verifier.
- `sui/`: Move 2024 `rito_dispute::dispute_gate`, unsigned PTB call intent builder, and event receipt verifier.
