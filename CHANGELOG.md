# Changelog (`rito`)

## [1.0.0-rc1] - 2026-12-08

### Added
- Rito core v1 engine (`wasm-det/1`, E1 Groth16 and RISC Zero, E2, E3 Nitro and CA-pinned `hardwired-asic/1` Jev replay, E4 votes, validator sets, and chain-agnostic host binding specification).
- ISO C99 dispute-window verifier (`core-v1/c/rito_dispute.h`) with overflow-safe timing checks, pre-finality consequence guard, and 14 cross-language golden vectors.
- Lean 4 lemmas in `core-v1/spec/proofs/RitoDisputeWindow.lean` (16 theorems, 0 `sorry`).
- Python conformance suite (509 items) and CI workflow.
