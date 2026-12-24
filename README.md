# Rito

Rito executes decision procedures verifiably. Each procedure freezes its rules, commits its inputs, and sets an execution class per step. Classes are E0 (chain), E1 (proven), E2 (re-executable), E3 (attested), and E4 (committee). Cases reach finality after a bounded dispute window. Consumers use each declared consequence once.

Rito builds on [Envelope](https://github.com/dover-labs/envelope) (`spec/v1.md` and `spec/jev-v1.md`).

## Layout

| Path | Contents |
| :--- | :--- |
| `core-v1/spec/v1.md` | Rito core v1 specification and RISC Zero receipt rules (sec. 5.2.1) |
| `core-v1/spec/proofs/RitoDisputeWindow.lean` | 16 Lean 4 lemmas for dispute-window and consequence bounds (0 `sorry`) |
| `core-v1/crates/wasm-det` | Integer-only `wasm-det/1` interpreter with exact per-operator fuel |
| `core-v1/crates/rito` | Rust reference engine (E1 Groth16 and RISC Zero, E2, E3 Nitro and Jev ASIC, E4 votes, vsets, roles) |
| `core-v1/crates/rito-vectors` | Vector generator and parity checker |
| `core-v1/c/` | ISO C99 verifier (`rito_dispute.h`) and 14-vector test suite |
| `core-v1/guests/` | `no_std` Rust E2 guest programs (`wasm32-unknown-unknown`) and `.wasm` artifacts |
| `core-v1/zk/risc0/` | RISC Zero 3.0 `wasm-det/1` guest (`IMAGE_ID`), prover host, Groth16 shrinker, and receipts |
| `core-v1/testvectors/` | 12 ledgers, `wasm-det.json`, Nitro fixture, and 14 C99 and Rust golden vectors |
| `core-v1/conformance/` | Python conformance checker (509 items, `requirements.txt`) |

## Verification

Run these commands from `core-v1/`:

```bash
cargo test --workspace --release
cargo run --release -p rito-vectors -- check testvectors/v1
pip install -r conformance/requirements.txt && python3 conformance/check.py
cc -std=c99 -O3 -Wall -Wextra -Werror -DNDEBUG -Ic c/test_rito_dispute.c -o /tmp/test_rito_dispute && /tmp/test_rito_dispute testvectors/rito_dispute_golden_v1.tsv
lean spec/proofs/RitoDisputeWindow.lean
```

- Run `cargo run -p rito-vectors -- write testvectors/v1` to regenerate vectors.
- Run `cargo build --release --target wasm32-unknown-unknown` in `core-v1/guests/` to rebuild E2 guest artifacts.

## Boundaries

- Rito shows that a published procedure was executed as declared. It does not show that its inputs were true.
- Each step trusts its execution class and adjudicator. E2 needs one honest re-executor and adjudicator. E3 trusts the hardware vendor. E4 trusts the committee threshold.
- Finality means the challenge window closed under the procedure's rules. It is not a finding that the outcome is just.
- No procedure, validator set, or deployment is canonical.
- Reference code is unaudited unless `CHANGELOG.md` lists a signed audit report.

## Known Gaps (`core-v1/spec/v1.md` sec. 13, sec. 15)

- `sp1` is specified, not implemented. Ledger 12 tests the `e1` adjudication route with RISC Zero.
- `H3` bisection, `H4` spot-checks, bond withdrawal, and partial forfeiture are not implemented.
- Chain bindings verify E0 steps, zkVM proofs, and role queries off chain unless the host provides native verifiers. Bindings whose native Ed25519 primitive does not enforce Envelope strict verification must enforce strict checks or document the divergence.
- No vectors cover attested adjudication, set-based committee adjudicators, E0, provenance policies, or private outputs.

## Optional Rails

Opt-in agentic, HTTP API, chain dispute-gate, content-addressed storage, and metering adapters live under [`rails/`](rails/README.md). Core Rust, `wasm-det/1`, C99, and Lean 4 verifiers remain offline and zero-dependency.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
