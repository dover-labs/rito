# Rito core test vectors, version 1

This folder holds inputs and expected outputs for `../../spec/v1.md`.
Run `cargo run -p rito-vectors -- write testvectors/v1` to regenerate vectors.
Run `cargo run -p rito-vectors -- check testvectors/v1` to verify vectors.
JSON files use sorted keys and two-space indentation.
Compare canonical bytes (Envelope sec. 2.2) whenever a vector holds a JSON value.

## Files

| File | Contents |
|---|---|
| `keys.json` | Public keys and key ids of all parties. Seeds stay private; signatures appear in the ledgers. |
| `wasm-det.json` | `wasm-det/1` test vectors (sec. 5.3). |
| `ledgers/NN-*.json` | Local-deployment ledgers with expected results. |

Two external inputs apply to these vectors:

- `../../guests/artifacts/*.wasm`: Reference E2 programs built by rustc 1.94 for `wasm32-unknown-unknown` from `../../guests/`. Each ledger `artifacts` field lists their SHA-256 digests.
- `test_root_der_b64` in `fixtures/nitro-synthetic.json`: Nitro test root for ledger 07. When `nitro_test_root` is true, the verifier accepts that root and the AWS root.

## `wasm-det.json`

- `calls`: Each item holds a base64 module, an export name, integer arguments, and a fuel budget. Arguments use decimal strings; `i32` arguments use unsigned 32-bit values.
  - `expect.result` is the list of returned values as unsigned decimal strings, or `{ "trap": reason }`. Use unsigned 32-bit values for `i32` and unsigned 64-bit values for `i64`.
  - `expect.fuel_used` is the fuel consumed on return or trap. On `out-of-fuel`, it equals the budget.
  - These vectors call an export directly without the sec. 5.3 ABI.
- `refused`: Lists modules that MUST fail at load.
- `programs`: Runs both reference programs through the sec. 5.3 ABI with `{"inputs": ...}` and `max_fuel`. `output` holds the program output or failure object; `fuel_used` holds the fuel cost. `at_1000_fuel` records the same run with budget 1,000.

## Ledgers

Each ledger holds:

- `deployment`: Always a local deployment.
- `entries`: Ordered items with ledger `time`, `origin` (`submitted`, or `binding` for committee draws and samples), `record`, and an informative `note`.
- `artifacts`: E2 modules for verifier re-execution. Bindings do not need them to accept entries.
- `expect`:
  - `entries`: Boolean acceptance verdict for each entry. Refused entries change no state.
  - `cases`: Expected state for each labelled case at `query_time`. Fields list `id`, `state` (sec. 12), `round`, `outcome` (digest once all steps pass, else null), and `finality` (sec. 9) or null. Each case also lists `bonds` events (`locked`, `returned`, `forfeited`), `consumed` sockets, and derived `consequences` (sec. 10).
  - `roles`: Role queries (sec. 11.1) and expected answers (`true`, `false`, or `unknown`).

### Conventions

- All records are Envelope signed records under `rito/v1/`. Self-signed `rito.key/1 { schema, public_key, sig }` records register keys at ledger start. Signatures count only for registered keys.
- Signer rules: procedures need `maintainer`; cases need parties (`sig_set`); step results need `executor`; challenges need `challenger`. Consumptions need `consumer` (`rito.consume/1 { schema, case, socket, consumer, sig }`); recusals need `member`. Adjudications, vsets, roles, and failure records accept any registered signer.
- Record ids use `digest("rito", 1, kind, record without sig and sig_set)`. For recusals, the committee record id is `digest("rito", 1, "committee", record)` because binding records carry no signature.
- Input records use `demo.*` schemas without a provenance policy. E2 programs receive each full record with `schema`. `fuel_used` reflects that full input.
- Before each entry at time `t`, the engine advances every case to `t` (sec. 7-sec. 9). Silences apply at `filed + adjudication_seconds`. Windows close, step periods end, and deadlines expire in order.
- Committee adjudication votes sign `digest("rito", 1, "adjudication-statement", {deployment, case, round, step, challenge, accepted_output})` (sec. 8.3) with `correct_output` as `decision`. Attested adjudications sign the vote digest of that statement and `correct_output`.
- A step result has `status` equal to `failed` if and only if its output is a failure object (sec. 6.4).
- A committee draw passes only in an entry after its case, with `drawn_at` equal to ledger time. Its `members` list MUST match the recomputed draw (sec. 11.3).
- Compute `seed` as `SHA-256("rito/v1/committee" || 0x00 || ascii(case id) || ascii(purpose) || beacon)` over 32 raw beacon bytes. `beacon` encodes those bytes as 64 lowercase hex characters.
- For samples (sec. 11.4), candidate ids use `digest("rito", 1, "candidate", candidate string)` and `candidates_root` is their counted root. Compute `seed` as `SHA-256("rito/v1/sample" || 0x00 || ascii(candidates_root) || ascii(purpose) || beacon)`.
- Ledger 06 tests E1 Groth16 over BN254 with arkworks compressed serialization. Its trusted setup is deterministic and for tests only.
- Ledger 12 tests the `e1` route with RISC Zero. Evidence is `{ seal }` with the 256-byte RISC Zero Groth16 seal (sec. 5.2.1) in base64. `zk/risc0/IMAGE_ID` holds the image id, and the journal is canonical `{artifact, max_fuel, statement}`. Production RISC Zero parameters produced these receipts.

## Ledgers

| Ledger | Covers |
|---|---|
| 01 | E2 approval, first result wins, window, consequence used once. |
| 02 | Wrong E2 result, challenge upheld by pinned committee (2 of 3, one dissent), round 2, bond returned. |
| 03 | Rejected challenge and silent challenge suspend the window; challenge cap; finality after suspensions. |
| 04 | Duplicate case, wrong inputs root, wrong deployment, forged executor, late result, stall and expiry, silent challenge in last round. |
| 05 | E2 then E4 fixed-key sign-off with dissent; outsider vote refuses evidence; consequence pays E2 output. |
| 06 | E1 Groth16: verifier-built public inputs, replayed proof refused, infinity point refused. |
| 07 | E3 with synthetic Nitro document under the test root. |
| 08 | Validator set from admission outcomes, beacon draw by recomputation, recusal and replacement, only drawn members vote. |
| 09 | Role queries (latest wins, ties unknown, expiry), non-role procedure refused, beacon sample, supersession. |
| 10 | Status follows output; listed executors; upheld failure ends final-failed; votes bind case; last-round upheld challenge expires case. |
| 11 | Silence upholds challenge; `case`, `ref`, and private inputs; case input must be current final `ok` finality record. |
| 12 | `e1` route: RISC Zero Groth16 receipt upholds challenge; wrong output or cross-case replay fails. |
