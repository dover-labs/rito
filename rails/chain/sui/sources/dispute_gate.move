// SPDX-License-Identifier: Apache-2.0
// Rito core-v1 Sui binding: bounded dispute window and single-use consequence gate.
module rito_dispute::dispute_gate;

use sui::clock::Clock;
use sui::event;

const EBadHashLength: u64 = 0;
const EBadWindow: u64 = 1;
const EWindowClosed: u64 = 2;
const EWindowStillOpen: u64 = 3;
const EAlreadyChallenged: u64 = 4;
const ENotFinalized: u64 = 5;
const EConsequenceConsumed: u64 = 6;

public struct Case has key {
    id: UID,
    procedure_root: vector<u8>,
    outcome_digest: vector<u8>,
    open_ms: u64,
    close_ms: u64,
    challenged: bool,
    finalized: bool,
    consumed: vector<vector<u8>>,
}

public struct CaseFinalized has copy, drop {
    case_id: ID,
    outcome_digest: vector<u8>,
    finalized_ms: u64,
}

public fun open_case(
    procedure_root: vector<u8>,
    outcome_digest: vector<u8>,
    window_duration_ms: u64,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(procedure_root.length() == 32 && outcome_digest.length() == 32, EBadHashLength);
    assert!(window_duration_ms > 0, EBadWindow);
    let now_ms = clock.timestamp_ms();
    let c = Case {
        id: object::new(ctx),
        procedure_root,
        outcome_digest,
        open_ms: now_ms,
        close_ms: now_ms + window_duration_ms,
        challenged: false,
        finalized: false,
        consumed: vector[],
    };
    transfer::share_object(c);
}

public fun submit_challenge(c: &mut Case, clock: &Clock) {
    assert!(clock.timestamp_ms() <= c.close_ms, EWindowClosed);
    assert!(!c.challenged, EAlreadyChallenged);
    c.challenged = true;
}

public fun finalize_case(c: &mut Case, clock: &Clock) {
    assert!(!c.challenged, EAlreadyChallenged);
    let now_ms = clock.timestamp_ms();
    assert!(now_ms > c.close_ms, EWindowStillOpen);
    c.finalized = true;
    event::emit(CaseFinalized { case_id: object::id(c), outcome_digest: c.outcome_digest, finalized_ms: now_ms });
}

public fun consume_consequence(c: &mut Case, consequence_id: vector<u8>) {
    assert!(c.finalized, ENotFinalized);
    assert!(consequence_id.length() == 32, EBadHashLength);
    assert!(!c.consumed.contains(&consequence_id), EConsequenceConsumed);
    c.consumed.push_back(consequence_id);
}
