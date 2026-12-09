// Rito core v1 Sui binding (spec sec. 13): procedures, cases, step acceptance, challenges
// with bonds, finality and once-only consequences. Ledger time is `sui::clock`.
//
// The binding enforces order, timing, uniqueness, proofs, committee votes, enclave
// signatures, executor lists and bonds. Checks that need off-chain record contents
// (input schemas, provenance sidecars, signatures on JSON records) are made by
// verifiers that replay the ledger with the reference engine; see spec sec. 13.
module rito_core::rito;

use rito_core::util;
use std::hash::sha2_256;
use std::type_name::{Self, TypeName};
use sui::balance::{Self, Balance};
use sui::clock::Clock;
use sui::coin::{Self, Coin};
use sui::dynamic_field as df;
use sui::ed25519;
use sui::event;
use sui::groth16;
use sui::table::{Self, Table};

// Classes
const E1: u8 = 1;
const E2: u8 = 2;
const E3: u8 = 3;
const E4: u8 = 4;

// Adjudicator routes
const ROUTE_COMMITTEE: u8 = 0;
const ROUTE_ATTESTED: u8 = 1;
const ROUTE_E1: u8 = 2;

// Case status
const OPEN: u8 = 0;
const WINDOWED: u8 = 1;
const CHALLENGED: u8 = 2;
const FINAL_OK: u8 = 3;
const FINAL_FAILED: u8 = 4;
const STALLED: u8 = 5;
const EXPIRED: u8 = 6;

// Errors
const ESealed: u64 = 1;
const ENotConfigured: u64 = 2;
const EBadConfig: u64 = 3;
const EDuplicate: u64 = 4;
const EWrongProcedure: u64 = 5;
const ENotInStepPeriod: u64 = 6;
const EAlreadyAccepted: u64 = 7;
const EEarlierStepMissing: u64 = 8;
const EWrongClass: u64 = 9;
const EProof: u64 = 10;
const EVotes: u64 = 11;
const ENotWindowed: u64 = 12;
const EWindowClosed: u64 = 13;
const EExecutor: u64 = 14;
const EChallengeCap: u64 = 15;
const ENotChallengeable: u64 = 16;
const ESameOutput: u64 = 17;
const EBond: u64 = 18;
const ENoPending: u64 = 19;
const ETooLate: u64 = 20;
const ENotFinal: u64 = 21;
const EUsed: u64 = 22;
const EExpiredConsequence: u64 = 23;
const EPin: u64 = 24;
const EInfinity: u64 = 25;
const EEnclave: u64 = 26;
const ENoCommittee: u64 = 27;
const EBondType: u64 = 28;
const EWrongRoute: u64 = 29;

// Deployment

/// This deployment: its chain name, package, the deployment id (spec sec. 3) and the
/// address that receives forfeited bonds.
public struct Deployment has key {
    id: UID,
    chain: vector<u8>,
    package: vector<u8>,
    deployment_id: vector<u8>,
    bond_sink: address,
    sealed: bool,
    /// Case key (spec sec. 13: case id, Procedure object, commitments) to the case object.
    cases: Table<vector<u8>, ID>,
}

public struct DeployCap has key, store { id: UID }

public struct RITO has drop {}

fun init(_w: RITO, ctx: &mut TxContext) {
    transfer::share_object(Deployment {
        id: object::new(ctx),
        chain: vector[],
        package: vector[],
        deployment_id: vector[],
        bond_sink: ctx.sender(),
        sealed: false,
        cases: table::new(ctx),
    });
    transfer::transfer(DeployCap { id: object::new(ctx) }, ctx.sender());
}

/// Set the chain name (for example `sui:testnet`) once; the package id comes from
/// the type system, so the deployment id cannot be forged.
public fun configure(_cap: &DeployCap, d: &mut Deployment, chain: vector<u8>, bond_sink: address) {
    assert!(!d.sealed, ESealed);
    let mut pkg = b"0x";
    pkg.append(type_name::with_original_ids<RITO>().address_string().into_bytes());
    d.chain = chain;
    d.package = pkg;
    d.deployment_id = util::deployment_id(chain, pkg);
    d.bond_sink = bond_sink;
    d.sealed = true;
}

public fun deployment_id(d: &Deployment): &vector<u8> { &d.deployment_id }

// Procedures (field-by-field mapping of rito.procedure/1)

public struct Committee has copy, drop, store {
    /// Fixed Ed25519 public keys (32 bytes each); empty for a set committee.
    keys: vector<vector<u8>>,
    /// Validator set object, for drawn committees.
    set: Option<ID>,
    size: u64,
    threshold: u64,
}

/// Who decides a challenge (spec sec. 8.2): a committee, an enclave registered under an
/// Envelope allowlist, or (`e1`) a RISC Zero proof of the `wasm-det/1` runner `image_id`
/// re-executing the step's module `artifact` (64 lowercase hex) under `max_fuel`.
public struct Adjudicator has copy, drop, store {
    route: u8,
    committee: Option<Committee>,
    allowlist: Option<ID>,
    image_id: vector<u8>,
    artifact: vector<u8>,
    max_fuel: u64,
}

public struct StepCfg has copy, drop, store {
    name: vector<u8>,
    class: u8,
    /// Indices into [procedure inputs..., steps...].
    inputs: vector<u64>,
    private_output: bool,
    /// E1: prepared Groth16 verifying key and the input indices whose commitments
    /// form the public layout after the statement halves.
    pvk: Option<groth16::PreparedVerifyingKey>,
    layout_commitments: vector<u64>,
    /// E2: listed executors' Ed25519 keys; empty when anyone may submit.
    executors: vector<vector<u8>>,
    /// E3: the Envelope enclave allowlist the enclave must be registered under.
    allowlist: Option<ID>,
    /// E4
    committee: Option<Committee>,
    adjudicator: Option<Adjudicator>,
}

public struct Socket has copy, drop, store {
    name: vector<u8>,
    payload_step: u64,
    lifetime_ms: u64,
}

/// A registered procedure. Frozen: never edited (spec sec. 4.1). Anyone can register an
/// object claiming any procedure id, so consumers pin the object (spec sec. 13).
public struct Procedure has key {
    id: UID,
    procedure_id: vector<u8>,
    n_inputs: u64,
    steps: vector<StepCfg>,
    outcome_step: u64,
    step_ms: u64,
    window_ms: u64,
    adjudication_ms: u64,
    max_rounds: u64,
    max_challenges: u64,
    bond: u64,
    bond_type: TypeName,
    uphold_on_silence: bool,
    sockets: vector<Socket>,
    e3_max_age_ms: u64,
}

public struct ProcedureRegistered has copy, drop { procedure_id: vector<u8>, object: ID }

public fun committee_keys(keys: vector<vector<u8>>, threshold: u64): Committee {
    let n = keys.length();
    assert!(n > 0 && threshold <= n && 2 * threshold > n, EBadConfig);
    let mut i = 0;
    while (i < n) {
        assert!(keys[i].length() == 32, EBadConfig);
        i = i + 1;
    };
    Committee { keys, set: option::none(), size: n, threshold }
}

public fun committee_set(set: ID, size: u64, threshold: u64): Committee {
    assert!(size > 0 && threshold <= size && 2 * threshold > size, EBadConfig);
    Committee { keys: vector[], set: option::some(set), size, threshold }
}

public fun adj_committee(c: Committee): Adjudicator {
    Adjudicator { route: ROUTE_COMMITTEE, committee: option::some(c), allowlist: option::none(), image_id: vector[], artifact: vector[], max_fuel: 0 }
}

public fun adj_attested(allowlist: ID): Adjudicator {
    Adjudicator { route: ROUTE_ATTESTED, committee: option::none(), allowlist: option::some(allowlist), image_id: vector[], artifact: vector[], max_fuel: 0 }
}

/// The `e1` route for an E2 step (spec sec. 8.2): the runner's image id (32 bytes), the
/// step's artifact as 64 lowercase hex characters, and the procedure's `max_fuel`.
public fun adj_e1(image_id: vector<u8>, artifact: vector<u8>, max_fuel: u64): Adjudicator {
    assert!(image_id.length() == 32 && artifact.length() == 64 && max_fuel <= 9007199254740991, EBadConfig);
    Adjudicator { route: ROUTE_E1, committee: option::none(), allowlist: option::none(), image_id, artifact, max_fuel }
}

/// E2 needs an adjudicator (spec sec. 5.3). `executors` is empty when anyone may submit.
public fun step_e2(name: vector<u8>, inputs: vector<u64>, private_output: bool, executors: vector<vector<u8>>, adjudicator: Adjudicator): StepCfg {
    StepCfg { name, class: E2, inputs, private_output, pvk: option::none(), layout_commitments: vector[], executors, allowlist: option::none(), committee: option::none(), adjudicator: option::some(adjudicator) }
}

/// E1 with a Groth16 verifying key (arkworks compressed). Refuses keys whose input
/// points are at infinity (spec sec. 5.2): the infinity flag is bit 6 of each point's last byte.
public fun step_e1(name: vector<u8>, inputs: vector<u64>, vk: vector<u8>, layout_commitments: vector<u64>): StepCfg {
    // alpha_g1 (32) + beta_g2, gamma_g2, delta_g2 (64 each) = 224, then a u64 count.
    let base = 224;
    assert!(vk.length() >= base + 8, EBadConfig);
    let mut count = 0u64;
    let mut i = 0u64;
    while (i < 8) {
        count = count | ((vk[base + i] as u64) << ((8 * i) as u8));
        i = i + 1;
    };
    assert!(count == 3 + 2 * layout_commitments.length(), EBadConfig);
    assert!(vk.length() == base + 8 + 32 * count, EBadConfig);
    let mut k = 1;
    while (k < count) {
        let last = vk[base + 8 + 32 * k + 31];
        assert!(last & 0x40 == 0, EInfinity);
        k = k + 1;
    };
    let pvk = groth16::prepare_verifying_key(&groth16::bn254(), &vk);
    StepCfg { name, class: E1, inputs, private_output: false, pvk: option::some(pvk), layout_commitments, executors: vector[], allowlist: option::none(), committee: option::none(), adjudicator: option::none() }
}

public fun step_e3(name: vector<u8>, inputs: vector<u64>, private_output: bool, allowlist: ID, adjudicator: Option<Adjudicator>): StepCfg {
    StepCfg { name, class: E3, inputs, private_output, pvk: option::none(), layout_commitments: vector[], executors: vector[], allowlist: option::some(allowlist), committee: option::none(), adjudicator }
}

public fun step_e4(name: vector<u8>, inputs: vector<u64>, committee: Committee, adjudicator: Option<Committee>): StepCfg {
    let adj = if (adjudicator.is_some()) {
        let a = *adjudicator.borrow();
        // The same majority cannot confirm itself (spec sec. 8.2).
        let different_set = a.set.is_some() && committee.set.is_some() && a.set != committee.set;
        assert!(different_set || a.size > committee.size, EBadConfig);
        option::some(adj_committee(a))
    } else option::none();
    StepCfg { name, class: E4, inputs, private_output: false, pvk: option::none(), layout_commitments: vector[], executors: vector[], allowlist: option::none(), committee: option::some(committee), adjudicator: adj }
}

public fun socket(name: vector<u8>, payload_step: u64, lifetime_s: u64): Socket {
    assert!(lifetime_s >= 1, EBadConfig);
    Socket { name, payload_step, lifetime_ms: lifetime_s * 1000 }
}

/// Register and freeze a procedure whose challenge bonds are paid in `Coin<T>`. Its
/// id is the record id of the signed `rito.procedure/1`; verifiers check the
/// mapping against that record, and consumers pin the object.
public fun register<T>(
    procedure_id: vector<u8>,
    n_inputs: u64,
    steps: vector<StepCfg>,
    outcome_step: u64,
    step_s: u64,
    window_s: u64,
    adjudication_s: u64,
    max_rounds: u64,
    max_challenges: u64,
    bond: u64,
    uphold_on_silence: bool,
    sockets: vector<Socket>,
    e3_max_age_s: u64,
    ctx: &mut TxContext,
): ID {
    assert!(procedure_id.length() == 32, EBadConfig);
    let n = steps.length();
    assert!(n >= 1 && n <= 64 && outcome_step < n, EBadConfig);
    assert!(max_rounds >= 1 && max_rounds <= 8 && max_challenges >= 1 && max_challenges <= 16 && step_s >= 1, EBadConfig);
    let mut i = 0;
    let mut any_adj = false;
    while (i < n) {
        let s = &steps[i];
        let mut j = 0;
        while (j < s.inputs.length()) {
            assert!(s.inputs[j] < n_inputs + i, EBadConfig);
            j = j + 1;
        };
        if (s.adjudicator.is_some()) any_adj = true;
        i = i + 1;
    };
    if (any_adj) assert!(window_s >= 1 && adjudication_s >= 1, EBadConfig);
    let mut k = 0;
    while (k < sockets.length()) {
        let ps = sockets[k].payload_step;
        assert!(ps < n && !steps[ps].private_output, EBadConfig);
        k = k + 1;
    };
    let p = Procedure {
        id: object::new(ctx),
        procedure_id,
        n_inputs,
        steps,
        outcome_step,
        step_ms: step_s * 1000,
        window_ms: window_s * 1000,
        adjudication_ms: adjudication_s * 1000,
        max_rounds,
        max_challenges,
        bond,
        bond_type: type_name::with_original_ids<T>(),
        uphold_on_silence,
        sockets,
        e3_max_age_ms: e3_max_age_s * 1000,
    };
    let oid = object::id(&p);
    event::emit(ProcedureRegistered { procedure_id, object: oid });
    transfer::freeze_object(p);
    oid
}

// Cases

public struct Pending has copy, drop, store {
    challenge_id: vector<u8>,
    step: u64,
    filed_ms: u64,
    claimed: vector<u8>,
    challenger: address,
}

public struct Case<phantom T> has key {
    id: UID,
    case_id: vector<u8>,
    procedure: ID,
    procedure_id: vector<u8>,
    deployment_id: vector<u8>,
    commitments: vector<vector<u8>>,
    opened_ms: u64,
    deadline_ms: u64,
    round: u64,
    round_start_ms: u64,
    accepted: vector<Option<vector<u8>>>,
    accepted_ok: vector<bool>,
    window_start_ms: Option<u64>,
    suspended_ms: u64,
    pending: Option<Pending>,
    challenges_in_round: u64,
    status: u8,
    final_at_ms: u64,
    bonds: Balance<T>,
    consumed: vector<vector<u8>>,
}

public struct CaseOpened has copy, drop { case_id: vector<u8>, key: vector<u8>, object: ID, opened_ms: u64, deadline_ms: u64 }
public struct StepAccepted has copy, drop { case_id: vector<u8>, step: u64, round: u64, statement: vector<u8>, output: vector<u8>, ok: bool, at_ms: u64 }
public struct ChallengeFiled has copy, drop { case_id: vector<u8>, challenge_id: vector<u8>, step: u64, at_ms: u64 }
public struct Decided has copy, drop { case_id: vector<u8>, challenge_id: vector<u8>, upheld: bool, at_ms: u64 }
public struct Finalized has copy, drop { case_id: vector<u8>, round: u64, outcome: vector<u8>, ok: bool, final_at_ms: u64 }
public struct Expired has copy, drop { case_id: vector<u8>, at_ms: u64 }

/// Case key (spec sec. 13): `SHA-256(case id || Procedure object id || commitments...)`.
public fun case_key(case_id: &vector<u8>, procedure: ID, commitments: &vector<vector<u8>>): vector<u8> {
    let mut b = *case_id;
    b.append(procedure.to_bytes());
    let mut i = 0;
    while (i < commitments.length()) {
        b.append(commitments[i]);
        i = i + 1;
    };
    sha2_256(b)
}

/// Open a case. `case_id` is the record id of the signed `rito.case/1`;
/// `commitments` are its input commitments (32-byte digests) in procedure order.
public fun open_case<T>(d: &mut Deployment, p: &Procedure, case_id: vector<u8>, commitments: vector<vector<u8>>, clock: &Clock, ctx: &mut TxContext) {
    assert!(d.sealed, ENotConfigured);
    assert!(type_name::with_original_ids<T>() == p.bond_type, EBondType);
    assert!(case_id.length() == 32 && commitments.length() == p.n_inputs, EBadConfig);
    let mut i = 0;
    while (i < commitments.length()) {
        assert!(commitments[i].length() == 32, EBadConfig);
        i = i + 1;
    };
    let key = case_key(&case_id, object::id(p), &commitments);
    assert!(!d.cases.contains(key), EDuplicate);
    let now = clock.timestamp_ms();
    let deadline = now + p.max_rounds * (p.step_ms + p.window_ms + p.max_challenges * p.adjudication_ms);
    let mut accepted = vector[];
    let mut ok = vector[];
    let mut j = 0;
    while (j < p.steps.length()) {
        accepted.push_back(option::none());
        ok.push_back(false);
        j = j + 1;
    };
    let c = Case<T> {
        id: object::new(ctx),
        case_id,
        procedure: object::id(p),
        procedure_id: p.procedure_id,
        deployment_id: d.deployment_id,
        commitments,
        opened_ms: now,
        deadline_ms: deadline,
        round: 1,
        round_start_ms: now,
        accepted,
        accepted_ok: ok,
        window_start_ms: option::none(),
        suspended_ms: 0,
        pending: option::none(),
        challenges_in_round: 0,
        status: OPEN,
        final_at_ms: 0,
        bonds: balance::zero(),
        consumed: vector[],
    };
    d.cases.add(key, object::id(&c));
    event::emit(CaseOpened { case_id, key, object: object::id(&c), opened_ms: now, deadline_ms: deadline });
    transfer::share_object(c);
}

fun expire<T>(c: &mut Case<T>, at: u64) {
    c.status = EXPIRED;
    event::emit(Expired { case_id: c.case_id, at_ms: at });
}

fun expire_at_deadline<T>(c: &mut Case<T>) {
    let at = c.deadline_ms;
    expire(c, at);
}

/// Advance to the clock (spec sec. 7-sec. 9): silence, window end, stall, deadline.
fun advance<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, clock: &Clock, ctx: &mut TxContext) {
    let t = clock.timestamp_ms();
    loop {
        if (c.status == FINAL_OK || c.status == FINAL_FAILED || c.status == EXPIRED) return;
        if (c.pending.is_some()) {
            let pd = *c.pending.borrow();
            let silence_at = pd.filed_ms + p.adjudication_ms;
            if (t >= c.deadline_ms && c.deadline_ms <= silence_at) {
                expire_at_deadline(c);
                return
            };
            if (t >= silence_at) {
                if (p.uphold_on_silence) {
                    decide(d, p, c, silence_at, true, pd.claimed, ctx);
                } else {
                    let acc = *c.accepted[pd.step].borrow();
                    decide(d, p, c, silence_at, false, acc, ctx);
                };
                continue
            };
            if (t >= c.deadline_ms) expire_at_deadline(c);
            return
        };
        if (c.window_start_ms.is_some()) {
            let end = *c.window_start_ms.borrow() + p.window_ms + c.suspended_ms;
            if (t >= end) {
                if (end < c.deadline_ms) {
                    let ok = c.accepted_ok[p.outcome_step];
                    c.status = if (ok) FINAL_OK else FINAL_FAILED;
                    c.final_at_ms = end;
                    event::emit(Finalized { case_id: c.case_id, round: c.round, outcome: *c.accepted[p.outcome_step].borrow(), ok, final_at_ms: end });
                } else expire_at_deadline(c);
            } else if (t >= c.deadline_ms) expire_at_deadline(c);
            return
        };
        if (t >= c.deadline_ms) expire_at_deadline(c)
        else if (t >= c.round_start_ms + p.step_ms) c.status = STALLED;
        return
    }
}

fun input_ids<T>(c: &Case<T>, p: &Procedure, step: u64): vector<vector<u8>> {
    let s = &p.steps[step];
    let mut out = vector[];
    let mut i = 0;
    while (i < s.inputs.length()) {
        let k = s.inputs[i];
        if (k < p.n_inputs) out.push_back(c.commitments[k])
        else out.push_back(*c.accepted[k - p.n_inputs].borrow());
        i = i + 1;
    };
    out
}

/// Checks common to every step result; returns the statement id.
fun pre_result<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, step: u64, class: u8, output: &vector<u8>, clock: &Clock, ctx: &mut TxContext): vector<u8> {
    assert!(object::id(p) == c.procedure, EWrongProcedure);
    advance(d, p, c, clock, ctx);
    let t = clock.timestamp_ms();
    assert!(c.status == OPEN && t < c.round_start_ms + p.step_ms, ENotInStepPeriod);
    assert!(p.steps[step].class == class, EWrongClass);
    assert!(c.accepted[step].is_none(), EAlreadyAccepted);
    let mut i = 0;
    while (i < step) {
        assert!(c.accepted[i].is_some(), EEarlierStepMissing);
        i = i + 1;
    };
    assert!(output.length() == 32, EBadConfig);
    let root = util::inputs_root(&input_ids(c, p, step));
    util::statement_id(&c.deployment_id, &c.procedure_id, &c.case_id, c.round, p.steps[step].name, &root, output)
}

/// Accept a result. Its status follows the output digest (spec sec. 6.4).
fun accept<T>(c: &mut Case<T>, step: u64, statement: vector<u8>, output: vector<u8>, clock: &Clock) {
    let t = clock.timestamp_ms();
    let ok = !util::is_failure_digest(&output);
    *c.accepted.borrow_mut(step) = option::some(output);
    *c.accepted_ok.borrow_mut(step) = ok;
    event::emit(StepAccepted { case_id: c.case_id, step, round: c.round, statement, output, ok, at_ms: t });
    let mut all = true;
    let mut i = 0;
    while (i < c.accepted.length()) {
        if (c.accepted[i].is_none()) all = false;
        i = i + 1;
    };
    if (all) {
        c.window_start_ms = option::some(t);
        c.status = WINDOWED;
    };
}

/// E2: accepted optimistically; it stands unless a challenge is upheld (spec sec. 5.3).
/// With listed executors, `executor` and `executor_sig` are a listed key and its
/// signature over `rito/v1/executor-statement || 0x00 || ascii(statement id)` (spec sec. 13);
/// otherwise both may be empty.
public fun submit_e2<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, step: u64, output: vector<u8>, executor: vector<u8>, executor_sig: vector<u8>, clock: &Clock, ctx: &mut TxContext) {
    let st = pre_result(d, p, c, step, E2, &output, clock, ctx);
    let ex = &p.steps[step].executors;
    if (!ex.is_empty()) {
        assert!(ex.contains(&executor), EExecutor);
        assert!(ed25519::ed25519_verify(&executor_sig, &executor, &util::message(b"executor-statement", &st)), EExecutor);
    };
    accept(c, step, st, output, clock);
}

fun le32_halves(h: &vector<u8>): vector<u8> {
    // Two field elements from a 32-byte digest: high and low 16 bytes read big-endian,
    // each written as a 32-byte little-endian scalar for sui::groth16.
    let mut out = vector[];
    let mut half = 0u64;
    while (half < 2) {
        let mut i = 0u64;
        while (i < 16) {
            out.push_back(h[half * 16 + 15 - i]);
            i = i + 1;
        };
        let mut z = 0u64;
        while (z < 16) {
            out.push_back(0);
            z = z + 1;
        };
        half = half + 1;
    };
    out
}

/// E1: the binding builds the public inputs (statement halves, then the layout's
/// input commitments) and verifies the Groth16 proof (spec sec. 5.2).
public fun submit_e1<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, step: u64, output: vector<u8>, proof: vector<u8>, clock: &Clock, ctx: &mut TxContext) {
    let st = pre_result(d, p, c, step, E1, &output, clock, ctx);
    let cfg = &p.steps[step];
    let mut inputs = le32_halves(&st);
    let mut i = 0;
    while (i < cfg.layout_commitments.length()) {
        inputs.append(le32_halves(&c.commitments[cfg.layout_commitments[i]]));
        i = i + 1;
    };
    let ok = groth16::verify_groth16_proof(
        &groth16::bn254(),
        cfg.pvk.borrow(),
        &groth16::public_proof_inputs_from_bytes(inputs),
        &groth16::proof_points_from_bytes(proof),
    );
    assert!(ok, EProof);
    accept(c, step, st, output, clock);
}

/// Count valid committee votes for `decision` over `statement` (spec sec. 5.5).
fun count_votes(members: &vector<vector<u8>>, statement: &vector<u8>, decision: &vector<u8>, voters: &vector<vector<u8>>, sigs: &vector<vector<u8>>): u64 {
    assert!(voters.length() == sigs.length(), EVotes);
    let msg = util::message(b"committee-sig", &util::vote_digest(statement, decision));
    let mut seen = vector[];
    let mut n = 0;
    let mut i = 0;
    while (i < voters.length()) {
        let v = &voters[i];
        assert!(members.contains(v) && !seen.contains(v), EVotes);
        assert!(ed25519::ed25519_verify(&sigs[i], v, &msg), EVotes);
        seen.push_back(*v);
        n = n + 1;
        i = i + 1;
    };
    n
}

/// Drawn committee members stored on the case, by purpose.
public struct CommitteeKey has copy, drop, store { purpose: vector<u8> }

fun members_of<T>(c: &Case<T>, cm: &Committee, purpose: vector<u8>): vector<vector<u8>> {
    if (cm.set.is_none()) return cm.keys;
    let k = CommitteeKey { purpose };
    assert!(df::exists_(&c.id, k), ENoCommittee);
    *df::borrow<CommitteeKey, vector<vector<u8>>>(&c.id, k)
}

/// Store a drawn committee (called by the validator-set module).
public(package) fun store_committee<T>(c: &mut Case<T>, purpose: vector<u8>, members: vector<vector<u8>>) {
    let k = CommitteeKey { purpose };
    assert!(!df::exists_(&c.id, k), EDuplicate);
    df::add(&mut c.id, k, members);
}

public(package) fun replace_committee<T>(c: &mut Case<T>, purpose: vector<u8>, members: vector<vector<u8>>) {
    *df::borrow_mut<CommitteeKey, vector<vector<u8>>>(&mut c.id, CommitteeKey { purpose }) = members;
}

public(package) fun uid_mut_for_vset<T>(c: &mut Case<T>): &mut UID { &mut c.id }

public fun committee_members<T>(c: &Case<T>, purpose: vector<u8>): vector<vector<u8>> {
    *df::borrow<CommitteeKey, vector<vector<u8>>>(&c.id, CommitteeKey { purpose })
}

public fun step_purpose<T>(c: &Case<T>, p: &Procedure, step: u64): vector<u8> {
    let mut s = b"step:";
    s.append(p.steps[step].name);
    s.push_back(58);
    s.append(util::dec(c.round));
    s
}

/// E4: votes from fixed or drawn committee members (spec sec. 5.5). Only votes for the
/// stated output are submitted on chain; dissents are recorded in the off-chain record.
public fun submit_e4<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, step: u64, output: vector<u8>, voters: vector<vector<u8>>, sigs: vector<vector<u8>>, clock: &Clock, ctx: &mut TxContext) {
    let st = pre_result(d, p, c, step, E4, &output, clock, ctx);
    let cm = *p.steps[step].committee.borrow();
    let members = members_of(c, &cm, step_purpose(c, p, step));
    assert!(count_votes(&members, &st, &output, &voters, &sigs) >= cm.threshold, EVotes);
    accept(c, step, st, output, clock);
}

/// An enclave registered under `allowlist` signs `subject` under the
/// `enclave-statement` domain; its measurement must still be allowed and its
/// attestation fresh (spec sec. 5.4).
fun check_enclave(p: &Procedure, allowlist: Option<ID>, enclave: &envelope_anchor::enclave::Enclave, list: &envelope_anchor::enclave::Allowlist, subject: &vector<u8>, sig: &vector<u8>, clock: &Clock) {
    assert!(option::some(object::id(list)) == allowlist, EEnclave);
    assert!(envelope_anchor::enclave::is_current(enclave, list, clock), EEnclave);
    assert!(clock.timestamp_ms() <= envelope_anchor::enclave::attested_ms(enclave) + p.e3_max_age_ms, EEnclave);
    let msg = util::message(b"enclave-statement", subject);
    assert!(ed25519::ed25519_verify(sig, envelope_anchor::enclave::public_key(enclave), &msg), EEnclave);
}

/// E3: the enclave signs the Rito statement (spec sec. 5.4).
public fun submit_e3<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, step: u64, output: vector<u8>, enclave: &envelope_anchor::enclave::Enclave, list: &envelope_anchor::enclave::Allowlist, sig: vector<u8>, clock: &Clock, ctx: &mut TxContext) {
    let st = pre_result(d, p, c, step, E3, &output, clock, ctx);
    check_enclave(p, p.steps[step].allowlist, enclave, list, &st, &sig, clock);
    accept(c, step, st, output, clock);
}

// Challenges and adjudication (spec sec. 8)

/// File a challenge with its bond. `challenge_id` is the record id of the signed
/// `rito.challenge/1`. Admissible in every round (spec sec. 8.3).
public fun challenge<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, challenge_id: vector<u8>, step: u64, claimed: vector<u8>, bond: Coin<T>, clock: &Clock, ctx: &mut TxContext) {
    assert!(object::id(p) == c.procedure, EWrongProcedure);
    advance(d, p, c, clock, ctx);
    let t = clock.timestamp_ms();
    assert!(c.status == WINDOWED && c.pending.is_none(), ENotWindowed);
    assert!(t < *c.window_start_ms.borrow() + p.window_ms + c.suspended_ms, EWindowClosed);
    assert!(c.challenges_in_round < p.max_challenges, EChallengeCap);
    assert!(p.steps[step].adjudicator.is_some(), ENotChallengeable);
    assert!(challenge_id.length() == 32, EBadConfig);
    assert!(claimed.length() == 32 && &claimed != c.accepted[step].borrow(), ESameOutput);
    assert!(bond.value() == p.bond, EBond);
    c.bonds.join(bond.into_balance());
    c.pending = option::some(Pending { challenge_id, step, filed_ms: t, claimed, challenger: ctx.sender() });
    c.challenges_in_round = c.challenges_in_round + 1;
    c.status = CHALLENGED;
    event::emit(ChallengeFiled { case_id: c.case_id, challenge_id, step, at_ms: t });
}

/// The pending challenge's adjudication statement (spec sec. 8.3).
public fun adjudication_statement<T>(p: &Procedure, c: &Case<T>): vector<u8> {
    assert!(c.pending.is_some(), ENoPending);
    let pd = c.pending.borrow();
    util::adjudication_statement(&c.deployment_id, &c.case_id, c.round, p.steps[pd.step].name, &pd.challenge_id, c.accepted[pd.step].borrow())
}

fun pending_adjudicator<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, clock: &Clock, ctx: &mut TxContext): (Pending, Adjudicator) {
    assert!(object::id(p) == c.procedure, EWrongProcedure);
    advance(d, p, c, clock, ctx);
    assert!(c.pending.is_some(), ENoPending);
    let pd = *c.pending.borrow();
    assert!(clock.timestamp_ms() < pd.filed_ms + p.adjudication_ms, ETooLate);
    (pd, *p.steps[pd.step].adjudicator.borrow())
}

/// Committee adjudication: votes over the adjudication statement for `correct`.
public fun adjudicate<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, correct: vector<u8>, voters: vector<vector<u8>>, sigs: vector<vector<u8>>, clock: &Clock, ctx: &mut TxContext) {
    let (pd, adj) = pending_adjudicator(d, p, c, clock, ctx);
    assert!(adj.route == ROUTE_COMMITTEE, EWrongRoute);
    assert!(correct.length() == 32, EBadConfig);
    let cm = *adj.committee.borrow();
    let mut purpose = b"challenge:";
    purpose.append(util::id_string(&pd.challenge_id));
    let members = members_of(c, &cm, purpose);
    let astmt = adjudication_statement(p, c);
    assert!(count_votes(&members, &astmt, &correct, &voters, &sigs) >= cm.threshold, EVotes);
    let upheld = &correct != c.accepted[pd.step].borrow();
    decide(d, p, c, clock.timestamp_ms(), upheld, correct, ctx);
}

/// Attested adjudication: an allowed enclave signs the vote digest of the
/// adjudication statement and `correct` (spec sec. 8.3).
public fun adjudicate_attested<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, correct: vector<u8>, enclave: &envelope_anchor::enclave::Enclave, list: &envelope_anchor::enclave::Allowlist, sig: vector<u8>, clock: &Clock, ctx: &mut TxContext) {
    let (pd, adj) = pending_adjudicator(d, p, c, clock, ctx);
    assert!(adj.route == ROUTE_ATTESTED, EWrongRoute);
    assert!(correct.length() == 32, EBadConfig);
    let astmt = adjudication_statement(p, c);
    check_enclave(p, adj.allowlist, enclave, list, &util::vote_digest(&astmt, &correct), &sig, clock);
    let upheld = &correct != c.accepted[pd.step].borrow();
    decide(d, p, c, clock.timestamp_ms(), upheld, correct, ctx);
}

/// `e1` adjudication: a RISC Zero receipt (the seal as arkworks compressed points) that the
/// runner re-executed the step and got `correct` (spec sec. 8.2, sec. 5.2.1).
public fun adjudicate_e1<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, correct: vector<u8>, proof: vector<u8>, clock: &Clock, ctx: &mut TxContext) {
    let (pd, adj) = pending_adjudicator(d, p, c, clock, ctx);
    assert!(adj.route == ROUTE_E1, EWrongRoute);
    assert!(correct.length() == 32, EBadConfig);
    let root = util::inputs_root(&input_ids(c, p, pd.step));
    let st = util::statement_id(&c.deployment_id, &c.procedure_id, &c.case_id, c.round, p.steps[pd.step].name, &root, &correct);
    let journal = util::runner_journal(adj.artifact, adj.max_fuel, &st);
    assert!(rito_core::risc0::verify(&rito_core::risc0::prepared_key(), &adj.image_id, &journal, proof), EProof);
    let upheld = &correct != c.accepted[pd.step].borrow();
    decide(d, p, c, clock.timestamp_ms(), upheld, correct, ctx);
}

/// Apply silence, window ends and deadlines up to now (anyone may call).
public fun poke<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, clock: &Clock, ctx: &mut TxContext) {
    assert!(object::id(p) == c.procedure, EWrongProcedure);
    advance(d, p, c, clock, ctx);
}

fun decide<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, at: u64, upheld: bool, correct: vector<u8>, ctx: &mut TxContext) {
    let pd = c.pending.extract();
    let amount = c.bonds.value();
    event::emit(Decided { case_id: c.case_id, challenge_id: pd.challenge_id, upheld, at_ms: at });
    if (upheld) {
        if (amount > 0) transfer::public_transfer(coin::from_balance(c.bonds.split(amount), ctx), pd.challenger);
        if (c.round >= p.max_rounds) {
            // No round is left to carry the correction (spec sec. 8.3).
            expire(c, at);
            return
        };
        c.round = c.round + 1;
        c.round_start_ms = at;
        c.challenges_in_round = 0;
        c.suspended_ms = 0;
        let ok = !util::is_failure_digest(&correct);
        *c.accepted.borrow_mut(pd.step) = option::some(correct);
        *c.accepted_ok.borrow_mut(pd.step) = ok;
        let mut i = pd.step + 1;
        while (i < c.accepted.length()) {
            *c.accepted.borrow_mut(i) = option::none();
            i = i + 1;
        };
        if (pd.step + 1 == c.accepted.length()) {
            c.window_start_ms = option::some(at);
            c.status = WINDOWED;
        } else {
            c.window_start_ms = option::none();
            c.status = OPEN;
        };
    } else {
        if (amount > 0) transfer::public_transfer(coin::from_balance(c.bonds.split(amount), ctx), d.bond_sink);
        c.suspended_ms = c.suspended_ms + (at - pd.filed_ms);
        c.status = WINDOWED;
    };
}

// Consequences (spec sec. 10): a hot potato that must be consumed in the same transaction.

public struct Consequence {
    case_id: vector<u8>,
    procedure: ID,
    socket: vector<u8>,
    payload: vector<u8>,
    expires_ms: u64,
}

public struct Receipt has drop {
    case_id: vector<u8>,
    procedure: ID,
    socket: vector<u8>,
    payload: vector<u8>,
}

/// Take a socket's consequence once, after finality with status ok.
public fun take_consequence<T>(d: &Deployment, p: &Procedure, c: &mut Case<T>, socket_index: u64, clock: &Clock, ctx: &mut TxContext): Consequence {
    assert!(object::id(p) == c.procedure, EWrongProcedure);
    advance(d, p, c, clock, ctx);
    assert!(c.status == FINAL_OK, ENotFinal);
    let s = p.sockets[socket_index];
    assert!(!c.consumed.contains(&s.name), EUsed);
    let expires = c.final_at_ms + s.lifetime_ms;
    assert!(clock.timestamp_ms() < expires, EExpiredConsequence);
    c.consumed.push_back(s.name);
    Consequence { case_id: c.case_id, procedure: c.procedure, socket: s.name, payload: *c.accepted[s.payload_step].borrow(), expires_ms: expires }
}

/// The consumer pins the `Procedure` object and socket it serves (spec sec. 10, sec. 13); the
/// receipt proves use, not any off-chain effect.
public fun consume(c: Consequence, procedure: ID, socket: vector<u8>): Receipt {
    let Consequence { case_id, procedure: pobj, socket: s, payload, expires_ms: _ } = c;
    assert!(pobj == procedure && s == socket, EPin);
    Receipt { case_id, procedure: pobj, socket: s, payload }
}

public fun receipt_payload(r: &Receipt): &vector<u8> { &r.payload }
public fun receipt_case(r: &Receipt): &vector<u8> { &r.case_id }
public fun receipt_procedure(r: &Receipt): ID { r.procedure }

// Views

public fun status<T>(c: &Case<T>): u8 { c.status }
public fun round<T>(c: &Case<T>): u64 { c.round }
public fun accepted<T>(c: &Case<T>, step: u64): Option<vector<u8>> { c.accepted[step] }
public fun accepted_ok<T>(c: &Case<T>, step: u64): bool { c.accepted_ok[step] }
public fun outcome<T>(c: &Case<T>, p: &Procedure): Option<vector<u8>> { c.accepted[p.outcome_step] }
public fun final_at_ms<T>(c: &Case<T>): u64 { c.final_at_ms }
public fun case_id<T>(c: &Case<T>): &vector<u8> { &c.case_id }
public fun case_procedure<T>(c: &Case<T>): ID { c.procedure }
public fun opened_ms<T>(c: &Case<T>): u64 { c.opened_ms }
public fun bonds_held<T>(c: &Case<T>): u64 { c.bonds.value() }
public fun procedure_id(p: &Procedure): &vector<u8> { &p.procedure_id }
public fun outcome_step(p: &Procedure): u64 { p.outcome_step }
public fun steps_count(p: &Procedure): u64 { p.steps.length() }
public fun step_committee(p: &Procedure, step: u64): Option<Committee> { p.steps[step].committee }
public fun step_adjudicator_committee(p: &Procedure, step: u64): Option<Committee> {
    let a = p.steps[step].adjudicator;
    if (a.is_none()) option::none() else a.borrow().committee
}
public fun committee_set_id(c: &Committee): Option<ID> { c.set }
public fun committee_size(c: &Committee): u64 { c.size }
public fun pending_purpose<T>(c: &Case<T>): Option<vector<u8>> {
    if (c.pending.is_none()) return option::none();
    let mut s = b"challenge:";
    s.append(util::id_string(&c.pending.borrow().challenge_id));
    option::some(s)
}
public fun pending_step<T>(c: &Case<T>): Option<u64> {
    if (c.pending.is_none()) option::none() else option::some(c.pending.borrow().step)
}

#[test_only]
public fun init_for_testing(ctx: &mut TxContext) { init(RITO {}, ctx) }
