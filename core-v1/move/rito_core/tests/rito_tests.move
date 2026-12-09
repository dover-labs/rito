#[test_only]
module rito_core::rito_tests;

use rito_core::rito::{Self, Deployment, DeployCap, Procedure, Case};
use rito_core::fixtures as f;
use rito_core::util;
use sui::clock::{Self, Clock};
use sui::coin;
use sui::sui::SUI;
use sui::test_scenario::{Self as ts, Scenario};

const ADMIN: address = @0xA;
const CHALLENGER: address = @0xC;
const SINK: address = @0x51;

public struct FAKE has drop {}

#[test]
fun digests_match_the_rust_engine() {
    assert!(util::deployment_id(b"sui:test", b"0x0000000000000000000000000000000000000000000000000000000000000000") == f::deployment_id());
    assert!(util::inputs_root(&vector[]) == f::root_0());
    assert!(util::inputs_root(&vector[f::c_app()]) == f::root_1());
    assert!(util::inputs_root(&vector[f::c_app(), f::c_rules()]) == f::root_2());
    assert!(util::inputs_root(&vector[f::c_app(), f::c_rules(), f::c_claim()]) == f::root_3());
    assert!(util::statement_id(&f::deployment_id(), &f::proc_e2(), &f::case_1(), 1, b"check", &f::root_2(), &f::wrong()) == f::st_wrong());
    assert!(util::adjudication_statement(&f::deployment_id(), &f::case_1(), 1, b"check", &f::challenge_1(), &f::wrong()) == f::adj_stmt());
    assert!(util::vote_digest(&f::adj_stmt(), &f::right()) == f::vote_digest());
    assert!(util::failure_digest(b"out-of-fuel") == f::fail_oof());
    assert!(util::is_failure_digest(&f::fail_oof()) && !util::is_failure_digest(&f::right()));
}

// Helpers

fun setup(sc: &mut Scenario) {
    rito::init_for_testing(sc.ctx());
    sc.next_tx(ADMIN);
    let cap = sc.take_from_sender<DeployCap>();
    let mut d = sc.take_shared<Deployment>();
    rito::configure(&cap, &mut d, b"sui:test", SINK);
    assert!(rito::deployment_id(&d) == &f::deployment_id());
    ts::return_shared(d);
    sc.return_to_sender(cap);
}

fun judges(): rito::Committee {
    rito::committee_keys(vector[f::pk_judge_a(), f::pk_judge_b(), f::pk_judge_c()], 2)
}

/// The approval procedure: one E2 step over two inputs, judged by the fixed committee.
fun approval(sc: &mut Scenario, executors: vector<vector<u8>>, window_s: u64, max_rounds: u64, max_challenges: u64): ID {
    let steps = vector[rito::step_e2(b"check", vector[0, 1], false, executors, rito::adj_committee(judges()))];
    rito::register<SUI>(f::proc_e2(), 2, steps, 0, 600, window_s, 600, max_rounds, max_challenges, 100, false, vector[rito::socket(b"approve", 0, 86400)], 0, sc.ctx())
}

/// Register the approval procedure and open case 1 at the clock's time.
fun open_approval(sc: &mut Scenario, clk: &Clock, executors: vector<vector<u8>>, window_s: u64, max_rounds: u64): (Deployment, Procedure, Case<SUI>) {
    let pid = approval(sc, executors, window_s, max_rounds, 2);
    sc.next_tx(ADMIN);
    let p = sc.take_immutable_by_id<Procedure>(pid);
    let mut d = sc.take_shared<Deployment>();
    rito::open_case<SUI>(&mut d, &p, f::case_1(), vector[f::c_app(), f::c_rules()], clk, sc.ctx());
    sc.next_tx(ADMIN);
    let c = sc.take_shared<Case<SUI>>();
    (d, p, c)
}

fun finish(sc: Scenario, d: Deployment, p: Procedure, c: Case<SUI>, clk: Clock) {
    ts::return_shared(c);
    ts::return_shared(d);
    ts::return_immutable(p);
    clk.destroy_for_testing();
    sc.end();
}

fun challenge_now(sc: &mut Scenario, d: &Deployment, p: &Procedure, c: &mut Case<SUI>, claimed: vector<u8>, clk: &Clock) {
    let bond = coin::mint_for_testing<SUI>(100, sc.ctx());
    rito::challenge(d, p, c, f::challenge_1(), 0, claimed, bond, clk, sc.ctx());
}

// E2, challenges, finality, consequences

#[test]
fun e2_challenge_upheld_then_consequence_once() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    clk.set_for_testing(1_000_000);
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 3600, 2);
    clk.increment_for_testing(10_000);
    rito::submit_e2(&d, &p, &mut c, 0, f::wrong(), vector[], vector[], &clk, sc.ctx());
    assert!(rito::status(&c) == 1 && rito::accepted_ok(&c, 0));
    sc.next_tx(CHALLENGER);
    clk.increment_for_testing(80_000);
    challenge_now(&mut sc, &d, &p, &mut c, f::right(), &clk);
    assert!(rito::status(&c) == 2 && rito::bonds_held(&c) == 100);
    assert!(rito::adjudication_statement(&p, &c) == f::adj_stmt());
    // Two of three judges uphold over the adjudication statement.
    clk.increment_for_testing(100_000);
    rito::adjudicate(&d, &p, &mut c, f::right(), vector[f::pk_judge_a(), f::pk_judge_b()], vector[f::vote_judge_a(), f::vote_judge_b()], &clk, sc.ctx());
    assert!(rito::round(&c) == 2 && rito::status(&c) == 1);
    assert!(rito::outcome(&c, &p) == option::some(f::right()));
    // The window restarts at the adjudication; at its end the case is final.
    clk.increment_for_testing(3_600_000);
    let cons = rito::take_consequence(&d, &p, &mut c, 0, &clk, sc.ctx());
    assert!(rito::status(&c) == 3 && rito::final_at_ms(&c) == 1_190_000 + 3_600_000);
    let r = rito::consume(cons, object::id(&p), b"approve");
    assert!(rito::receipt_payload(&r) == &f::right());
    assert!(rito::receipt_procedure(&r) == object::id(&p));
    finish_with_bond_check(sc, d, p, c, clk, CHALLENGER, 100);
}

fun finish_with_bond_check(mut sc: Scenario, d: Deployment, p: Procedure, c: Case<SUI>, clk: Clock, who: address, amount: u64) {
    ts::return_shared(c);
    ts::return_shared(d);
    ts::return_immutable(p);
    clk.destroy_for_testing();
    sc.next_tx(who);
    let back = sc.take_from_sender<coin::Coin<SUI>>();
    assert!(back.value() == amount);
    sc.return_to_sender(back);
    sc.end();
}

#[test, expected_failure(abort_code = rito::EUsed)]
fun consequence_cannot_be_taken_twice() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 60, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::right(), vector[], vector[], &clk, sc.ctx());
    clk.increment_for_testing(60_000);
    let _r1 = rito::consume(rito::take_consequence(&d, &p, &mut c, 0, &clk, sc.ctx()), object::id(&p), b"approve");
    let _r2 = rito::consume(rito::take_consequence(&d, &p, &mut c, 0, &clk, sc.ctx()), object::id(&p), b"approve");
    abort 0
}

#[test, expected_failure(abort_code = rito::EPin)]
fun consumer_pins_the_procedure_object() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 60, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::right(), vector[], vector[], &clk, sc.ctx());
    clk.increment_for_testing(60_000);
    let cons = rito::take_consequence(&d, &p, &mut c, 0, &clk, sc.ctx());
    // A consumer that trusts another Procedure object refuses it.
    let _r = rito::consume(cons, object::id(&d), b"approve");
    abort 0
}

#[test, expected_failure(abort_code = rito::EVotes)]
fun adjudication_needs_the_threshold() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 3600, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::wrong(), vector[], vector[], &clk, sc.ctx());
    challenge_now(&mut sc, &d, &p, &mut c, f::right(), &clk);
    rito::adjudicate(&d, &p, &mut c, f::right(), vector[f::pk_judge_a()], vector[f::vote_judge_a()], &clk, sc.ctx());
    abort 0
}

#[test, expected_failure(abort_code = rito::EVotes)]
fun votes_do_not_carry_to_another_challenge() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 3600, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::wrong(), vector[], vector[], &clk, sc.ctx());
    // Another challenge id: the judges' votes for challenge 1 do not verify.
    let bond = coin::mint_for_testing<SUI>(100, sc.ctx());
    rito::challenge(&d, &p, &mut c, f::case_e1(), 0, f::right(), bond, &clk, sc.ctx());
    rito::adjudicate(&d, &p, &mut c, f::right(), vector[f::pk_judge_a(), f::pk_judge_b()], vector[f::vote_judge_a(), f::vote_judge_b()], &clk, sc.ctx());
    abort 0
}

#[test]
fun upheld_failure_ends_final_failed() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 3600, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::wrong(), vector[], vector[], &clk, sc.ctx());
    challenge_now(&mut sc, &d, &p, &mut c, f::fail_oof(), &clk);
    rito::adjudicate(&d, &p, &mut c, f::fail_oof(), vector[f::pk_judge_b(), f::pk_judge_c()], vector[f::vote_fail_judge_b(), f::vote_fail_judge_c()], &clk, sc.ctx());
    assert!(rito::round(&c) == 2 && !rito::accepted_ok(&c, 0));
    clk.increment_for_testing(3_600_000);
    rito::poke(&d, &p, &mut c, &clk, sc.ctx());
    assert!(rito::status(&c) == 4);
    finish(sc, d, p, c, clk);
}

#[test, expected_failure(abort_code = rito::ENotFinal)]
fun final_failed_has_no_consequence() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 3600, 2);
    // A failure result: status follows the output.
    rito::submit_e2(&d, &p, &mut c, 0, f::fail_oof(), vector[], vector[], &clk, sc.ctx());
    assert!(!rito::accepted_ok(&c, 0));
    clk.increment_for_testing(3_600_000);
    let _r = rito::consume(rito::take_consequence(&d, &p, &mut c, 0, &clk, sc.ctx()), object::id(&p), b"approve");
    abort 0
}

#[test]
fun upheld_in_the_last_round_expires() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 3600, 1);
    rito::submit_e2(&d, &p, &mut c, 0, f::wrong(), vector[], vector[], &clk, sc.ctx());
    sc.next_tx(CHALLENGER);
    challenge_now(&mut sc, &d, &p, &mut c, f::right(), &clk);
    rito::adjudicate(&d, &p, &mut c, f::right(), vector[f::pk_judge_a(), f::pk_judge_c()], vector[f::vote_judge_a(), f::vote_judge_c()], &clk, sc.ctx());
    assert!(rito::status(&c) == 6 && rito::round(&c) == 1);
    finish_with_bond_check(sc, d, p, c, clk, CHALLENGER, 100);
}

#[test]
fun silence_rejects_suspends_and_forfeits() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 3600, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::right(), vector[], vector[], &clk, sc.ctx());
    clk.increment_for_testing(1_000_000);
    challenge_now(&mut sc, &d, &p, &mut c, f::wrong(), &clk);
    // Nobody adjudicates within 600 s: silence rejects, the window is extended by 600 s.
    clk.increment_for_testing(3_000_000);
    rito::poke(&d, &p, &mut c, &clk, sc.ctx());
    assert!(rito::status(&c) == 1 && rito::round(&c) == 1);
    clk.increment_for_testing(199_999);
    rito::poke(&d, &p, &mut c, &clk, sc.ctx());
    assert!(rito::status(&c) == 1);
    clk.increment_for_testing(1);
    rito::poke(&d, &p, &mut c, &clk, sc.ctx());
    assert!(rito::status(&c) == 3 && rito::final_at_ms(&c) == 4_200_000);
    finish_with_bond_check(sc, d, p, c, clk, SINK, 100);
}

#[test, expected_failure(abort_code = rito::ENotInStepPeriod)]
fun late_results_are_refused() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[], 60, 2);
    clk.increment_for_testing(600_000);
    rito::submit_e2(&d, &p, &mut c, 0, f::right(), vector[], vector[], &clk, sc.ctx());
    abort 0
}

#[test]
fun listed_executor_signs_the_statement() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[f::pk_executor()], 60, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::right(), f::pk_executor(), f::exec_sig_right(), &clk, sc.ctx());
    assert!(rito::status(&c) == 1);
    finish(sc, d, p, c, clk);
}

#[test, expected_failure(abort_code = rito::EExecutor)]
fun unlisted_executor_is_refused() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = open_approval(&mut sc, &clk, vector[f::pk_executor()], 60, 2);
    rito::submit_e2(&d, &p, &mut c, 0, f::right(), f::pk_intruder(), f::intruder_sig_right(), &clk, sc.ctx());
    abort 0
}

// Cases keyed by content, bond coin type

#[test]
fun a_squatted_case_id_does_not_block_the_real_case() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let pid = approval(&mut sc, vector[], 60, 2, 2);
    sc.next_tx(ADMIN);
    let p = sc.take_immutable_by_id<Procedure>(pid);
    let mut d = sc.take_shared<Deployment>();
    // Someone opens case 1's id with other commitments first; the real case still opens.
    rito::open_case<SUI>(&mut d, &p, f::case_1(), vector[f::c_rules(), f::c_app()], &clk, sc.ctx());
    rito::open_case<SUI>(&mut d, &p, f::case_1(), vector[f::c_app(), f::c_rules()], &clk, sc.ctx());
    ts::return_shared(d);
    ts::return_immutable(p);
    clk.destroy_for_testing();
    sc.end();
}

#[test, expected_failure(abort_code = rito::EDuplicate)]
fun the_same_case_opens_once() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let pid = approval(&mut sc, vector[], 60, 2, 2);
    sc.next_tx(ADMIN);
    let p = sc.take_immutable_by_id<Procedure>(pid);
    let mut d = sc.take_shared<Deployment>();
    rito::open_case<SUI>(&mut d, &p, f::case_1(), vector[f::c_app(), f::c_rules()], &clk, sc.ctx());
    rito::open_case<SUI>(&mut d, &p, f::case_1(), vector[f::c_app(), f::c_rules()], &clk, sc.ctx());
    abort 0
}

#[test, expected_failure(abort_code = rito::EBondType)]
fun the_bond_coin_type_is_pinned() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let pid = approval(&mut sc, vector[], 60, 2, 2);
    sc.next_tx(ADMIN);
    let p = sc.take_immutable_by_id<Procedure>(pid);
    let mut d = sc.take_shared<Deployment>();
    rito::open_case<FAKE>(&mut d, &p, f::case_1(), vector[f::c_app(), f::c_rules()], &clk, sc.ctx());
    abort 0
}

// E1

fun e1_case(sc: &mut Scenario, clk: &Clock): (Deployment, Procedure, Case<SUI>) {
    let pid = rito::register<SUI>(f::proc_e1(), 1, vector[rito::step_e1(b"prove", vector[0], f::e1_vk(), vector[])], 0, 600, 0, 0, 1, 1, 0, false, vector[], 0, sc.ctx());
    sc.next_tx(ADMIN);
    let p = sc.take_immutable_by_id<Procedure>(pid);
    let mut d = sc.take_shared<Deployment>();
    rito::open_case<SUI>(&mut d, &p, f::case_e1(), vector[f::c_claim()], clk, sc.ctx());
    sc.next_tx(ADMIN);
    let c = sc.take_shared<Case<SUI>>();
    (d, p, c)
}

#[test]
fun e1_groth16_built_on_chain() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = e1_case(&mut sc, &clk);
    // The proof was made in Rust for the statement this binding computes on chain.
    rito::submit_e1(&d, &p, &mut c, 0, f::proven(), f::e1_proof(), &clk, sc.ctx());
    rito::poke(&d, &p, &mut c, &clk, sc.ctx());
    assert!(rito::status(&c) == 3);
    finish(sc, d, p, c, clk);
}

#[test, expected_failure(abort_code = rito::EProof)]
fun e1_wrong_output_fails_the_proof() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = e1_case(&mut sc, &clk);
    rito::submit_e1(&d, &p, &mut c, 0, f::wrong(), f::e1_proof(), &clk, sc.ctx());
    abort 0
}

#[test, expected_failure(abort_code = rito::EInfinity)]
fun e1_infinity_point_refused_at_registration() {
    let _ = rito::step_e1(b"prove", vector[0], f::e1_infinity_vk(), vector[]);
}
