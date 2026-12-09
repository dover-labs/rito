#[test_only]
module rito_core::risc0_tests;

use rito_core::rito::{Self, Deployment, DeployCap, Procedure, Case};
use rito_core::fixtures as f;
use rito_core::risc0;
use rito_core::util;
use sui::clock;
use sui::coin;
use sui::sui::SUI;
use sui::test_scenario::{Self as ts, Scenario};

const ADMIN: address = @0xA;

#[test]
fun claim_digest_matches_risc0() {
    // The journal the runner wrote for the Move world, and RISC Zero's own claim digest of it.
    let st = util::statement_id(&f::deployment_id(), &f::proc_e2(), &f::case_r0(), 1, b"check", &util::inputs_root(&vector[f::c_app_real(), f::c_rules_real()]), &f::right_real());
    let journal = util::runner_journal(f::r0_artifact(), 10_000_000, &st);
    assert!(journal == f::r0_journal_move());
    assert!(risc0::claim_digest(&f::r0_image_id(), &journal) == f::r0_claim_move());
}

#[test]
fun receipt_verifies_on_chain() {
    let journal = f::r0_journal_move();
    assert!(risc0::verify(&risc0::prepared_key(), &f::r0_image_id(), &journal, f::r0_proof_move()));
    // The same proof for another journal does not verify.
    let mut other = journal;
    other.push_back(32);
    assert!(!risc0::verify(&risc0::prepared_key(), &f::r0_image_id(), &other, f::r0_proof_move()));
}

fun world(sc: &mut Scenario, clk: &clock::Clock): (Deployment, Procedure, Case<SUI>) {
    rito::init_for_testing(sc.ctx());
    sc.next_tx(ADMIN);
    let cap = sc.take_from_sender<DeployCap>();
    let mut d = sc.take_shared<Deployment>();
    rito::configure(&cap, &mut d, b"sui:test", @0x51);
    sc.return_to_sender(cap);
    let steps = vector[rito::step_e2(b"check", vector[0, 1], false, vector[], rito::adj_e1(f::r0_image_id(), f::r0_artifact(), 10_000_000))];
    let pid = rito::register<SUI>(f::proc_e2(), 2, steps, 0, 600, 3600, 600, 2, 2, 0, false, vector[rito::socket(b"approve", 0, 86400)], 0, sc.ctx());
    sc.next_tx(ADMIN);
    let p = sc.take_immutable_by_id<Procedure>(pid);
    rito::open_case<SUI>(&mut d, &p, f::case_r0(), vector[f::c_app_real(), f::c_rules_real()], clk, sc.ctx());
    sc.next_tx(ADMIN);
    let mut c = sc.take_shared<Case<SUI>>();
    rito::submit_e2(&d, &p, &mut c, 0, f::wrong(), vector[], vector[], clk, sc.ctx());
    let bond = coin::mint_for_testing<SUI>(0, sc.ctx());
    rito::challenge(&d, &p, &mut c, f::challenge_1(), 0, f::right_real(), bond, clk, sc.ctx());
    (d, p, c)
}

#[test]
fun e1_route_upholds_with_a_risc0_receipt() {
    let mut sc = ts::begin(ADMIN);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = world(&mut sc, &clk);
    rito::adjudicate_e1(&d, &p, &mut c, f::right_real(), f::r0_proof_move(), &clk, sc.ctx());
    assert!(rito::round(&c) == 2 && rito::outcome(&c, &p) == option::some(f::right_real()));
    ts::return_shared(c);
    ts::return_shared(d);
    ts::return_immutable(p);
    clk.destroy_for_testing();
    sc.end();
}

#[test, expected_failure(abort_code = rito::EProof)]
fun e1_route_refuses_a_receipt_for_another_output() {
    let mut sc = ts::begin(ADMIN);
    let clk = clock::create_for_testing(sc.ctx());
    let (d, p, mut c) = world(&mut sc, &clk);
    rito::adjudicate_e1(&d, &p, &mut c, f::right(), f::r0_proof_move(), &clk, sc.ctx());
    abort 0
}
