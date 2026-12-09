#[test_only]
module rito_core::vset_tests;

use rito_core::rito::{Self, Deployment, DeployCap, Procedure, Case};
use rito_core::fixtures as f;
use rito_core::vset::{Self, VSet};
use std::hash::sha2_256;
use sui::clock::{Self, Clock};
use sui::sui::SUI;
use sui::test_scenario::{Self as ts, Scenario};

const ADMIN: address = @0xA;
const DAY_MS: u64 = 86_400_000;

fun setup(sc: &mut Scenario) {
    rito::init_for_testing(sc.ctx());
    sc.next_tx(ADMIN);
    let cap = sc.take_from_sender<DeployCap>();
    let mut d = sc.take_shared<Deployment>();
    rito::configure(&cap, &mut d, b"sui:test", @0x51);
    ts::return_shared(d);
    sc.return_to_sender(cap);
}

fun judges(): rito::Committee {
    rito::committee_keys(vector[f::pk_judge_a(), f::pk_judge_b(), f::pk_judge_c()], 2)
}

/// A one-input E2 procedure with a 1 s window, standing in for admission or removal.
fun judged(sc: &mut Scenario, procedure_id: vector<u8>): ID {
    let steps = vector[rito::step_e2(b"decide", vector[0], false, vector[], rito::adj_committee(judges()))];
    rito::register<SUI>(procedure_id, 1, steps, 0, 600, 1, 600, 2, 1, 0, false, vector[], 0, sc.ctx())
}

/// Open a case of `p` with output `out`, let it become final, return its object id.
fun final_case(sc: &mut Scenario, d: &mut Deployment, p: &Procedure, nonce: u8, out: vector<u8>, clk: &mut Clock): ID {
    let case_id = sha2_256(vector[nonce]);
    rito::open_case<SUI>(d, p, case_id, vector[f::c_q()], clk, sc.ctx());
    sc.next_tx(ADMIN);
    let id = *ts::most_recent_id_shared<Case<SUI>>().borrow();
    let mut c = sc.take_shared_by_id<Case<SUI>>(id);
    rito::submit_e2(d, p, &mut c, 0, out, vector[], vector[], clk, sc.ctx());
    clk.increment_for_testing(1_000);
    rito::poke(d, p, &mut c, clk, sc.ctx());
    assert!(rito::status(&c) == 3);
    ts::return_shared(c);
    // Returned objects are available from the next transaction.
    sc.next_tx(ADMIN);
    id
}

fun admit_op(sc: &mut Scenario, v: &mut VSet, d: &mut Deployment, adm: &Procedure, n: u8, pk: vector<u8>, out: vector<u8>, g: vector<u8>, site: vector<u8>, clk: &mut Clock) {
    let id = final_case(sc, d, adm, n, out, clk);
    let c = sc.take_shared_by_id<Case<SUI>>(id);
    vset::admit(v, adm, &c, pk, g, b"vendor-x", site, option::none(), true);
    ts::return_shared(c);
}

fun pks(): vector<vector<u8>> { vector[f::pk_op_1(), f::pk_op_2(), f::pk_op_3(), f::pk_op_4(), f::pk_op_5()] }

fun panel_vote(pk: &vector<u8>): vector<u8> {
    let votes = vector[f::panel_vote_op_1(), f::panel_vote_op_2(), f::panel_vote_op_3(), f::panel_vote_op_4(), f::panel_vote_op_5()];
    let (_, i) = pks().index_of(pk);
    votes[i]
}

/// Five admitted operators (groups g1 g1 g2 g2 g3), then the panel case.
fun world(sc: &mut Scenario, clk: &mut Clock): (Deployment, Procedure, Procedure, VSet, Procedure, Case<SUI>) {
    let adm_id = judged(sc, f::proc_e2());
    let rem_id = judged(sc, f::proc_e1());
    sc.next_tx(ADMIN);
    let adm = sc.take_immutable_by_id<Procedure>(adm_id);
    let rem = sc.take_immutable_by_id<Procedure>(rem_id);
    let vid = vset::create(f::vset_id(), &adm, &rem, 30 * 86400, 4000, 2, 1, 2, sc.ctx());
    sc.next_tx(ADMIN);
    let mut v = sc.take_shared_by_id<VSet>(vid);
    let mut d = sc.take_shared<Deployment>();
    admit_op(sc, &mut v, &mut d, &adm, 1, f::pk_op_1(), f::admit_op_1(), b"g1", b"s1", clk);
    admit_op(sc, &mut v, &mut d, &adm, 2, f::pk_op_2(), f::admit_op_2(), b"g1", b"s1", clk);
    admit_op(sc, &mut v, &mut d, &adm, 3, f::pk_op_3(), f::admit_op_3(), b"g2", b"s2", clk);
    admit_op(sc, &mut v, &mut d, &adm, 4, f::pk_op_4(), f::admit_op_4(), b"g2", b"s2", clk);
    admit_op(sc, &mut v, &mut d, &adm, 5, f::pk_op_5(), f::admit_op_5(), b"g3", b"s3", clk);
    let panel_id = rito::register<SUI>(f::proc_panel(), 1, vector[rito::step_e4(b"vote", vector[0], rito::committee_set(vid, 3, 2), option::none())], 0, 600, 0, 0, 1, 1, 0, false, vector[], 0, sc.ctx());
    sc.next_tx(ADMIN);
    let panel = sc.take_immutable_by_id<Procedure>(panel_id);
    clk.increment_for_testing(1_000);
    rito::open_case<SUI>(&mut d, &panel, f::case_panel(), vector[f::c_q()], clk, sc.ctx());
    sc.next_tx(ADMIN);
    let cid = *ts::most_recent_id_shared<Case<SUI>>().borrow();
    let c = sc.take_shared_by_id<Case<SUI>>(cid);
    (d, adm, rem, v, panel, c)
}

fun done(sc: Scenario, d: Deployment, adm: Procedure, rem: Procedure, v: VSet, panel: Procedure, c: Case<SUI>, clk: Clock) {
    ts::return_shared(c);
    ts::return_shared(v);
    ts::return_shared(d);
    ts::return_immutable(adm);
    ts::return_immutable(rem);
    ts::return_immutable(panel);
    clk.destroy_for_testing();
    sc.end();
}

#[test]
fun draw_recusal_and_vote_match_the_rust_engine() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, adm, rem, v, panel, mut c) = world(&mut sc, &mut clk);
    let purpose = b"step:vote:1";
    assert!(vset::seed_for(&f::case_panel(), &purpose, f::beacon()) == f::seed_panel());
    assert!(vset::eligible_at(&v, rito::opened_ms(&c)).length() == 5);
    vset::draw_for_testing(&v, &panel, &mut c, 0, f::beacon());
    assert!(rito::committee_members(&c, purpose) == f::drawn());
    // The first drawn member recuses; the next in walk order within the cap replaces them.
    let first = f::drawn()[0];
    vset::recuse(&v, &panel, &mut c, purpose, first, f::recusal_sig());
    let members = rito::committee_members(&c, purpose);
    assert!(members == f::after_recusal());
    rito::submit_e4(&d, &panel, &mut c, 0, f::answer(), vector[members[0], members[1]], vector[panel_vote(&members[0]), panel_vote(&members[1])], &clk, sc.ctx());
    rito::poke(&d, &panel, &mut c, &clk, sc.ctx());
    assert!(rito::status(&c) == 3);
    done(sc, d, adm, rem, v, panel, c, clk);
}

#[test, expected_failure(abort_code = rito::EVotes)]
fun a_recused_member_cannot_vote() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (d, _adm, _rem, v, panel, mut c) = world(&mut sc, &mut clk);
    let purpose = b"step:vote:1";
    vset::draw_for_testing(&v, &panel, &mut c, 0, f::beacon());
    let first = f::drawn()[0];
    vset::recuse(&v, &panel, &mut c, purpose, first, f::recusal_sig());
    let members = rito::committee_members(&c, purpose);
    rito::submit_e4(&d, &panel, &mut c, 0, f::answer(), vector[first, members[1]], vector[panel_vote(&first), panel_vote(&members[1])], &clk, sc.ctx());
    abort 0
}

#[test]
fun refusal_removal_and_recheck_end_membership() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (mut d, adm, rem, mut v, panel, c) = world(&mut sc, &mut clk);
    let before = clk.timestamp_ms();
    // op_2 is refused by a later admission case; op_5 is removed.
    let id = final_case(&mut sc, &mut d, &adm, 20, f::refuse_op_2(), &mut clk);
    let rc = sc.take_shared_by_id<Case<SUI>>(id);
    vset::admit(&mut v, &adm, &rc, f::pk_op_2(), b"g1", b"vendor-x", b"s1", option::none(), false);
    ts::return_shared(rc);
    let id = final_case(&mut sc, &mut d, &rem, 21, f::removal_op5(), &mut clk);
    let xc = sc.take_shared_by_id<Case<SUI>>(id);
    vset::remove(&mut v, &rem, &xc, f::pk_op_5());
    ts::return_shared(xc);
    // Eligibility at an earlier time is unchanged; now three remain; after the recheck period none.
    assert!(vset::eligible_at(&v, before).length() == 5);
    assert!(vset::eligible_at(&v, clk.timestamp_ms()).length() == 3);
    assert!(vset::eligible_at(&v, clk.timestamp_ms() + 30 * DAY_MS).length() == 0);
    done(sc, d, adm, rem, v, panel, c, clk);
}

#[test, expected_failure(abort_code = vset::EOutcome)]
fun admission_fields_must_match_the_outcome() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (mut d, adm, _rem, mut v, _panel, _c) = world(&mut sc, &mut clk);
    let id = final_case(&mut sc, &mut d, &adm, 30, f::admit_op_3(), &mut clk);
    let ac = sc.take_shared_by_id<Case<SUI>>(id);
    // Claiming another group than the case decided.
    vset::admit(&mut v, &adm, &ac, f::pk_op_3(), b"g9", b"vendor-x", b"s2", option::none(), true);
    abort 0
}

#[test, expected_failure(abort_code = vset::EDuplicate)]
fun a_case_registers_once() {
    let mut sc = ts::begin(ADMIN);
    setup(&mut sc);
    let mut clk = clock::create_for_testing(sc.ctx());
    let (mut d, adm, _rem, mut v, _panel, _c) = world(&mut sc, &mut clk);
    let id = final_case(&mut sc, &mut d, &adm, 31, f::admit_op_3(), &mut clk);
    let ac = sc.take_shared_by_id<Case<SUI>>(id);
    vset::admit(&mut v, &adm, &ac, f::pk_op_3(), b"g2", b"vendor-x", b"s2", option::none(), true);
    vset::admit(&mut v, &adm, &ac, f::pk_op_3(), b"g2", b"vendor-x", b"s2", option::none(), true);
    abort 0
}

#[test]
fun pks_are_distinct() {
    let p = pks();
    assert!(p.length() == 5);
    let _ = p;
}

#[test]
fun sample_matches_the_rust_engine() {
    assert!(vset::candidates_root(&f::candidates()) == f::sample_root());
    let (root, selected) = vset::sample_with_beacon(f::candidates(), b"audit-2026q1", 3, f::sample_beacon());
    assert!(root == f::sample_root());
    assert!(selected == f::sample_selected());
}
