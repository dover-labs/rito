// Rito core v1 Sui binding: validator sets, committee draws and recusal (spec sec. 11.2-sec. 11.3).
//
// Membership comes only from final `ok` admission cases: the registrant supplies the
// admission fields, the module rebuilds the canonical `rito.admission/1` output and
// checks that its digest is the case outcome. Every admission, refusal and removal is
// appended to the set's log with its case's final time, and eligibility at a time is
// computed from the log (spec sec. 11.2, sec. 13).
module rito_core::vset;

use rito_core::rito::{Self, Case, Procedure};
use rito_core::util;
use std::hash::sha2_256;
use sui::random::{Self, Random};

const ENotAdmission: u64 = 1;
const EOutcome: u64 = 2;
const ENotFinal: u64 = 3;
const EDraw: u64 = 4;
const ENotMember: u64 = 5;
const EDecided: u64 = 6;
const EDuplicate: u64 = 7;
const EBadField: u64 = 8;
const ENoReplacement: u64 = 9;

const ADMIT: u8 = 0;
const REFUSE: u8 = 1;
const REMOVE: u8 = 2;

public struct Member has copy, drop, store {
    operator: vector<u8>,  // Ed25519 public key, 32 bytes
    group: vector<u8>,
    vendor: vector<u8>,
    site: vector<u8>,
}

/// One log line: a final admission (`ADMIT`), a final refusal (`REFUSE`, `admit: false`)
/// or a final removal (`REMOVE`), at its case's final time, with the case's opening time
/// for ties.
public struct LogEntry has copy, drop, store { at_ms: u64, opened_ms: u64, member: Member, event: u8 }

public struct VSet has key {
    id: UID,
    /// Record id of the signed `rito.vset/1`.
    vset_id: vector<u8>,
    admission: ID,
    removal: ID,
    recheck_ms: u64,
    max_share_per_group_bp: u64,
    min_groups: u64,
    min_vendors: u64,
    min_sites: u64,
    log: vector<LogEntry>,
    /// Cases already registered, so none is applied twice.
    registered: vector<ID>,
}

/// Draw order kept for recusals.
public struct DrawOrder has copy, drop, store { purpose: vector<u8>, order: vector<Member>, recused: vector<vector<u8>> }

public fun create(vset_id: vector<u8>, admission: &Procedure, removal: &Procedure, recheck_s: u64, max_share_per_group_bp: u64, min_groups: u64, min_vendors: u64, min_sites: u64, ctx: &mut TxContext): ID {
    assert!(vset_id.length() == 32 && recheck_s >= 1 && max_share_per_group_bp >= 1 && max_share_per_group_bp <= 10000, EBadField);
    let v = VSet {
        id: object::new(ctx),
        vset_id,
        admission: object::id(admission),
        removal: object::id(removal),
        recheck_ms: recheck_s * 1000,
        max_share_per_group_bp,
        min_groups,
        min_vendors,
        min_sites,
        log: vector[],
        registered: vector[],
    };
    let oid = object::id(&v);
    transfer::share_object(v);
    oid
}

fun kid(operator: &vector<u8>): vector<u8> {
    let mut k = b"ed25519:";
    k.append(util::hex(&util::key_hash(operator)));
    k
}

fun is_amount(s: &vector<u8>): bool {
    let n = s.length();
    if (n == 0 || n > 39 || (n > 1 && s[0] == 48)) return false;
    let mut i = 0;
    while (i < n) {
        if (s[i] < 48 || s[i] > 57) return false;
        i = i + 1;
    };
    true
}

/// Canonical `rito.admission/1` output digest (keys sorted):
/// admit, group, operator, set, site, stake, vendor.
public fun admission_digest(set: &vector<u8>, operator: &vector<u8>, group: vector<u8>, vendor: vector<u8>, site: vector<u8>, stake: Option<vector<u8>>, admit: bool): vector<u8> {
    let mut j = b"{\"admit\":";
    j.append(if (admit) b"true" else b"false");
    j.append(b",\"group\":");
    j.append(util::jstr(group));
    j.append(b",\"operator\":");
    j.append(util::jstr(kid(operator)));
    j.append(b",\"set\":");
    j.append(util::jstr(util::id_string(set)));
    j.append(b",\"site\":");
    j.append(util::jstr(site));
    j.append(b",\"stake\":");
    if (stake.is_some()) j.append(util::jstr(*stake.borrow())) else j.append(b"null");
    j.append(b",\"vendor\":");
    j.append(util::jstr(vendor));
    j.push_back(125);
    util::digest(b"output", j)
}

fun register_case<T>(v: &mut VSet, c: &Case<T>) {
    assert!(rito::status(c) == 3, ENotFinal);
    let cid = object::id(c);
    assert!(!v.registered.contains(&cid), EDuplicate);
    v.registered.push_back(cid);
}

/// Register a final admission case: `admit: true` admits (or replaces), `false` refuses.
public fun admit<T>(v: &mut VSet, p: &Procedure, c: &Case<T>, operator: vector<u8>, group: vector<u8>, vendor: vector<u8>, site: vector<u8>, stake: Option<vector<u8>>, admit: bool) {
    assert!(object::id(p) == v.admission && rito::case_procedure(c) == object::id(p), ENotAdmission);
    assert!(operator.length() == 32 && util::is_plain(&group) && util::is_plain(&vendor) && util::is_plain(&site), EBadField);
    assert!(stake.is_none() || is_amount(stake.borrow()), EBadField);
    let want = admission_digest(&v.vset_id, &operator, group, vendor, site, stake, admit);
    assert!(rito::outcome(c, p) == option::some(want), EOutcome);
    register_case(v, c);
    let member = Member { operator, group, vendor, site };
    v.log.push_back(LogEntry { at_ms: rito::final_at_ms(c), opened_ms: rito::opened_ms(c), member, event: if (admit) ADMIT else REFUSE });
}

/// Register a final removal case, output `{"operator", "remove": true, "set"}`.
public fun remove<T>(v: &mut VSet, p: &Procedure, c: &Case<T>, operator: vector<u8>) {
    assert!(object::id(p) == v.removal && rito::case_procedure(c) == object::id(p), ENotAdmission);
    assert!(operator.length() == 32, EBadField);
    let mut j = b"{\"operator\":";
    j.append(util::jstr(kid(&operator)));
    j.append(b",\"remove\":true,\"set\":");
    j.append(util::jstr(util::id_string(&v.vset_id)));
    j.push_back(125);
    assert!(rito::outcome(c, p) == option::some(util::digest(b"output", j)), EOutcome);
    register_case(v, c);
    let member = Member { operator, group: vector[], vendor: vector[], site: vector[] };
    v.log.push_back(LogEntry { at_ms: rito::final_at_ms(c), opened_ms: rito::opened_ms(c), member, event: REMOVE });
}

/// Active members at `t` (spec sec. 11.2): per operator, the latest admission or refusal
/// at or before `t` (ties go to the case opened later, then the later log line); it
/// counts when it admits, is younger than `recheck`, and no removal came after it and
/// at or before `t`.
public fun eligible_at(v: &VSet, t: u64): vector<Member> {
    let mut ops: vector<vector<u8>> = vector[];
    let mut best: vector<u64> = vector[];
    let mut i = 0;
    while (i < v.log.length()) {
        let e = &v.log[i];
        if (e.event != REMOVE && e.at_ms <= t) {
            let (found, k) = ops.index_of(&e.member.operator);
            if (!found) {
                ops.push_back(e.member.operator);
                best.push_back(i);
            } else {
                let b = &v.log[best[k]];
                if (e.at_ms > b.at_ms || (e.at_ms == b.at_ms && e.opened_ms >= b.opened_ms)) *best.borrow_mut(k) = i;
            };
        };
        i = i + 1;
    };
    let mut out = vector[];
    let mut k = 0;
    while (k < ops.length()) {
        let e = v.log[best[k]];
        if (e.event == ADMIT && t < e.at_ms + v.recheck_ms) {
            let mut removed = false;
            let mut r = 0;
            while (r < v.log.length()) {
                let x = &v.log[r];
                if (x.event == REMOVE && x.member.operator == e.member.operator && x.at_ms > e.at_ms && x.at_ms <= t) removed = true;
                r = r + 1;
            };
            if (!removed) out.push_back(e.member);
        };
        k = k + 1;
    };
    out
}

fun rank(seed: &vector<u8>, m: &Member): vector<u8> {
    let mut b = *seed;
    b.append(kid(&m.operator));
    sha2_256(b)
}

fun less(a: &vector<u8>, b: &vector<u8>): bool {
    let mut i = 0;
    while (i < a.length()) {
        if (a[i] != b[i]) return a[i] < b[i];
        i = i + 1;
    };
    false
}

fun distinct(sel: &vector<Member>, which: u8): u64 {
    let mut seen: vector<vector<u8>> = vector[];
    let mut i = 0;
    while (i < sel.length()) {
        let m = &sel[i];
        let x = if (which == 0) m.group else if (which == 1) m.vendor else m.site;
        if (!seen.contains(&x)) seen.push_back(x);
        i = i + 1;
    };
    seen.length()
}

fun count_group(sel: &vector<Member>, g: &vector<u8>): u64 {
    let mut n = 0;
    let mut i = 0;
    while (i < sel.length()) {
        if (&sel[i].group == g) n = n + 1;
        i = i + 1;
    };
    n
}

fun group_cap(v: &VSet, n: u64): u64 {
    let cap = (n * v.max_share_per_group_bp) / 10000;
    if (cap == 0) 1 else cap
}

/// The committee walk (spec sec. 11.3 steps 4-6): (selection, full order).
public fun walk(v: &VSet, elig: vector<Member>, seed: &vector<u8>, n: u64): (vector<Member>, vector<Member>) {
    // Insertion sort by rank (committee pools are small).
    let mut order: vector<Member> = vector[];
    let mut ranks: vector<vector<u8>> = vector[];
    let mut i = 0;
    while (i < elig.length()) {
        let m = elig[i];
        let r = rank(seed, &m);
        let mut k = 0;
        while (k < ranks.length() && less(&ranks[k], &r)) k = k + 1;
        order.insert(m, k);
        ranks.insert(r, k);
        i = i + 1;
    };
    let cap = group_cap(v, n);
    let mut sel = vector[];
    let mut j = 0;
    while (j < order.length() && sel.length() < n) {
        let m = order[j];
        if (count_group(&sel, &m.group) < cap) sel.push_back(m);
        j = j + 1;
    };
    assert!(sel.length() == n && distinct(&sel, 0) >= v.min_groups && distinct(&sel, 1) >= v.min_vendors && distinct(&sel, 2) >= v.min_sites, EDraw);
    (sel, order)
}

/// `SHA-256("rito/v1/committee" || 0x00 || ascii(case id) || ascii(purpose) || beacon)`.
public fun seed_for(case_id: &vector<u8>, purpose: &vector<u8>, beacon: vector<u8>): vector<u8> {
    let mut b = b"rito/v1/committee";
    b.push_back(0);
    b.append(util::id_string(case_id));
    b.append(*purpose);
    b.append(beacon);
    sha2_256(b)
}

/// Draw a step committee with `sui::random`. A non-public entry function, so no
/// caller can inspect the draw and abort (spec sec. 11.3).
entry fun draw_for_step<T>(v: &VSet, p: &Procedure, c: &mut Case<T>, step: u64, r: &Random, ctx: &mut TxContext) {
    assert!(rito::case_procedure(c) == object::id(p), EDraw);
    let cm = rito::step_committee(p, step);
    assert!(cm.is_some() && rito::committee_set_id(cm.borrow()) == option::some(object::id(v)), EDraw);
    assert!(rito::accepted(c, step).is_none(), EDecided);
    let purpose = rito::step_purpose(c, p, step);
    draw(v, c, purpose, rito::committee_size(cm.borrow()), r, ctx);
}

entry fun draw_for_challenge<T>(v: &VSet, p: &Procedure, c: &mut Case<T>, r: &Random, ctx: &mut TxContext) {
    assert!(rito::case_procedure(c) == object::id(p), EDraw);
    let step = rito::pending_step(c);
    assert!(step.is_some(), EDraw);
    let cm = rito::step_adjudicator_committee(p, *step.borrow());
    assert!(cm.is_some() && rito::committee_set_id(cm.borrow()) == option::some(object::id(v)), EDraw);
    let purpose = *rito::pending_purpose(c).borrow();
    draw(v, c, purpose, rito::committee_size(cm.borrow()), r, ctx);
}

public struct Drawn has copy, drop { case_id: vector<u8>, purpose: vector<u8>, beacon: vector<u8>, members: vector<vector<u8>> }
public struct Recused has copy, drop { case_id: vector<u8>, purpose: vector<u8>, member: vector<u8>, replacement: vector<u8> }

fun draw<T>(v: &VSet, c: &mut Case<T>, purpose: vector<u8>, n: u64, r: &Random, ctx: &mut TxContext) {
    let mut g = random::new_generator(r, ctx);
    let beacon = g.generate_bytes(32);
    draw_with_beacon(v, c, purpose, n, beacon);
}

fun draw_with_beacon<T>(v: &VSet, c: &mut Case<T>, purpose: vector<u8>, n: u64, beacon: vector<u8>) {
    let seed = seed_for(rito::case_id(c), &purpose, beacon);
    let (sel, order) = walk(v, eligible_at(v, rito::opened_ms(c)), &seed, n);
    let mut keys = vector[];
    let mut i = 0;
    while (i < sel.length()) {
        keys.push_back(sel[i].operator);
        i = i + 1;
    };
    sui::event::emit(Drawn { case_id: *rito::case_id(c), purpose, beacon, members: keys });
    rito::store_committee(c, purpose, keys);
    sui::dynamic_field::add(rito::uid_mut_for_vset(c), OrderKey { purpose }, DrawOrder { purpose, order, recused: vector[] });
}

public struct OrderKey has copy, drop, store { purpose: vector<u8> }

/// A drawn member recuses before the step or adjudication is decided; the next member
/// in draw order who is neither drawn nor recused and keeps the group cap replaces
/// them. The member signs `rito/v1/recusal || 0x00 || ascii(case id) || ascii(purpose)`.
public fun recuse<T>(v: &VSet, p: &Procedure, c: &mut Case<T>, purpose: vector<u8>, member_pk: vector<u8>, sig: vector<u8>) {
    assert!(rito::case_procedure(c) == object::id(p), ENotMember);
    // Only while the committee's decision is still open.
    let mut open = rito::pending_purpose(c) == option::some(purpose);
    let mut s = 0;
    while (!open && s < rito::steps_count(p)) {
        if (rito::step_purpose(c, p, s) == purpose && rito::accepted(c, s).is_none()) open = true;
        s = s + 1;
    };
    assert!(open, EDecided);
    let mut msg = b"rito/v1/recusal";
    msg.push_back(0);
    msg.append(util::id_string(rito::case_id(c)));
    msg.append(purpose);
    assert!(sui::ed25519::ed25519_verify(&sig, &member_pk, &msg), ENotMember);
    let mut members = rito::committee_members(c, purpose);
    let (found, pos) = members.index_of(&member_pk);
    assert!(found, ENotMember);
    members.remove(pos);
    let order = sui::dynamic_field::borrow_mut<OrderKey, DrawOrder>(rito::uid_mut_for_vset(c), OrderKey { purpose });
    order.recused.push_back(member_pk);
    let recused = order.recused;
    let ord = order.order;
    let cap = group_cap(v, members.length() + 1);
    let mut i = 0;
    let mut replacement = vector[];
    while (i < ord.length() && replacement.is_empty()) {
        let m = ord[i];
        if (!members.contains(&m.operator) && !recused.contains(&m.operator)) {
            let mut in_group = 0;
            let mut k = 0;
            while (k < ord.length()) {
                if (members.contains(&ord[k].operator) && ord[k].group == m.group) in_group = in_group + 1;
                k = k + 1;
            };
            if (in_group < cap) replacement = m.operator;
        };
        i = i + 1;
    };
    assert!(!replacement.is_empty(), ENoReplacement);
    members.insert(replacement, pos);
    sui::event::emit(Recused { case_id: *rito::case_id(c), purpose, member: member_pk, replacement });
    rito::replace_committee(c, purpose, members);
}

// Beacon sample (spec sec. 11.4)

public struct Sampled has copy, drop { candidates_root: vector<u8>, purpose: vector<u8>, size: u64, beacon: vector<u8>, selected: vector<vector<u8>> }

/// The counted root over `digest("rito", 1, "candidate", candidate)` (spec sec. 11.4).
public fun candidates_root(candidates: &vector<vector<u8>>): vector<u8> {
    assert!(!candidates.is_empty(), EBadField);
    let mut ids = vector[];
    let mut i = 0;
    while (i < candidates.length()) {
        assert!(util::is_plain(&candidates[i]), EBadField);
        ids.push_back(util::digest(b"candidate", util::jstr(candidates[i])));
        i = i + 1;
    };
    util::inputs_root(&ids)
}

/// Order candidates by `SHA-256(seed || candidate)` and keep the first `m`.
public fun sample_with_beacon(candidates: vector<vector<u8>>, purpose: vector<u8>, m: u64, beacon: vector<u8>): (vector<u8>, vector<vector<u8>>) {
    assert!(m >= 1 && m <= candidates.length(), EBadField);
    let root = candidates_root(&candidates);
    let mut b = b"rito/v1/sample";
    b.push_back(0);
    b.append(util::id_string(&root));
    b.append(purpose);
    b.append(beacon);
    let seed = sha2_256(b);
    let mut order: vector<vector<u8>> = vector[];
    let mut ranks: vector<vector<u8>> = vector[];
    let mut i = 0;
    while (i < candidates.length()) {
        let mut x = seed;
        x.append(candidates[i]);
        let r = sha2_256(x);
        let mut k = 0;
        while (k < ranks.length() && less(&ranks[k], &r)) k = k + 1;
        order.insert(candidates[i], k);
        ranks.insert(r, k);
        i = i + 1;
    };
    while (order.length() > m) { order.pop_back(); };
    (root, order)
}

/// Draw a sample with `sui::random` in a non-public entry function (spec sec. 11.4).
entry fun sample(candidates: vector<vector<u8>>, purpose: vector<u8>, m: u64, r: &Random, ctx: &mut TxContext) {
    let mut g = random::new_generator(r, ctx);
    let beacon = g.generate_bytes(32);
    let (root, selected) = sample_with_beacon(candidates, purpose, m, beacon);
    sui::event::emit(Sampled { candidates_root: root, purpose, size: m, beacon, selected });
}

public fun log(v: &VSet): &vector<LogEntry> { &v.log }
public fun member_operator(m: &Member): &vector<u8> { &m.operator }

#[test_only]
public fun new_member(operator: vector<u8>, group: vector<u8>, vendor: vector<u8>, site: vector<u8>): Member {
    Member { operator, group, vendor, site }
}

#[test_only]
public fun draw_for_testing<T>(v: &VSet, p: &Procedure, c: &mut Case<T>, step: u64, beacon: vector<u8>) {
    let cm = rito::step_committee(p, step);
    let purpose = rito::step_purpose(c, p, step);
    draw_with_beacon(v, c, purpose, rito::committee_size(cm.borrow()), beacon);
}
