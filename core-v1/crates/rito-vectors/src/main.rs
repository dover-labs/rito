//! Rito core test-vector generator and checker.
//!
//! rito-vectors write <dir> write testvectors/v1 into <dir>
//! rito-vectors check <dir> regenerate and compare byte for byte
//!
//! Every scenario is a local-deployment ledger: entries with ledger times. The
//! generator replays each ledger with the reference engine and asserts the intended
//! outcome before writing the expected results.

mod pretty;
mod circuit;

use rito::engine::{sign, sign_set, Deployment, Entry, Origin, World};
use rito::exec::{self, Statement};
use rito::modules;
use envelope::attestation::AttestationConfig;
use envelope::digest::{hex, sha256, Id};
use envelope::json::{self, format_timestamp, obj, Value};
use envelope::keys::{b64, b64_decode_strict, message, SecretKey};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const T0: i64 = 1_768_089_600; // 2026-01-11T00:00:00Z

fn s(x: &str) -> Value {
    Value::from(x)
}
fn arr<I: IntoIterator<Item = Value>>(i: I) -> Value {
    Value::Arr(i.into_iter().collect())
}
fn j(x: &str) -> Value {
    json::parse_str(x).unwrap()
}

struct Keys(BTreeMap<&'static str, SecretKey>);

impl Keys {
    fn new() -> Self {
        let names: [(&str, u8); 14] = [
            ("maintainer", 0x61),
            ("party", 0x62),
            ("executor", 0x63),
            ("challenger", 0x64),
            ("judge_a", 0x65),
            ("judge_b", 0x66),
            ("judge_c", 0x67),
            ("op_1", 0x71),
            ("op_2", 0x72),
            ("op_3", 0x73),
            ("op_4", 0x74),
            ("op_5", 0x75),
            ("intruder", 0x7f),
            ("consumer", 0x68),
        ];
        let mut m: BTreeMap<&'static str, SecretKey> = names.iter().map(|(n, b)| (*n, SecretKey::from_seed(&[*b; 32]))).collect();
        m.insert("enclave", SecretKey::from_seed(&sha256(b"enclave")));
        Keys(m)
    }
    fn sk(&self, n: &str) -> &SecretKey {
        &self.0[n]
    }
    fn kid(&self, n: &str) -> String {
        self.0[n].public().key_id()
    }
    fn registrations(&self) -> Vec<Value> {
        self.0.values().map(|k| sign(&obj([("schema", s("rito.key/1")), ("public_key", s(&hex(k.public().raw())))]), &[k])).collect()
    }
    fn to_value(&self) -> Value {
        Value::Obj(self.0.iter().map(|(n, k)| (n.to_string(), obj([("public_hex", s(&hex(k.public().raw()))), ("key_id", s(&k.public().key_id()))]))).collect())
    }
}

/// A ledger under construction.
struct L {
    dep: Deployment,
    entries: Vec<Entry>,
    notes: Vec<(usize, &'static str)>,
}

impl L {
    fn new(name: &str) -> Self {
        L { dep: Deployment::local(name), entries: Vec::new(), notes: Vec::new() }
    }
    fn push(&mut self, t: i64, v: Value) -> usize {
        self.entries.push(Entry { time: t, origin: Origin::Submitted, record: v });
        self.entries.len() - 1
    }
    fn bind(&mut self, t: i64, v: Value) -> usize {
        self.entries.push(Entry { time: t, origin: Origin::Binding, record: v });
        self.entries.len() - 1
    }
    fn note(&mut self, i: usize, n: &'static str) {
        self.notes.push((i, n));
    }
}

fn artifact(name: &str) -> (String, Vec<u8>) {
    let b = std::fs::read(format!("{}/../../guests/artifacts/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    (hex(&sha256(&b)), b)
}

fn committee_keys(k: &Keys, names: &[&str], threshold: i64) -> Value {
    obj([("committee", obj([("keys", arr(names.iter().map(|n| s(&k.kid(n))))), ("threshold", Value::Int(threshold))]))])
}

fn timing(step: i64, window: i64, adj: i64, rounds: i64, chals: i64) -> Value {
    obj([
        ("step_seconds", Value::Int(step)),
        ("window_seconds", Value::Int(window)),
        ("adjudication_seconds", Value::Int(adj)),
        ("max_rounds", Value::Int(rounds)),
        ("max_challenges", Value::Int(chals)),
    ])
}

#[allow(clippy::too_many_arguments)]
fn procedure(k: &Keys, name: &str, version: i64, inputs: Vec<Value>, steps: Vec<Value>, outcome: &str, tm: Value, bond: Option<&str>, on_silence: &str, sockets: Vec<Value>, supersedes: Option<&Id>, maintainer: &str) -> Value {
    procedure_fuel(k, name, version, inputs, steps, outcome, tm, bond, on_silence, sockets, supersedes, maintainer, 10_000_000)
}

#[allow(clippy::too_many_arguments)]
fn procedure_fuel(k: &Keys, name: &str, version: i64, inputs: Vec<Value>, steps: Vec<Value>, outcome: &str, tm: Value, bond: Option<&str>, on_silence: &str, sockets: Vec<Value>, supersedes: Option<&Id>, maintainer: &str, max_fuel: i64) -> Value {
    sign(
        &obj([
            ("schema", s("rito.procedure/1")),
            ("name", s(name)),
            ("version", Value::Int(version)),
            ("maintainer", s(&k.kid(maintainer))),
            ("inputs", arr(inputs)),
            ("steps", arr(steps)),
            ("outcome_step", s(outcome)),
            ("timing", tm),
            ("challenge", obj([("bond", bond.map(s).unwrap_or(Value::Null)), ("on_silence", s(on_silence))])),
            ("consequences", arr(sockets)),
            ("limits", obj([("max_input_bytes", Value::Int(65536)), ("max_fuel", Value::Int(max_fuel)), ("e3_max_age_seconds", Value::Int(7 * 86400))])),
            ("supersedes", supersedes.map(|i| s(i.as_str())).unwrap_or(Value::Null)),
        ]),
        &[k.sk(maintainer)],
    )
}

fn input_decl(name: &str, kind: &str, schema: &str, private: bool) -> Value {
    obj([("name", s(name)), ("kind", s(kind)), ("schema", s(schema)), ("private", Value::Bool(private)), ("provenance", Value::Null)])
}

fn step(id: &str, class: &str, program: Value, inputs: &[&str], output: &str, layout: Option<Value>, adjudicator: Value) -> Value {
    obj([
        ("id", s(id)),
        ("class", s(class)),
        ("program", program),
        ("hardening", arr(if class == "E2" { vec![s("H1")] } else { vec![] })),
        ("inputs", arr(inputs.iter().map(|i| s(i)))),
        ("output", s(output)),
        ("private_output", Value::Bool(false)),
        ("public_layout", layout.unwrap_or(Value::Null)),
        ("adjudicator", adjudicator),
    ])
}

fn e2_program(artifact: &str) -> Value {
    obj([("runtime", s("wasm-det/1")), ("artifact", s(artifact)), ("source", Value::Null), ("executors", Value::Null), ("reexecutors", Value::Null)])
}

fn e2_program_executors(artifact: &str, executors: &[String]) -> Value {
    obj([("runtime", s("wasm-det/1")), ("artifact", s(artifact)), ("source", Value::Null), ("executors", obj([("keys", arr(executors.iter().map(|e| s(e))))])), ("reexecutors", Value::Null)])
}

fn proc_id(v: &Value) -> Id {
    rito::model::Procedure::parse(v).unwrap().id
}

fn case(k: &Keys, dep: &Deployment, proc_: &Id, inputs: Vec<(&str, Value)>, nonce: u8) -> (Value, Id) {
    let ins: Vec<Value> = inputs
        .iter()
        .map(|(n, v)| obj([("name", s(n)), ("commitment", s(exec::input_commitment(v).as_str())), ("value", v.clone()), ("provenance", Value::Null)]))
        .collect();
    let v = sign_set(
        &obj([("schema", s("rito.case/1")), ("procedure", s(proc_.as_str())), ("deployment", dep.to_value()), ("inputs", arr(ins)), ("nonce", s(&hex(&[nonce; 32])))]),
        &[k.sk("party")],
    );
    let id = rito::d("case", &envelope::container::unsigned_record(&v, "sig", "sig_set"));
    (v, id)
}

fn statement(dep: &Deployment, p: &Id, c: &Id, round: u32, step: &str, inputs: &[Id], output: &Value) -> Statement {
    Statement { deployment: dep.id(), procedure: p.clone(), case: c.clone(), round, step: step.into(), inputs_root: exec::inputs_root(inputs), output: exec::output_digest(output) }
}

fn result(k: &Keys, st: &Statement, output: &Value, ok: bool, evidence: Value, who: &str) -> (Value, Id) {
    let v = sign(
        &obj([
            ("schema", s("rito.step-result/1")),
            ("statement", st.to_value()),
            ("output", output.clone()),
            ("status", s(if ok { "ok" } else { "failed" })),
            ("evidence", evidence),
            ("trace_root", Value::Null),
            ("executor", s(&k.kid(who))),
        ]),
        &[k.sk(who)],
    );
    let id = rito::d("step-result", &envelope::container::unsigned_record(&v, "sig", "sig_set"));
    (v, id)
}

fn challenge(k: &Keys, c: &Id, round: i64, step: &str, accepted: &Id, claimed: &Value, fuel: u64) -> (Value, Id) {
    let v = sign(
        &obj([
            ("schema", s("rito.challenge/1")),
            ("case", s(c.as_str())),
            ("round", Value::Int(round)),
            ("step", s(step)),
            ("accepted_result", s(accepted.as_str())),
            ("claimed_output", s(exec::output_digest(claimed).as_str())),
            ("evidence", obj([("output", claimed.clone()), ("fuel_used", Value::Int(fuel as i64))])),
            ("challenger", s(&k.kid("challenger"))),
        ]),
        &[k.sk("challenger")],
    );
    let id = rito::d("challenge", &envelope::container::unsigned_record(&v, "sig", "sig_set"));
    (v, id)
}

fn votes(k: &Keys, statement: &Id, ballots: &[(&str, &Id)]) -> Value {
    obj([(
        "votes",
        arr(ballots.iter().map(|(m, dcs)| {
            let sig = k.sk(m).sign_raw(&message(&rito::domain(), "committee-sig", &exec::vote_digest(statement, dcs)));
            obj([("member", s(&k.kid(m))), ("decision", s(dcs.as_str())), ("sig", s(&b64(&sig)))])
        })),
    )])
}

fn adjudication(k: &Keys, chal: &Id, correct: &Value, upheld: bool, evidence: Value) -> Value {
    sign(
        &obj([
            ("schema", s("rito.adjudication/1")),
            ("challenge", s(chal.as_str())),
            ("decision", s(if upheld { "upheld" } else { "rejected" })),
            ("correct_output", s(exec::output_digest(correct).as_str())),
            ("output", if upheld { correct.clone() } else { Value::Null }),
            ("evidence", evidence),
        ]),
        &[k.sk("challenger")],
    )
}

fn consume(k: &Keys, c: &Id, socket: &str) -> Value {
    sign(&obj([("schema", s("rito.consume/1")), ("case", s(c.as_str())), ("socket", s(socket)), ("consumer", s(&k.kid("consumer")))]), &[k.sk("consumer")])
}

// Scenarios

struct Built {
    name: &'static str,
    about: &'static str,
    ledger: L,
    artifacts: Vec<String>,
    test_root: bool,
    /// (case label, case id) to report.
    cases: Vec<(&'static str, Id)>,
    /// Role queries: (role id, subject, time).
    roles: Vec<(Id, String, i64)>,
    /// Intended results: entry acceptance and case states.
    want_entries: Vec<bool>,
    want_states: Vec<(&'static str, &'static str)>,
}

/// Fuel the approval program uses on the approval inputs, as records (spec sec. 5.3, sec. 6.1).
fn approval_fuel() -> i64 {
    let (app, rules, right, _) = approval_inputs();
    let (_, bytes) = artifact("approval_checklist.wasm");
    let r = exec::run_e2(&bytes, &[("application".into(), app), ("rules".into(), rules)], 10_000_000);
    assert_eq!(r.output, right, "the approval program decides the reference inputs");
    r.fuel_used as i64
}

fn approval_inputs() -> (Value, Value, Value, Value) {
    let app = j(r#"{"schema":"demo.application/1","fields":{"name":"ACME Ltda","cnpj":"12345678000190","purpose":"schools"},"amount":"99000"}"#);
    let rules = j(r#"{"schema":"demo.rules/1","required_fields":["name","cnpj","purpose"],"max_amount":"100000"}"#);
    let right = j(r#"{"approved":true,"failed":[]}"#);
    let wrong = j(r#"{"approved":false,"failed":["amount"]}"#);
    (app, rules, right, wrong)
}

fn approval_procedure(k: &Keys, art: &str, rounds: i64, on_silence: &str) -> Value {
    approval_procedure_x(k, art, rounds, on_silence, 10_000_000, None)
}

fn approval_procedure_x(k: &Keys, art: &str, rounds: i64, on_silence: &str, max_fuel: i64, executors: Option<&[String]>) -> Value {
    procedure_fuel(
        k,
        "approval",
        1,
        vec![input_decl("application", "record", "demo.application/1", false), input_decl("rules", "record", "demo.rules/1", false)],
        vec![step(
            "check",
            "E2",
            match executors {
                Some(ex) => e2_program_executors(art, ex),
                None => e2_program(art),
            },
            &["application", "rules"],
            "demo.decision/1",
            None,
            obj([("route", s("committee")), ("committee", committee_keys(k, &["judge_a", "judge_b", "judge_c"], 2).get("committee").unwrap().clone())]),
        )],
        "check",
        timing(600, 3600, 600, rounds, 2),
        Some("100"),
        on_silence,
        vec![obj([("socket", s("approve")), ("payload_step", s("check")), ("schema", s("demo.decision/1")), ("lifetime_seconds", Value::Int(86400))])],
        None,
        "maintainer",
        max_fuel,
    )
}

fn base(k: &Keys, l: &mut L) -> usize {
    let mut n = 0;
    for r in k.registrations() {
        l.push(T0, r);
        n += 1;
    }
    n
}

fn scenario_approval_final(k: &Keys) -> Built {
    let (art, _) = artifact("approval_checklist.wasm");
    let mut l = L::new("approval");
    let nkeys = base(k, &mut l);
    let pv = approval_procedure(k, &art, 2, "reject");
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv);
    let (app, rules, right, _) = approval_inputs();
    let (cv, cid) = case(k, &l.dep, &pid, vec![("application", app.clone()), ("rules", rules.clone())], 1);
    l.push(T0 + 10, cv);
    let st = statement(&l.dep, &pid, &cid, 1, "check", &[exec::input_commitment(&app), exec::input_commitment(&rules)], &right);
    let (rv, _) = result(k, &st, &right, true, obj([("fuel_used", Value::Int(approval_fuel()))]), "executor");
    l.push(T0 + 20, rv.clone());
    let i = l.push(T0 + 30, rv);
    l.note(i, "second identical result: first result wins, this one is refused");
    let i = l.push(T0 + 20 + 3600 + 1, consume(k, &cid, "approve"));
    l.note(i, "the window closed at +3620; consumed once");
    let i = l.push(T0 + 20 + 3600 + 2, consume(k, &cid, "approve"));
    l.note(i, "second use refused");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, false, true, false]);
    Built {
        name: "01-approval-final",
        about: "E2 approval: one result, the window closes, the consequence is used once.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case", cid)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case", "final")],
    }
}

fn scenario_challenge_upheld(k: &Keys) -> Built {
    let (art, _) = artifact("approval_checklist.wasm");
    let mut l = L::new("upheld");
    let nkeys = base(k, &mut l);
    let pv = approval_procedure(k, &art, 2, "reject");
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv);
    let (app, rules, right, wrong) = approval_inputs();
    let (cv, cid) = case(k, &l.dep, &pid, vec![("application", app.clone()), ("rules", rules.clone())], 2);
    l.push(T0 + 10, cv);
    let ins = [exec::input_commitment(&app), exec::input_commitment(&rules)];
    let st = statement(&l.dep, &pid, &cid, 1, "check", &ins, &wrong);
    let (rv, rid) = result(k, &st, &wrong, true, obj([("fuel_used", Value::Int(1))]), "executor");
    l.push(T0 + 20, rv);
    let (chv, chid) = challenge(k, &cid, 1, "check", &rid, &right, approval_fuel() as u64);
    l.push(T0 + 100, chv);
    let correct = exec::output_digest(&right);
    let astmt = exec::adjudication_statement(&l.dep.id(), &cid, 1, "check", &chid, &exec::output_digest(&wrong));
    let ev = votes(k, &astmt, &[("judge_a", &correct), ("judge_b", &correct), ("judge_c", &exec::output_digest(&wrong))]);
    let i = l.push(T0 + 200, adjudication(k, &chid, &right, true, ev));
    l.note(i, "2 of 3 judges uphold (one dissent); round 2 starts and the window restarts at +200");
    let i = l.push(T0 + 200 + 3600 + 1, consume(k, &cid, "approve"));
    l.note(i, "final at +3800 with the corrected outcome");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, true, true, true]);
    Built {
        name: "02-challenge-upheld",
        about: "A wrong E2 result is challenged; the pinned committee upholds; round 2 carries the corrected output to finality; the bond is returned.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case", cid)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case", "final")],
    }
}

fn scenario_failure_and_last_round(k: &Keys) -> Built {
    let (art, _) = artifact("approval_checklist.wasm");
    let mut l = L::new("failure");
    let nkeys = base(k, &mut l);
    // Procedure A: a listed executor, and a fuel budget too small for the program.
    let pa = approval_procedure_x(k, &art, 2, "reject", 1000, Some(&[k.kid("executor")]));
    let pa_id = proc_id(&pa);
    l.push(T0 + 1, pa);
    // Procedure B: max_rounds = 1.
    let pb = approval_procedure(k, &art, 1, "reject");
    let pb_id = proc_id(&pb);
    l.push(T0 + 2, pb);
    let (app, rules, right, wrong) = approval_inputs();
    let ins = [exec::input_commitment(&app), exec::input_commitment(&rules)];
    let (ca, ca_id) = case(k, &l.dep, &pa_id, vec![("application", app.clone()), ("rules", rules.clone())], 10);
    l.push(T0 + 10, ca);
    let (cb, cb_id) = case(k, &l.dep, &pb_id, vec![("application", app.clone()), ("rules", rules.clone())], 11);
    l.push(T0 + 11, cb);
    let oof = exec::failure_object("out-of-fuel");
    let bogus = j(r#"{"failure":"bogus"}"#);
    let fuel = |n: i64| obj([("fuel_used", Value::Int(n))]);
    let st_right = statement(&l.dep, &pa_id, &ca_id, 1, "check", &ins, &right);
    let (r, _) = result(k, &st_right, &right, true, fuel(1000), "intruder");
    let i = l.push(T0 + 20, r);
    l.note(i, "case A, refused: the step lists its executors and this signer is not one");
    let st_oof = statement(&l.dep, &pa_id, &ca_id, 1, "check", &ins, &oof);
    let (r, _) = result(k, &st_oof, &oof, true, fuel(1000), "executor");
    let i = l.push(T0 + 21, r);
    l.note(i, "case A, refused: a failure object with status ok");
    let st_bogus = statement(&l.dep, &pa_id, &ca_id, 1, "check", &ins, &bogus);
    let (r, _) = result(k, &st_bogus, &bogus, false, fuel(1000), "executor");
    let i = l.push(T0 + 22, r);
    l.note(i, "case A, refused: status failed with an unlisted reason, which is an ordinary output");
    let (r, rid) = result(k, &st_right, &right, true, fuel(1000), "executor");
    let i = l.push(T0 + 23, r);
    l.note(i, "case A: accepted optimistically, but the true result under max_fuel 1000 is out-of-fuel");
    let st_b = statement(&l.dep, &pb_id, &cb_id, 1, "check", &ins, &wrong);
    let (r, rid_b) = result(k, &st_b, &wrong, true, fuel(1), "executor");
    let i = l.push(T0 + 30, r);
    l.note(i, "case B: a wrong result");
    let (ch, chid) = challenge(k, &ca_id, 1, "check", &rid, &oof, 1000);
    let i = l.push(T0 + 100, ch);
    l.note(i, "case A: challenge claiming the failure");
    let correct = exec::output_digest(&oof);
    let astmt = exec::adjudication_statement(&l.dep.id(), &ca_id, 1, "check", &chid, &exec::output_digest(&right));
    let ev = votes(k, &astmt, &[("judge_a", &correct), ("judge_b", &correct)]);
    let i = l.push(T0 + 200, adjudication(k, &chid, &oof, true, ev.clone()));
    l.note(i, "case A: upheld with a failure output; round 2; the outcome is a failure");
    let (ch, chid_b) = challenge(k, &cb_id, 1, "check", &rid_b, &right, approval_fuel() as u64);
    let i = l.push(T0 + 300, ch);
    l.note(i, "case B: challenge in its only round, admissible");
    let i = l.push(T0 + 350, adjudication(k, &chid_b, &oof, true, ev));
    l.note(i, "case B, refused: votes made for case A's adjudication statement do not carry over");
    let good = exec::output_digest(&right);
    let astmt_b = exec::adjudication_statement(&l.dep.id(), &cb_id, 1, "check", &chid_b, &exec::output_digest(&wrong));
    let ev_b = votes(k, &astmt_b, &[("judge_a", &good), ("judge_c", &good)]);
    let i = l.push(T0 + 400, adjudication(k, &chid_b, &right, true, ev_b));
    l.note(i, "case B: upheld in the last round, so the case expires with no outcome; the bond is returned");
    let i = l.push(T0 + 200 + 3600 + 1, consume(k, &ca_id, "approve"));
    l.note(i, "case A, refused: final-failed cases have no consequences");
    let i = l.push(T0 + 5000, consume(k, &cb_id, "approve"));
    l.note(i, "case B, refused: expired");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, true, false, false, false, true, true, true, true, true, false, true, false, false]);
    Built {
        name: "10-failure-and-last-round",
        about: "Status follows the output (failure objects); listed executors; an upheld failure makes the case final-failed; adjudication votes bind their case; an upheld challenge in the last round expires the case.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case_a", ca_id), ("case_b", cb_id)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case_a", "final-failed"), ("case_b", "expired")],
    }
}

fn scenario_inputs_and_silence(k: &Keys) -> Built {
    let (art, _) = artifact("approval_checklist.wasm");
    let mut l = L::new("inputs");
    let nkeys = base(k, &mut l);
    // Procedure 1: approval with on_silence "uphold".
    let p1 = approval_procedure(k, &art, 2, "uphold");
    let p1_id = proc_id(&p1);
    l.push(T0 + 1, p1);
    // Procedure 2: a case input, a ref input and a private record input, decided by the judges.
    let p2 = procedure(
        k,
        "follow-up",
        1,
        vec![input_decl("prior", "case", p1_id.as_str(), false), input_decl("doc", "ref", "demo.document/1", false), input_decl("secret", "record", "demo.secret/1", true)],
        vec![step("decide", "E4", committee_keys(k, &["judge_a", "judge_b", "judge_c"], 2), &["prior", "doc", "secret"], "demo.follow-up/1", None, Value::Null)],
        "decide",
        timing(600, 0, 0, 1, 1),
        None,
        "reject",
        vec![],
        None,
        "maintainer",
    );
    let p2_id = proc_id(&p2);
    l.push(T0 + 2, p2);
    let (app, rules, right, wrong) = approval_inputs();
    let ins = [exec::input_commitment(&app), exec::input_commitment(&rules)];
    let (ca, ca_id) = case(k, &l.dep, &p1_id, vec![("application", app.clone()), ("rules", rules.clone())], 30);
    l.push(T0 + 10, ca);
    let (cc, cc_id) = case(k, &l.dep, &p1_id, vec![("application", app.clone()), ("rules", rules.clone())], 31);
    l.push(T0 + 11, cc);
    let st = statement(&l.dep, &p1_id, &ca_id, 1, "check", &ins, &wrong);
    let (r, rid) = result(k, &st, &wrong, true, obj([("fuel_used", Value::Int(1))]), "executor");
    l.push(T0 + 20, r);
    let (ch, _) = challenge(k, &ca_id, 1, "check", &rid, &right, approval_fuel() as u64);
    let i = l.push(T0 + 100, ch);
    l.note(i, "nobody adjudicates: at +700 silence upholds the claimed output (on_silence uphold); round 2 and the window restart at +700");
    // Case B uses case A's finality record, so it can only open once A is final (+4300).
    let mut w = World::new(l.dep.clone());
    for e in &l.entries {
        w.apply(e);
    }
    w.advance_all(T0 + 4300);
    let finality = w.finality(&ca_id).expect("case A final at +4300");
    let doc_bytes = b"%PDF-1.7 demo document";
    let doc = obj([("digest", s(&hex(&sha256(doc_bytes)))), ("size", Value::Int(doc_bytes.len() as i64)), ("locators", arr([s("https://example.org/doc.pdf")]))]);
    let secret = j(r#"{"schema":"demo.secret/1","income":"4200"}"#);
    let salt = hex(&sha256(b"salt-11"));
    let priv_c = exec::private_input_commitment(&salt, &secret);
    let dep_v = l.dep.to_value();
    let mk_case = |prior: &Value, nonce: u8| {
        let ins = vec![
            obj([("name", s("prior")), ("commitment", s(exec::input_commitment(prior).as_str())), ("value", prior.clone()), ("provenance", Value::Null)]),
            obj([("name", s("doc")), ("commitment", s(exec::input_commitment(&doc).as_str())), ("value", doc.clone()), ("provenance", Value::Null)]),
            obj([("name", s("secret")), ("commitment", s(priv_c.as_str())), ("value", Value::Null), ("provenance", Value::Null)]),
        ];
        let v = sign_set(&obj([("schema", s("rito.case/1")), ("procedure", s(p2_id.as_str())), ("deployment", dep_v.clone()), ("inputs", arr(ins)), ("nonce", s(&hex(&[nonce; 32])))]), &[k.sk("party")]);
        let id = rito::d("case", &envelope::container::unsigned_record(&v, "sig", "sig_set"));
        (v, id)
    };
    let (early, _) = mk_case(&finality, 32);
    let i = l.push(T0 + 4200, early);
    l.note(i, "refused: case A is not final yet at +4200, so its finality record is not a valid case input");
    // A finality record of the never-completed case C is refused too.
    let mut fake = finality.clone();
    fake.as_obj_mut().unwrap().insert("case".into(), s(cc_id.as_str()));
    let (bad, _) = mk_case(&fake, 33);
    let i = l.push(T0 + 4300, bad);
    l.note(i, "refused: case C is not final");
    let i = l.push(T0 + 4301, consume(k, &ca_id, "approve"));
    l.note(i, "case A final at +4300 with the output silence upheld; its consequence is used");
    let (cb, cb_id) = mk_case(&finality, 34);
    let i = l.push(T0 + 4400, cb);
    l.note(i, "case B: a case input, a ref input and a private input with a salted commitment");
    let out = j(r#"{"eligible":true}"#);
    let commits = [exec::input_commitment(&finality), exec::input_commitment(&doc), priv_c.clone()];
    let st_b = statement(&l.dep, &p2_id, &cb_id, 1, "decide", &commits, &out);
    let dd = exec::output_digest(&out);
    let (r, _) = result(k, &st_b, &out, true, votes(k, &st_b.id(), &[("judge_a", &dd), ("judge_c", &dd)]), "executor");
    let i = l.push(T0 + 4500, r);
    l.note(i, "the judges decide over the committed inputs; final at once (window 0)");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, true, true, true, false, false, true, true, true]);
    Built {
        name: "11-inputs-and-silence",
        about: "Silence upholds a challenge (on_silence uphold); case, ref and private inputs; a case input must be the final ok finality record.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case_a", ca_id), ("case_b", cb_id), ("case_c", cc_id)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case_a", "final"), ("case_b", "final"), ("case_c", "expired")],
    }
}

fn r0_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../zk/risc0")
}

/// The `wasm-det/1` runner's image id, recorded when the guest was built on Linux.
fn r0_image_id() -> String {
    std::fs::read_to_string(r0_dir().join("IMAGE_ID")).expect("zk/risc0/IMAGE_ID (build the runner first)").trim().to_string()
}

/// Ledger 12's world up to its adjudications: the procedure, two cases, results and challenges.
struct R0World {
    l: L,
    nkeys: usize,
    art: String,
    pid: Id,
    ca: Id,
    cb: Id,
    chal_a: Id,
    chal_b: Id,
}

fn r0_world(k: &Keys) -> R0World {
    let (art, _) = artifact("approval_checklist.wasm");
    let mut l = L::new("risc0");
    let nkeys = base(k, &mut l);
    let adj = obj([("route", s("e1")), ("system", s("risc0")), ("key", s(&r0_image_id()))]);
    let pv = procedure(
        k,
        "approval-proven",
        1,
        vec![input_decl("application", "record", "demo.application/1", false), input_decl("rules", "record", "demo.rules/1", false)],
        vec![step("check", "E2", e2_program(&art), &["application", "rules"], "demo.decision/1", None, adj)],
        "check",
        timing(600, 3600, 600, 2, 2),
        None,
        "reject",
        vec![obj([("socket", s("approve")), ("payload_step", s("check")), ("schema", s("demo.decision/1")), ("lifetime_seconds", Value::Int(86400))])],
        None,
        "maintainer",
    );
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv);
    let (app, rules, right, wrong) = approval_inputs();
    let ins = [exec::input_commitment(&app), exec::input_commitment(&rules)];
    let (cva, ca) = case(k, &l.dep, &pid, vec![("application", app.clone()), ("rules", rules.clone())], 40);
    l.push(T0 + 10, cva);
    let (cvb, cb) = case(k, &l.dep, &pid, vec![("application", app.clone()), ("rules", rules.clone())], 41);
    l.push(T0 + 11, cvb);
    let (ra, rida) = result(k, &statement(&l.dep, &pid, &ca, 1, "check", &ins, &wrong), &wrong, true, obj([("fuel_used", Value::Int(1))]), "executor");
    l.push(T0 + 20, ra);
    let (rb, ridb) = result(k, &statement(&l.dep, &pid, &cb, 1, "check", &ins, &wrong), &wrong, true, obj([("fuel_used", Value::Int(1))]), "executor");
    l.push(T0 + 21, rb);
    let (cha, chal_a) = challenge(k, &ca, 1, "check", &rida, &right, approval_fuel() as u64);
    l.push(T0 + 100, cha);
    let (chb, chal_b) = challenge(k, &cb, 1, "check", &ridb, &right, approval_fuel() as u64);
    l.push(T0 + 110, chb);
    R0World { l, nkeys, art, pid, ca, cb, chal_a, chal_b }
}

/// The runner job that proves case A's corrected output (zk/risc0, spec sec. 8.2).
fn r0_job(k: &Keys) -> Value {
    let w = r0_world(k);
    let (app, rules, _, _) = approval_inputs();
    let input = |n: &str, v: &Value| obj([("name", s(n)), ("kind", s("input")), ("value", v.clone()), ("salt", Value::Null)]);
    obj([
        ("deployment", s(w.l.dep.id().as_str())),
        ("procedure", s(w.pid.as_str())),
        ("case", s(w.ca.as_str())),
        ("round", Value::Int(1)),
        ("step", s("check")),
        ("inputs", arr([input("application", &app), input("rules", &rules)])),
        ("output_salt", Value::Null),
        ("max_fuel", Value::Int(10_000_000)),
    ])
}

fn scenario_e1_risc0(k: &Keys) -> Built {
    let w = r0_world(k);
    let R0World { mut l, nkeys, art, pid: _, ca, cb, chal_a, chal_b } = w;
    let proof = json::parse(&std::fs::read(r0_dir().join("receipts/ledger12-case-a.json")).expect("zk/risc0/receipts/ledger12-case-a.json (prove case A first)")).unwrap();
    let seal = envelope::digest::unhex(proof.get("seal").and_then(Value::as_str).unwrap()).unwrap();
    let ev = || obj([("seal", s(&b64(&seal)))]);
    let (_, _, right, _) = approval_inputs();
    let other = j(r#"{"approved":true,"failed":["none"]}"#);
    let i = l.push(T0 + 150, adjudication(k, &chal_a, &other, true, ev()));
    l.note(i, "refused: the receipt proves another output; the journal's statement differs");
    let i = l.push(T0 + 200, adjudication(k, &chal_a, &right, true, ev()));
    l.note(i, "upheld by a RISC Zero Groth16 receipt of the wasm-det/1 runner re-executing the step; round 2");
    let i = l.push(T0 + 250, adjudication(k, &chal_b, &right, true, ev()));
    l.note(i, "refused: case A's receipt replayed for case B; the statement names the case");
    let i = l.push(T0 + 200 + 3600 + 1, consume(k, &ca, "approve"));
    l.note(i, "case A final at +3800 with the proven output; consumed");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, true, true, true, true, false, true, false, true]);
    Built {
        name: "12-e1-risc0",
        about: "The e1 adjudication route: a RISC Zero Groth16 receipt of the wasm-det/1 runner upholds a challenge; a receipt for another output or another case is refused.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case_a", ca), ("case_b", cb)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case_a", "final"), ("case_b", "final")],
    }
}

fn scenario_challenge_rejected_and_silence(k: &Keys) -> Built {
    let (art, _) = artifact("approval_checklist.wasm");
    let mut l = L::new("rejected");
    let nkeys = base(k, &mut l);
    let pv = approval_procedure(k, &art, 3, "reject");
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv);
    let (app, rules, right, wrong) = approval_inputs();
    let (cv, cid) = case(k, &l.dep, &pid, vec![("application", app.clone()), ("rules", rules.clone())], 3);
    l.push(T0 + 10, cv);
    let ins = [exec::input_commitment(&app), exec::input_commitment(&rules)];
    let st = statement(&l.dep, &pid, &cid, 1, "check", &ins, &right);
    let (rv, rid) = result(k, &st, &right, true, obj([("fuel_used", Value::Int(approval_fuel()))]), "executor");
    l.push(T0 + 20, rv);
    // A frivolous challenge, rejected by the committee: the window is suspended 100 s.
    let (c1, c1id) = challenge(k, &cid, 1, "check", &rid, &wrong, 5);
    l.push(T0 + 1000, c1);
    let acc = exec::output_digest(&right);
    let astmt = exec::adjudication_statement(&l.dep.id(), &cid, 1, "check", &c1id, &acc);
    let ev = votes(k, &astmt, &[("judge_a", &acc), ("judge_b", &acc)]);
    let i = l.push(T0 + 1100, adjudication(k, &c1id, &right, false, ev));
    l.note(i, "rejected: bond forfeited, window resumes; it now ends at +3620+100");
    // A second frivolous challenge nobody adjudicates: silence rejects after 600 s.
    let (c2, _) = challenge(k, &cid, 1, "check", &rid, &j(r#"{"approved":false,"failed":["field:name"]}"#), 5);
    let i = l.push(T0 + 2000, c2);
    l.note(i, "silence at +2600 rejects; window extends by another 600");
    let (c3, _) = challenge(k, &cid, 1, "check", &rid, &wrong, 5);
    let i = l.push(T0 + 3000, c3);
    l.note(i, "refused: max_challenges (2) reached in this round");
    let i = l.push(T0 + 4300, consume(k, &cid, "approve"));
    l.note(i, "refused: not final yet (window ends at +3620+700 = +4320)");
    let i = l.push(T0 + 4321, consume(k, &cid, "approve"));
    l.note(i, "final at +4320");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, true, true, true, false, false, true]);
    Built {
        name: "03-rejected-and-silence",
        about: "A rejected challenge and a silent one each suspend the window; the challenge cap holds; finality comes after the suspended time.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case", cid)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case", "final")],
    }
}

fn scenario_negatives(k: &Keys) -> Built {
    let (art, _) = artifact("approval_checklist.wasm");
    let mut l = L::new("negatives");
    let nkeys = base(k, &mut l);
    let pv = approval_procedure(k, &art, 1, "reject");
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv.clone());
    let (app, rules, right, wrong) = approval_inputs();
    let (cv, cid) = case(k, &l.dep, &pid, vec![("application", app.clone()), ("rules", rules.clone())], 4);
    l.push(T0 + 10, cv.clone());
    let i = l.push(T0 + 11, cv);
    l.note(i, "duplicate case refused");
    let (cv2, cid2) = case(k, &l.dep, &pid, vec![("application", app.clone()), ("rules", rules.clone())], 5);
    l.push(T0 + 12, cv2);
    let ins = [exec::input_commitment(&app), exec::input_commitment(&rules)];
    // A result bound to case 2 replayed into case 1's slot is impossible: the statement names its case.
    let st_wrong_case = statement(&l.dep, &pid, &cid2, 1, "check", &ins, &right);
    let (r_other, _) = result(k, &st_wrong_case, &right, true, obj([("fuel_used", Value::Int(approval_fuel()))]), "executor");
    let i = l.push(T0 + 20, r_other.clone());
    l.note(i, "accepted for case 2");
    // Bad inputs root.
    let st_bad = statement(&l.dep, &pid, &cid, 1, "check", &[exec::input_commitment(&rules), exec::input_commitment(&app)], &right);
    let (r_bad, _) = result(k, &st_bad, &right, true, obj([("fuel_used", Value::Int(1))]), "executor");
    let i = l.push(T0 + 21, r_bad);
    l.note(i, "inputs in the wrong order: inputs_root mismatch");
    // Another deployment.
    let st_dep = statement(&Deployment::local("elsewhere"), &pid, &cid, 1, "check", &ins, &right);
    let (r_dep, _) = result(k, &st_dep, &right, true, obj([("fuel_used", Value::Int(1))]), "executor");
    let i = l.push(T0 + 22, r_dep);
    l.note(i, "statement names another deployment");
    // Signed by someone other than the executor field.
    let st = statement(&l.dep, &pid, &cid, 1, "check", &ins, &right);
    let mut forged = result(k, &st, &right, true, obj([("fuel_used", Value::Int(1))]), "executor").0;
    forged.as_obj_mut().unwrap().insert("executor".into(), s(&k.kid("intruder")));
    let i = l.push(T0 + 23, forged);
    l.note(i, "executor field does not match the signer");
    // Late result: case 1's step period ends at +610.
    let (late, _) = result(k, &st, &wrong, true, obj([("fuel_used", Value::Int(1))]), "executor");
    let i = l.push(T0 + 700, late);
    l.note(i, "after the step period: refused; case 1 is stalled");
    // Case 2 has max_rounds = 1: a challenge is still admissible in the last round.
    let (ch, _) = challenge(k, &cid2, 1, "check", &rito::d("step-result", &envelope::container::unsigned_record(&r_other, "sig", "sig_set")), &wrong, 1);
    let i = l.push(T0 + 800, ch);
    l.note(i, "admissible in the last round; nobody adjudicates, silence rejects at +1400 and the window ends at +4220");
    let i = l.push(T0 + 20 + 3600 * 3, consume(k, &cid2, "approve"));
    l.note(i, "case 2 final; consumed");
    let mut want = vec![true; nkeys];
    want.extend([true, true, false, true, true, false, false, false, false, true, true]);
    Built {
        name: "04-negatives",
        about: "Duplicate case, wrong inputs root, wrong deployment, forged executor, late result, a silent challenge in the last round.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case_1", cid), ("case_2", cid2)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case_1", "expired"), ("case_2", "final")],
    }
}

fn scenario_two_steps_e4(k: &Keys) -> Built {
    let (art, _) = artifact("milestone_payout.wasm");
    let mut l = L::new("payout");
    let nkeys = base(k, &mut l);
    let sign_off = committee_keys(k, &["judge_a", "judge_b", "judge_c"], 2);
    let pv = procedure(
        k,
        "milestone-payout",
        1,
        vec![input_decl("contract", "record", "demo.contract/1", false), input_decl("delivery", "record", "demo.delivery/1", false)],
        vec![
            step("payout", "E2", e2_program(&art), &["contract", "delivery"], "demo.payout/1", None, obj([("route", s("committee")), ("committee", sign_off.get("committee").unwrap().clone())])),
            step("sign-off", "E4", sign_off.clone(), &["payout"], "demo.sign-off/1", None, Value::Null),
        ],
        "sign-off",
        timing(600, 1800, 300, 2, 1),
        Some("10"),
        "reject",
        vec![obj([("socket", s("pay")), ("payload_step", s("payout")), ("schema", s("demo.payout/1")), ("lifetime_seconds", Value::Int(86400))])],
        None,
        "maintainer",
    );
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv);
    let contract = j(r#"{"schema":"demo.contract/1","total":"1000000","milestones":[{"id":"design","share_bp":2500},{"id":"build","share_bp":7500}]}"#);
    let delivery = j(r#"{"schema":"demo.delivery/1","completed":["design"]}"#);
    let (cv, cid) = case(k, &l.dep, &pid, vec![("contract", contract.clone()), ("delivery", delivery.clone())], 6);
    l.push(T0 + 10, cv);
    let payout = j(r#"{"completed":["design"],"payout":"250000","refund":"750000"}"#);
    let st1 = statement(&l.dep, &pid, &cid, 1, "payout", &[exec::input_commitment(&contract), exec::input_commitment(&delivery)], &payout);
    let run = exec::run_e2(&artifact("milestone_payout.wasm").1, &[("contract".into(), contract.clone()), ("delivery".into(), delivery.clone())], 10_000_000);
    assert_eq!(run.output, payout, "the payout program decides the reference inputs");
    let (r1, _) = result(k, &st1, &payout, true, obj([("fuel_used", Value::Int(run.fuel_used as i64))]), "executor");
    l.push(T0 + 20, r1);
    let decision = j(r#"{"signed_off":true}"#);
    let st2 = statement(&l.dep, &pid, &cid, 1, "sign-off", &[exec::output_digest(&payout)], &decision);
    let dd = exec::output_digest(&decision);
    let ev_short = votes(k, &st2.id(), &[("judge_a", &dd)]);
    let (r2a, _) = result(k, &st2, &decision, true, ev_short, "executor");
    let i = l.push(T0 + 30, r2a);
    l.note(i, "one vote is below the threshold of 2");
    let ev_outsider = votes(k, &st2.id(), &[("judge_a", &dd), ("judge_b", &dd), ("intruder", &dd)]);
    let (r2b, _) = result(k, &st2, &decision, true, ev_outsider, "executor");
    let i = l.push(T0 + 35, r2b);
    l.note(i, "refused: a vote from outside the committee invalidates the evidence, even with two valid votes");
    let ev = votes(k, &st2.id(), &[("judge_a", &dd), ("judge_c", &dd), ("judge_b", &exec::output_digest(&j(r#"{"signed_off":false}"#)))]);
    let (r2, _) = result(k, &st2, &decision, true, ev, "executor");
    let i = l.push(T0 + 40, r2);
    l.note(i, "2 of 3 sign off, 1 dissent recorded; window opens at +40");
    let i = l.push(T0 + 40 + 1800, consume(k, &cid, "pay"));
    l.note(i, "final at +1840; the payout consequence is used");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, false, false, true, true]);
    Built {
        name: "05-two-steps-e4",
        about: "E2 payout then an E4 fixed-key sign-off with a dissent; the consequence pays the E2 output.",
        ledger: l,
        artifacts: vec![art],
        test_root: false,
        cases: vec![("case", cid)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case", "final")],
    }
}

fn scenario_e1(k: &Keys) -> Built {
    let mut l = L::new("e1");
    let nkeys = base(k, &mut l);
    let (vk_bytes, pk) = circuit::setup(true);
    let key = hex(&sha256(&vk_bytes));
    let layout = arr([obj([("field", s("claim")), ("pointer", s("/y"))])]);
    let pv = procedure(
        k,
        "square-root",
        1,
        vec![input_decl("claim", "record", "demo.claim/1", false)],
        vec![step("prove", "E1", obj([("system", s("groth16-bn254")), ("key", s(&key))]), &["claim"], "demo.proven/1", Some(layout.clone()), Value::Null)],
        "prove",
        timing(600, 0, 0, 1, 1),
        None,
        "reject",
        vec![],
        None,
        "maintainer",
    );
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv);
    let claim = j(r#"{"schema":"demo.claim/1","y":"1522756"}"#); // 1234^2
    let (cv, cid) = case(k, &l.dep, &pid, vec![("claim", claim.clone())], 7);
    l.push(T0 + 10, cv);
    let out = j(r#"{"proven":true}"#);
    let st = statement(&l.dep, &pid, &cid, 1, "prove", &[exec::input_commitment(&claim)], &out);
    let proof = circuit::prove(&pk, &st.id(), 1522756, 1234);
    // A proof for another statement (replay from another case) fails.
    let other = Statement { case: Id::parse(&format!("sha256:{}", "0".repeat(64))).unwrap(), ..st.clone() };
    let replay = circuit::prove(&pk, &other.id(), 1522756, 1234);
    let ev = |p: &[u8]| obj([("proof", s(&b64(p))), ("verifying_key", s(&b64(&vk_bytes)))]);
    let (bad, _) = result(k, &st, &out, true, ev(&replay), "executor");
    let i = l.push(T0 + 20, bad);
    l.note(i, "a proof bound to another statement id is refused");
    let (good, _) = result(k, &st, &out, true, ev(&proof), "executor");
    let i = l.push(T0 + 21, good);
    l.note(i, "accepted; window 0, so final immediately");
    // A procedure whose verifying key has an input point at infinity.
    let inf = circuit::infinity_vk(&vk_bytes);
    let pv2 = procedure(
        k,
        "square-root",
        2,
        vec![input_decl("claim", "record", "demo.claim/1", false)],
        vec![step("prove", "E1", obj([("system", s("groth16-bn254")), ("key", s(&hex(&sha256(&inf))))]), &["claim"], "demo.proven/1", Some(layout), Value::Null)],
        "prove",
        timing(600, 0, 0, 1, 1),
        None,
        "reject",
        vec![],
        Some(&pid),
        "maintainer",
    );
    let pid2 = proc_id(&pv2);
    l.push(T0 + 30, pv2);
    let (cv2, cid2) = case(k, &l.dep, &pid2, vec![("claim", claim.clone())], 8);
    l.push(T0 + 31, cv2);
    let st2 = statement(&l.dep, &pid2, &cid2, 1, "prove", &[exec::input_commitment(&claim)], &out);
    let proof2 = circuit::prove(&pk, &st2.id(), 1522756, 1234);
    let (r2, _) = result(k, &st2, &out, true, obj([("proof", s(&b64(&proof2))), ("verifying_key", s(&b64(&inf)))]), "executor");
    let i = l.push(T0 + 40, r2);
    l.note(i, "verifying key with an input point at infinity: refused");
    let mut want = vec![true; nkeys];
    want.extend([true, true, false, true, true, true, false]);
    Built {
        name: "06-e1-groth16",
        about: "E1 Groth16: the verifier builds public inputs from the statement id and the claim; a replayed proof fails; an infinity input point is refused.",
        ledger: l,
        artifacts: vec![],
        test_root: false,
        cases: vec![("case", cid), ("case_infinity", cid2)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case", "final"), ("case_infinity", "expired")],
    }
}

fn scenario_e3(k: &Keys, nitro: &Value) -> Built {
    let mut l = L::new("e3");
    let nkeys = base(k, &mut l);
    let measurement = nitro.get("measurement").and_then(Value::as_str).unwrap().to_string();
    let pv = procedure(
        k,
        "attested-check",
        1,
        vec![input_decl("claim", "record", "demo.claim/1", false)],
        vec![step(
            "run",
            "E3",
            obj([("attestation", s("aws-nitro/1")), ("measurements", arr([s(&measurement)])), ("artifact", s(&"ab".repeat(32)))]),
            &["claim"],
            "demo.result/1",
            None,
            Value::Null,
        )],
        "run",
        timing(600, 60, 0, 1, 1),
        None,
        "reject",
        vec![],
        None,
        "maintainer",
    );
    let pid = proc_id(&pv);
    l.push(T0 + 1, pv);
    let claim = j(r#"{"schema":"demo.claim/1","y":"4"}"#);
    let (cv, cid) = case(k, &l.dep, &pid, vec![("claim", claim.clone())], 9);
    l.push(T0 + 10, cv);
    let out = j(r#"{"ok":true}"#);
    let st = statement(&l.dep, &pid, &cid, 1, "run", &[exec::input_commitment(&claim)], &out);
    let sid = st.id();
    let ev_doc = b64_decode_strict(nitro.get("enclave_key").and_then(Value::as_str).unwrap()).unwrap();
    let enc = k.sk("enclave");
    let att = envelope::attestation::AttestationRecord {
        att_type: "aws-nitro/1".into(),
        subject: sid.clone(),
        binding: envelope::attestation::Binding::EnclaveKey,
        evidence: ev_doc,
        enclave_sig: Some(enc.sign_raw(&message(&envelope::digest::Domain::envelope(), "enclave-sig", &sid)).to_vec()),
    };
    let entry = obj([("attestation", att.to_value()), ("enclave_sig", s(&b64(&enc.sign_raw(&message(&rito::domain(), "enclave-statement", &sid)))))]);
    let bad_entry = obj([("attestation", att.to_value()), ("enclave_sig", s(&b64(&enc.sign_raw(&message(&rito::domain(), "enclave-statement", &cid)))))]);
    let (r_bad, _) = result(k, &st, &out, true, obj([("entries", arr([bad_entry]))]), "executor");
    let i = l.push(T0 + 20, r_bad);
    l.note(i, "enclave signed another statement: refused");
    let (r, _) = result(k, &st, &out, true, obj([("entries", arr([entry]))]), "executor");
    let i = l.push(T0 + 21, r);
    l.note(i, "accepted under the Nitro test root; final 60 s later");
    let mut want = vec![true; nkeys];
    want.extend([true, true, false, true]);
    Built {
        name: "07-e3-attested",
        about: "E3 with a synthetic AWS Nitro document (test root): the enclave key must sign the Rito statement.",
        ledger: l,
        artifacts: vec![],
        test_root: true,
        cases: vec![("case", cid)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("case", "final")],
    }
}

fn admission_procedure(k: &Keys, name: &str) -> Value {
    judged_procedure(k, name, "rito.admission/1")
}

/// A one-step E4 procedure (fixed judges, 2 of 3) whose outcome has schema `output`.
fn judged_procedure(k: &Keys, name: &str, output: &str) -> Value {
    procedure(
        k,
        name,
        1,
        vec![input_decl("request", "record", "demo.request/1", false)],
        vec![step("decide", "E4", committee_keys(k, &["judge_a", "judge_b", "judge_c"], 2), &["request"], output, None, Value::Null)],
        "decide",
        timing(600, 0, 0, 1, 1),
        None,
        "reject",
        vec![],
        None,
        "maintainer",
    )
}

/// Run a one-step E4 (fixed judges) case that outputs `out`.
fn e4_case(k: &Keys, l: &mut L, pid: &Id, request: Value, out: &Value, t: i64, nonce: u8) -> Id {
    let (cv, cid) = case(k, &l.dep, pid, vec![("request", request.clone())], nonce);
    l.push(t, cv);
    let st = statement(&l.dep, pid, &cid, 1, "decide", &[exec::input_commitment(&request)], out);
    let dd = exec::output_digest(out);
    let (r, _) = result(k, &st, out, true, votes(k, &st.id(), &[("judge_a", &dd), ("judge_b", &dd)]), "executor");
    l.push(t + 1, r);
    cid
}

fn scenario_vset(k: &Keys) -> Built {
    let mut l = L::new("vset");
    let nkeys = base(k, &mut l);
    let adm = admission_procedure(k, "admission");
    let rem = judged_procedure(k, "removal", "rito.removal/1");
    let (adm_id, rem_id) = (proc_id(&adm), proc_id(&rem));
    l.push(T0 + 1, adm);
    l.push(T0 + 1, rem);
    let vs = sign(
        &obj([
            ("schema", s("rito.vset/1")),
            ("name", s("demo-validators")),
            ("admission", s(adm_id.as_str())),
            ("removal", s(rem_id.as_str())),
            ("recheck_seconds", Value::Int(30 * 86400)),
            ("caps", obj([("max_share_per_group_bp", Value::Int(4000)), ("min_groups", Value::Int(2))])),
            ("diversity", obj([("min_vendors", Value::Int(1)), ("min_sites", Value::Int(2))])),
        ]),
        &[k.sk("maintainer")],
    );
    let vs_id = rito::d("vset", &envelope::container::unsigned_record(&vs, "sig", "sig_set"));
    l.push(T0 + 2, vs);
    let groups = [("op_1", "g1", "s1"), ("op_2", "g1", "s1"), ("op_3", "g2", "s2"), ("op_4", "g2", "s2"), ("op_5", "g3", "s3")];
    for (n, (op, g, site)) in groups.iter().enumerate() {
        let out = obj([
            ("set", s(vs_id.as_str())),
            ("operator", s(&k.kid(op))),
            ("group", s(g)),
            ("vendor", s("vendor-x")),
            ("site", s(site)),
            ("stake", Value::Null),
            ("admit", Value::Bool(true)),
        ]);
        e4_case(k, &mut l, &adm_id, obj([("schema", s("demo.request/1")), ("operator", s(op))]), &out, T0 + 10 + n as i64 * 10, 20 + n as u8);
    }
    // A case whose E4 step uses the set: size 3, threshold 2.
    let pv = procedure(
        k,
        "panel",
        1,
        vec![input_decl("question", "record", "demo.question/1", false)],
        vec![step("vote", "E4", obj([("committee", obj([("set", s(vs_id.as_str())), ("size", Value::Int(3)), ("threshold", Value::Int(2))]))]), &["question"], "demo.answer/1", None, Value::Null)],
        "vote",
        timing(3600, 0, 0, 1, 1),
        None,
        "reject",
        vec![],
        None,
        "maintainer",
    );
    let pid = proc_id(&pv);
    l.push(T0 + 100, pv);
    let q = j(r#"{"schema":"demo.question/1","text":"approve?"}"#);
    let (cv, cid) = case(k, &l.dep, &pid, vec![("question", q.clone())], 40);
    l.push(T0 + 110, cv);
    // The binding draws the committee in a later entry.
    let beacon = modules::local_beacon("vset-draw");
    let purpose = "step:vote:1";
    let sd = modules::seed("rito/v1/committee", cid.as_str(), purpose, &envelope::digest::unhex(&beacon).unwrap());
    // Recompute the expected draw after replaying prior entries.
    let mut w = World::new(l.dep.clone());
    for e in &l.entries {
        w.apply(e);
    }
    w.advance_all(T0 + 120);
    let set = w.vsets[&vs_id].clone();
    let eligible = modules::members_at(&w, &set, T0 + 110);
    let (sel, order) = modules::draw(&eligible, &sd, 3, &set).unwrap();
    let names = |kid: &str| ["op_1", "op_2", "op_3", "op_4", "op_5"].into_iter().find(|n| k.kid(n) == kid).unwrap();
    let draw = obj([
        ("schema", s("rito.committee/1")),
        ("case", s(cid.as_str())),
        ("purpose", s(purpose)),
        ("set", s(vs_id.as_str())),
        ("members", arr(sel.iter().map(|m| s(&m.operator)))),
        ("beacon_round", Value::Int(1)),
        ("beacon", s(&beacon)),
        ("drawn_at", s(&format_timestamp(T0 + 120))),
    ]);
    let committee_record = rito::d("committee", &draw);
    l.bind(T0 + 120, draw.clone());
    let mut forged = draw.clone();
    let mut fm: Vec<Value> = sel.iter().map(|m| s(&m.operator)).collect();
    fm[0] = s(&order.iter().find(|m| !sel.contains(m)).unwrap().operator);
    forged.as_obj_mut().unwrap().insert("members".into(), arr(fm));
    let i = l.bind(T0 + 121, forged);
    l.note(i, "a draw with a substituted member is refused (also: already drawn)");
    // The first drawn member recuses; the next eligible member in order replaces them.
    let first = names(&sel[0].operator);
    let rec = sign(&obj([("schema", s("rito.recusal/1")), ("committee", s(committee_record.as_str())), ("member", s(&sel[0].operator)), ("reason", s("conflict of interest"))]), &[k.sk(first)]);
    let i = l.push(T0 + 130, rec);
    l.note(i, "recusal with replacement");
    w.apply(&Entry { time: T0 + 120, origin: Origin::Binding, record: draw });
    w.apply(&Entry { time: T0 + 130, origin: Origin::Submitted, record: l.entries.last().unwrap().record.clone() });
    let members = w.committees[&(cid.clone(), purpose.to_string())].members.clone();
    let ans = j(r#"{"answer":"yes"}"#);
    let st = statement(&l.dep, &pid, &cid, 1, "vote", &[exec::input_commitment(&q)], &ans);
    let dd = exec::output_digest(&ans);
    let outsider = names(&sel[0].operator);
    let (r_bad, _) = result(k, &st, &ans, true, votes(k, &st.id(), &[(outsider, &dd), (names(&members[1]), &dd)]), "executor");
    let i = l.push(T0 + 140, r_bad);
    l.note(i, "a recused member's vote is refused");
    let (r, _) = result(k, &st, &ans, true, votes(k, &st.id(), &[(names(&members[0]), &dd), (names(&members[1]), &dd)]), "executor");
    let i = l.push(T0 + 150, r);
    l.note(i, "two drawn members agree: accepted and final (window 0)");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true]);
    want.extend([true; 10]);
    want.extend([true, true, true, false, true, false, true]);
    Built {
        name: "08-vset-committee",
        about: "Validator set from admission outcomes; caps per group; a beacon draw verified by recomputation; recusal and replacement; only drawn members vote.",
        ledger: l,
        artifacts: vec![],
        test_root: false,
        cases: vec![("panel", cid)],
        roles: vec![],
        want_entries: want,
        want_states: vec![("panel", "final")],
    }
}

fn scenario_roles_sample_supersede(k: &Keys) -> Built {
    let mut l = L::new("roles");
    let nkeys = base(k, &mut l);
    let rp = judged_procedure(k, "role-check", "rito.role-outcome/1");
    let rp_id = proc_id(&rp);
    l.push(T0 + 1, rp);
    let role = sign(&obj([("schema", s("rito.role/1")), ("name", s("demo-role")), ("procedure", s(rp_id.as_str())), ("validity_seconds", Value::Int(1000))]), &[k.sk("maintainer")]);
    let role_id = rito::d("role", &envelope::container::unsigned_record(&role, "sig", "sig_set"));
    l.push(T0 + 2, role);
    // A role must point to a procedure whose outcome is rito.role-outcome/1 (sec. 11.1).
    let np = admission_procedure(k, "not-a-role");
    let np_id = proc_id(&np);
    l.push(T0 + 3, np);
    let bad_role = sign(&obj([("schema", s("rito.role/1")), ("name", s("bad-role")), ("procedure", s(np_id.as_str())), ("validity_seconds", Value::Int(1000))]), &[k.sk("maintainer")]);
    let i = l.push(T0 + 4, bad_role);
    l.note(i, "refused: the procedure's outcome step does not output rito.role-outcome/1");
    let o = |holds: bool| obj([("subject", s("subject-1")), ("holds", Value::Bool(holds)), ("attributes", obj([("basis", s("demo"))]))]);
    e4_case(k, &mut l, &rp_id, obj([("schema", s("demo.request/1")), ("n", Value::Int(1))]), &o(true), T0 + 10, 50);
    // Two cases final at the same time, disagreeing: the answer is unknown.
    {
        let r2 = obj([("schema", s("demo.request/1")), ("n", Value::Int(2))]);
        let r3 = obj([("schema", s("demo.request/1")), ("n", Value::Int(3))]);
        let (c2, c2id) = case(k, &l.dep, &rp_id, vec![("request", r2.clone())], 51);
        let (c3, c3id) = case(k, &l.dep, &rp_id, vec![("request", r3.clone())], 52);
        l.push(T0 + 2000, c2);
        l.push(T0 + 2000, c3);
        for (cid, req, out) in [(c2id, r2, o(true)), (c3id, r3, o(false))] {
            let st = statement(&l.dep, &rp_id, &cid, 1, "decide", &[exec::input_commitment(&req)], &out);
            let dd = exec::output_digest(&out);
            let (r, _) = result(k, &st, &out, true, votes(k, &st.id(), &[("judge_a", &dd), ("judge_b", &dd)]), "executor");
            let i = l.push(T0 + 2001, r);
            l.note(i, "two role cases final at the same time and disagreeing: the answer is unknown");
        }
    }
    // A sample drawn by the binding.
    let cands: Vec<String> = (1..=8).map(|i| format!("company-{i}")).collect();
    let ids: Vec<Id> = cands.iter().map(|c| rito::d("candidate", &s(c))).collect();
    let root = envelope::merkle::counted_root(&rito::domain(), &ids).unwrap();
    let beacon = modules::local_beacon("sample");
    let sd = modules::seed("rito/v1/sample", root.as_str(), "audit-2026q1", &envelope::digest::unhex(&beacon).unwrap());
    let mut order = cands.clone();
    order.sort_by_key(|c| {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(sd);
        h.update(c.as_bytes());
        <[u8; 32]>::from(h.finalize())
    });
    let mk = |sel: &[String]| {
        obj([
            ("schema", s("rito.sample/1")),
            ("purpose", s("audit-2026q1")),
            ("candidates", arr(cands.iter().map(|c| s(c)))),
            ("candidates_root", s(root.as_str())),
            ("size", Value::Int(3)),
            ("beacon_round", Value::Int(7)),
            ("beacon", s(&beacon)),
            ("selected", arr(sel.iter().map(|c| s(c)))),
        ])
    };
    l.bind(T0 + 3000, mk(&order[..3]));
    let mut wrong = order[..3].to_vec();
    wrong[2] = order[5].clone();
    let i = l.bind(T0 + 3001, mk(&wrong));
    l.note(i, "a sample with a swapped subject is refused");
    let i = l.push(T0 + 3002, mk(&order[..3]));
    l.note(i, "only the binding emits samples");
    // Supersession: same maintainer accepted, another maintainer refused.
    let v2 = procedure(k, "role-check", 2, vec![input_decl("request", "record", "demo.request/1", false)], vec![step("decide", "E4", committee_keys(k, &["judge_a", "judge_b", "judge_c"], 2), &["request"], "rito.role-outcome/1", None, Value::Null)], "decide", timing(600, 0, 0, 1, 1), None, "reject", vec![], Some(&rp_id), "maintainer");
    l.push(T0 + 3100, v2);
    let v3 = procedure(k, "role-check", 3, vec![input_decl("request", "record", "demo.request/1", false)], vec![step("decide", "E4", committee_keys(k, &["judge_a", "judge_b", "judge_c"], 2), &["request"], "rito.role-outcome/1", None, Value::Null)], "decide", timing(600, 0, 0, 1, 1), None, "reject", vec![], Some(&rp_id), "intruder");
    let i = l.push(T0 + 3101, v3);
    l.note(i, "another maintainer cannot supersede");
    let mut want = vec![true; nkeys];
    want.extend([true, true, true, false]);
    want.extend([true; 6]);
    want.extend([true, false, false, true, false]);
    Built {
        name: "09-roles-sample-supersede",
        about: "Role queries over case outcomes (latest wins, ties give unknown, validity expires); a beacon sample; supersession by the same maintainer only.",
        ledger: l,
        artifacts: vec![],
        test_root: false,
        cases: vec![],
        roles: vec![
            (role_id.clone(), "subject-1".into(), T0 + 5),
            (role_id.clone(), "subject-1".into(), T0 + 500),
            (role_id.clone(), "subject-1".into(), T0 + 1500),
            (role_id.clone(), "subject-1".into(), T0 + 2500),
            (role_id.clone(), "subject-2".into(), T0 + 500),
        ],
        want_entries: want,
        want_states: vec![],
    }
}

fn replay(b: &Built, nitro_root: &[u8]) -> World {
    let mut w = World::new(b.ledger.dep.clone());
    if b.test_root {
        w.attestation = AttestationConfig { nitro_roots: vec![envelope::nitro::aws_root_der(), nitro_root.to_vec()] };
    }
    for a in &b.artifacts {
        let name = if artifact("approval_checklist.wasm").0 == *a { "approval_checklist.wasm" } else { "milestone_payout.wasm" };
        w.artifacts.insert(a.clone(), artifact(name).1);
    }
    for e in &b.ledger.entries {
        w.apply(e);
    }
    w
}

fn expect(b: &Built, w: &mut World) -> Value {
    // Advance to the final query time: one day after the last entry.
    let last = b.ledger.entries.last().unwrap().time;
    let mut cases = BTreeMap::new();
    w.advance_all(last + 86400 * 7);
    for (label, id) in &b.cases {
        let c = &w.cases[id];
        let rep = w.report(id);
        cases.insert(
            label.to_string(),
            obj([
                ("id", s(id.as_str())),
                ("state", rep.get("state").unwrap().clone()),
                ("round", Value::Int(c.round as i64)),
                ("outcome", rep.get("outcome").unwrap().clone()),
                ("finality", w.finality(id).unwrap_or(Value::Null)),
                ("bonds", arr(c.bonds.iter().map(|(ch, e, t)| obj([("challenge", s(ch.as_str())), ("event", s(e)), ("at", s(&format_timestamp(*t)))])))),
                ("consumed", arr(c.consumed.iter().map(|x| s(x)))),
                ("consequences", Value::Obj(w.procedures[&c.procedure].consequences.iter().filter_map(|sk| w.consequence(id, &sk.socket).map(|v| (sk.socket.clone(), v))).collect())),
            ]),
        );
    }
    let roles: Vec<Value> = b
        .roles
        .iter()
        .map(|(r, subj, t)| {
            let a = modules::role_holds(w, r, subj, *t);
            obj([("role", s(r.as_str())), ("subject", s(subj)), ("at", s(&format_timestamp(*t))), ("answer", s(match a { Some(true) => "true", Some(false) => "false", None => "unknown" }))])
        })
        .collect();
    obj([
        ("entries", arr(w.outcomes.iter().map(|o| Value::Bool(o.accepted)))),
        ("cases", Value::Obj(cases)),
        ("roles", arr(roles)),
        ("query_time", s(&format_timestamp(last + 86400 * 7))),
    ])
}

fn ledger_value(b: &Built) -> Value {
    obj([
        ("about", s(b.about)),
        ("deployment", b.ledger.dep.to_value()),
        ("artifacts", arr(b.artifacts.iter().map(|a| s(a)))),
        ("nitro_test_root", Value::Bool(b.test_root)),
        (
            "entries",
            arr(b.ledger.entries.iter().enumerate().map(|(i, e)| {
                let note = b.ledger.notes.iter().find(|(n, _)| *n == i).map(|(_, t)| s(t)).unwrap_or(Value::Null);
                obj([
                    ("time", s(&format_timestamp(e.time))),
                    ("origin", s(match e.origin {
                        Origin::Binding => "binding",
                        Origin::Submitted => "submitted",
                    })),
                    ("record", e.record.clone()),
                    ("note", note),
                ])
            })),
        ),
    ])
}

/// Two frames of 40,000 locals each: entering the second exceeds the 65,536-entry value stack.
fn value_stack_wat() -> String {
    let locals = " i64".repeat(40_000);
    format!(r#"(module (func $inner (local{locals})) (func (export "f") (local{locals}) call $inner))"#)
}

fn wasm_vectors() -> Value {
    let vs = value_stack_wat();
    // Exact fuel and failure reasons for small modules (spec sec. 5.3).
    let cases: Vec<(&str, &str, &str, Vec<u64>, u64)> = vec![
        ("add", r#"(module (func (export "f") (result i32) i32.const 1 i32.const 2 i32.add))"#, "f", vec![], 100),
        ("add-out-of-fuel", r#"(module (func (export "f") (result i32) i32.const 1 i32.const 2 i32.add))"#, "f", vec![], 3),
        ("loop-sum", r#"(module (func (export "f") (param i32) (result i32) (local i32) block loop local.get 0 i32.eqz br_if 1 local.get 1 local.get 0 i32.add local.set 1 local.get 0 i32.const 1 i32.sub local.set 0 br 0 end end local.get 1))"#, "f", vec![10], 10_000),
        ("if-then", r#"(module (func (export "f") (param i32) (result i32) local.get 0 if (result i32) i32.const 10 else i32.const 20 end))"#, "f", vec![1], 100),
        ("if-else", r#"(module (func (export "f") (param i32) (result i32) local.get 0 if (result i32) i32.const 10 else i32.const 20 end))"#, "f", vec![0], 100),
        ("br-table", r#"(module (func (export "f") (param i32) (result i32) block block block local.get 0 br_table 0 1 2 end i32.const 100 return end i32.const 200 return end i32.const 300))"#, "f", vec![1], 100),
        ("div-zero", r#"(module (func (export "f") (param i32 i32) (result i32) local.get 0 local.get 1 i32.div_s))"#, "f", vec![1, 0], 100),
        ("div-overflow", r#"(module (func (export "f") (param i32 i32) (result i32) local.get 0 local.get 1 i32.div_s))"#, "f", vec![0x8000_0000, 0xffff_ffff], 100),
        ("rem-s", r#"(module (func (export "f") (param i32 i32) (result i32) local.get 0 local.get 1 i32.rem_s))"#, "f", vec![(-7i32) as u32 as u64, 2], 100),
        ("oob", r#"(module (memory 1) (func (export "f") (result i32) i32.const 65535 i32.load))"#, "f", vec![], 100),
        ("grow-ok", r#"(module (memory 1 2) (func (export "f") (param i32) (result i32) local.get 0 memory.grow))"#, "f", vec![1], 100),
        ("grow-fail", r#"(module (memory 1 2) (func (export "f") (param i32) (result i32) local.get 0 memory.grow))"#, "f", vec![5], 100),
        ("fill", r#"(module (memory 1) (func (export "f") (param i32) i32.const 0 i32.const 7 local.get 0 memory.fill))"#, "f", vec![130], 100),
        ("copy", r#"(module (memory 1) (func (export "f") (param i32) i32.const 100 i32.const 0 local.get 0 memory.copy))"#, "f", vec![64], 100),
        ("recursion", r#"(module (func (export "f") (param i32) (result i32) local.get 0 call 1) (func (param i32) (result i32) local.get 0 call 1))"#, "f", vec![1], u64::MAX >> 1),
        ("unreachable", r#"(module (func (export "f") unreachable))"#, "f", vec![], 100),
        ("rotl-shifts", r#"(module (func (export "f") (param i64) (result i64) local.get 0 i64.const 68 i64.rotl local.get 0 i64.const 3 i64.shr_s i64.xor))"#, "f", vec![0x8000_0000_0000_0001], 100),
        ("sign-ext", r#"(module (func (export "f") (param i32) (result i64) local.get 0 i32.extend8_s i64.extend_i32_s))"#, "f", vec![0x80], 100),
        ("typed-select", r#"(module (func (export "f") (param i32) (result i32) i32.const 7 i32.const 9 local.get 0 select (result i32)))"#, "f", vec![0], 100),
        ("global-i32-negative", r#"(module (global i32 (i32.const -1)) (func (export "f") (result i32) global.get 0))"#, "f", vec![], 100),
        ("value-stack-locals", vs.as_str(), "f", vec![], 100),
    ];
    let refused = [
        ("float", r#"(module (func (result f32) f32.const 1.0))"#),
        ("import", r#"(module (import "env" "x" (func)))"#),
        ("start", r#"(module (func) (start 0))"#),
        ("simd", r#"(module (func (result v128) v128.const i32x4 0 0 0 0))"#),
        ("externref-param", r#"(module (func (param externref)))"#),
        ("funcref-local", r#"(module (func (local funcref)))"#),
        ("element-out-of-table", r#"(module (table 1 funcref) (func) (elem (i32.const 1) 0))"#),
    ];
    let run = |src: &str, f: &str, args: &[u64], fuel: u64| -> Value {
        let m = wasm_det::Module::load(&wat::parse_str(src).unwrap()).unwrap();
        let mut inst = wasm_det::Instance::new(&m, fuel).unwrap();
        let r = inst.call_export(f, args);
        obj([
            ("result", match r {
                Ok(v) => arr(v.into_iter().map(|x| s(&x.to_string()))),
                Err(t) => obj([("trap", s(&t.reason()))]),
            }),
            ("fuel_used", s(&inst.fuel_used.to_string())),
        ])
    };
    obj([
        (
            "calls",
            arr(cases.iter().map(|(name, src, f, args, fuel)| {
                obj([
                    ("name", s(name)),
                    ("module_b64", s(&b64(&wat::parse_str(src).unwrap()))),
                    ("export", s(f)),
                    ("args", arr(args.iter().map(|a| s(&a.to_string())))),
                    ("fuel", s(&fuel.to_string())),
                    ("expect", run(src, f, args, *fuel)),
                ])
            })),
        ),
        ("refused", arr(refused.iter().map(|(name, src)| {
            let bytes = wat::parse_str(src).unwrap();
            assert!(wasm_det::Module::load(&bytes).is_err(), "{name}");
            obj([("name", s(name)), ("module_b64", s(&b64(&bytes)))])
        }))),
        (
            "programs",
            arr(["approval_checklist.wasm", "milestone_payout.wasm"].iter().map(|n| {
                let (h, bytes) = artifact(n);
                let (ins, fuel): (Vec<(String, Value)>, u64) = if n.starts_with("approval") {
                    (vec![("application".into(), j(r#"{"fields":{"name":"ACME Ltda","cnpj":"12345678000190","purpose":""},"amount":"150000"}"#)), ("rules".into(), j(r#"{"required_fields":["name","cnpj","purpose"],"max_amount":"100000"}"#))], 10_000_000)
                } else {
                    (vec![("contract".into(), j(r#"{"total":"1000000000000000000001","milestones":[{"id":"design","share_bp":2500},{"id":"build","share_bp":5000},{"id":"handover","share_bp":2500}]}"#)), ("delivery".into(), j(r#"{"completed":["build","design"]}"#))], 10_000_000)
                };
                let r = exec::run_e2(&bytes, &ins, fuel);
                let r_short = exec::run_e2(&bytes, &ins, 1000);
                obj([
                    ("artifact", s(&h)),
                    ("file", s(&format!("guests/artifacts/{n}"))),
                    ("inputs", Value::Obj(ins.into_iter().collect())),
                    ("max_fuel", s(&fuel.to_string())),
                    ("output", r.output),
                    ("fuel_used", s(&r.fuel_used.to_string())),
                    ("at_1000_fuel", obj([("output", r_short.output), ("fuel_used", s(&r_short.fuel_used.to_string()))])),
                ])
            })),
        ),
    ])
}

fn generate(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let k = Keys::new();
    let nitro_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testvectors/v1/fixtures/nitro-synthetic.json");
    let nitro = json::parse(&std::fs::read(&nitro_path).expect("self-contained synthetic Nitro fixture")).unwrap();
    let root = b64_decode_strict(nitro.get("test_root_der_b64").and_then(Value::as_str).unwrap()).unwrap();
    let scenarios = vec![
        scenario_approval_final(&k),
        scenario_challenge_upheld(&k),
        scenario_challenge_rejected_and_silence(&k),
        scenario_negatives(&k),
        scenario_two_steps_e4(&k),
        scenario_e1(&k),
        scenario_e3(&k, &nitro),
        scenario_vset(&k),
        scenario_roles_sample_supersede(&k),
        scenario_failure_and_last_round(&k),
        scenario_inputs_and_silence(&k),
        scenario_e1_risc0(&k),
    ];
    let mut files = vec![
        ("keys.json".to_string(), k.to_value()),
        ("wasm-det.json".to_string(), wasm_vectors()),
    ];
    for b in &scenarios {
        let mut w = replay(b, &root);
        let got: Vec<bool> = w.outcomes.iter().map(|o| o.accepted).collect();
        if got != b.want_entries {
            for (o, want) in w.outcomes.iter().zip(&b.want_entries) {
                if o.accepted != *want {
                    eprintln!("{} entry {} ({}): got {} want {}: {}", b.name, o.index, o.schema, o.accepted, want, o.reason);
                }
            }
            panic!("{}: entry outcomes differ from the intended ones ({} vs {})", b.name, got.len(), b.want_entries.len());
        }
        let ex = expect(b, &mut w);
        for (label, state) in &b.want_states {
            assert_eq!(ex.get("cases").unwrap().get(label).unwrap().get("state").and_then(Value::as_str), Some(*state), "{} {label}", b.name);
        }
        let mut v = ledger_value(b);
        v.as_obj_mut().unwrap().insert("expect".into(), ex);
        files.push((format!("ledgers/{}.json", b.name), v));
    }
    files.into_iter().map(|(n, v)| (dir.join(n), pretty::render(&v).into_bytes())).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("write") => {
            let dir = PathBuf::from(&args[2]);
            for (p, b) in generate(&dir) {
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, b).unwrap();
            }
            println!("wrote vectors to {}", dir.display());
        }
        Some("check") => {
            let dir = PathBuf::from(&args[2]);
            let mut bad = 0;
            for (p, b) in generate(&dir) {
                if std::fs::read(&p).ok().as_deref() != Some(&b[..]) {
                    eprintln!("differs: {}", p.display());
                    bad += 1;
                }
            }
            if bad > 0 {
                std::process::exit(1);
            }
            println!("all vectors reproduce");
        }
        Some("move-fixtures") => print!("{}", move_fixtures()),
        Some("risc0-expect") => {
            let k = Keys::new();
            let w = r0_world(&k);
            let (app, rules, right, _) = approval_inputs();
            let st = statement(&w.l.dep, &w.pid, &w.ca, 1, "check", &[exec::input_commitment(&app), exec::input_commitment(&rules)], &right);
            let j = obj([("artifact", s(&w.art)), ("max_fuel", Value::Int(10_000_000)), ("statement", s(st.id().as_str()))]);
            println!("{}", String::from_utf8(j.to_canonical()).unwrap());
        }
        Some("risc0-vk") => println!("{}", hex(&rito::risc0::verifying_key_compressed())),
        Some("risc0-job-move") => println!("{}", String::from_utf8(r0_job_move().to_canonical()).unwrap()),
        Some("risc0-job") => println!("{}", String::from_utf8(r0_job(&Keys::new()).to_canonical()).unwrap()),
        _ => eprintln!("usage: rito-vectors write <dir> | check <dir> | move-fixtures | risc0-job"),
    }
}

/// The runner job for the Move test world: deployment `sui:test` at package 0x0, the
/// fixture procedure and case ids, and the real approval inputs.
fn r0_job_move() -> Value {
    let dep = Deployment { chain: "sui:test".into(), package: format!("0x{}", "0".repeat(64)) };
    let (app, rules, _, _) = approval_inputs();
    let input = |n: &str, v: &Value| obj([("name", s(n)), ("kind", s("input")), ("value", v.clone()), ("salt", Value::Null)]);
    obj([
        ("deployment", s(dep.id().as_str())),
        ("procedure", s(Id::from_hash(sha256(b"proc-e2")).as_str())),
        ("case", s(Id::from_hash(sha256(b"case-r0")).as_str())),
        ("round", Value::Int(1)),
        ("step", s("check")),
        ("inputs", arr([input("application", &app), input("rules", &rules)])),
        ("output_salt", Value::Null),
        ("max_fuel", Value::Int(10_000_000)),
    ])
}

/// Constants for the Move tests: on-chain digests must equal the Rust engine's.
fn move_fixtures() -> String {
    let k = Keys::new();
    let hx = |b: &[u8]| hex(b);
    let h = |label: &str| sha256(label.as_bytes());
    let dep = Deployment { chain: "sui:test".into(), package: format!("0x{}", "0".repeat(64)) };
    let dep_id = dep.id();
    let idof = |b: [u8; 32]| Id::from_hash(b);
    let (proc_e2, case_1, c_app, c_rules) = (idof(h("proc-e2")), idof(h("case-1")), idof(h("commit-app")), idof(h("commit-rules")));
    let (wrong, right) = (idof(h("output-wrong")), idof(h("output-right")));
    let root2 = exec::inputs_root(&[c_app.clone(), c_rules.clone()]);
    let st = |p: &Id, c: &Id, round: u32, step: &str, root: &Id, out: &Id| Statement { deployment: dep_id.clone(), procedure: p.clone(), case: c.clone(), round, step: step.into(), inputs_root: root.clone(), output: out.clone() }.id();
    let chal = idof(h("challenge-1"));
    let fail_oof = exec::output_digest(&exec::failure_object("out-of-fuel"));
    let adj = exec::adjudication_statement(&dep_id, &case_1, 1, "check", &chal, &wrong);
    let vote = |who: &str, stmt: &Id, dec: &Id| hx(&k.sk(who).sign_raw(&message(&rito::domain(), "committee-sig", &exec::vote_digest(stmt, dec))));
    let (vk, pk) = circuit::stmt_only_setup();
    let (proc_e1, case_e1, c_claim) = (idof(h("proc-e1")), idof(h("case-e1")), idof(h("commit-claim")));
    let proven = idof(h("output-proven"));
    let st_e1 = st(&proc_e1, &case_e1, 1, "prove", &exec::inputs_root(std::slice::from_ref(&c_claim)), &proven);
    let proof = circuit::stmt_only_prove(&pk, &st_e1);
    let roots = [exec::inputs_root(&[]), exec::inputs_root(std::slice::from_ref(&c_app)), root2.clone(), exec::inputs_root(&[c_app.clone(), c_rules.clone(), c_claim.clone()])];
    let st_right = st(&proc_e2, &case_1, 1, "check", &root2, &right);
    let exec_sig = hx(&k.sk("executor").sign_raw(&message(&rito::domain(), "executor-statement", &st_right)));
    let intruder_sig = hx(&k.sk("intruder").sign_raw(&message(&rito::domain(), "executor-statement", &st_right)));
    // Validator set: five operators, admission outputs, a draw with a fixed beacon.
    let vset_id = idof(h("vset-1"));
    let ops = ["op_1", "op_2", "op_3", "op_4", "op_5"];
    let meta = [("g1", "s1"), ("g1", "s1"), ("g2", "s2"), ("g2", "s2"), ("g3", "s3")];
    let admission = |op: &str, g: &str, site: &str, admit: bool| {
        exec::output_digest(&obj([
            ("set", s(vset_id.as_str())),
            ("operator", s(&k.kid(op))),
            ("group", s(g)),
            ("vendor", s("vendor-x")),
            ("site", s(site)),
            ("stake", Value::Null),
            ("admit", Value::Bool(admit)),
        ]))
    };
    let removal_op5 = exec::output_digest(&obj([("set", s(vset_id.as_str())), ("operator", s(&k.kid("op_5"))), ("remove", Value::Bool(true))]));
    let set = modules::VSet { id: vset_id.clone(), admission: proc_e2.clone(), removal: proc_e2.clone(), recheck_seconds: 30 * 86400, max_share_per_group_bp: 4000, min_groups: 2, min_vendors: 1, min_sites: 2 };
    let members: Vec<modules::Member> = ops.iter().zip(meta).map(|(op, (g, site))| modules::Member { operator: k.kid(op), group: g.into(), vendor: "vendor-x".into(), site: site.into(), since: 0 }).collect();
    let (proc_panel, case_panel, c_q, answer) = (idof(h("proc-panel")), idof(h("case-panel")), idof(h("commit-question")), idof(h("output-answer")));
    let beacon = sha256(b"vset-draw");
    let purpose = "step:vote:1";
    let seed = modules::seed("rito/v1/committee", case_panel.as_str(), purpose, &beacon);
    let (sel, order) = modules::draw(&members, &seed, 3, &set).unwrap();
    // Recusal of the first drawn member and its replacement (spec sec. 11.3).
    let recused = sel[0].operator.clone();
    let mut after: Vec<String> = sel.iter().map(|m| m.operator.clone()).collect();
    after.remove(0);
    let cap = ((3i64 * set.max_share_per_group_bp) / 10_000).max(1) as usize;
    let groups: Vec<String> = order.iter().filter(|m| after.contains(&m.operator)).map(|m| m.group.clone()).collect();
    let repl = order.iter().find(|m| !after.contains(&m.operator) && m.operator != recused && groups.iter().filter(|g| **g == m.group).count() < cap).unwrap().operator.clone();
    after.insert(0, repl);
    let name_of = |kid: &str| *ops.iter().find(|n| k.kid(n) == kid).unwrap();
    let mut rec_msg = b"rito/v1/recusal\0".to_vec();
    rec_msg.extend(case_panel.as_str().as_bytes());
    rec_msg.extend(purpose.as_bytes());
    let rec_sig = hx(&k.sk(name_of(&recused)).sign_raw(&rec_msg));
    let st_panel = st(&proc_panel, &case_panel, 1, "vote", &exec::inputs_root(std::slice::from_ref(&c_q)), &answer);
    let pk_of = |n: &str| hx(k.sk(n).public().raw());

    let mut o = String::new();
    o.push_str("// Generated by `rito-vectors move-fixtures`: digests and signatures from the Rust engine.\n");
    o.push_str("#[test_only]\nmodule rito_core::fixtures;\n\n");
    let mut fns: Vec<(String, String)> = Vec::new();
    let mut c = |n: &str, v: String| {
        o.push_str(&format!("const {n}: vector<u8> = x\"{v}\";\n"));
        fns.push((n.to_lowercase(), n.to_string()));
    };
    c("DEPLOYMENT_ID", hx(&dep_id.hash_bytes()));
    for (n, v) in [("PROC_E2", &proc_e2), ("CASE_1", &case_1), ("C_APP", &c_app), ("C_RULES", &c_rules), ("WRONG", &wrong), ("RIGHT", &right), ("CHALLENGE_1", &chal), ("PROC_E1", &proc_e1), ("CASE_E1", &case_e1), ("C_CLAIM", &c_claim), ("PROVEN", &proven), ("FAIL_OOF", &fail_oof), ("ADJ_STMT", &adj), ("VSET_ID", &vset_id), ("PROC_PANEL", &proc_panel), ("CASE_PANEL", &case_panel), ("C_Q", &c_q), ("ANSWER", &answer), ("REMOVAL_OP5", &removal_op5)] {
        c(n, hx(&v.hash_bytes()));
    }
    for (i, r) in roots.iter().enumerate() {
        c(&format!("ROOT_{i}"), hx(&r.hash_bytes()));
    }
    c("ST_WRONG", hx(&st(&proc_e2, &case_1, 1, "check", &root2, &wrong).hash_bytes()));
    c("VOTE_DIGEST", hx(&exec::vote_digest(&adj, &right).hash_bytes()));
    for j in ["judge_a", "judge_b", "judge_c"] {
        c(&format!("PK_{}", j.to_uppercase()), pk_of(j));
        c(&format!("VOTE_{}", j.to_uppercase()), vote(j, &adj, &right));
        c(&format!("VOTE_FAIL_{}", j.to_uppercase()), vote(j, &adj, &fail_oof));
    }
    c("PK_EXECUTOR", pk_of("executor"));
    c("PK_INTRUDER", pk_of("intruder"));
    c("EXEC_SIG_RIGHT", exec_sig);
    c("INTRUDER_SIG_RIGHT", intruder_sig);
    c("E1_VK", hx(&vk));
    c("E1_PROOF", hx(&proof));
    c("E1_INFINITY_VK", hx(&circuit::infinity_vk(&vk)));
    c("BEACON", hx(&beacon));
    c("SEED_PANEL", hx(&seed));
    c("RECUSAL_SIG", rec_sig);
    for (n, (op, (g, site))) in ops.iter().zip(meta).enumerate() {
        c(&format!("PK_OP_{}", n + 1), pk_of(op));
        c(&format!("ADMIT_OP_{}", n + 1), hx(&admission(op, g, site, true).hash_bytes()));
        c(&format!("PANEL_VOTE_OP_{}", n + 1), vote(op, &st_panel, &answer));
    }
    c("REFUSE_OP_2", hx(&admission("op_2", "g1", "s1", false).hash_bytes()));
    // The sample of ledger 09.
    let cands: Vec<String> = (1..=8).map(|i| format!("company-{i}")).collect();
    let cids: Vec<Id> = cands.iter().map(|x| rito::d("candidate", &s(x))).collect();
    let croot = envelope::merkle::counted_root(&rito::domain(), &cids).unwrap();
    let sbeacon = sha256(b"sample");
    let sseed = modules::seed("rito/v1/sample", croot.as_str(), "audit-2026q1", &sbeacon);
    let mut sorder = cands.clone();
    sorder.sort_by_key(|x| {
        use sha2::Digest;
        let mut hh = sha2::Sha256::new();
        hh.update(sseed);
        hh.update(x.as_bytes());
        <[u8; 32]>::from(hh.finalize())
    });
    // RISC Zero: the Move-world receipt proved on Linux (zk/risc0/receipts/move-case-r0.json).
    let r0 = json::parse(&std::fs::read(r0_dir().join("receipts/move-case-r0.json")).expect("zk/risc0/receipts/move-case-r0.json")).unwrap();
    let r0s = |k: &str| r0.get(k).and_then(Value::as_str).unwrap().to_string();
    let (app_v, rules_v, right_v, _) = approval_inputs();
    c("C_APP_REAL", hx(&exec::input_commitment(&app_v).hash_bytes()));
    c("C_RULES_REAL", hx(&exec::input_commitment(&rules_v).hash_bytes()));
    c("RIGHT_REAL", hx(&exec::output_digest(&right_v).hash_bytes()));
    c("CASE_R0", hx(&sha256(b"case-r0")));
    c("R0_IMAGE_ID", r0s("image_id"));
    c("R0_ARTIFACT", hx(artifact("approval_checklist.wasm").0.as_bytes()));
    c("R0_JOURNAL_MOVE", hx(r0s("journal").as_bytes()));
    c("R0_CLAIM_MOVE", r0s("claim_digest"));
    c("R0_PROOF_MOVE", hx(&rito::risc0::seal_to_compressed_proof(&envelope::digest::unhex(&r0s("seal")).unwrap()).unwrap()));
    c("SAMPLE_ROOT", hx(&croot.hash_bytes()));
    c("SAMPLE_BEACON", hx(&sbeacon));
    for (n, f) in fns {
        o.push_str(&format!("public fun {n}(): vector<u8> {{ {f} }}\n"));
    }
    let strs = |v: &[String]| v.iter().map(|x| format!("b\"{x}\"")).collect::<Vec<_>>().join(", ");
    o.push_str(&format!("/// Ledger 09's candidates and its sample of three.\npublic fun candidates(): vector<vector<u8>> {{ vector[{}] }}\npublic fun sample_selected(): vector<vector<u8>> {{ vector[{}] }}\n", strs(&cands), strs(&sorder[..3])));
    let list = |v: &[String]| v.iter().map(|kid| format!("x\"{}\"", pk_of(name_of(kid)))).collect::<Vec<_>>().join(", ");
    let sel_ids: Vec<String> = sel.iter().map(|m| m.operator.clone()).collect();
    o.push_str(&format!("/// The committee drawn for the panel case, in walk order.\npublic fun drawn(): vector<vector<u8>> {{ vector[{}] }}\n", list(&sel_ids)));
    o.push_str(&format!("/// The committee after the first drawn member recuses.\npublic fun after_recusal(): vector<vector<u8>> {{ vector[{}] }}\n", list(&after)));
    o
}
