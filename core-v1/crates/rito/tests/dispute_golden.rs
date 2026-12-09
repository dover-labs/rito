// SPDX-License-Identifier: Apache-2.0
//! Cross-language golden vector parity test between Rust `rito` core and ISO C99 `rito_dispute.h`.

use envelope::digest::Id;
use envelope::json::Value;
use rito::engine::{advance, consequence_valid, Accepted, Case, Pending, Status};
use rito::jev::{verdict_from_discriminants, JevDisputeOutcome};
use rito::model::{valid_majority, Class, Procedure, Program, StepDecl, Timing};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn dummy_id(byte: u8) -> Id {
    Id::from_hash([byte; 32])
}

fn synthetic_procedure(timing: Timing, uphold_on_silence: bool) -> Procedure {
    Procedure {
        id: dummy_id(1),
        value: Value::Null,
        name: "golden".into(),
        version: 1,
        maintainer: "k".into(),
        inputs: vec![],
        steps: vec![StepDecl {
            id: "s1".into(),
            class: Class::E2,
            program: Program::E2 {
                artifact: "0000000000000000000000000000000000000000000000000000000000000000".into(),
                source: None,
                executors: None,
                reexecutors: None,
            },
            hardening: vec![],
            inputs: vec![],
            output: "out".into(),
            private_output: false,
            public_layout: None,
            adjudicator: None,
        }],
        outcome_step: "s1".into(),
        timing,
        bond: Some("100".into()),
        uphold_on_silence,
        consequences: vec![],
        max_input_bytes: 1024,
        max_fuel: 1000,
        e3_max_age_seconds: 60,
        supersedes: None,
    }
}

#[test]
fn rito_dispute_golden_v1_parity() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testvectors/rito_dispute_golden_v1.tsv");
    let text = std::fs::read_to_string(&path).expect("read rito_dispute_golden_v1.tsv");
    let mut count = 0usize;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 18, "malformed row: {line}");
        let id = cols[0];
        let kind = cols[1];
        let p: Vec<i64> = cols[2..14]
            .iter()
            .map(|s| s.parse::<i64>().expect("int field"))
            .collect();
        let exp_status = cols[14];
        let exp_a: i64 = cols[15].parse().unwrap();
        let exp_b: i64 = cols[16].parse().unwrap();
        let exp_c = cols[17];

        match kind {
            "ADVANCE" => {
                let timing = Timing {
                    step_seconds: p[1],
                    window_seconds: p[2],
                    adjudication_seconds: p[3],
                    max_rounds: p[4] as u32,
                    max_challenges: p[5] as u32,
                };
                let proc = synthetic_procedure(timing, p[9] != 0);
                let mut accepted = BTreeMap::new();
                if p[7] >= 0 {
                    accepted.insert(
                        "s1".to_string(),
                        Accepted {
                            record: dummy_id(2),
                            round: p[6] as u32,
                            output: dummy_id(3),
                            value: Some(Value::Int(1)),
                            ok: p[10] != 0,
                            time: p[7],
                            by_adjudication: false,
                        },
                    );
                }
                let pending = if p[8] >= 0 {
                    Some(Pending {
                        challenge: dummy_id(4),
                        step: "s1".into(),
                        filed: p[8],
                        claimed: rito::exec::output_digest(&envelope::json::obj([
                            ("schema", Value::from("rito.failure/1")),
                            ("reason", Value::from("disputed")),
                        ])),
                        claimed_value: None,
                    })
                } else {
                    None
                };
                let status = if pending.is_some() {
                    Status::Challenged
                } else if p[7] >= 0 {
                    Status::Windowed
                } else {
                    Status::Open
                };
                let mut case = Case {
                    id: dummy_id(5),
                    procedure: proc.id.clone(),
                    opened: p[0],
                    deadline: proc.deadline(p[0]),
                    inputs: vec![],
                    round: p[6] as u32,
                    round_start: p[0],
                    accepted,
                    window_start: (p[7] >= 0).then_some(p[7]),
                    suspended: 0,
                    pending,
                    challenges_in_round: 0,
                    status,
                    bonds: vec![],
                    consumed: BTreeSet::new(),
                };
                advance(&mut case, &proc, p[11]);
                let got_status = case.status.name();
                let got_final_at = match case.status {
                    Status::Final { at, .. } => at,
                    _ => 0,
                };
                let got_round = case.round as i64;
                let got_bond = case.bonds.last().map(|b| b.1).unwrap_or("none");
                assert_eq!(got_status, exp_status, "{id} status");
                assert_eq!(got_final_at, exp_a, "{id} final_at");
                assert_eq!(got_round, exp_b, "{id} round");
                assert_eq!(got_bond, exp_c, "{id} bond");
            }
            "TIMING" => {
                let timing = Timing {
                    step_seconds: p[0],
                    window_seconds: p[1],
                    adjudication_seconds: p[2],
                    max_rounds: u32::try_from(p[3]).unwrap_or(0),
                    max_challenges: u32::try_from(p[4]).unwrap_or(0),
                };
                let valid = p[3] >= 0 && p[4] >= 0 && timing.is_valid(p[5] != 0);
                let got_deadline = if valid { timing.deadline(1000) } else { 0 };
                assert_eq!(if valid { "VALID" } else { "INVALID" }, exp_status, "{id}");
                assert_eq!(got_deadline, exp_a, "{id} deadline");
            }
            "MAJORITY" => {
                let valid = p[0] >= 0
                    && p[1] >= 0
                    && valid_majority(p[0] as usize, p[1] as usize);
                assert_eq!(if valid { "VALID" } else { "INVALID" }, exp_status, "{id}");
            }
            "CONSEQUENCE" => {
                let valid = consequence_valid(p[0], p[1], p[2], p[3] != 0);
                assert_eq!(if valid { "VALID" } else { "INVALID" }, exp_status, "{id}");
            }
            "JEV_DISPUTE" => {
                let got = match verdict_from_discriminants(p[0] as u16, p[1] as u16) {
                    JevDisputeOutcome::ClaimUpheldSlashChallenger => "UPHELD_SLASH_CHALLENGER",
                    JevDisputeOutcome::ClaimReversedSlashOperator { .. } => {
                        "REVERSED_SLASH_OPERATOR"
                    }
                };
                assert_eq!(got, exp_status, "{id}");
            }
            other => panic!("unknown kind {other}"),
        }
        count += 1;
    }

    assert_eq!(count, 14, "expected 14 Rito golden vectors");
}

#[test]
fn overflow_and_fail_closed_regressions() {
    // Timing::deadline saturates instead of overflowing or panicking.
    let big = Timing {
        step_seconds: i64::MAX,
        window_seconds: i64::MAX,
        adjudication_seconds: i64::MAX,
        max_rounds: 8,
        max_challenges: 16,
    };
    assert_eq!(big.deadline(i64::MAX - 10), i64::MAX);

    // valid_majority handles usize::MAX without overflow.
    assert!(valid_majority(usize::MAX, usize::MAX));
    assert!(!valid_majority(usize::MAX, usize::MAX / 2));

    // Deadline at or before silence expires without applying silence.
    let proc = synthetic_procedure(
        Timing {
            step_seconds: 60,
            window_seconds: 120,
            adjudication_seconds: 30,
            max_rounds: 2,
            max_challenges: 2,
        },
        true,
    );
    let mut accepted = BTreeMap::new();
    accepted.insert(
        "s1".to_string(),
        Accepted {
            record: dummy_id(2),
            round: 1,
            output: dummy_id(3),
            value: Some(Value::Int(1)),
            ok: true,
            time: 1040,
            by_adjudication: false,
        },
    );
    let mut case = Case {
        id: dummy_id(5),
        procedure: proc.id.clone(),
        opened: 1000,
        deadline: 1120,
        inputs: vec![],
        round: 1,
        round_start: 1000,
        accepted,
        window_start: Some(1040),
        suspended: 0,
        pending: Some(Pending {
            challenge: dummy_id(4),
            step: "s1".into(),
            filed: 1100,
            claimed: dummy_id(6),
            claimed_value: None,
        }),
        challenges_in_round: 1,
        status: Status::Challenged,
        bonds: vec![],
        consumed: BTreeSet::new(),
    };
    advance(&mut case, &proc, 1150);
    assert_eq!(case.status, Status::Expired);
    assert!(case.bonds.is_empty());

    // Reject negative committee size/threshold, non-bool private_output, extra E4 keys, and negative limits.
    let base_json = r#"{
        "schema":"rito.procedure/1",
        "name":"p",
        "version":1,
        "maintainer":"ed25519:0000000000000000000000000000000000000000000000000000000000000000",
        "inputs":[],
        "steps":[{
            "id":"s1",
            "class":"E4",
            "program":{"committee":{"set":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":3,"threshold":2}},
            "hardening":[],
            "inputs":[],
            "output":"demo.out/1",
            "private_output":false,
            "public_layout":null,
            "adjudicator":null
        }],
        "outcome_step":"s1",
        "timing":{"step_seconds":60,"window_seconds":0,"adjudication_seconds":0,"max_rounds":1,"max_challenges":1},
        "challenge":{"bond":null,"on_silence":"reject"},
        "consequences":[],
        "limits":{"max_input_bytes":1024,"max_fuel":1000,"e3_max_age_seconds":60},
        "supersedes":null,
        "sig":null
    }"#;
    assert!(Procedure::parse(&envelope::json::parse_str(base_json).unwrap()).is_ok());
    assert!(Procedure::parse(&envelope::json::parse_str(&base_json.replace(r#""size":3,"threshold":2"#, r#""size":-10,"threshold":-10"#)).unwrap()).is_err());
    assert!(Procedure::parse(&envelope::json::parse_str(&base_json.replace(r#""private_output":false"#, r#""private_output":"no""#)).unwrap()).is_err());
    assert!(Procedure::parse(&envelope::json::parse_str(&base_json.replace(r#""max_fuel":1000"#, r#""max_fuel":-1"#)).unwrap()).is_err());
    assert!(Procedure::parse(&envelope::json::parse_str(&base_json.replace(r#""max_rounds":1"#, r#""max_rounds":4294967297"#)).unwrap()).is_err());
    assert!(Procedure::parse(&envelope::json::parse_str(&base_json.replace(r#""program":{"committee""#, r#""program":{"extra":1,"committee""#)).unwrap()).is_err());
}
