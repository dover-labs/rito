//! The reference E2 programs, compiled by rustc for wasm32, run under wasm-det/1.
use rito::exec::run_e2;
use envelope::json::{self, Value};

fn artifact(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../guests/artifacts/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn j(s: &str) -> Value {
    json::parse_str(s).unwrap()
}

#[test]
fn approval_checklist() {
    let m = artifact("approval_checklist.wasm");
    let app = j(r#"{"fields":{"name":"ACME Ltda","cnpj":"12345678000190","purpose":""},"amount":"150000"}"#);
    let rules = j(r#"{"required_fields":["name","cnpj","purpose"],"max_amount":"100000"}"#);
    let r = run_e2(&m, &[("application".into(), app.clone()), ("rules".into(), rules.clone())], 10_000_000);
    assert!(r.ok, "{:?}", r.output);
    assert_eq!(r.output.to_canonical_string(), r#"{"approved":false,"failed":["amount","field:purpose"]}"#);
    let good = j(r#"{"fields":{"name":"ACME Ltda","cnpj":"12345678000190","purpose":"schools"},"amount":"99000"}"#);
    let r2 = run_e2(&m, &[("application".into(), good), ("rules".into(), rules.clone())], 10_000_000);
    assert_eq!(r2.output.to_canonical_string(), r#"{"approved":true,"failed":[]}"#);
    println!("approval fuel: {} and {}", r.fuel_used, r2.fuel_used);
    // Same input, same output and fuel.
    let again = run_e2(&m, &[("application".into(), app), ("rules".into(), rules)], 10_000_000);
    assert_eq!(again, r);
    // Fuel exhaustion is a deterministic failure.
    let short = run_e2(&m, &[("application".into(), j(r#"{"fields":{},"amount":"1"}"#)), ("rules".into(), j(r#"{"required_fields":[],"max_amount":"1"}"#))], 100);
    assert!(!short.ok);
    assert_eq!(short.output.to_canonical_string(), r#"{"failure":"out-of-fuel"}"#);
    assert_eq!(short.fuel_used, 100);
}

#[test]
fn milestone_payout() {
    let m = artifact("milestone_payout.wasm");
    let contract = j(r#"{"total":"1000000000000000000001","milestones":[{"id":"design","share_bp":2500},{"id":"build","share_bp":5000},{"id":"handover","share_bp":2500}]}"#);
    let delivery = j(r#"{"completed":["build","design"]}"#);
    let r = run_e2(&m, &[("contract".into(), contract.clone()), ("delivery".into(), delivery)], 10_000_000);
    assert!(r.ok, "{:?}", r.output);
    assert_eq!(r.output.to_canonical_string(), r#"{"completed":["build","design"],"payout":"750000000000000000000","refund":"250000000000000000001"}"#);
    let bad = run_e2(&m, &[("contract".into(), contract), ("delivery".into(), j(r#"{"completed":["build","build"]}"#))], 10_000_000);
    assert_eq!(bad.output.to_canonical_string(), r#"{"error":"milestone completed twice"}"#);
    println!("payout fuel: {}", r.fuel_used);
}
