//! `wasm-det/1` runner for Rito's `e1` adjudication route (spec sec. 8.2).
//!
//! Input: the job (canonical JSON) and the module bytes. The guest commits the
//! step's inputs as the case did, runs the module under `wasm-det/1`, and writes the
//! journal `{"artifact", "max_fuel", "statement"}` as canonical JSON (spec sec. 8.2).
//! Nothing in the journal comes from the host unchecked: the artifact is the hash of
//! the bytes it ran, and the statement is computed from the inputs it consumed and
//! the output it produced. The statement carries the output digest, so the journal
//! holds no output value and a chain can rebuild it from digests alone.

use envelope::digest::{hex, sha256, Domain, Id};
use envelope::json::{self, obj, Value};
use envelope::merkle::counted_root;
use risc0_zkvm::guest::env;
use std::collections::BTreeMap;

const FAILURE_REASONS: [&str; 12] = [
    "unreachable",
    "out-of-fuel",
    "memory-out-of-bounds",
    "divide-by-zero",
    "integer-overflow",
    "undefined-element",
    "indirect-call-type-mismatch",
    "call-stack-exhausted",
    "value-stack-exhausted",
    "bad-abi",
    "non-canonical-output",
    "module-refused",
];

fn dom() -> Domain {
    Domain::new("rito", 1).expect("valid namespace")
}

fn d(kind: &str, v: &Value) -> Id {
    dom().digest(kind, v).expect("canonical value")
}

fn failure(reason: &str) -> Value {
    obj([("failure", Value::from(reason))])
}

fn is_failure(v: &Value) -> bool {
    match v.as_obj() {
        Some(o) => o.len() == 1 && o.get("failure").and_then(Value::as_str).is_some_and(|r| FAILURE_REASONS.contains(&r)),
        None => false,
    }
}

/// Run the module exactly as `rito::exec::run_e2` does (spec sec. 5.3).
fn execute(module: &[u8], input: &[u8], max_fuel: u64) -> Value {
    let m = match wasm_det::Module::load(module) {
        Ok(m) => m,
        Err(_) => return failure("module-refused"),
    };
    let canonical = |b: &[u8]| json::parse(b).map(|v| v.to_canonical() == b).unwrap_or(false);
    let r = wasm_det::run(&m, input, max_fuel, &canonical);
    match r.output {
        Ok(bytes) => json::parse(&bytes).expect("checked canonical"),
        Err(t) => failure(&match t {
            wasm_det::Trap::BadAbi(_) => "bad-abi".to_string(),
            other => other.reason(),
        }),
    }
}

fn salted(kind: &str, salt: &str, v: &Value) -> Id {
    d(kind, &obj([("salt", Value::from(salt)), ("value", v.clone())]))
}

fn journal(job: &[u8], module: &[u8]) -> Vec<u8> {
    let job = json::parse(job).expect("the job is JSON");
    let get = |k: &str| job.get(k).unwrap_or_else(|| panic!("job lacks {k}"));
    let id = |k: &str| Id::parse(get(k).as_str().expect("an id")).expect("an id");
    let max_fuel = get("max_fuel").as_int().expect("max_fuel") as u64;
    let mut ids = Vec::new();
    let mut named = BTreeMap::new();
    for i in get("inputs").as_arr().expect("inputs") {
        let name = i.get("name").and_then(Value::as_str).expect("name").to_string();
        let value = i.get("value").expect("value").clone();
        let salt = i.get("salt").and_then(Value::as_str);
        let c = match (i.get("kind").and_then(Value::as_str).expect("kind"), salt) {
            ("input", None) => d("input", &value),
            ("private-input", Some(s)) => salted("private-input", s, &value),
            ("output", None) => d("output", &value),
            ("private-output", Some(s)) => salted("private-output", s, &value),
            _ => panic!("unknown input kind or salt use"),
        };
        ids.push(c);
        named.insert(name, value);
    }
    let root = if ids.is_empty() { d("no-inputs", &Value::Obj(BTreeMap::new())) } else { counted_root(&dom(), &ids).expect("non-empty") };
    let input = obj([("inputs", Value::Obj(named))]).to_canonical();
    let output = execute(module, &input, max_fuel);
    let out_id = if is_failure(&output) {
        d("output", &output)
    } else {
        match get("output_salt").as_str() {
            Some(s) => salted("private-output", s, &output),
            None => d("output", &output),
        }
    };
    let statement = d(
        "step-statement",
        &obj([
            ("deployment", Value::from(id("deployment").as_str())),
            ("procedure", Value::from(id("procedure").as_str())),
            ("case", Value::from(id("case").as_str())),
            ("round", Value::Int(get("round").as_int().expect("round"))),
            ("step", get("step").clone()),
            ("inputs_root", Value::from(root.as_str())),
            ("output", Value::from(out_id.as_str())),
        ]),
    );
    obj([
        ("artifact", Value::from(hex(&sha256(module)))),
        ("max_fuel", Value::Int(max_fuel as i64)),
        ("statement", Value::from(statement.as_str())),
    ])
    .to_canonical()
}

fn main() {
    let job: Vec<u8> = env::read();
    let module: Vec<u8> = env::read();
    let j = journal(&job, &module);
    env::commit_slice(&j);
}
