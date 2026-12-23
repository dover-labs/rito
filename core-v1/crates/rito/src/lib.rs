//! Rito core v1: verifiable execution of decision procedures.
//!
//! Specification: `spec/v1.md`.
//! - [`model`]: procedures and validation (sec. 4)
//! - [`exec`]: statements and execution classes E0-E4 (sec. 5, sec. 6.3)
//! - [`engine`]: deployment ledger and case state machine (sec. 3, sec. 6-sec. 10)
//! - [`modules`]: role predicate, validator set, committee draw, beacon sample (sec. 11)
//! - [`risc0`]: RISC Zero Groth16 receipts (sec. 5.2.1)
//! - [`jev`]: TypeSafe Jev E3-HW (`hardwired-asic/1`) and `wasm-det/1` dispute replay

pub mod engine;
pub mod exec;
pub mod jev;
pub mod model;
pub mod modules;
pub mod risc0;

use envelope::digest::{Domain, Id};
use envelope::json::Value;

pub type Res<T> = Result<T, String>;

pub(crate) fn err<T>(m: impl Into<String>) -> Res<T> {
    Err(m.into())
}

/// The Rito domain, `rito/v1/`.
pub fn domain() -> Domain {
    Domain::new("rito", 1).expect("valid namespace")
}

/// `digest("rito", 1, kind, value)`.
pub fn d(kind: &str, v: &Value) -> Id {
    domain().digest(kind, v).expect("canonical value and valid kind")
}

pub(crate) fn field<'a>(v: &'a Value, k: &str) -> Res<&'a Value> {
    v.get(k).ok_or_else(|| format!("missing member {k}"))
}

pub(crate) fn get_str<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    field(v, k)?.as_str().ok_or_else(|| format!("{k} must be a string"))
}

pub(crate) fn get_int(v: &Value, k: &str) -> Res<i64> {
    field(v, k)?.as_int().ok_or_else(|| format!("{k} must be an integer"))
}

/// Rito's mandatory limitation statements (spec sec. 1.1), verbatim.
pub const LIMITATIONS: [&str; 3] = [
    "Rito shows that a published procedure was executed as declared. It does not show that its inputs were true.",
    "Each step is only as trustworthy as its execution class and its adjudicator: E2 needs one honest re-executor within the window and an honest adjudicator, E3 trusts the hardware vendor, E4 trusts the committee threshold.",
    "Finality means the challenge window closed under the procedure's rules. It is not a finding that the outcome is just.",
];
