//! Reference approval procedure (Rito direction sec. 7 item 4).
//!
//! Input: {"inputs": {"application": {"fields": {name: string}, "amount": amount},
//! "rules": {"required_fields": [name], "max_amount": amount}}}
//! Output: {"approved": bool, "failed": [rule id, sorted]}
//! Rule ids: "field:<name>" for each missing or empty required field, "amount" when the
//! amount is malformed or above the maximum.
#![no_std]
extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use rito_guest::{amount, obj, s, Value};

fn decide(input: Value) -> Result<Value, String> {
    let inputs = input.get("inputs").ok_or("missing inputs")?;
    let app = inputs.get("application").ok_or("missing application")?;
    let rules = inputs.get("rules").ok_or("missing rules")?;
    let fields = app.get("fields").ok_or("missing fields")?;
    let mut failed: Vec<String> = Vec::new();
    for f in rules.get("required_fields").and_then(Value::as_arr).ok_or("missing required_fields")? {
        let name = f.as_str().ok_or("field name must be a string")?;
        match fields.get(name).and_then(Value::as_str) {
            Some(v) if !v.is_empty() => {}
            _ => failed.push(alloc::format!("field:{name}")),
        }
    }
    let max = rules.get("max_amount").and_then(amount).ok_or("malformed max_amount")?;
    match app.get("amount").and_then(amount) {
        Some(a) if a <= max => {}
        _ => failed.push(String::from("amount")),
    }
    failed.sort();
    Ok(obj(&[
        ("approved", Value::Bool(failed.is_empty())),
        ("failed", Value::Arr(failed.iter().map(|f| s(f)).collect())),
    ]))
}

rito_guest::program!(decide);
