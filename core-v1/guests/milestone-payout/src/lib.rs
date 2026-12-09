//! Reference contract-resolution procedure (Rito direction sec. 7 item 4).
//!
//! Input: {"inputs": {"contract": {"total": amount, "milestones": [{"id": string, "share_bp": int}]},
//! "delivery": {"completed": [milestone id]}}}
//! Output: {"payout": amount, "refund": amount, "completed": [id, sorted]}
//! Shares are basis points and must sum to 10000. Each completed milestone pays
//! floor(total x share_bp / 10000); the refund is the rest, so rounding favors the payer.
#![no_std]
extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use rito_guest::{amount, amount_value, obj, s, Value};

fn resolve(input: Value) -> Result<Value, String> {
    let inputs = input.get("inputs").ok_or("missing inputs")?;
    let c = inputs.get("contract").ok_or("missing contract")?;
    let total = c.get("total").and_then(amount).ok_or("malformed total")?;
    let ms = c.get("milestones").and_then(Value::as_arr).ok_or("missing milestones")?;
    let done = inputs.get("delivery").and_then(|d| d.get("completed")).and_then(Value::as_arr).ok_or("missing completed")?;
    let mut sum_bp: i64 = 0;
    let mut ids: Vec<&str> = Vec::new();
    for m in ms {
        let id = m.get("id").and_then(Value::as_str).ok_or("milestone id")?;
        let bp = m.get("share_bp").and_then(Value::as_int).filter(|b| (1..=10_000).contains(b)).ok_or("share_bp out of range")?;
        if ids.contains(&id) {
            return Err(String::from("duplicate milestone id"));
        }
        ids.push(id);
        sum_bp += bp;
    }
    if sum_bp != 10_000 {
        return Err(String::from("shares must sum to 10000"));
    }
    let mut completed: Vec<&str> = Vec::new();
    let mut payout: u128 = 0;
    for d in done {
        let id = d.as_str().ok_or("completed id")?;
        if completed.contains(&id) {
            return Err(String::from("milestone completed twice"));
        }
        let m = ms.iter().find(|m| m.get("id").and_then(Value::as_str) == Some(id)).ok_or("unknown milestone")?;
        let bp = m.get("share_bp").and_then(Value::as_int).unwrap() as u128;
        payout += total * bp / 10_000;
        completed.push(id);
    }
    completed.sort();
    Ok(obj(&[
        ("payout", amount_value(payout)),
        ("refund", amount_value(total - payout)),
        ("completed", Value::Arr(completed.iter().map(|x| s(x)).collect())),
    ]))
}

rito_guest::program!(resolve);
