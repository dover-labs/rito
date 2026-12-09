//! Generic modules (spec sec. 11): validator set, committee draw, recusal, role
//! predicate and beacon sample.

use crate::engine::{Status, World};
use crate::{d, err, field, get_int, get_str, Res};
use envelope::digest::{hex, sha256, unhex, Id};
use envelope::json::{format_timestamp, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct VSet {
    pub id: Id,
    pub admission: Id,
    pub removal: Id,
    pub recheck_seconds: i64,
    pub max_share_per_group_bp: i64,
    pub min_groups: usize,
    pub min_vendors: usize,
    pub min_sites: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub operator: String,
    pub group: String,
    pub vendor: String,
    pub site: String,
    pub since: i64,
}

#[derive(Clone, Debug)]
pub struct CommitteeRt {
    pub record: Id,
    pub set: Id,
    pub members: Vec<String>,
    /// Eligible members in draw order, for replacements after recusal.
    pub order: Vec<Member>,
    pub recused: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Role {
    pub procedure: Id,
    pub validity_seconds: i64,
}

pub fn on_vset(w: &mut World, v: &Value) -> Res<()> {
    crate::model::exact(v, &["schema", "name", "admission", "removal", "recheck_seconds", "caps", "diversity", "sig"])?;
    if !crate::model::valid_name(get_str(v, "name")?) {
        return err("invalid vset name");
    }
    let (id, _) = w.verify_signed(v)?;
    let pid = |k: &str| -> Res<Id> { Id::parse(get_str(v, k)?).ok_or_else(|| format!("{k} must be a procedure id")) };
    let caps = field(v, "caps")?;
    crate::model::exact(caps, &["max_share_per_group_bp", "min_groups"])?;
    let div = field(v, "diversity")?;
    crate::model::exact(div, &["min_vendors", "min_sites"])?;
    let non_neg = |obj: &Value, k: &str| -> Res<usize> {
        let n = get_int(obj, k)?;
        usize::try_from(n).map_err(|_| format!("{k} must be >= 0"))
    };
    let set = VSet {
        id: id.clone(),
        admission: pid("admission")?,
        removal: pid("removal")?,
        recheck_seconds: get_int(v, "recheck_seconds")?,
        max_share_per_group_bp: get_int(caps, "max_share_per_group_bp")?,
        min_groups: non_neg(caps, "min_groups")?,
        min_vendors: non_neg(div, "min_vendors")?,
        min_sites: non_neg(div, "min_sites")?,
    };
    if !(1..=10_000).contains(&set.max_share_per_group_bp) || set.recheck_seconds < 1 {
        return err("caps or recheck out of range");
    }
    if !w.procedures.contains_key(&set.admission) || !w.procedures.contains_key(&set.removal) {
        return err("admission and removal procedures must be registered");
    }
    if outcome_schema(w, &set.admission) != "rito.admission/1" || outcome_schema(w, &set.removal) != "rito.removal/1" {
        return err("the admission and removal procedures must output rito.admission/1 and rito.removal/1");
    }
    if w.vsets.contains_key(&id) {
        return err("set already registered");
    }
    w.vsets.insert(id, set);
    Ok(())
}

/// The output schema of a registered procedure's outcome step.
fn outcome_schema(w: &World, procedure: &Id) -> String {
    let p = &w.procedures[procedure];
    p.step(&p.outcome_step).map(|s| s.output.clone()).unwrap_or_default()
}

/// Final `ok` outcome values of cases of `procedure`, with their final times.
fn final_outcomes(w: &World, procedure: &Id) -> Vec<(i64, Value)> {
    let mut out = Vec::new();
    for id in &w.case_order {
        let c = &w.cases[id];
        if &c.procedure != procedure {
            continue;
        }
        if let Status::Final { at, ok: true } = c.status {
            let p = &w.procedures[procedure];
            if let Some(v) = c.accepted.get(&p.outcome_step).and_then(|a| a.value.clone()) {
                out.push((at, v));
            }
        }
    }
    out.sort_by_key(|x| x.0);
    out
}

fn plain(x: &str) -> bool {
    x.bytes().all(|b| (32..=126).contains(&b) && b != b'"' && b != b'\\')
}

/// Active members of a set at time `t` (spec sec. 11.2).
pub fn members_at(w: &World, set: &VSet, t: i64) -> Vec<Member> {
    let mut latest: std::collections::BTreeMap<String, (i64, Member, bool)> = Default::default();
    for (at, v) in final_outcomes(w, &set.admission) {
        if at > t || v.get("set").and_then(Value::as_str) != Some(set.id.as_str()) {
            continue;
        }
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        // Group, vendor and site are printable ASCII without `"` or `\`; other outcomes are ignored (sec. 11.2).
        if !["group", "vendor", "site"].iter().all(|k| plain(&s(k))) {
            continue;
        }
        let admit = v.get("admit") == Some(&Value::Bool(true));
        let m = Member { operator: s("operator"), group: s("group"), vendor: s("vendor"), site: s("site"), since: at };
        latest.insert(m.operator.clone(), (at, m, admit));
    }
    let removals = final_outcomes(w, &set.removal);
    latest
        .into_values()
        .filter(|(at, m, admit)| {
            *admit
                && t < at.saturating_add(set.recheck_seconds)
                && !removals.iter().any(|(rt, rv)| {
                    *rt > *at && *rt <= t && rv.get("set").and_then(Value::as_str) == Some(set.id.as_str()) && rv.get("operator").and_then(Value::as_str) == Some(m.operator.as_str()) && rv.get("remove") == Some(&Value::Bool(true))
                })
        })
        .map(|(_, m, _)| m)
        .collect()
}

/// `SHA-256(tag || 0x00 || ascii(a) || ascii(b) || beacon)`.
pub fn seed(tag: &str, case: &str, purpose: &str, beacon: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update([0u8]);
    h.update(case.as_bytes());
    h.update(purpose.as_bytes());
    h.update(beacon);
    h.finalize().into()
}

fn rank(seed: &[u8; 32], key: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(seed);
    h.update(key.as_bytes());
    h.finalize().into()
}

/// The committee walk (spec sec. 11.3 steps 4-6). Returns (selected, full order) or an error.
pub fn draw(eligible: &[Member], seed: &[u8; 32], n: usize, set: &VSet) -> Res<(Vec<Member>, Vec<Member>)> {
    let mut order = eligible.to_vec();
    order.sort_by_key(|m| rank(seed, &m.operator));
    let cap = ((n as i64 * set.max_share_per_group_bp) / 10_000).max(1) as usize;
    let mut sel: Vec<Member> = Vec::new();
    for m in &order {
        if sel.len() == n {
            break;
        }
        if sel.iter().filter(|x| x.group == m.group).count() < cap {
            sel.push(m.clone());
        }
    }
    let distinct = |f: &dyn Fn(&Member) -> &str| {
        let mut v: Vec<&str> = sel.iter().map(f).collect();
        v.sort();
        v.dedup();
        v.len()
    };
    if sel.len() < n || distinct(&|m| &m.group) < set.min_groups || distinct(&|m| &m.vendor) < set.min_vendors || distinct(&|m| &m.site) < set.min_sites {
        return err("committee draw fails: not enough eligible, diverse members");
    }
    Ok((sel, order))
}

pub fn on_committee(w: &mut World, v: &Value, t: i64) -> Res<()> {
    crate::model::exact(v, &["schema", "case", "purpose", "set", "members", "beacon_round", "beacon", "drawn_at"])?;
    let case_id = Id::parse(get_str(v, "case")?).ok_or("case must be an id")?;
    let c = w.cases.get(&case_id).ok_or("unknown case")?.clone();
    let purpose = get_str(v, "purpose")?.to_string();
    if w.committees.contains_key(&(case_id.clone(), purpose.clone())) {
        return err("a committee is already drawn for this purpose");
    }
    if t <= c.opened {
        return err("the draw must follow the case in a later ledger entry");
    }
    let set_id = Id::parse(get_str(v, "set")?).ok_or("set must be an id")?;
    let set = w.vsets.get(&set_id).ok_or("unknown set")?.clone();
    let p = &w.procedures[&c.procedure];
    // The purpose must name a step or challenge whose committee uses this set.
    let n = if let Some(rest) = purpose.strip_prefix("step:") {
        let (step, round_s) = rest.rsplit_once(':').ok_or("purpose step:<id>:<round>")?;
        let round: u32 = round_s.parse().map_err(|_| "purpose round must be an integer")?;
        if round != c.round {
            return err("purpose names another round");
        }
        match &p.step(step).ok_or("unknown step")?.program {
            crate::model::Program::E4 { committee: crate::model::Committee::Set { set, size, .. } } if *set == set_id => *size,
            _ => return err("that step has no committee on this set"),
        }
    } else if let Some(ch) = purpose.strip_prefix("challenge:") {
        let pd = c.pending.as_ref().filter(|pd| pd.challenge.as_str() == ch).ok_or("no pending challenge with that id")?;
        match &p.step(&pd.step).unwrap().adjudicator {
            Some(crate::model::Adjudicator::Committee(crate::model::Committee::Set { set, size, .. })) if *set == set_id => *size,
            _ => return err("that challenge has no committee adjudicator on this set"),
        }
    } else {
        return err("purpose must be step:<id>:<round> or challenge:<id>");
    };
    if get_int(v, "beacon_round")? < 0 {
        return err("beacon_round must be >= 0");
    }
    let beacon = unhex(get_str(v, "beacon")?).filter(|b| b.len() == 32).ok_or("beacon must be 32 bytes of hex")?;
    let sd = seed("rito/v1/committee", case_id.as_str(), &purpose, &beacon);
    let eligible = members_at(w, &set, c.opened);
    let (sel, order) = draw(&eligible, &sd, n, &set)?;
    let want: Vec<Value> = sel.iter().map(|m| Value::from(m.operator.clone())).collect();
    if field(v, "members")? != &Value::Arr(want) {
        return err("members differ from the recomputed draw");
    }
    if get_str(v, "drawn_at")? != format_timestamp(t) {
        return err("drawn_at must equal the ledger time");
    }
    let record = d("committee", v);
    w.committees.insert((case_id, purpose), CommitteeRt { record, set: set_id, members: sel.into_iter().map(|m| m.operator).collect(), order, recused: Vec::new() });
    Ok(())
}

pub fn on_recusal(w: &mut World, v: &Value) -> Res<()> {
    crate::model::exact(v, &["schema", "committee", "member", "reason", "sig"])?;
    let (_, signers) = w.verify_signed(v)?;
    let member = get_str(v, "member")?.to_string();
    if signers != vec![member.clone()] {
        return err("a recusal is signed by the member");
    }
    let rec = Id::parse(get_str(v, "committee")?).ok_or("committee must be an id")?;
    let key = w.committees.iter().find(|(_, c)| c.record == rec).map(|(k, _)| k.clone()).ok_or("unknown committee")?;
    // A member may recuse only before the step or adjudication that uses the committee is decided.
    let (case_id, purpose) = key.clone();
    let c = &w.cases[&case_id];
    if let Some(rest) = purpose.strip_prefix("step:") {
        let (step, round_s) = rest.rsplit_once(':').unwrap();
        let round: u32 = round_s.parse().map_err(|_| "invalid step round")?;
        if round != c.round || c.accepted.contains_key(step) {
            return err("the step was already decided");
        }
    } else if c.pending.as_ref().map(|pd| format!("challenge:{}", pd.challenge.as_str())) != Some(purpose.clone()) {
        return err("the challenge was already decided");
    }
    let set = w.vsets[&w.committees[&key].set].clone();
    let rt = w.committees.get_mut(&key).unwrap();
    let pos = rt.members.iter().position(|m| *m == member).ok_or("not a member of this committee")?;
    let cap = ((rt.members.len() as i64) * set.max_share_per_group_bp / 10_000).max(1) as usize;
    let remaining = |op: &str| op != member && rt.members.iter().any(|m| m == op);
    let groups: Vec<&str> = rt
        .order
        .iter()
        .filter(|m| remaining(&m.operator))
        .map(|m| m.group.as_str())
        .collect();
    let next = rt
        .order
        .iter()
        .find(|m| {
            !rt.members.contains(&m.operator)
                && !rt.recused.contains(&m.operator)
                && groups.iter().filter(|g| **g == m.group.as_str()).count() < cap
        })
        .map(|m| m.operator.clone())
        .ok_or("no replacement keeps the caps")?;
    rt.members[pos] = next;
    rt.recused.push(member);
    Ok(())
}

pub fn on_role(w: &mut World, v: &Value) -> Res<()> {
    crate::model::exact(v, &["schema", "name", "procedure", "validity_seconds", "sig"])?;
    if !crate::model::valid_name(get_str(v, "name")?) {
        return err("invalid role name");
    }
    let (id, _) = w.verify_signed(v)?;
    if w.roles.contains_key(&id) {
        return err("role already registered");
    }
    let procedure = Id::parse(get_str(v, "procedure")?).ok_or("procedure must be an id")?;
    if !w.procedures.contains_key(&procedure) {
        return err("role procedure not registered");
    }
    if outcome_schema(w, &procedure) != "rito.role-outcome/1" {
        return err("a role procedure's outcome step must output rito.role-outcome/1");
    }
    let validity_seconds = get_int(v, "validity_seconds")?;
    if validity_seconds < 1 {
        return err("validity_seconds must be >= 1");
    }
    w.roles.insert(id, Role { procedure, validity_seconds });
    Ok(())
}

/// Role query at time `t` (spec sec. 11.1): `Some(true)`, `Some(false)` or `None` (unknown).
pub fn role_holds(w: &World, role: &Id, subject: &str, t: i64) -> Option<bool> {
    let r = w.roles.get(role)?;
    let mut best: Option<(i64, Vec<bool>)> = None;
    for (at, v) in final_outcomes(w, &r.procedure) {
        if at > t || t >= at.saturating_add(r.validity_seconds) || v.get("subject").and_then(Value::as_str) != Some(subject) {
            continue;
        }
        let holds = v.get("holds") == Some(&Value::Bool(true));
        match &mut best {
            Some((bt, hs)) if *bt == at => hs.push(holds),
            Some((bt, _)) if *bt > at => {}
            _ => best = Some((at, vec![holds])),
        }
    }
    let (_, hs) = best?;
    if hs.iter().all(|h| *h) {
        Some(true)
    } else if hs.iter().all(|h| !*h) {
        Some(false)
    } else {
        None
    }
}

pub fn on_sample(w: &mut World, v: &Value) -> Res<()> {
    crate::model::exact(v, &["schema", "purpose", "candidates", "candidates_root", "size", "beacon_round", "beacon", "selected"])?;
    let cands: Vec<String> = field(v, "candidates")?
        .as_arr()
        .ok_or("candidates must be an array")?
        .iter()
        .map(|x| x.as_str().map(str::to_string).ok_or_else(|| "candidates must be strings".to_string()))
        .collect::<Res<_>>()?;
    let mut dedup = cands.clone();
    dedup.sort();
    dedup.dedup();
    if dedup.len() != cands.len() {
        return err("candidates must be distinct");
    }
    let ids: Vec<Id> = cands.iter().map(|c| d("candidate", &Value::from(c.clone()))).collect();
    if ids.is_empty() || get_str(v, "candidates_root")? != envelope::merkle::counted_root(&crate::domain(), &ids).unwrap().as_str() {
        return err("candidates_root mismatch");
    }
    if get_int(v, "beacon_round")? < 0 {
        return err("beacon_round must be >= 0");
    }
    let size_raw = get_int(v, "size")?;
    let m = usize::try_from(size_raw).map_err(|_| "size out of range".to_string())?;
    if m < 1 || m > cands.len() {
        return err("size out of range");
    }
    let beacon = unhex(get_str(v, "beacon")?).filter(|b| b.len() == 32).ok_or("beacon must be 32 bytes of hex")?;
    let sd = seed("rito/v1/sample", get_str(v, "candidates_root")?, get_str(v, "purpose")?, &beacon);
    let mut order = cands.clone();
    order.sort_by_key(|c| rank(&sd, c));
    order.truncate(m);
    if field(v, "selected")? != &Value::Arr(order.into_iter().map(Value::from).collect()) {
        return err("selection differs from the recomputed sample");
    }
    w.samples.push(v.clone());
    Ok(())
}

/// A deterministic test beacon (local deployments): SHA-256 of a label.
pub fn local_beacon(label: &str) -> String {
    hex(&sha256(label.as_bytes()))
}
