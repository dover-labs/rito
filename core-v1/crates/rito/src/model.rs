//! Procedures and records (spec sec. 4-sec. 6): parsing and validation.

use crate::{d, err, field, get_int, get_str, Res};
use envelope::digest::Id;
use envelope::json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputKind {
    Record,
    Case,
    Ref,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Provenance {
    None,
    Policy(Id),
    Private { policy: Id, checked_by: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputDecl {
    pub name: String,
    pub kind: InputKind,
    pub schema: String,
    pub private: bool,
    pub provenance: Provenance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    E0,
    E1,
    E2,
    E3,
    E4,
}

impl Class {
    pub fn name(&self) -> &'static str {
        match self {
            Class::E0 => "E0",
            Class::E1 => "E1",
            Class::E2 => "E2",
            Class::E3 => "E3",
            Class::E4 => "E4",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Committee {
    Set { set: Id, size: usize, threshold: usize },
    Keys { keys: Vec<String>, threshold: usize },
}

impl Committee {
    pub fn threshold(&self) -> usize {
        match self {
            Committee::Set { threshold, .. } | Committee::Keys { threshold, .. } => *threshold,
        }
    }
    pub fn size(&self) -> usize {
        match self {
            Committee::Set { size, .. } => *size,
            Committee::Keys { keys, .. } => keys.len(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Program {
    E0 { chain: String, package: String, module: String, function: String },
    E1 { system: String, key: String },
    E2 { artifact: String, source: Option<Id>, executors: Option<Vec<String>>, reexecutors: Option<Vec<String>> },
    E3 { attestation: String, measurements: Vec<String>, artifact: String },
    E4 { committee: Committee },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Layout {
    Commitment { input: String, scheme: Option<String> },
    Field { name: String, pointer: String },
    Output { pointer: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Adjudicator {
    E1 { system: String, key: String },
    Committee(Committee),
    Attested { attestation: String, measurements: Vec<String> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepDecl {
    pub id: String,
    pub class: Class,
    pub program: Program,
    pub hardening: Vec<String>,
    pub inputs: Vec<String>,
    pub output: String,
    pub private_output: bool,
    pub public_layout: Option<Vec<Layout>>,
    pub adjudicator: Option<Adjudicator>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timing {
    pub step_seconds: i64,
    pub window_seconds: i64,
    pub adjudication_seconds: i64,
    pub max_rounds: u32,
    pub max_challenges: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket {
    pub socket: String,
    pub payload_step: String,
    pub schema: String,
    pub lifetime_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Procedure {
    pub id: Id,
    pub value: Value,
    pub name: String,
    pub version: i64,
    pub maintainer: String,
    pub inputs: Vec<InputDecl>,
    pub steps: Vec<StepDecl>,
    pub outcome_step: String,
    pub timing: Timing,
    pub bond: Option<String>,
    pub uphold_on_silence: bool,
    pub consequences: Vec<Socket>,
    pub max_input_bytes: i64,
    pub max_fuel: u64,
    pub e3_max_age_seconds: i64,
    pub supersedes: Option<Id>,
}

pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 64 && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn valid_amount(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 24 && b.iter().all(u8::is_ascii_digit) && !(b.len() > 1 && b[0] == b'0')
}

pub(crate) fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(crate) fn exact(v: &Value, keys: &[&str]) -> Res<()> {
    let m = v.as_obj().ok_or_else(|| "not an object".to_string())?;
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return err(format!("must have exactly the members {keys:?}"));
    }
    Ok(())
}

fn str_list(v: &Value) -> Res<Vec<String>> {
    v.as_arr()
        .ok_or_else(|| "expected an array".to_string())?
        .iter()
        .map(|x| x.as_str().map(str::to_string).ok_or_else(|| "expected strings".to_string()))
        .collect()
}

/// Majority predicate: `size > 0 && threshold <= size && 2 * threshold > size` (spec sec. 5.5).
pub fn valid_majority(size: usize, threshold: usize) -> bool {
    size > 0 && threshold <= size && threshold > size / 2
}

fn parse_pos_usize(v: &Value, k: &str) -> Res<usize> {
    let n = get_int(v, k)?;
    if n < 1 {
        return err(format!("{k} must be >= 1"));
    }
    usize::try_from(n).map_err(|_| format!("{k} out of range"))
}

fn parse_committee(v: &Value) -> Res<Committee> {
    let c = field(v, "committee")?;
    let m = c.as_obj().ok_or("committee must be an object")?;
    let c = if m.contains_key("set") {
        exact(c, &["set", "size", "threshold"])?;
        let set = Id::parse(get_str(c, "set")?).ok_or("committee set must be an id")?;
        Committee::Set { set, size: parse_pos_usize(c, "size")?, threshold: parse_pos_usize(c, "threshold")? }
    } else {
        exact(c, &["keys", "threshold"])?;
        let keys = str_list(field(c, "keys")?)?;
        let mut k2 = keys.clone();
        k2.sort();
        k2.dedup();
        if k2.len() != keys.len() || !keys.iter().all(|k| envelope::keys::valid_key_id(k)) {
            return err("committee keys must be distinct key ids");
        }
        Committee::Keys { keys, threshold: parse_pos_usize(c, "threshold")? }
    };
    let (n, k) = (c.size(), c.threshold());
    if !valid_majority(n, k) {
        return err("committee threshold must be a majority: n/2 < k <= n");
    }
    Ok(c)
}

fn parse_program(class: Class, p: &Value) -> Res<Program> {
    Ok(match class {
        Class::E0 => {
            exact(p, &["chain", "package", "module", "function"])?;
            Program::E0 { chain: get_str(p, "chain")?.into(), package: get_str(p, "package")?.into(), module: get_str(p, "module")?.into(), function: get_str(p, "function")?.into() }
        }
        Class::E1 => {
            exact(p, &["system", "key"])?;
            let system = get_str(p, "system")?;
            if !["groth16-bn254", "risc0", "sp1"].contains(&system) || !hex64(get_str(p, "key")?) {
                return err("E1 program: unknown system or malformed key");
            }
            Program::E1 { system: system.into(), key: get_str(p, "key")?.into() }
        }
        Class::E2 => {
            exact(p, &["runtime", "artifact", "source", "executors", "reexecutors"])?;
            if get_str(p, "runtime")? != "wasm-det/1" || !hex64(get_str(p, "artifact")?) {
                return err("E2 program: runtime must be wasm-det/1 with a 64-hex artifact");
            }
            let source = match field(p, "source")? {
                Value::Null => None,
                v => Some(v.as_str().and_then(Id::parse).ok_or("E2 source must be an id or null")?),
            };
            let keys = |k: &str| -> Res<Option<Vec<String>>> {
                match field(p, k)? {
                    Value::Null => Ok(None),
                    v => {
                        exact(v, &["keys"])?;
                        let ks = str_list(field(v, "keys")?)?;
                        let mut dedup = ks.clone();
                        dedup.sort();
                        dedup.dedup();
                        if ks.is_empty()
                            || dedup.len() != ks.len()
                            || !ks.iter().all(|key| envelope::keys::valid_key_id(key))
                        {
                            return err(format!("{k} must list distinct key ids or be null"));
                        }
                        Ok(Some(ks))
                    }
                }
            };
            Program::E2 { artifact: get_str(p, "artifact")?.into(), source, executors: keys("executors")?, reexecutors: keys("reexecutors")? }
        }
        Class::E3 => {
            exact(p, &["attestation", "measurements", "artifact"])?;
            let ms = str_list(field(p, "measurements")?)?;
            if ms.is_empty() || !hex64(get_str(p, "artifact")?) {
                return err("E3 program: measurements and artifact required");
            }
            Program::E3 { attestation: get_str(p, "attestation")?.into(), measurements: ms, artifact: get_str(p, "artifact")?.into() }
        }
        Class::E4 => {
            exact(p, &["committee"])?;
            Program::E4 { committee: parse_committee(p)? }
        }
    })
}

fn parse_adjudicator(v: &Value) -> Res<Option<Adjudicator>> {
    if v.is_null() {
        return Ok(None);
    }
    Ok(Some(match get_str(v, "route")? {
        "e1" => {
            exact(v, &["route", "system", "key"])?;
            if !["risc0", "sp1"].contains(&get_str(v, "system")?) || !hex64(get_str(v, "key")?) {
                return err("e1 route: system risc0 or sp1, with a 64-hex key");
            }
            Adjudicator::E1 { system: get_str(v, "system")?.into(), key: get_str(v, "key")?.into() }
        }
        "committee" => {
            exact(v, &["route", "committee"])?;
            Adjudicator::Committee(parse_committee(v)?)
        }
        "attested" => {
            exact(v, &["route", "attestation", "measurements"])?;
            let ms = str_list(field(v, "measurements")?)?;
            if ms.is_empty() {
                return err("attested adjudicator requires at least one measurement");
            }
            Adjudicator::Attested { attestation: get_str(v, "attestation")?.into(), measurements: ms }
        }
        _ => return err("unknown adjudicator route"),
    }))
}

fn parse_layout(v: &Value) -> Res<Vec<Layout>> {
    let mut out = Vec::new();
    for e in v.as_arr().ok_or("public_layout must be an array")? {
        let m = e.as_obj().ok_or("layout entry must be an object")?;
        out.push(if m.contains_key("commitment") {
            let scheme = match m.get("scheme") {
                None => None,
                Some(s) => Some(s.as_str().ok_or("scheme must be a string")?.to_string()),
            };
            if m.len() != 1 + scheme.is_some() as usize {
                return err("commitment layout entry members");
            }
            Layout::Commitment { input: get_str(e, "commitment")?.into(), scheme }
        } else if m.contains_key("field") {
            exact(e, &["field", "pointer"])?;
            Layout::Field { name: get_str(e, "field")?.into(), pointer: get_str(e, "pointer")?.into() }
        } else {
            exact(e, &["output"])?;
            Layout::Output { pointer: get_str(e, "output")?.into() }
        });
    }
    Ok(out)
}

impl Procedure {
    /// Parse and validate a procedure (spec sec. 4). Signature checking is separate.
    pub fn parse(v: &Value) -> Res<Procedure> {
        exact(v, &["schema", "name", "version", "maintainer", "inputs", "steps", "outcome_step", "timing", "challenge", "consequences", "limits", "supersedes", "sig"])?;
        if get_str(v, "schema")? != "rito.procedure/1" {
            return err("schema must be rito.procedure/1");
        }
        let name = get_str(v, "name")?.to_string();
        if !valid_name(&name) {
            return err("invalid procedure name");
        }
        let version = get_int(v, "version")?;
        if version < 1 {
            return err("version must be >= 1");
        }
        let maintainer = get_str(v, "maintainer")?.to_string();
        if !envelope::keys::valid_key_id(&maintainer) {
            return err("maintainer must be a key id");
        }
        let mut names: Vec<String> = Vec::new();
        let mut inputs = Vec::new();
        for i in field(v, "inputs")?.as_arr().ok_or("inputs must be an array")? {
            exact(i, &["name", "kind", "schema", "private", "provenance"])?;
            let n = get_str(i, "name")?.to_string();
            if !valid_name(&n) || names.contains(&n) {
                return err(format!("input name {n} invalid or repeated"));
            }
            names.push(n.clone());
            let kind = match get_str(i, "kind")? {
                "record" => InputKind::Record,
                "case" => InputKind::Case,
                "ref" => InputKind::Ref,
                _ => return err("input kind must be record, case or ref"),
            };
            let private = matches!(field(i, "private")?, Value::Bool(true));
            if !matches!(field(i, "private")?, Value::Bool(_)) {
                return err("private must be a boolean");
            }
            if private && kind == InputKind::Case {
                return err("case inputs cannot be private");
            }
            let schema = get_str(i, "schema")?.to_string();
            if kind == InputKind::Case && Id::parse(&schema).is_none() {
                return err("a case input's schema is the procedure id it expects");
            }
            let provenance = match field(i, "provenance")? {
                Value::Null => Provenance::None,
                Value::Str(s) => {
                    if private || kind != InputKind::Record {
                        return err("only public record inputs take a plain provenance policy");
                    }
                    Provenance::Policy(Id::parse(s).ok_or("provenance must be a policy digest")?)
                }
                p => {
                    exact(p, &["policy", "checked_by"])?;
                    if !private {
                        return err("checked_by applies to private inputs only");
                    }
                    Provenance::Private { policy: Id::parse(get_str(p, "policy")?).ok_or("policy digest")?, checked_by: get_str(p, "checked_by")?.into() }
                }
            };
            inputs.push(InputDecl { name: n, kind, schema, private, provenance });
        }
        let steps_v = field(v, "steps")?.as_arr().ok_or("steps must be an array")?;
        if steps_v.is_empty() || steps_v.len() > 64 {
            return err("1 to 64 steps");
        }
        let mut steps: Vec<StepDecl> = Vec::new();
        for s in steps_v {
            exact(s, &["id", "class", "program", "hardening", "inputs", "output", "private_output", "public_layout", "adjudicator"])?;
            let id = get_str(s, "id")?.to_string();
            if !valid_name(&id) || names.contains(&id) {
                return err(format!("step id {id} invalid or not unique"));
            }
            let class = match get_str(s, "class")? {
                "E0" => Class::E0,
                "E1" => Class::E1,
                "E2" => Class::E2,
                "E3" => Class::E3,
                "E4" => Class::E4,
                _ => return err("class must be E0-E4"),
            };
            let program = parse_program(class, field(s, "program")?)?;
            let hardening = str_list(field(s, "hardening")?)?;
            let mut hs = hardening.clone();
            hs.sort();
            hs.dedup();
            if hs != hardening || !hardening.iter().all(|h| ["H1", "H2", "H3", "H4", "H5", "H6"].contains(&h.as_str())) {
                return err("hardening must be a sorted, distinct list of H1-H6");
            }
            let sin = str_list(field(s, "inputs")?)?;
            let mut seen = Vec::new();
            for x in &sin {
                if !names.contains(x) || seen.contains(x) {
                    return err(format!("step {id} input {x} is unknown, later, or repeated"));
                }
                seen.push(x.clone());
            }
            let private_output = match field(s, "private_output")? {
                Value::Bool(b) => *b,
                _ => return err("private_output must be a boolean"),
            };
            let public_layout = match field(s, "public_layout")? {
                Value::Null => None,
                l => Some(parse_layout(l)?),
            };
            if (class == Class::E1) != public_layout.is_some() {
                return err("public_layout is required for E1 and only for E1");
            }
            if let Some(l) = &public_layout {
                for e in l {
                    match e {
                        Layout::Commitment { input, .. } if !sin.contains(input) || !inputs.iter().any(|i| &i.name == input) => {
                            return err("layout commitment must name a procedure input of this step");
                        }
                        Layout::Field { name, .. } if !sin.contains(name) => return err("layout field must name an input of this step"),
                        Layout::Output { .. } if private_output => return err("layout output needs a public output"),
                        _ => {}
                    }
                }
            }
            let adjudicator = parse_adjudicator(field(s, "adjudicator")?)?;
            match (class, &adjudicator) {
                (Class::E0 | Class::E1, Some(_)) => return err("E0 and E1 steps cannot be challenged"),
                (Class::E2, None) => return err("an E2 step needs an adjudicator: its results are optimistic"),
                (Class::E2, Some(Adjudicator::E1 { .. } | Adjudicator::Committee(_) | Adjudicator::Attested { .. })) => {}
                (Class::E3, Some(Adjudicator::Committee(_) | Adjudicator::Attested { .. })) => {}
                (Class::E4, Some(Adjudicator::Committee(c))) => {
                    if let Program::E4 { committee } = &program {
                        let different_set = matches!((c, committee), (Committee::Set { set: a, .. }, Committee::Set { set: b, .. }) if a != b);
                        if !different_set && c.size() <= committee.size() {
                            return err("an E4 step's committee adjudicator must use another set or be larger");
                        }
                    }
                }
                (_, None) => {}
                _ => return err("adjudicator route not allowed for this class"),
            }
            names.push(id.clone());
            steps.push(StepDecl { id, class, program, hardening, inputs: sin, output: get_str(s, "output")?.into(), private_output, public_layout, adjudicator });
        }
        for i in &inputs {
            if let Provenance::Private { checked_by, .. } = &i.provenance {
                match steps.iter().find(|s| &s.id == checked_by) {
                    Some(s) if matches!(s.class, Class::E1 | Class::E3) && s.inputs.contains(&i.name) => {}
                    _ => return err("checked_by must name an E1 or E3 step that takes the input"),
                }
            }
        }
        let outcome_step = get_str(v, "outcome_step")?.to_string();
        if !steps.iter().any(|s| s.id == outcome_step) {
            return err("outcome_step must name a step");
        }
        let t = field(v, "timing")?;
        exact(t, &["step_seconds", "window_seconds", "adjudication_seconds", "max_rounds", "max_challenges"])?;
        let timing = Timing {
            step_seconds: get_int(t, "step_seconds")?,
            window_seconds: get_int(t, "window_seconds")?,
            adjudication_seconds: get_int(t, "adjudication_seconds")?,
            max_rounds: u32::try_from(get_int(t, "max_rounds")?).map_err(|_| "timing out of range".to_string())?,
            max_challenges: u32::try_from(get_int(t, "max_challenges")?).map_err(|_| "timing out of range".to_string())?,
        };
        let any_adj = steps.iter().any(|s| s.adjudicator.is_some());
        if !timing.is_valid(any_adj) {
            return err("timing out of range");
        }
        let c = field(v, "challenge")?;
        exact(c, &["bond", "on_silence"])?;
        let bond = match field(c, "bond")? {
            Value::Null => None,
            b => {
                let s = b.as_str().ok_or("bond must be an amount string")?;
                if !valid_amount(s) {
                    return err("bond must be an amount string");
                }
                Some(s.to_string())
            }
        };
        let uphold_on_silence = match get_str(c, "on_silence")? {
            "reject" => false,
            "uphold" => true,
            _ => return err("on_silence must be reject or uphold"),
        };
        if bond.is_none() && steps.iter().any(|s| matches!(s.adjudicator, Some(Adjudicator::Attested { .. }))) {
            return err("a bond is required unless every adjudicator is committee or e1");
        }
        let mut consequences = Vec::new();
        for s in field(v, "consequences")?.as_arr().ok_or("consequences must be an array")? {
            exact(s, &["socket", "payload_step", "schema", "lifetime_seconds"])?;
            let sock = get_str(s, "socket")?.to_string();
            let ps = get_str(s, "payload_step")?.to_string();
            if !valid_name(&sock) || consequences.iter().any(|x: &Socket| x.socket == sock) {
                return err("socket names must be valid and unique");
            }
            match steps.iter().find(|x| x.id == ps) {
                Some(st) if !st.private_output => {}
                _ => return err("payload_step must name a step with a public output"),
            }
            let lt = get_int(s, "lifetime_seconds")?;
            if lt < 1 {
                return err("lifetime_seconds must be >= 1");
            }
            consequences.push(Socket { socket: sock, payload_step: ps, schema: get_str(s, "schema")?.into(), lifetime_seconds: lt });
        }
        let l = field(v, "limits")?;
        exact(l, &["max_input_bytes", "max_fuel", "e3_max_age_seconds"])?;
        let max_input_bytes = get_int(l, "max_input_bytes")?;
        let max_fuel = get_int(l, "max_fuel")?;
        let e3_max_age_seconds = get_int(l, "e3_max_age_seconds")?;
        if max_input_bytes < 0 || max_fuel < 0 || e3_max_age_seconds < 0 {
            return err("limits must be >= 0");
        }
        let supersedes = match field(v, "supersedes")? {
            Value::Null => None,
            s => Some(s.as_str().and_then(Id::parse).ok_or("supersedes must be an id or null")?),
        };
        Ok(Procedure {
            id: d("procedure", &envelope::container::unsigned_record(v, "sig", "sig_set")),
            value: v.clone(),
            name,
            version,
            maintainer,
            inputs,
            steps,
            outcome_step,
            timing,
            bond,
            uphold_on_silence,
            consequences,
            max_input_bytes,
            max_fuel: max_fuel as u64,
            e3_max_age_seconds,
            supersedes,
        })
    }

    pub fn step(&self, id: &str) -> Option<&StepDecl> {
        self.steps.iter().find(|s| s.id == id)
    }

    pub fn step_index(&self, id: &str) -> Option<usize> {
        self.steps.iter().position(|s| s.id == id)
    }

    pub fn input(&self, name: &str) -> Option<&InputDecl> {
        self.inputs.iter().find(|i| i.name == name)
    }

    /// `deadline = opened + max_rounds x (step + window + max_challenges x adjudication)` (spec sec. 4.4).
    pub fn deadline(&self, opened: i64) -> i64 {
        self.timing.deadline(opened)
    }
}

impl Timing {
    /// Validate timing parameters against spec sec. 4.4 bounds.
    pub fn is_valid(&self, any_adjudicator: bool) -> bool {
        self.step_seconds >= 1
            && self.window_seconds >= 0
            && self.adjudication_seconds >= 0
            && (1..=8).contains(&self.max_rounds)
            && (1..=16).contains(&self.max_challenges)
            && (!any_adjudicator || (self.window_seconds >= 1 && self.adjudication_seconds >= 1))
    }

    /// `deadline = opened + max_rounds * (step + window + max_challenges * adjudication)`.
    pub fn deadline(&self, opened: i64) -> i64 {
        let adj_budget = (self.max_challenges as i64).saturating_mul(self.adjudication_seconds);
        let round_budget = self
            .step_seconds
            .saturating_add(self.window_seconds)
            .saturating_add(adj_budget);
        opened.saturating_add((self.max_rounds as i64).saturating_mul(round_budget))
    }
}
