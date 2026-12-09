//! The deployment ledger and the case state machine (spec sec. 3, sec. 6-sec. 10).
//!
//! A local deployment uses this engine as its binding: entries are accepted or
//! refused in ledger order. For a chain deployment, the same replay checks what the
//! binding accepted.

use crate::exec::{self, Statement};
use crate::model::{Adjudicator, Class, Committee, InputKind, Layout, Procedure, Program, Provenance};
use crate::modules::{self, VSet};
use crate::{d, err, field, get_int, get_str, Res};
use envelope::attestation::AttestationConfig;
use envelope::container::{parse_subject, Subject};
use envelope::digest::Id;
use envelope::json::{format_timestamp, obj, Value};
use envelope::keys::{KeyResolver, PublicKey};
use envelope::profile::{Container, HookResult, Profile};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deployment {
    pub chain: String,
    pub package: String,
}

impl Deployment {
    pub fn local(name: &str) -> Self {
        Deployment { chain: format!("local:{name}"), package: "local".into() }
    }
    pub fn to_value(&self) -> Value {
        obj([("chain", Value::from(self.chain.clone())), ("package", Value::from(self.package.clone()))])
    }
    pub fn id(&self) -> Id {
        d("deployment", &self.to_value())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Submitted,
    Binding,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub time: i64,
    pub origin: Origin,
    pub record: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryOutcome {
    pub index: usize,
    pub schema: String,
    pub accepted: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Open,
    Windowed,
    Challenged,
    Final { at: i64, ok: bool },
    Stalled,
    Expired,
}

impl Status {
    pub fn name(&self) -> &'static str {
        match self {
            Status::Open => "open",
            Status::Windowed => "windowed",
            Status::Challenged => "challenged",
            Status::Final { ok: true, .. } => "final",
            Status::Final { ok: false, .. } => "final-failed",
            Status::Stalled => "stalled",
            Status::Expired => "expired",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Accepted {
    pub record: Id,
    pub round: u32,
    pub output: Id,
    pub value: Option<Value>,
    pub ok: bool,
    pub time: i64,
    pub by_adjudication: bool,
}

#[derive(Clone, Debug)]
pub struct Pending {
    pub challenge: Id,
    pub step: String,
    pub filed: i64,
    pub claimed: Id,
    pub claimed_value: Option<Value>,
}

#[derive(Clone, Debug)]
pub struct CaseInput {
    pub name: String,
    pub commitment: String,
    pub value: Option<Value>,
}

#[derive(Clone, Debug)]
pub struct Case {
    pub id: Id,
    pub procedure: Id,
    pub opened: i64,
    pub deadline: i64,
    pub inputs: Vec<CaseInput>,
    pub round: u32,
    pub round_start: i64,
    pub accepted: BTreeMap<String, Accepted>,
    pub window_start: Option<i64>,
    pub suspended: i64,
    pub pending: Option<Pending>,
    pub challenges_in_round: u32,
    pub status: Status,
    /// Bond events: (challenge, "locked" | "returned" | "forfeited", time).
    pub bonds: Vec<(Id, &'static str, i64)>,
    pub consumed: BTreeSet<String>,
}

/// Checks provenance of a public record input against an Envelope policy at the
/// case's ledger time. Supplied by the application, which knows the record's profile.
pub type ProvenanceChecker = dyn Fn(&Value, &Value, &Id, i64) -> Res<()>;

/// The Rito profile for Envelope: every `rito.*/1` schema is a signed record.
pub struct Profile0;

impl Profile for Profile0 {
    fn domain(&self) -> envelope::digest::Domain {
        crate::domain()
    }
    fn container(&self, schema: &str) -> Option<Container> {
        (schema.starts_with("rito.") && schema.ends_with("/1")).then(Container::record)
    }
    fn check_structure(&self, _s: &str, _v: &Value) -> HookResult {
        HookResult::Pass
    }
    fn committed_record_id(&self, _r: &Value) -> Result<Id, String> {
        Err("no bundles".into())
    }
    fn check_records(&self, _b: &Value, _r: &[Value], _p: Option<&Value>) -> HookResult {
        HookResult::Pass
    }
}

struct Keys<'a>(&'a BTreeMap<String, PublicKey>);
impl KeyResolver for Keys<'_> {
    fn resolve(&self, key_id: &str) -> Option<PublicKey> {
        self.0.get(key_id).cloned()
    }
}

/// The state of one deployment.
pub struct World {
    pub deployment: Deployment,
    pub dep_id: Id,
    pub keys: BTreeMap<String, PublicKey>,
    pub procedures: BTreeMap<Id, Procedure>,
    pub cases: BTreeMap<Id, Case>,
    pub case_order: Vec<Id>,
    pub vsets: BTreeMap<Id, VSet>,
    pub committees: BTreeMap<(Id, String), modules::CommitteeRt>,
    pub roles: BTreeMap<Id, modules::Role>,
    pub failures: Vec<Value>,
    pub samples: Vec<Value>,
    pub attestation: AttestationConfig,
    pub provenance: Option<Box<ProvenanceChecker>>,
    pub artifacts: BTreeMap<String, Vec<u8>>,
    pub outcomes: Vec<EntryOutcome>,
    pub now: i64,
}

impl World {
    pub fn new(deployment: Deployment) -> Self {
        let dep_id = deployment.id();
        World {
            deployment,
            dep_id,
            keys: BTreeMap::new(),
            procedures: BTreeMap::new(),
            cases: BTreeMap::new(),
            case_order: Vec::new(),
            vsets: BTreeMap::new(),
            committees: BTreeMap::new(),
            roles: BTreeMap::new(),
            failures: Vec::new(),
            samples: Vec::new(),
            attestation: AttestationConfig::default(),
            provenance: None,
            artifacts: BTreeMap::new(),
            outcomes: Vec::new(),
            now: i64::MIN,
        }
    }

    /// Verify a signed Rito record; return its id and the key ids that signed it.
    pub fn verify_signed(&self, v: &Value) -> Res<(Id, Vec<String>)> {
        let subj = parse_subject(&Profile0, v).map_err(|(_, e)| e.0)?;
        let Subject::Record { id, sigs, .. } = subj else { return err("not a record") };
        if sigs.is_empty() {
            return err("record is unsigned");
        }
        let keys = Keys(&self.keys);
        let mut signers = Vec::new();
        for s in &sigs {
            let pk = keys.resolve(&s.key_id).ok_or_else(|| format!("key {} is not registered", s.key_id))?;
            if !s.verify(&pk, &crate::domain(), envelope::keys::DOMAIN_SIG, &id) {
                return err("signature fails");
            }
            signers.push(s.key_id.clone());
        }
        Ok((id, signers))
    }

    /// Apply one ledger entry. Time must not run backwards.
    pub fn apply(&mut self, e: &Entry) -> EntryOutcome {
        let index = self.outcomes.len();
        let schema = e.record.get("schema").and_then(Value::as_str).unwrap_or("").to_string();
        let r = if e.time < self.now {
            err("ledger time runs backwards")
        } else {
            self.now = e.time;
            self.advance_all(e.time);
            self.dispatch(e, &schema)
        };
        let out = EntryOutcome { index, schema, accepted: r.is_ok(), reason: r.err().unwrap_or_default() };
        self.outcomes.push(out.clone());
        out
    }

    /// Advance every case to time `t` (windows close, silences apply, deadlines pass).
    pub fn advance_all(&mut self, t: i64) {
        for id in &self.case_order {
            if let Some(c) = self.cases.get_mut(id) {
                let proc = &self.procedures[&c.procedure];
                advance(c, proc, t);
            }
        }
    }

    fn dispatch(&mut self, e: &Entry, schema: &str) -> Res<()> {
        if e.origin == Origin::Binding && !matches!(schema, "rito.committee/1" | "rito.sample/1") {
            return err("the binding only emits committee draws and samples");
        }
        if e.origin == Origin::Submitted && matches!(schema, "rito.committee/1" | "rito.sample/1") {
            return err("only the binding emits committee draws and samples");
        }
        match schema {
            "rito.key/1" => self.on_key(&e.record),
            "rito.procedure/1" => self.on_procedure(&e.record),
            "rito.case/1" => self.on_case(&e.record, e.time),
            "rito.step-result/1" => self.on_result(&e.record, e.time),
            "rito.challenge/1" => self.on_challenge(&e.record, e.time),
            "rito.adjudication/1" => self.on_adjudication(&e.record, e.time),
            "rito.consume/1" => self.on_consume(&e.record, e.time),
            "rito.vset/1" => modules::on_vset(self, &e.record),
            "rito.committee/1" => modules::on_committee(self, &e.record, e.time),
            "rito.recusal/1" => modules::on_recusal(self, &e.record),
            "rito.role/1" => modules::on_role(self, &e.record),
            "rito.sample/1" => modules::on_sample(self, &e.record),
            "rito.failure/1" => {
                self.verify_signed(&e.record)?;
                self.failures.push(e.record.clone());
                Ok(())
            }
            other => err(format!("unknown schema {other}")),
        }
    }

    fn on_key(&mut self, v: &Value) -> Res<()> {
        crate::model::exact(v, &["schema", "public_key", "sig"])?;
        let pk = PublicKey::from_hex(get_str(v, "public_key")?).ok_or("invalid public key")?;
        let kid = pk.key_id();
        if self.keys.contains_key(&kid) {
            return err("key already registered");
        }
        // Self-signed: verify with the key itself before keeping it.
        self.keys.insert(kid.clone(), pk);
        let r = self.verify_signed(v);
        match r {
            Ok((_, signers)) if signers == [kid.as_str()] => Ok(()),
            Ok(_) => {
                self.keys.remove(&kid);
                err("a key registration must be signed by the key itself")
            }
            Err(e) => {
                self.keys.remove(&kid);
                Err(e)
            }
        }
    }

    fn on_procedure(&mut self, v: &Value) -> Res<()> {
        let p = Procedure::parse(v)?;
        let (_, signers) = self.verify_signed(v)?;
        if signers != vec![p.maintainer.clone()] {
            return err("a procedure is signed by its maintainer alone");
        }
        if self.procedures.contains_key(&p.id) {
            return err("procedure already registered");
        }
        if let Some(old) = &p.supersedes {
            let o = self.procedures.get(old).ok_or("superseded procedure is not registered")?;
            if o.name != p.name || o.maintainer != p.maintainer {
                return err("only the same maintainer may supersede, under the same name");
            }
            if p.version <= o.version {
                return err("a superseding procedure must have a higher version");
            }
        }
        for s in &p.steps {
            if let Program::E0 { .. } = s.program {
                if self.deployment.chain.starts_with("local:") {
                    return err("E0 steps need a chain deployment");
                }
            }
        }
        self.procedures.insert(p.id.clone(), p);
        Ok(())
    }

    fn on_case(&mut self, v: &Value, t: i64) -> Res<()> {
        crate::model::exact(v, &["schema", "procedure", "deployment", "inputs", "nonce", "sig_set"])?;
        let (id, _) = self.verify_signed(v)?;
        if self.cases.contains_key(&id) {
            return err("case already exists");
        }
        let pid = Id::parse(get_str(v, "procedure")?).ok_or("procedure must be an id")?;
        let p = self.procedures.get(&pid).ok_or("procedure is not registered")?.clone();
        if field(v, "deployment")? != &self.deployment.to_value() {
            return err("case names another deployment");
        }
        let nonce = get_str(v, "nonce")?;
        if nonce.len() != 64 || !nonce.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return err("nonce must be 64 lowercase hex");
        }
        let ins = field(v, "inputs")?.as_arr().ok_or("inputs must be an array")?;
        if ins.len() != p.inputs.len() {
            return err("one input per procedure input, in order");
        }
        let mut inputs = Vec::new();
        let mut bytes = 0usize;
        for (decl, i) in p.inputs.iter().zip(ins) {
            crate::model::exact(i, &["name", "commitment", "value", "provenance"])?;
            if get_str(i, "name")? != decl.name {
                return err("inputs out of order");
            }
            let commitment = get_str(i, "commitment")?.to_string();
            let value = field(i, "value")?;
            if decl.private {
                if !value.is_null() {
                    return err(format!("private input {} must carry no value", decl.name));
                }
                if !field(i, "provenance")?.is_null() {
                    return err("private input provenance is checked by its step");
                }
                let poseidon = p.steps.iter().filter_map(|s| s.public_layout.as_ref()).flatten().any(|l| matches!(l, Layout::Commitment { input, scheme: Some(_) } if *input == decl.name));
                let ok = Id::parse(&commitment).is_some() || (poseidon && commitment.starts_with("poseidon-bn254:"));
                if !ok {
                    return err("private commitment must be an id, or a declared scheme commitment");
                }
                inputs.push(CaseInput { name: decl.name.clone(), commitment, value: None });
                continue;
            }
            if value.is_null() {
                return err(format!("public input {} needs a value", decl.name));
            }
            match decl.kind {
                InputKind::Record => {
                    if value.get("schema").and_then(Value::as_str) != Some(decl.schema.as_str()) {
                        return err(format!("input {} must be a {} record", decl.name, decl.schema));
                    }
                }
                InputKind::Case => {
                    let cid = value.get("case").and_then(Value::as_str).and_then(Id::parse).ok_or("case input must be a finality record")?;
                    let c = self.cases.get(&cid).ok_or("case input names an unknown case")?;
                    if c.procedure.as_str() != decl.schema {
                        return err("case input is from another procedure");
                    }
                    match self.finality(&cid) {
                        Some(f) if f == *value && f.get("status").and_then(Value::as_str) == Some("ok") => {}
                        _ => return err("case input must be the final ok finality record of that case"),
                    }
                }
                InputKind::Ref => {
                    crate::model::exact(value, &["digest", "size", "locators"])?;
                    let dg = get_str(value, "digest")?;
                    let locs = field(value, "locators")?
                        .as_arr()
                        .ok_or("ref locators must be an array")?;
                    if !crate::model::hex64(dg)
                        || get_int(value, "size")? < 0
                        || !locs.iter().all(|x| x.as_str().is_some())
                    {
                        return err("ref input must have a 64-hex digest, non-negative size, and string locators");
                    }
                }
            }
            if commitment != exec::input_commitment(value).as_str() {
                return err(format!("commitment of {} does not match its value", decl.name));
            }
            if let Provenance::Policy(pol) = &decl.provenance {
                let sc = field(i, "provenance")?;
                let checker = self.provenance.as_ref().ok_or("this deployment has no provenance checker")?;
                checker(value, sc, pol, t).map_err(|e| format!("provenance of {}: {e}", decl.name))?;
            } else if !field(i, "provenance")?.is_null() {
                return err("provenance given for an input that requires none");
            }
            bytes = bytes.saturating_add(value.to_canonical().len());
            inputs.push(CaseInput { name: decl.name.clone(), commitment, value: Some(value.clone()) });
        }
        if p.max_input_bytes < 0 || u64::try_from(bytes).unwrap_or(u64::MAX) > p.max_input_bytes as u64 {
            return err("inputs exceed max_input_bytes");
        }
        let c = Case {
            id: id.clone(),
            procedure: pid,
            opened: t,
            deadline: p.deadline(t),
            inputs,
            round: 1,
            round_start: t,
            accepted: BTreeMap::new(),
            window_start: None,
            suspended: 0,
            pending: None,
            challenges_in_round: 0,
            status: Status::Open,
            bonds: Vec::new(),
            consumed: BTreeSet::new(),
        };
        self.cases.insert(id.clone(), c);
        self.case_order.push(id);
        Ok(())
    }

    /// The digests a step's inputs root covers, in declared order.
    fn step_input_ids(&self, c: &Case, p: &Procedure, step: &str) -> Res<Vec<Id>> {
        let s = p.step(step).ok_or("unknown step")?;
        let mut out = Vec::new();
        for n in &s.inputs {
            if let Some(i) = c.inputs.iter().find(|i| &i.name == n) {
                // Scheme commitments are bound through the E1 layout; the root uses their digest.
                out.push(Id::parse(&i.commitment).unwrap_or_else(|| d("scheme-commitment", &Value::from(i.commitment.clone()))));
            } else {
                out.push(c.accepted.get(n).ok_or_else(|| format!("earlier step {n} has no accepted result"))?.output.clone());
            }
        }
        Ok(out)
    }

    /// Public value of an input or accepted earlier step.
    fn public_value(&self, c: &Case, name: &str) -> Option<Value> {
        if let Some(i) = c.inputs.iter().find(|i| i.name == name) {
            return i.value.clone();
        }
        c.accepted.get(name).and_then(|a| a.value.clone())
    }

    fn on_result(&mut self, v: &Value, t: i64) -> Res<()> {
        crate::model::exact(v, &["schema", "statement", "output", "status", "evidence", "trace_root", "executor", "sig"])?;
        let (rid, signers) = self.verify_signed(v)?;
        let executor = get_str(v, "executor")?.to_string();
        if signers != vec![executor.clone()] {
            return err("a step result is signed by its executor");
        }
        let st = Statement::from_value(field(v, "statement")?)?;
        let c = self.cases.get(&st.case).ok_or("unknown case")?.clone();
        let p = self.procedures[&c.procedure].clone();
        if st.deployment != self.dep_id || st.procedure != c.procedure {
            return err("statement names another deployment or procedure");
        }
        if c.status != Status::Open || t >= c.round_start.saturating_add(p.timing.step_seconds) {
            return err("not inside the round's step period");
        }
        if st.round != c.round {
            return err("statement names another round");
        }
        let idx = p.step_index(&st.step).ok_or("unknown step")?;
        if c.accepted.contains_key(&st.step) {
            return err("a result for this step and round was already accepted");
        }
        if p.steps[..idx].iter().any(|s| !c.accepted.contains_key(&s.id)) {
            return err("earlier steps have no accepted result yet");
        }
        let step = p.steps[idx].clone();
        if st.inputs_root != exec::inputs_root(&self.step_input_ids(&c, &p, &st.step)?) {
            return err("inputs_root does not match the case");
        }
        let ok = match get_str(v, "status")? {
            "ok" => true,
            "failed" => false,
            _ => return err("status must be ok or failed"),
        };
        // The status is derived from the output: failed exactly when it is a failure object (sec. 6.4).
        if ok == exec::is_failure_digest(&st.output) {
            return err("status must be failed exactly when the output is a failure object");
        }
        let output = field(v, "output")?;
        let value = if !ok {
            if !exec::is_failure_value(output) || st.output != exec::output_digest(output) {
                return err("a failed result carries its failure object");
            }
            Some(output.clone())
        } else if step.private_output {
            if !output.is_null() {
                return err("private output must be null");
            }
            None
        } else {
            if output.is_null() || st.output != exec::output_digest(output) {
                return err("public output missing or digest mismatch");
            }
            Some(output.clone())
        };
        let ev = field(v, "evidence")?;
        let sid = st.id();
        match &step.program {
            Program::E0 { .. } => return err("E0 needs a chain client"),
            Program::E1 { system, key } if system == "risc0" => {
                // The journal is the statement alone; it carries the output digest (sec. 5.2).
                crate::model::exact(ev, &["seal"])?;
                let seal = envelope::keys::b64_decode_strict(get_str(ev, "seal")?).ok_or("seal must be canonical base64")?;
                let journal = obj([("statement", Value::from(sid.as_str()))]).to_canonical();
                crate::risc0::verify(key, &journal, &seal)?;
            }
            Program::E1 { system, key } => {
                if system != "groth16-bn254" {
                    return err(format!("E1 system {system} is not implemented in this verifier"));
                }
                crate::model::exact(ev, &["proof", "verifying_key"])?;
                let pb = envelope::keys::b64_decode_strict(get_str(ev, "proof")?).ok_or("proof must be canonical base64")?;
                let vb = envelope::keys::b64_decode_strict(get_str(ev, "verifying_key")?).ok_or("verifying_key must be canonical base64")?;
                let layout = step.public_layout.clone().unwrap_or_default();
                let lookup = |n: &str| self.public_value(&c, n);
                let commit = |n: &str, scheme: Option<&str>| -> Res<Vec<ark_bn254::Fr>> {
                    let i = c.inputs.iter().find(|i| i.name == n).ok_or("unknown input")?;
                    match scheme {
                        None => Ok(exec::id_to_fields(&Id::parse(&i.commitment).ok_or("commitment is not an id")?).to_vec()),
                        Some("poseidon-bn254") => {
                            let dec = i.commitment.strip_prefix("poseidon-bn254:").ok_or("commitment not in the declared scheme")?;
                            if dec.is_empty() || (dec.len() > 1 && dec.starts_with('0')) || !dec.bytes().all(|b| b.is_ascii_digit()) {
                                return err("scheme commitment must be a canonical decimal");
                            }
                            // FromStr refuses values at or above the field modulus.
                            let f: ark_bn254::Fr = std::str::FromStr::from_str(dec).map_err(|_| "scheme commitment is not below the field modulus".to_string())?;
                            Ok(vec![f])
                        }
                        Some(other) => err(format!("unknown commitment scheme {other}")),
                    }
                };
                let pubs = exec::build_public_inputs(&sid, &layout, &lookup, &commit, value.as_ref())?;
                exec::verify_groth16(key, &vb, &pb, &pubs)?;
            }
            Program::E2 { executors, .. } => {
                if executors.as_ref().is_some_and(|ks| !ks.contains(&executor)) {
                    return err("the executor is not listed for this step");
                }
                crate::model::exact(ev, &["fuel_used"])?;
                if get_int(ev, "fuel_used")? < 0 || get_int(ev, "fuel_used")? as u64 > p.max_fuel {
                    return err("fuel_used out of range");
                }
            }
            Program::E3 { measurements, .. } => {
                crate::model::exact(ev, &["entries"])?;
                let entries = field(ev, "entries")?.as_arr().ok_or("entries must be an array")?;
                if entries.is_empty() {
                    return err("E3 needs at least one evidence entry");
                }
                for en in entries {
                    exec::verify_e3_entry(en, &sid, measurements, t, p.e3_max_age_seconds, &self.attestation)?;
                }
            }
            Program::E4 { committee } => {
                let members = self.committee_members(&c, committee, &format!("step:{}:{}", st.step, st.round))?;
                let keys = &self.keys;
                let (dec, _) = exec::tally(ev, &sid, &members, committee.threshold(), &|k| keys.get(k).cloned())?;
                if dec != st.output {
                    return err("the committee decision differs from the stated output");
                }
            }
        }
        let c = self.cases.get_mut(&st.case).unwrap();
        c.accepted.insert(st.step.clone(), Accepted { record: rid, round: st.round, output: st.output, value, ok, time: t, by_adjudication: false });
        if p.steps.iter().all(|s| c.accepted.contains_key(&s.id)) {
            c.window_start = Some(t);
            c.status = Status::Windowed;
            advance(c, &p, t);
        }
        Ok(())
    }

    pub(crate) fn committee_members(&self, c: &Case, committee: &Committee, purpose: &str) -> Res<Vec<String>> {
        match committee {
            Committee::Keys { keys, .. } => Ok(keys.clone()),
            Committee::Set { .. } => {
                let rt = self.committees.get(&(c.id.clone(), purpose.to_string())).ok_or("no committee drawn for this purpose")?;
                Ok(rt.members.clone())
            }
        }
    }

    fn on_challenge(&mut self, v: &Value, t: i64) -> Res<()> {
        crate::model::exact(v, &["schema", "case", "round", "step", "accepted_result", "claimed_output", "evidence", "challenger", "sig"])?;
        let (cid, signers) = self.verify_signed(v)?;
        if signers != vec![get_str(v, "challenger")?.to_string()] {
            return err("a challenge is signed by its challenger");
        }
        let case_id = Id::parse(get_str(v, "case")?).ok_or("case must be an id")?;
        let c = self.cases.get(&case_id).ok_or("unknown case")?.clone();
        let p = self.procedures[&c.procedure].clone();
        let ws = match (&c.status, c.window_start) {
            (Status::Windowed, Some(ws)) => ws,
            _ => return err("the case is not in its window"),
        };
        if t >= ws.saturating_add(p.timing.window_seconds).saturating_add(c.suspended) {
            return err("the window has closed");
        }
        if get_int(v, "round")? != c.round as i64 {
            return err("challenge names another round");
        }
        if c.challenges_in_round >= p.timing.max_challenges {
            return err("max_challenges reached for this round");
        }
        let step = get_str(v, "step")?.to_string();
        let decl = p.step(&step).ok_or("unknown step")?;
        if decl.adjudicator.is_none() {
            return err("this step cannot be challenged");
        }
        let acc = c.accepted.get(&step).ok_or("step has no accepted result")?;
        if get_str(v, "accepted_result")? != acc.record.as_str() {
            return err("accepted_result does not name the step's accepted result");
        }
        let claimed = Id::parse(get_str(v, "claimed_output")?).ok_or("claimed_output must be an id")?;
        if claimed == acc.output {
            return err("the claimed output equals the accepted output");
        }
        let ev = field(v, "evidence")?;
        // The claimed value is given when the output is public or the claim is a failure (sec. 8.1).
        let claimed_value = if !decl.private_output || exec::is_failure_digest(&claimed) {
            let o = ev.get("output").ok_or("the evidence must give the claimed output")?;
            if exec::output_digest(o) != claimed {
                return err("evidence output does not hash to claimed_output");
            }
            Some(o.clone())
        } else {
            None
        };
        let c = self.cases.get_mut(&case_id).unwrap();
        c.pending = Some(Pending { challenge: cid.clone(), step, filed: t, claimed, claimed_value });
        c.challenges_in_round += 1;
        c.status = Status::Challenged;
        if p.bond.is_some() {
            c.bonds.push((cid, "locked", t));
        }
        Ok(())
    }

    fn on_adjudication(&mut self, v: &Value, t: i64) -> Res<()> {
        crate::model::exact(v, &["schema", "challenge", "decision", "correct_output", "output", "evidence", "sig"])?;
        self.verify_signed(v)?;
        let chal = Id::parse(get_str(v, "challenge")?).ok_or("challenge must be an id")?;
        let (case_id, pend) = self
            .cases
            .iter()
            .find_map(|(k, c)| c.pending.as_ref().filter(|pd| pd.challenge == chal).map(|pd| (k.clone(), pd.clone())))
            .ok_or("no pending challenge with that id")?;
        let c = self.cases[&case_id].clone();
        let p = self.procedures[&c.procedure].clone();
        if t >= pend.filed.saturating_add(p.timing.adjudication_seconds) {
            return err("adjudication after adjudication_seconds");
        }
        let decl = p.step(&pend.step).unwrap().clone();
        let correct = Id::parse(get_str(v, "correct_output")?).ok_or("correct_output must be an id")?;
        let accepted_out = c.accepted[&pend.step].output.clone();
        let upheld = correct != accepted_out;
        let stated = get_str(v, "decision")?;
        if stated != if upheld { "upheld" } else { "rejected" } {
            return err("decision does not follow from correct_output");
        }
        let output = field(v, "output")?;
        let value = if upheld && (!decl.private_output || exec::is_failure_digest(&correct)) {
            if exec::output_digest(output) != correct {
                return err("an upheld public or failure output must be given and match correct_output");
            }
            Some(output.clone())
        } else {
            if !output.is_null() {
                return err("output must be null unless an upheld public or failure output is required");
            }
            None
        };
        let astmt = exec::adjudication_statement(&self.dep_id, &case_id, c.round, &pend.step, &chal, &accepted_out);
        let ev = field(v, "evidence")?;
        match decl.adjudicator.as_ref().unwrap() {
            Adjudicator::Committee(cm) => {
                let members = self.committee_members(&c, cm, &format!("challenge:{}", chal.as_str()))?;
                let keys = &self.keys;
                let (dec, _) = exec::tally(ev, &astmt, &members, cm.threshold(), &|k| keys.get(k).cloned())?;
                if dec != correct {
                    return err("the committee decision differs from correct_output");
                }
            }
            Adjudicator::Attested { measurements, .. } => {
                crate::model::exact(ev, &["entries"])?;
                let entries = field(ev, "entries")?.as_arr().ok_or("entries must be an array")?;
                if entries.is_empty() {
                    return err("attested adjudication needs an evidence entry");
                }
                for en in entries {
                    exec::verify_e3_entry(en, &exec::vote_digest(&astmt, &correct), measurements, t, p.e3_max_age_seconds, &self.attestation)?;
                }
            }
            Adjudicator::E1 { system, key } => {
                if system != "risc0" {
                    return err(format!("e1 route system {system} is not implemented in this verifier"));
                }
                let Program::E2 { artifact, .. } = &decl.program else { return err("the e1 route serves E2 steps") };
                crate::model::exact(ev, &["seal"])?;
                let seal = envelope::keys::b64_decode_strict(get_str(ev, "seal")?).ok_or("seal must be canonical base64")?;
                // The runner proves the step's statement with correct_output in the challenged round (sec. 8.2).
                let st = Statement {
                    deployment: self.dep_id.clone(),
                    procedure: c.procedure.clone(),
                    case: case_id.clone(),
                    round: c.round,
                    step: pend.step.clone(),
                    inputs_root: exec::inputs_root(&self.step_input_ids(&c, &p, &pend.step)?),
                    output: correct.clone(),
                };
                let journal = obj([
                    ("artifact", Value::from(artifact.as_str())),
                    ("max_fuel", Value::Int(p.max_fuel as i64)),
                    ("statement", Value::from(st.id().as_str())),
                ])
                .to_canonical();
                crate::risc0::verify(key, &journal, &seal)?;
            }
        }
        let c = self.cases.get_mut(&case_id).unwrap();
        decide(c, &p, t, upheld, correct, value, d("adjudication", &envelope::container::unsigned_record(v, "sig", "sig_set")));
        Ok(())
    }

    fn on_consume(&mut self, v: &Value, t: i64) -> Res<()> {
        crate::model::exact(v, &["schema", "case", "socket", "consumer", "sig"])?;
        let (_, signers) = self.verify_signed(v)?;
        if signers != vec![get_str(v, "consumer")?.to_string()] {
            return err("a consumption is signed by its consumer");
        }
        let case_id = Id::parse(get_str(v, "case")?).ok_or("case must be an id")?;
        let socket = get_str(v, "socket")?.to_string();
        let cons = self.consequence(&case_id, &socket).ok_or("no consequence for that case and socket")?;
        let Status::Final { at: final_at, ok: true } = self.cases[&case_id].status else {
            return err("case is not final ok");
        };
        let lifetime = self.procedures[&self.cases[&case_id].procedure]
            .consequences
            .iter()
            .find(|s| s.socket == socket)
            .map(|s| s.lifetime_seconds)
            .unwrap_or(0);
        let _ = cons;
        let already_consumed = self.cases[&case_id].consumed.contains(&socket);
        if already_consumed {
            return err("the consequence was already used");
        }
        if !consequence_valid(final_at, lifetime, t, false) {
            return err("the consequence has expired");
        }
        let c = self.cases.get_mut(&case_id).unwrap();
        c.consumed.insert(socket);
        Ok(())
    }

    /// The derived finality record (spec sec. 9), if the case is final.
    pub fn finality(&self, case: &Id) -> Option<Value> {
        let c = self.cases.get(case)?;
        let p = &self.procedures[&c.procedure];
        match c.status {
            Status::Final { at, ok } => Some(obj([
                ("schema", Value::from("rito.finality/1")),
                ("deployment", Value::from(self.dep_id.as_str())),
                ("case", Value::from(case.as_str())),
                ("round", Value::Int(c.round as i64)),
                ("outcome", Value::from(c.accepted[&p.outcome_step].output.as_str())),
                ("status", Value::from(if ok { "ok" } else { "failed" })),
                ("final_at", Value::from(format_timestamp(at))),
            ])),
            _ => None,
        }
    }

    /// The derived consequence record (spec sec. 10), if it exists.
    pub fn consequence(&self, case: &Id, socket: &str) -> Option<Value> {
        let c = self.cases.get(case)?;
        let p = &self.procedures[&c.procedure];
        let Status::Final { at, ok: true } = c.status else { return None };
        let s = p.consequences.iter().find(|s| s.socket == socket)?;
        let payload = c.accepted.get(&s.payload_step)?.value.clone()?;
        Some(obj([
            ("schema", Value::from("rito.consequence/1")),
            ("deployment", Value::from(self.dep_id.as_str())),
            ("case", Value::from(case.as_str())),
            ("socket", Value::from(socket)),
            ("payload", payload),
            ("expires_at", Value::from(format_timestamp(at.saturating_add(s.lifetime_seconds)))),
        ]))
    }

    /// Re-execute an E2 step locally with the accepted inputs of its round (sec. 12).
    pub fn reexecute(&self, case: &Id, step: &str) -> Res<exec::E2Run> {
        let c = self.cases.get(case).ok_or("unknown case")?;
        let p = &self.procedures[&c.procedure];
        let s = p.step(step).ok_or("unknown step")?;
        let Program::E2 { artifact, .. } = &s.program else { return err("not an E2 step") };
        let module = self.artifacts.get(artifact).ok_or("artifact not available to this verifier")?;
        let mut ins = Vec::new();
        for n in &s.inputs {
            ins.push((n.clone(), self.public_value(c, n).ok_or_else(|| format!("{n} is private or missing"))?));
        }
        Ok(exec::run_e2(module, &ins, p.max_fuel))
    }

    /// A verification report for a case at the current ledger time (spec sec. 12).
    pub fn report(&self, case: &Id) -> Value {
        let Some(c) = self.cases.get(case) else { return obj([("error", Value::from("unknown case"))]) };
        let p = &self.procedures[&c.procedure];
        let steps: Vec<Value> = p
            .steps
            .iter()
            .map(|s| {
                let a = c.accepted.get(&s.id);
                let verified: Vec<&str> = s.hardening.iter().filter(|h| h.as_str() == "H1" && s.class == Class::E2).map(String::as_str).collect();
                let claimed: Vec<&str> = s.hardening.iter().map(String::as_str).filter(|h| !verified.contains(h)).collect();
                let reexec = match (&s.class, self.reexecute(case, &s.id)) {
                    (Class::E2, Ok(run)) => match a {
                        Some(acc) => Value::from(if exec::output_digest(&run.output) == acc.output { "agrees" } else { "disagrees" }),
                        None => Value::Null,
                    },
                    _ => Value::Null,
                };
                obj([
                    ("step", Value::from(s.id.clone())),
                    ("class", Value::from(s.class.name())),
                    ("accepted", Value::Bool(a.is_some())),
                    ("output", a.map(|x| Value::from(x.output.as_str())).unwrap_or(Value::Null)),
                    ("by_adjudication", Value::Bool(a.map(|x| x.by_adjudication).unwrap_or(false))),
                    ("hardening_verified", Value::Arr(verified.into_iter().map(Value::from).collect())),
                    ("hardening_claimed", Value::Arr(claimed.into_iter().map(Value::from).collect())),
                    ("reexecution", reexec),
                ])
            })
            .collect();
        obj([
            ("case", Value::from(case.as_str())),
            ("procedure", Value::from(c.procedure.as_str())),
            ("state", Value::from(c.status.name())),
            ("round", Value::Int(c.round as i64)),
            ("deadline", Value::from(format_timestamp(c.deadline))),
            ("outcome", c.accepted.get(&p.outcome_step).filter(|_| matches!(c.status, Status::Windowed | Status::Challenged | Status::Final { .. })).map(|a| Value::from(a.output.as_str())).unwrap_or(Value::Null)),
            ("steps", Value::Arr(steps)),
            ("ledger_trust", Value::from(format!("Ledger times are trusted as far as the consensus and clock of {}.", self.deployment.chain))),
            ("limitations", Value::Arr(crate::LIMITATIONS.iter().map(|l| Value::from(*l)).collect())),
        ])
    }
}

/// Advance a case to time `t` (spec sec. 7-sec. 9).
pub fn advance(c: &mut Case, p: &Procedure, t: i64) {
    loop {
        match c.status {
            Status::Final { .. } | Status::Expired => return,
            _ => {}
        }
        if let Some(pd) = c.pending.clone() {
            let silence_at = pd.filed.saturating_add(p.timing.adjudication_seconds);
            if t >= c.deadline && c.deadline <= silence_at {
                c.status = Status::Expired;
                return;
            }
            if t >= silence_at {
                let (upheld, correct, value) = if p.uphold_on_silence { (true, pd.claimed.clone(), pd.claimed_value.clone()) } else { (false, c.accepted[&pd.step].output.clone(), None) };
                decide(c, p, silence_at, upheld, correct, value, d("silence", &Value::from(pd.challenge.as_str())));
                continue;
            }
            if t >= c.deadline {
                c.status = Status::Expired;
            }
            return;
        }
        if let Some(ws) = c.window_start {
            let end = ws.saturating_add(p.timing.window_seconds).saturating_add(c.suspended);
            if t >= end || p.timing.window_seconds == 0 && t >= ws {
                if end < c.deadline {
                    let ok = c.accepted[&p.outcome_step].ok;
                    c.status = Status::Final { at: end, ok };
                } else {
                    c.status = Status::Expired;
                }
            } else if t >= c.deadline {
                c.status = Status::Expired;
            }
            return;
        }
        if t >= c.deadline {
            c.status = Status::Expired;
        } else if t >= c.round_start.saturating_add(p.timing.step_seconds) {
            c.status = Status::Stalled;
        }
        return;
    }
}

/// Apply an adjudication or silence decision at time `at` (spec sec. 8.3).
fn decide(c: &mut Case, p: &Procedure, at: i64, upheld: bool, correct: Id, value: Option<Value>, record: Id) {
    let pd = c.pending.take().expect("pending challenge");
    if upheld {
        if p.bond.is_some() {
            c.bonds.push((pd.challenge.clone(), "returned", at));
        }
        let idx = p.step_index(&pd.step).unwrap();
        if c.round >= p.timing.max_rounds {
            // No round is left to carry the correction: the case ends without an outcome (sec. 8.3).
            c.status = Status::Expired;
            return;
        }
        c.round += 1;
        c.round_start = at;
        c.challenges_in_round = 0;
        c.suspended = 0;
        let ok = !exec::is_failure_digest(&correct);
        c.accepted.insert(pd.step.clone(), Accepted { record, round: c.round, output: correct, value, ok, time: at, by_adjudication: true });
        for s in &p.steps[idx + 1..] {
            c.accepted.remove(&s.id);
        }
        if p.steps.iter().all(|s| c.accepted.contains_key(&s.id)) {
            c.window_start = Some(at);
            c.status = Status::Windowed;
        } else {
            c.window_start = None;
            c.status = Status::Open;
        }
    } else {
        if p.bond.is_some() {
            c.bonds.push((pd.challenge.clone(), "forfeited", at));
        }
        c.suspended = c.suspended.saturating_add(at.saturating_sub(pd.filed));
        c.status = Status::Windowed;
    }
}

/// Whether a consequence for a final `ok` case is valid at `now` (spec sec. 10).
///
/// Requires `lifetime_seconds >= 1`, `!already_consumed`, `now >= final_at`,
/// and `now - final_at < lifetime_seconds` without signed overflow.
pub fn consequence_valid(
    final_at: i64,
    lifetime_seconds: i64,
    now: i64,
    already_consumed: bool,
) -> bool {
    if lifetime_seconds < 1 || already_consumed || now < final_at {
        return false;
    }
    now.abs_diff(final_at) < (lifetime_seconds as u64)
}

/// Sign a Rito record with one key (`sig`) or several (`sig_set`).
pub fn sign(unsigned: &Value, keys: &[&envelope::keys::SecretKey]) -> Value {
    envelope::container::sign_record(&Profile0, unsigned, keys).expect("an rito record").0
}

/// Sign with `sig_set` even for one key (cases use `sig_set`).
pub fn sign_set(unsigned: &Value, keys: &[&envelope::keys::SecretKey]) -> Value {
    let id = envelope::container::record_id(&Profile0, unsigned).expect("an rito record");
    let mut v = envelope::container::unsigned_record(unsigned, "sig", "sig_set");
    let sigs = keys.iter().map(|k| k.sign_id(&crate::domain(), envelope::keys::DOMAIN_SIG, &id).to_value()).collect();
    v.as_obj_mut().unwrap().insert("sig_set".into(), Value::Arr(sigs));
    v
}
