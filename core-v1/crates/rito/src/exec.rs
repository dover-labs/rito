//! Statements (spec sec. 6.3) and the execution classes (spec sec. 5).

use crate::model::{Committee, Layout};
use crate::{d, domain, err, get_str, Res};
use ark_bn254::{Bn254, Fr};
use ark_ec::AffineRepr;
use ark_ff::PrimeField;
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;
use envelope::attestation::{self, AttestationConfig, AttestationRecord, AttestationStatus, Binding};
use envelope::digest::{hex, sha256, Id};
use envelope::json::{self, obj, Value};
use envelope::keys::{b64_decode_strict, message, PublicKey};
use envelope::merkle;

// Statements

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub deployment: Id,
    pub procedure: Id,
    pub case: Id,
    pub round: u32,
    pub step: String,
    pub inputs_root: Id,
    pub output: Id,
}

impl Statement {
    pub fn to_value(&self) -> Value {
        obj([
            ("deployment", Value::from(self.deployment.as_str())),
            ("procedure", Value::from(self.procedure.as_str())),
            ("case", Value::from(self.case.as_str())),
            ("round", Value::Int(self.round as i64)),
            ("step", Value::from(self.step.clone())),
            ("inputs_root", Value::from(self.inputs_root.as_str())),
            ("output", Value::from(self.output.as_str())),
        ])
    }
    pub fn from_value(v: &Value) -> Res<Statement> {
        crate::model::exact(v, &["deployment", "procedure", "case", "round", "step", "inputs_root", "output"])?;
        let id = |k: &str| -> Res<Id> { Id::parse(get_str(v, k)?).ok_or_else(|| format!("{k} must be an id")) };
        let round = crate::get_int(v, "round")?;
        if round < 1 {
            return err("round must be >= 1");
        }
        let round = u32::try_from(round).map_err(|_| "round out of range".to_string())?;
        Ok(Statement {
            deployment: id("deployment")?,
            procedure: id("procedure")?,
            case: id("case")?,
            round,
            step: get_str(v, "step")?.into(),
            inputs_root: id("inputs_root")?,
            output: id("output")?,
        })
    }
    /// `digest("rito", 1, "step-statement", statement)`.
    pub fn id(&self) -> Id {
        d("step-statement", &self.to_value())
    }
}

/// Counted root over a step's input digests, or the no-inputs digest (spec sec. 6.3).
pub fn inputs_root(ids: &[Id]) -> Id {
    if ids.is_empty() {
        return d("no-inputs", &Value::Obj(Default::default()));
    }
    merkle::counted_root(&domain(), ids).expect("non-empty")
}

pub fn output_digest(v: &Value) -> Id {
    d("output", v)
}

/// The failure reasons of `wasm-det/1` (spec sec. 5.3).
pub const FAILURE_REASONS: [&str; 12] = [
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

pub fn failure_object(reason: &str) -> Value {
    obj([("failure", Value::from(reason))])
}

/// A failure object is exactly `{ "failure": <reason> }` with a listed reason (spec sec. 6.4).
pub fn is_failure_value(v: &Value) -> bool {
    match v.as_obj() {
        Some(o) => o.len() == 1 && o.get("failure").and_then(Value::as_str).is_some_and(|r| FAILURE_REASONS.contains(&r)),
        None => false,
    }
}

/// Whether an output digest is the digest of a failure object. Status is derived from it.
pub fn is_failure_digest(id: &Id) -> bool {
    FAILURE_REASONS.iter().any(|r| output_digest(&failure_object(r)) == *id)
}

/// The adjudication statement (spec sec. 8.3): binds a decision to one challenge of one
/// step, round, case and deployment.
pub fn adjudication_statement(deployment: &Id, case: &Id, round: u32, step: &str, challenge: &Id, accepted_output: &Id) -> Id {
    d(
        "adjudication-statement",
        &obj([
            ("deployment", Value::from(deployment.as_str())),
            ("case", Value::from(case.as_str())),
            ("round", Value::Int(round as i64)),
            ("step", Value::from(step)),
            ("challenge", Value::from(challenge.as_str())),
            ("accepted_output", Value::from(accepted_output.as_str())),
        ]),
    )
}

pub fn private_output_digest(salt_hex: &str, v: &Value) -> Id {
    d("private-output", &obj([("salt", Value::from(salt_hex)), ("value", v.clone())]))
}

pub fn input_commitment(v: &Value) -> Id {
    d("input", v)
}

pub fn private_input_commitment(salt_hex: &str, v: &Value) -> Id {
    d("private-input", &obj([("salt", Value::from(salt_hex)), ("value", v.clone())]))
}

// E2: wasm-det/1

/// Outcome of an E2 execution: output value (or failure object), status, fuel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct E2Run {
    pub output: Value,
    pub ok: bool,
    pub fuel_used: u64,
}

fn canonical_ok(b: &[u8]) -> bool {
    match json::parse(b) {
        Ok(v) => v.to_canonical() == b,
        Err(_) => false,
    }
}

/// Run a `wasm-det/1` module on named inputs (spec sec. 5.3).
pub fn run_e2(module: &[u8], inputs: &[(String, Value)], max_fuel: u64) -> E2Run {
    let fail = |reason: &str, fuel: u64| E2Run { output: failure_object(reason), ok: false, fuel_used: fuel };
    let m = match wasm_det::Module::load(module) {
        Ok(m) => m,
        Err(_) => return fail("module-refused", 0),
    };
    let input = obj([("inputs", Value::Obj(inputs.iter().cloned().collect()))]).to_canonical();
    let r = wasm_det::run(&m, &input, max_fuel, &canonical_ok);
    match r.output {
        Ok(bytes) => {
            // A program that returns a failure object has failed (spec sec. 6.4).
            let output = json::parse(&bytes).expect("checked canonical");
            let ok = !is_failure_value(&output);
            E2Run { output, ok, fuel_used: r.fuel_used }
        }
        Err(t) => {
            let reason = match t {
                wasm_det::Trap::BadAbi(_) => "bad-abi".to_string(),
                other => other.reason(),
            };
            fail(&reason, r.fuel_used)
        }
    }
}

// E1: Groth16 over BN254

/// Two field elements from a 32-byte digest: high and low 16 bytes, big-endian.
pub fn id_to_fields(id: &Id) -> [Fr; 2] {
    let b = id.hash_bytes();
    [Fr::from_be_bytes_mod_order(&b[..16]), Fr::from_be_bytes_mod_order(&b[16..])]
}

/// A field element from a JSON integer >= 0 or a base-unit decimal string.
pub fn value_to_field(v: &Value) -> Res<Fr> {
    match v {
        Value::Int(n) if *n >= 0 => Ok(Fr::from(*n as u64)),
        Value::Str(s) if crate::model::valid_amount(s) => {
            let n: u128 = s.parse().map_err(|_| "amount out of range".to_string())?;
            Ok(Fr::from(n))
        }
        _ => err("public layout value must be a non-negative integer or an amount string"),
    }
}

/// RFC 6901 JSON pointer lookup.
pub fn pointer<'a>(v: &'a Value, p: &str) -> Option<&'a Value> {
    if p.is_empty() {
        return Some(v);
    }
    let mut cur = v;
    for raw in p.strip_prefix('/')?.split('/') {
        let mut tok = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c == '~' {
                match chars.next()? {
                    '0' => tok.push('~'),
                    '1' => tok.push('/'),
                    _ => return None,
                }
            } else {
                tok.push(c);
            }
        }
        cur = match cur {
            Value::Obj(m) => m.get(&tok)?,
            Value::Arr(a) => {
                let b = tok.as_bytes();
                if b.is_empty() || (b.len() > 1 && b[0] == b'0') || !b.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                a.get(tok.parse::<usize>().ok()?)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

pub type ValueLookup<'a> = &'a dyn Fn(&str) -> Option<Value>;
pub type CommitmentLookup<'a> = &'a dyn Fn(&str, Option<&str>) -> Res<Vec<Fr>>;

/// Build public inputs for an E1 step (spec sec. 5.2).
pub fn build_public_inputs(
    statement: &Id,
    layout: &[Layout],
    lookup: ValueLookup<'_>,
    commitment: CommitmentLookup<'_>,
    own_output: Option<&Value>,
) -> Res<Vec<Fr>> {
    let mut out: Vec<Fr> = id_to_fields(statement).to_vec();
    for e in layout {
        match e {
            Layout::Commitment { input, scheme } => out.extend(commitment(input, scheme.as_deref())?),
            Layout::Field { name, pointer: p } => {
                let v = lookup(name).ok_or_else(|| format!("{name} has no public value"))?;
                out.push(value_to_field(pointer(&v, p).ok_or("layout pointer not found")?)?);
            }
            Layout::Output { pointer: p } => {
                let v = own_output.ok_or("layout output needs the step's public output")?;
                out.push(value_to_field(pointer(v, p).ok_or("layout pointer not found")?)?);
            }
        }
    }
    Ok(out)
}

/// Verify a Groth16 proof (spec sec. 5.2): the verifying key hashes to `key`, no input
/// point is at infinity, and the proof verifies on the verifier-built inputs.
pub fn verify_groth16(key_hex: &str, vk_bytes: &[u8], proof_bytes: &[u8], public: &[Fr]) -> Res<()> {
    if hex(&sha256(vk_bytes)) != key_hex {
        return err("verifying key does not hash to the program key");
    }
    let vk = VerifyingKey::<Bn254>::deserialize_compressed(vk_bytes).map_err(|e| format!("verifying key: {e}"))?;
    if vk.gamma_abc_g1.len() != public.len() + 1 {
        return err("verifying key and public layout disagree on the input count");
    }
    if vk.gamma_abc_g1.iter().skip(1).any(|p| p.is_zero()) {
        return err("a public input is unconstrained (verifying-key point at infinity)");
    }
    let proof = Proof::<Bn254>::deserialize_compressed(proof_bytes).map_err(|e| format!("proof: {e}"))?;
    match Groth16::<Bn254>::verify(&vk, public, &proof) {
        Ok(true) => Ok(()),
        Ok(false) => err("proof does not verify"),
        Err(e) => err(format!("verification error: {e}")),
    }
}

// E3: attested (Envelope sec. 9 with a Rito statement signature)

/// Verify one E3 evidence entry; returns (measurement, enclave key id).
pub fn verify_e3_entry(
    entry: &Value,
    statement: &Id,
    measurements: &[String],
    ledger_time: i64,
    max_age: i64,
    cfg: &AttestationConfig,
) -> Res<(String, String)> {
    crate::model::exact(entry, &["attestation", "enclave_sig"])?;
    let rec = AttestationRecord::from_value(entry.get("attestation").unwrap())?;
    if rec.binding != Binding::EnclaveKey {
        return err("E3 needs an enclave-key attestation");
    }
    let (measurement, doc_time, key_id) = match attestation::verify(&rec, cfg) {
        AttestationStatus::Verified { measurement, time_bound, enclave_key_id: Some(k) } => (measurement, time_bound, k),
        AttestationStatus::Verified { .. } => return err("attestation names no enclave key"),
        AttestationStatus::Unsupported(e) | AttestationStatus::Invalid(e) => return err(e),
    };
    if !measurements.contains(&measurement) {
        return err("measurement not listed by the step");
    }
    if ledger_time > doc_time.saturating_add(max_age) {
        return err("attestation older than e3_max_age_seconds at the result's ledger time");
    }
    // The enclave key signs the statement under the Rito domain.
    let pk_bytes = enclave_key(&rec)?;
    let sig = b64_decode_strict(get_str(entry, "enclave_sig")?).ok_or("enclave_sig must be canonical base64")?;
    if !pk_bytes.verify(&message(&domain(), "enclave-statement", statement), &sig) {
        return err("enclave statement signature fails");
    }
    Ok((measurement, key_id))
}

fn enclave_key(rec: &AttestationRecord) -> Res<PublicKey> {
    let (doc, _, _) = envelope::nitro::parse(&rec.evidence)?;
    let raw: [u8; 32] = doc.public_key.ok_or("no public key")?.try_into().map_err(|_| "enclave key is not 32 bytes")?;
    PublicKey::from_bytes(&raw).ok_or_else(|| "invalid enclave key".to_string())
}

// E4: committee votes

/// The digest a committee member signs: `digest("vote", {statement, decision})`.
pub fn vote_digest(statement: &Id, decision: &Id) -> Id {
    d("vote", &obj([("statement", Value::from(statement.as_str())), ("decision", Value::from(decision.as_str()))]))
}

/// Tally votes (spec sec. 5.5). Returns the winning decision and all valid votes
/// (member, decision), dissents included.
pub fn tally(votes: &Value, statement: &Id, members: &[String], threshold: usize, resolve: &dyn Fn(&str) -> Option<PublicKey>) -> Res<(Id, Vec<(String, Id)>)> {
    crate::model::exact(votes, &["votes"])?;
    let mut valid: Vec<(String, Id)> = Vec::new();
    for v in votes.get("votes").unwrap().as_arr().ok_or("votes must be an array")? {
        crate::model::exact(v, &["member", "decision", "sig"])?;
        let member = get_str(v, "member")?.to_string();
        if !members.contains(&member) {
            return err(format!("{member} is not on the committee"));
        }
        if valid.iter().any(|(m, _)| *m == member) {
            return err("a member voted twice");
        }
        let decision = Id::parse(get_str(v, "decision")?).ok_or("decision must be an id")?;
        let pk = resolve(&member).ok_or("member key does not resolve")?;
        let sig = b64_decode_strict(get_str(v, "sig")?).ok_or("vote signature must be canonical base64")?;
        if !pk.verify(&message(&domain(), "committee-sig", &vote_digest(statement, &decision)), &sig) {
            return err(format!("vote by {member} fails"));
        }
        valid.push((member, decision));
    }
    let mut best: Option<(Id, usize)> = None;
    for (_, dcs) in &valid {
        let n = valid.iter().filter(|(_, x)| x == dcs).count();
        if n >= threshold {
            best = Some((dcs.clone(), n));
        }
    }
    match best {
        Some((dec, _)) => Ok((dec, valid)),
        None => err("no decision reached the threshold"),
    }
}

/// Members of a fixed-key committee.
pub fn fixed_members(c: &Committee) -> Option<Vec<String>> {
    match c {
        Committee::Keys { keys, .. } => Some(keys.clone()),
        Committee::Set { .. } => None,
    }
}
