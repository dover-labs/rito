// SPDX-License-Identifier: Apache-2.0
//! TypeSafe Jev E3-HW (`hardwired-asic/1`) verification and `wasm-det/1`
//! Fixed-Cycle Dispute Replay (`envelope/spec/jev-v1.md`).
//!
//! Bridges `envelope-jev` (`JevV1` profile, CA-pinned `hardwired-asic/1` X.509
//! Ed25519 attestation, checked `q4` evaluator) into Rito core v1 without
//! altering existing E0-E4 procedure semantics.

use crate::model::exact;
use crate::{err, field, get_int, get_str, Res};
use envelope::attestation::{AttestationRecord, AttestationStatus};
use envelope::digest::{sha256, Id};
use envelope::json::{self, obj, parse_timestamp, Value};
use envelope::keys::KeyResolver;
use envelope::verify::{Report, Status, Verifier};
use envelope_jev::asic::{verify_hardwired_asic, AsicTrustConfig, ATTESTATION_TYPE};
use envelope_jev::profile::{check_classifier_ref, check_gate_result, JevV1};
use envelope_jev::q4::{classify_q8_logits, matvec_q4, CalibrationBand};

/// E3-HW system identifier (`envelope/spec/jev-v1.md` sec. 5).
pub const JEV_SYSTEM: &str = ATTESTATION_TYPE;
/// Jev hardware interface identifier (`envelope/spec/jev-v1.md`).
pub const JEV_INTERFACE: &str = "typesafe-jev/1";
/// Fallback execution class for fixed-cycle dispute replay.
pub const JEV_FALLBACK_CLASS: &str = "E2";
/// Fallback runtime for fixed-cycle dispute replay.
pub const JEV_FALLBACK_RUNTIME: &str = "wasm-det/1";

/// Tier-2 deterministic fallback specification within a `JevProgramSpec` (TypeSafe Jev v1 sec. 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JevFallbackSpec {
    pub class: String,
    pub runtime: String,
    pub artifact: Id,
}

impl JevFallbackSpec {
    pub fn from_value(v: &Value) -> Res<Self> {
        exact(v, &["class", "runtime", "artifact"])?;
        let class = get_str(v, "class")?;
        if class != JEV_FALLBACK_CLASS {
            return err(format!("fallback.class must be {JEV_FALLBACK_CLASS}, got {class}"));
        }
        let runtime = get_str(v, "runtime")?;
        if runtime != JEV_FALLBACK_RUNTIME {
            return err(format!("fallback.runtime must be {JEV_FALLBACK_RUNTIME}, got {runtime}"));
        }
        let artifact = Id::parse(get_str(v, "artifact")?)
            .ok_or_else(|| "fallback.artifact must be a sha256 id".to_string())?;
        Ok(Self {
            class: class.into(),
            runtime: runtime.into(),
            artifact,
        })
    }

    pub fn to_value(&self) -> Value {
        obj([
            ("class", Value::from(self.class.as_str())),
            ("runtime", Value::from(self.runtime.as_str())),
            ("artifact", Value::from(self.artifact.as_str())),
        ])
    }
}

/// Validated E3-HW hardwired-ASIC program specification (TypeSafe Jev v1 sec. 6.1).
///
/// Closed schema:
/// `{ "system": "hardwired-asic/1", "mask_digest": "sha256:...", "interface": "typesafe-jev/1", "fallback": { "class": "E2", "runtime": "wasm-det/1", "artifact": "sha256:..." } }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JevProgramSpec {
    pub system: String,
    pub mask_digest: Id,
    pub interface: String,
    pub fallback: JevFallbackSpec,
}

impl JevProgramSpec {
    pub fn from_value(v: &Value) -> Res<Self> {
        exact(v, &["system", "mask_digest", "interface", "fallback"])?;
        let system = get_str(v, "system")?;
        if system != JEV_SYSTEM {
            return err(format!("program.system must be {JEV_SYSTEM}, got {system}"));
        }
        let mask_digest = Id::parse(get_str(v, "mask_digest")?)
            .ok_or_else(|| "program.mask_digest must be a sha256 id".to_string())?;
        let interface = get_str(v, "interface")?;
        if interface != JEV_INTERFACE {
            return err(format!("program.interface must be {JEV_INTERFACE}, got {interface}"));
        }
        let fallback = JevFallbackSpec::from_value(field(v, "fallback")?)?;
        Ok(Self {
            system: system.into(),
            mask_digest,
            interface: interface.into(),
            fallback,
        })
    }

    pub fn to_value(&self) -> Value {
        obj([
            ("system", Value::from(self.system.as_str())),
            ("mask_digest", Value::from(self.mask_digest.as_str())),
            ("interface", Value::from(self.interface.as_str())),
            ("fallback", self.fallback.to_value()),
        ])
    }

    /// Check that a Tier-2 `wasm-det/1` guest artifact matches `fallback.artifact`.
    pub fn verify_fallback_artifact(&self, wasm_bytes: &[u8]) -> Res<()> {
        let got = Id::from_hash(sha256(wasm_bytes));
        if got != self.fallback.artifact {
            return err(format!(
                "fallback artifact digest mismatch: got {got}, expected {}",
                self.fallback.artifact
            ));
        }
        Ok(())
    }
}

/// Verified E3-HW (`hardwired-asic/1`) `jev.gate-result/1` claim.
#[derive(Clone, Debug)]
pub struct VerifiedJevClaim {
    pub record_id: Id,
    pub classifier_id: Id,
    pub input_digest: Id,
    pub discriminant: u16,
    pub enum_output: String,
    pub confidence_q8: u8,
    pub margin_q8: u8,
    pub calibration_band: CalibrationBand,
    pub observed_at_unix: i64,
    pub mask_digest: Id,
    pub report: Report,
}

/// Verify a signed `jev.gate-result/1` E3-HW claim against `spec`, `classifier_ref`,
/// pinned signing `keys`, caller-pinned `trust_cfg`, and its attached `hardwired-asic/1`
/// hardware attestation (`envelope/spec/jev-v1.md` sec. 5).
pub fn verify_jev_e3hw_claim(
    spec: &JevProgramSpec,
    gate_result: &Value,
    classifier_ref: &Value,
    attestation: &AttestationRecord,
    trust_cfg: &AsicTrustConfig,
    keys: &dyn KeyResolver,
) -> Res<VerifiedJevClaim> {
    if get_str(gate_result, "schema")? != "jev.gate-result/1" {
        return err("expected jev.gate-result/1 record");
    }

    // 1. Envelope verification with JevV1 profile + classifier_ref parameter document.
    let mut verifier = Verifier::new(&JevV1, keys);
    verifier.params = Some(classifier_ref);
    let report = verifier.verify(gate_result, None, None);
    if !report.valid() {
        let failed: Vec<String> = report
            .checks
            .iter()
            .filter(|c| c.status == Status::Fail)
            .map(|c| format!("{}: {}", c.name, c.detail))
            .collect();
        return err(format!("jev.gate-result/1 verification failed: {}", failed.join("; ")));
    }
    if !report.signed {
        return err("jev.gate-result/1 must carry a verified signature from a resolved key");
    }
    let record_id = report
        .subject
        .clone()
        .ok_or_else(|| "verifier report missing subject id".to_string())?;

    // 2. Enforce full classifier_ref cross-checks (self-addressing id, vocabulary,
    // calibration band consistency, and photomask binding to spec.mask_digest).
    let classifier_id = check_classifier_ref(classifier_ref)?;
    check_gate_result(gate_result, Some(classifier_ref))?;
    let clf_mask = classifier_ref
        .get("mask_digest")
        .and_then(Value::as_str)
        .and_then(Id::parse)
        .ok_or_else(|| "E3-HW classifier_ref must declare a non-null mask_digest".to_string())?;
    if clf_mask != spec.mask_digest {
        return err(format!(
            "classifier_ref mask_digest {clf_mask} does not match program spec {}",
            spec.mask_digest
        ));
    }

    // 3. Verify hardwired-asic/1 X.509 photomask & security fuse attestation bound
    // to this exact record_id, mask_digest, and observed_at timestamp.
    if attestation.subject != record_id {
        return err(format!(
            "attestation subject {} does not match gate-result id {record_id}",
            attestation.subject
        ));
    }
    let observed_at_str = get_str(gate_result, "observed_at")?;
    let observed_at_unix = parse_timestamp(observed_at_str)
        .ok_or_else(|| "invalid observed_at timestamp".to_string())?;

    match verify_hardwired_asic(attestation, trust_cfg, &spec.mask_digest, observed_at_unix) {
        AttestationStatus::Verified { measurement, .. } if measurement == spec.mask_digest.as_str() => {}
        AttestationStatus::Verified { measurement, .. } => {
            return err(format!("attestation measurement {measurement} != {}", spec.mask_digest));
        }
        AttestationStatus::Unsupported(e) | AttestationStatus::Invalid(e) => {
            return err(format!("hardwired-asic/1 attestation rejected: {e}"));
        }
    }

    let input_digest = Id::parse(get_str(gate_result, "input_digest")?)
        .ok_or_else(|| "invalid input_digest".to_string())?;
    let discriminant = u16::try_from(get_int(gate_result, "discriminant")?)
        .map_err(|_| "discriminant out of u16 range".to_string())?;
    let enum_output = get_str(gate_result, "enum_output")?.to_string();
    let confidence_q8 = u8::try_from(get_int(gate_result, "confidence_q8")?)
        .map_err(|_| "confidence_q8 out of u8 range".to_string())?;
    let margin_q8 = u8::try_from(get_int(gate_result, "margin_q8")?)
        .map_err(|_| "margin_q8 out of u8 range".to_string())?;
    let calibration_band = CalibrationBand::parse(get_str(gate_result, "calibration_band")?)
        .ok_or_else(|| "invalid calibration_band".to_string())?;

    Ok(VerifiedJevClaim {
        record_id,
        classifier_id,
        input_digest,
        discriminant,
        enum_output,
        confidence_q8,
        margin_q8,
        calibration_band,
        observed_at_unix,
        mask_digest: spec.mask_digest.clone(),
        report,
    })
}

/// Deterministic Tier-2 replay backend for TypeSafe Jev v1 sec. 6.3 Fixed-Cycle Dispute Replay.
pub enum JevReplayBackend<'a> {
    /// Execute a `wasm-det/1` guest artifact whose SHA-256 matches `spec.fallback.artifact`.
    /// The guest receives the raw committed input bytes and returns canonical JSON
    /// containing `"discriminant": <u16>`.
    WasmDet {
        wasm_bytes: &'a [u8],
        max_fuel: u64,
    },
    /// Execute the bit-exact integer `envelope_jev::q4` shift-and-add evaluator directly
    /// over canonical JSON features (`{"features":[i32,...]}` or `[i32,...]`).
    Q4Reference {
        weights: &'a [i8],
        rows: usize,
        cols: usize,
        bias: &'a [i64],
        tier_a_min_margin_q8: u8,
        tier_b_min_margin_q8: u8,
    },
}

/// Authoritative verdict of a TypeSafe Jev v1 sec. 6.3 Fixed-Cycle Dispute Replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JevDisputeOutcome {
    /// Tier-0 ASIC matched deterministic Tier-2 replay; challenger's bond is slashed.
    ClaimUpheldSlashChallenger,
    /// Tier-0 ASIC diverged from deterministic Tier-2 replay; claim is reversed and operator's stake is slashed.
    ClaimReversedSlashOperator {
        authoritative_discriminant: u16,
        claimed_discriminant: u16,
    },
}

fn canonical_json_ok(bytes: &[u8]) -> bool {
    match json::parse(bytes) {
        Ok(v) => v.to_canonical() == bytes,
        Err(_) => false,
    }
}

fn parse_feature_vector(input_payload: &[u8]) -> Res<Vec<i32>> {
    let val = json::parse(input_payload).map_err(|e| format!("input payload JSON: {e}"))?;
    let arr = match &val {
        Value::Arr(a) => a,
        Value::Obj(_) => field(&val, "features")?
            .as_arr()
            .ok_or_else(|| "features must be an integer array".to_string())?,
        _ => return err("input payload must be a feature array or {\"features\": [...]}"),
    };
    arr.iter()
        .map(|item| {
            let n = item.as_int().ok_or_else(|| "feature must be an integer".to_string())?;
            i32::try_from(n).map_err(|_| "feature out of i32 range".to_string())
        })
        .collect()
}

/// Deterministic dispute verdict from claimed vs authoritative discriminants.
pub fn verdict_from_discriminants(
    claimed_discriminant: u16,
    authoritative_discriminant: u16,
) -> JevDisputeOutcome {
    if authoritative_discriminant == claimed_discriminant {
        JevDisputeOutcome::ClaimUpheldSlashChallenger
    } else {
        JevDisputeOutcome::ClaimReversedSlashOperator {
            authoritative_discriminant,
            claimed_discriminant,
        }
    }
}

/// Adjudicate a dispute against a claimed `jev.gate-result/1` via Fixed-Cycle Dispute Replay.
///
/// Verifies that `sha256(input_payload)` matches `claimed_gate_result.input_digest`,
/// runs the deterministic Tier-2 replay backend (`wasm-det/1` or bit-exact `q4`),
/// and compares the authoritative discriminant against the claimed discriminant.
pub fn adjudicate_jev_dispute(
    spec: &JevProgramSpec,
    claimed_gate_result: &Value,
    input_payload: &[u8],
    backend: JevReplayBackend<'_>,
) -> Res<JevDisputeOutcome> {
    check_gate_result(claimed_gate_result, None)?;

    let expected_input_digest = Id::parse(get_str(claimed_gate_result, "input_digest")?)
        .ok_or_else(|| "invalid input_digest".to_string())?;
    let actual_input_digest = Id::from_hash(sha256(input_payload));
    if actual_input_digest != expected_input_digest {
        return err(format!(
            "input payload digest {actual_input_digest} does not match claimed input_digest {expected_input_digest}"
        ));
    }

    let claimed_discriminant = u16::try_from(get_int(claimed_gate_result, "discriminant")?)
        .map_err(|_| "claimed discriminant out of u16 range".to_string())?;

    let authoritative_discriminant = match backend {
        JevReplayBackend::WasmDet { wasm_bytes, max_fuel } => {
            spec.verify_fallback_artifact(wasm_bytes)?;
            let module = wasm_det::Module::load(wasm_bytes)
                .map_err(|e| format!("wasm-det module refused: {}", e.0))?;
            let run = wasm_det::run(&module, input_payload, max_fuel, &canonical_json_ok);
            let out_bytes = run
                .output
                .map_err(|t| format!("wasm-det replay trapped ({}): {}", t.reason(), run.fuel_used))?;
            let out_val = json::parse(&out_bytes)
                .map_err(|e| format!("wasm-det output JSON: {e}"))?;
            let raw_disc = get_int(&out_val, "discriminant")?;
            u16::try_from(raw_disc)
                .map_err(|_| "wasm-det replay discriminant out of u16 range".to_string())?
        }
        JevReplayBackend::Q4Reference {
            weights,
            rows,
            cols,
            bias,
            tier_a_min_margin_q8,
            tier_b_min_margin_q8,
        } => {
            let features = parse_feature_vector(input_payload)?;
            let logits = matvec_q4(&features, weights, rows, cols, bias)
                .map_err(|e| format!("q4 matvec: {e}"))?;
            let cls = classify_q8_logits(&logits, tier_a_min_margin_q8, tier_b_min_margin_q8)
                .map_err(|e| format!("q4 classify: {e}"))?;
            cls.discriminant
        }
    };

    Ok(verdict_from_discriminants(
        claimed_discriminant,
        authoritative_discriminant,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use envelope::attestation::Binding;
    use envelope::digest::Domain;
    use envelope::keys::{message, PinnedKeys, SecretKey, DOMAIN_ENCLAVE};
    use envelope_jev::asic::{encode_cert_chain_der, REQUIRED_SECURITY_FUSE_MASK};

    const VOCAB: [&str; 5] = [
        "CLASS_APPROVE",
        "CLASS_CAP_EXCEEDED",
        "CLASS_SCOPE_MISMATCH",
        "CLASS_ANOMALY",
        "CLASS_INDETERMINATE",
    ];

    // 5-class x 4-feature Q4 weights in [-8, 7] (shared between ASIC spec, Q4 ref, and wasm-det guest).
    const WEIGHTS_5X4: [i8; 20] = [
        7, -2, 5, 1,   // class 0: CLASS_APPROVE
        -3, 4, -2, 0,  // class 1: CLASS_CAP_EXCEEDED
        1, 1, -5, 2,   // class 2: CLASS_SCOPE_MISMATCH
        -4, -3, 1, 1,  // class 3: CLASS_ANOMALY
        0, 0, 0, 0,    // class 4: CLASS_INDETERMINATE
    ];
    const BIAS_5: [i64; 5] = [0; 5];
    const TIER_A_MIN: u8 = 204;
    const TIER_B_MIN: u8 = 128;

    /// Hand-assembled deterministic `wasm-det/1` Q4 shift-and-add classifier (zero floats,
    /// zero hardware multiply instructions: pure `shl`/`add`/`sub` matching `envelope_jev::q4`).
    ///
    /// Input: canonical JSON `{"features":[x0,x1,x2,x3]}`
    /// Output: canonical JSON `{"discriminant":<0..4>}`
    const JEV_Q4_WASM_WAT: &str = r#"
    (module
      (memory (export "memory") 1 1)
      ;; Offset 0: 5x4 signed Q4 weight matrix (20 bytes)
      (data (i32.const 0) "\07\fe\05\01\fd\04\fe\00\01\01\fb\02\fc\fd\01\01\00\00\00\00")
      ;; Offset 64: canonical JSON prefix (16 bytes)
      (data (i32.const 64) "{\"discriminant\":")

      ;; Exact Q4 shift-and-add product for signed 4-bit weight w in [-8, 7], zero mul ops.
      (func $shift_add_mul (param $x i64) (param $w i32) (result i64)
        (local $abs_w i32)
        (local $mag i64)
        (if (i32.lt_s (local.get $w) (i32.const 0))
          (then (local.set $abs_w (i32.sub (i32.const 0) (local.get $w))))
          (else (local.set $abs_w (local.get $w))))
        (block $done
          (block $b8 (block $b7 (block $b6 (block $b5 (block $b4 (block $b3 (block $b2 (block $b1 (block $b0
            (br_table $b0 $b1 $b2 $b3 $b4 $b5 $b6 $b7 $b8 (local.get $abs_w))
          ) (local.set $mag (i64.const 0)) (br $done)
          ) (local.set $mag (local.get $x)) (br $done)
          ) (local.set $mag (i64.shl (local.get $x) (i64.const 1))) (br $done)
          ) (local.set $mag (i64.add (i64.shl (local.get $x) (i64.const 1)) (local.get $x))) (br $done)
          ) (local.set $mag (i64.shl (local.get $x) (i64.const 2))) (br $done)
          ) (local.set $mag (i64.add (i64.shl (local.get $x) (i64.const 2)) (local.get $x))) (br $done)
          ) (local.set $mag (i64.add (i64.shl (local.get $x) (i64.const 2)) (i64.shl (local.get $x) (i64.const 1)))) (br $done)
          ) (local.set $mag (i64.sub (i64.shl (local.get $x) (i64.const 3)) (local.get $x))) (br $done)
          ) (local.set $mag (i64.shl (local.get $x) (i64.const 3)))
        )
        (if (result i64) (i32.lt_s (local.get $w) (i32.const 0))
          (then (i64.sub (i64.const 0) (local.get $mag)))
          (else (local.get $mag))))

      (func (export "alloc") (param $len i32) (result i32)
        (i32.const 16384))

      (func (export "run") (param $ptr i32) (param $len i32) (result i64)
        (local $p i32)
        (local $end i32)
        (local $c i32)
        (local $r i32)
        (local $ch i32)
        (local $neg i32)
        (local $val i64)
        (local $acc i64)
        (local $best_idx i32)
        (local $best_val i64)

        (local.set $p (local.get $ptr))
        (local.set $end (i32.add (local.get $ptr) (local.get $len)))

        ;; 1. Scan to '[' (ASCII 91)
        (block $found_bracket
          (loop $scan
            (if (i32.ge_u (local.get $p) (local.get $end)) (then (unreachable)))
            (if (i32.eq (i32.load8_u (local.get $p)) (i32.const 91))
              (then
                (local.set $p (i32.add (local.get $p) (i32.const 1)))
                (br $found_bracket)))
            (local.set $p (i32.add (local.get $p) (i32.const 1)))
            (br $scan)))

        ;; 2. Parse 4 signed decimal feature integers into scratch memory 4096 + c*8
        (local.set $c (i32.const 0))
        (block $parsed_all
          (loop $parse_feat
            (br_if $parsed_all (i32.ge_u (local.get $c) (i32.const 4)))
            (local.set $neg (i32.const 0))
            (if (i32.and
                  (i32.lt_u (local.get $p) (local.get $end))
                  (i32.eq (i32.load8_u (local.get $p)) (i32.const 45)))
              (then
                (local.set $neg (i32.const 1))
                (local.set $p (i32.add (local.get $p) (i32.const 1)))))
            (local.set $val (i64.const 0))
            (block $digits_done
              (loop $read_digit
                (br_if $digits_done (i32.ge_u (local.get $p) (local.get $end)))
                (local.set $ch (i32.load8_u (local.get $p)))
                (br_if $digits_done (i32.lt_u (local.get $ch) (i32.const 48)))
                (br_if $digits_done (i32.gt_u (local.get $ch) (i32.const 57)))
                ;; val = val * 10 + (ch - '0') using pure shift-and-add
                (local.set $val
                  (i64.add
                    (i64.add (i64.shl (local.get $val) (i64.const 3))
                             (i64.shl (local.get $val) (i64.const 1)))
                    (i64.extend_i32_u (i32.sub (local.get $ch) (i32.const 48)))))
                (local.set $p (i32.add (local.get $p) (i32.const 1)))
                (br $read_digit)))
            (if (local.get $neg)
              (then (local.set $val (i64.sub (i64.const 0) (local.get $val)))))
            (i64.store
              (i32.add (i32.const 4096) (i32.shl (local.get $c) (i32.const 3)))
              (local.get $val))
            ;; Skip delimiter (',' or ']')
            (local.set $p (i32.add (local.get $p) (i32.const 1)))
            (local.set $c (i32.add (local.get $c) (i32.const 1)))
            (br $parse_feat)))

        ;; 3. Bit-exact Q4 shift-and-add matvec + deterministic argmax (lowest index on tie)
        (local.set $best_idx (i32.const 0))
        (local.set $best_val (i64.const -9223372036854775808))
        (local.set $r (i32.const 0))
        (block $rows_done
          (loop $row_loop
            (br_if $rows_done (i32.ge_u (local.get $r) (i32.const 5)))
            (local.set $acc (i64.const 0))
            (local.set $c (i32.const 0))
            (block $cols_done
              (loop $col_loop
                (br_if $cols_done (i32.ge_u (local.get $c) (i32.const 4)))
                (local.set $acc
                  (i64.add
                    (local.get $acc)
                    (call $shift_add_mul
                      (i64.load (i32.add (i32.const 4096) (i32.shl (local.get $c) (i32.const 3))))
                      (i32.load8_s (i32.add (i32.shl (local.get $r) (i32.const 2)) (local.get $c))))))
                (local.set $c (i32.add (local.get $c) (i32.const 1)))
                (br $col_loop)))
            (if (i32.or (i32.eqz (local.get $r)) (i64.gt_s (local.get $acc) (local.get $best_val)))
              (then
                (local.set $best_val (local.get $acc))
                (local.set $best_idx (local.get $r))))
            (local.set $r (i32.add (local.get $r) (i32.const 1)))
            (br $row_loop)))

        ;; 4. Emit canonical JSON `{"discriminant":<0..4>}` at offset 8192 (18 bytes)
        (memory.copy (i32.const 8192) (i32.const 64) (i32.const 16))
        (i32.store8 (i32.const 8208) (i32.add (i32.const 48) (local.get $best_idx)))
        (i32.store8 (i32.const 8209) (i32.const 125))
        (i64.or (i64.shl (i64.const 8192) (i64.const 32)) (i64.const 18)))
    )
    "#;

    fn der_len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n < 0x100 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, (n & 0xff) as u8]
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_len(content.len()));
        out.extend(content);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_cn(cn: &str) -> Vec<u8> {
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0c, cn.as_bytes());
        let atv = der_seq(&[oid_cn, val]);
        der_seq(&[der_tlv(0x31, &atv)])
    }

    fn der_ext(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![der_tlv(0x06, oid_bytes)];
        if critical {
            parts.push(der_tlv(0x01, &[0xff]));
        }
        parts.push(der_tlv(0x04, value));
        der_seq(&parts)
    }

    fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + bytes.len());
        body.push(unused_bits);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn sign_x509_ed25519(
        serial_byte: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_pk: &[u8; 32],
        exts: Vec<Vec<u8>>,
        signer_sk: &SecretKey,
    ) -> Vec<u8> {
        let sig_alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial_num = der_tlv(0x02, &[serial_byte]);
        let validity = der_seq(&[
            der_tlv(0x17, b"260101000000Z"),
            der_tlv(0x17, b"280101000000Z"),
        ]);
        let spki = der_seq(&[sig_alg.clone(), der_bit_string(subject_pk, 0)]);
        let exts_tagged = der_tlv(0xa3, &der_seq(&exts));
        let tbs = der_seq(&[
            version,
            serial_num,
            sig_alg.clone(),
            der_cn(issuer_cn),
            validity,
            der_cn(subject_cn),
            spki,
            exts_tagged,
        ]);
        let sig = signer_sk.sign_raw(&tbs);
        der_seq(&[tbs, sig_alg, der_bit_string(&sig, 0)])
    }

    fn build_ca_cert_der(ca_sk: &SecretKey, cn: &str) -> Vec<u8> {
        let bc_val = der_seq(&[der_tlv(0x01, &[0xff])]);
        let ku_val = der_bit_string(&[0x04], 2);
        sign_x509_ed25519(
            1,
            cn,
            cn,
            ca_sk.public().raw(),
            vec![
                der_ext(&[0x55, 0x1d, 0x13], true, &bc_val),
                der_ext(&[0x55, 0x1d, 0x0f], true, &ku_val),
            ],
            ca_sk,
        )
    }

    fn build_leaf_asic_cert_der(
        ca_sk: &SecretKey,
        issuer_cn: &str,
        device_sk: &SecretKey,
        mask_bytes: &[u8; 32],
        serial: &[u8],
        fuses: u8,
    ) -> Vec<u8> {
        let ku_val = der_bit_string(&[0x80], 7);
        let oid_base = [0x2b, 0x06, 0x01, 0x03, 0x81, 0x9e, 0x25];
        let mut o1 = oid_base.to_vec();
        o1.push(1);
        let mut o2 = oid_base.to_vec();
        o2.push(2);
        let mut o3 = oid_base.to_vec();
        o3.push(3);
        sign_x509_ed25519(
            2,
            issuer_cn,
            "Sample ASIC Device 01",
            device_sk.public().raw(),
            vec![
                der_ext(&[0x55, 0x1d, 0x0f], true, &ku_val),
                der_ext(&o1, false, mask_bytes),
                der_ext(&o2, false, serial),
                der_ext(&o3, false, &[fuses]),
            ],
            ca_sk,
        )
    }

    fn sample_fixture(wasm_bytes: &[u8]) -> (JevProgramSpec, [u8; 32], Value, Id) {
        let domain = Domain::new("jev", 1).unwrap();
        let mask_hash = sha256(b"sample-asic-mask-v1");
        let mask_id = Id::from_hash(mask_hash);
        let weights_digest = Id::from_hash(sha256(b"sample-gate-q4-weights-v1"));
        let artifact_id = Id::from_hash(sha256(wasm_bytes));

        let spec_val = obj([
            ("system", Value::from(JEV_SYSTEM)),
            ("mask_digest", Value::from(mask_id.as_str())),
            ("interface", Value::from(JEV_INTERFACE)),
            (
                "fallback",
                obj([
                    ("class", Value::from(JEV_FALLBACK_CLASS)),
                    ("runtime", Value::from(JEV_FALLBACK_RUNTIME)),
                    ("artifact", Value::from(artifact_id.as_str())),
                ]),
            ),
        ]);
        let spec = JevProgramSpec::from_value(&spec_val).unwrap();

        let base_clf = obj([
            ("schema", Value::from("jev.classifier-ref/1")),
            ("name", Value::from("sample-gate-v1")),
            ("version", Value::Int(1)),
            ("topology_class", Value::from("shift-add-tree/q4")),
            ("parameter_count", Value::Int(20)),
            ("weights_digest", Value::from(weights_digest.as_str())),
            ("mask_digest", Value::from(mask_id.as_str())),
            ("vocabulary", Value::Arr(VOCAB.iter().map(|s| Value::from(*s)).collect())),
            (
                "calibration_thresholds",
                obj([
                    ("tier_a_min_margin_q8", Value::Int(i64::from(TIER_A_MIN))),
                    ("tier_b_min_margin_q8", Value::Int(i64::from(TIER_B_MIN))),
                ]),
            ),
            ("created_at", Value::from("2026-11-28T12:00:00Z")),
        ]);
        let cid = domain.digest("classifier-ref", &base_clf).unwrap();
        let mut clf_map = base_clf.as_obj().unwrap().clone();
        clf_map.insert("classifier_id".into(), Value::from(cid.as_str()));
        (spec, mask_hash, Value::Obj(clf_map), cid)
    }

    fn sign_gate_result(
        sk: &SecretKey,
        cid: &Id,
        input_payload: &[u8],
        discriminant: u16,
        conf_q8: u8,
        margin_q8: u8,
        observed_at: &str,
    ) -> (Value, Id) {
        let domain = Domain::new("jev", 1).unwrap();
        let band = CalibrationBand::from_margin(margin_q8, TIER_A_MIN, TIER_B_MIN);
        let unsigned = obj([
            ("schema", Value::from("jev.gate-result/1")),
            ("classifier_ref", Value::from(cid.as_str())),
            ("input_digest", Value::from(Id::from_hash(sha256(input_payload)).as_str())),
            ("discriminant", Value::Int(i64::from(discriminant))),
            ("enum_output", Value::from(VOCAB[usize::from(discriminant)])),
            ("confidence_q8", Value::Int(i64::from(conf_q8))),
            ("margin_q8", Value::Int(i64::from(margin_q8))),
            ("calibration_band", Value::from(band.as_str())),
            ("hardware_execution_cycles", Value::Int(6)),
            ("observed_at", Value::from(observed_at)),
        ]);
        let rec_id = domain.digest("gate-result", &unsigned).unwrap();
        let sig = sk.sign_id(&domain, "sig", &rec_id);
        let mut map = unsigned.as_obj().unwrap().clone();
        map.insert("sig".into(), sig.to_value());
        (Value::Obj(map), rec_id)
    }

    fn make_asic_attestation(
        ca_sk: &SecretKey,
        root_der: &[u8],
        device_sk: &SecretKey,
        mask_hash: &[u8; 32],
        subject: &Id,
        fuses: u8,
    ) -> AttestationRecord {
        let leaf_der = build_leaf_asic_cert_der(
            ca_sk,
            "Sample ASIC Root CA",
            device_sk,
            mask_hash,
            b"PUF-SAMPLE-0042",
            fuses,
        );
        let evidence = encode_cert_chain_der(&[root_der, &leaf_der]);
        let enclave_sig = device_sk
            .sign_raw(&message(&Domain::envelope(), DOMAIN_ENCLAVE, subject))
            .to_vec();
        AttestationRecord {
            att_type: JEV_SYSTEM.into(),
            subject: subject.clone(),
            binding: Binding::EnclaveKey,
            evidence,
            enclave_sig: Some(enclave_sig),
        }
    }

    #[test]
    fn jev_program_spec_parse_and_validation() {
        let wasm = wat::parse_str(JEV_Q4_WASM_WAT).unwrap();
        let (spec, _, _, _) = sample_fixture(&wasm);
        let roundtrip = JevProgramSpec::from_value(&spec.to_value()).unwrap();
        assert_eq!(roundtrip, spec);
        assert!(spec.verify_fallback_artifact(&wasm).is_ok());
        assert!(spec.verify_fallback_artifact(b"tampered-wasm").is_err());

        // Reject wrong system, interface, fallback class/runtime, or extra member
        let mut bad_sys = spec.to_value().as_obj().unwrap().clone();
        bad_sys.insert("system".into(), Value::from("aws-nitro/1"));
        assert!(JevProgramSpec::from_value(&Value::Obj(bad_sys)).is_err());

        let mut bad_iface = spec.to_value().as_obj().unwrap().clone();
        bad_iface.insert("interface".into(), Value::from("raw-json/1"));
        assert!(JevProgramSpec::from_value(&Value::Obj(bad_iface)).is_err());

        let mut bad_fb = spec.to_value().as_obj().unwrap().clone();
        bad_fb.insert(
            "fallback".into(),
            obj([
                ("class", Value::from("E3")),
                ("runtime", Value::from("wasm-det/1")),
                ("artifact", Value::from(spec.fallback.artifact.as_str())),
            ]),
        );
        assert!(JevProgramSpec::from_value(&Value::Obj(bad_fb)).is_err());

        let mut extra = spec.to_value().as_obj().unwrap().clone();
        extra.insert("unexpected".into(), Value::Bool(true));
        assert!(JevProgramSpec::from_value(&Value::Obj(extra)).is_err());
    }

    #[test]
    fn verify_jev_e3hw_claim_positive_and_negatives() {
        let wasm = wat::parse_str(JEV_Q4_WASM_WAT).unwrap();
        let (spec, mask_hash, clf, cid) = sample_fixture(&wasm);
        let sk = SecretKey::from_seed(&[0x55; 32]);
        let ca_sk = SecretKey::from_seed(&[0x11; 32]);
        let rogue_ca_sk = SecretKey::from_seed(&[0x99; 32]);
        let device_sk = SecretKey::from_seed(&[0x22; 32]);
        let root_der = build_ca_cert_der(&ca_sk, "Sample ASIC Root CA");
        let trust_cfg = AsicTrustConfig::new(vec![root_der.clone()]);
        let keys = PinnedKeys::new(vec![sk.public()]);
        let input = br#"{"features":[120,-40,80,16]}"#;

        let (signed_rec, rec_id) =
            sign_gate_result(&sk, &cid, input, 0, 251, 218, "2026-11-28T21:15:00Z");
        let att = make_asic_attestation(
            &ca_sk,
            &root_der,
            &device_sk,
            &mask_hash,
            &rec_id,
            REQUIRED_SECURITY_FUSE_MASK,
        );

        let verified =
            verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &att, &trust_cfg, &keys).unwrap();
        assert_eq!(verified.record_id, rec_id);
        assert_eq!(verified.classifier_id, cid);
        assert_eq!(verified.discriminant, 0);
        assert_eq!(verified.enum_output, "CLASS_APPROVE");
        assert_eq!(verified.calibration_band, CalibrationBand::TierAHighCertainty);
        assert!(verified.report.valid());
        assert!(verified.report.signed);
        assert_eq!(verified.report.limitations.len(), 8);

        // Negative 1: unsigned record must fail
        let mut unsigned_map = signed_rec.as_obj().unwrap().clone();
        unsigned_map.remove("sig");
        assert!(verify_jev_e3hw_claim(&spec, &Value::Obj(unsigned_map), &clf, &att, &trust_cfg, &keys).is_err());

        // Negative 2: unpinned signing key must fail
        let other_sk = SecretKey::from_seed(&[0x99; 32]);
        let other_keys = PinnedKeys::new(vec![other_sk.public()]);
        assert!(verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &att, &trust_cfg, &other_keys).is_err());

        // Negative 3: empty trust_cfg / unpinned rogue CA must fail
        assert!(verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &att, &AsicTrustConfig::default(), &keys).is_err());
        let rogue_root = build_ca_cert_der(&rogue_ca_sk, "Sample ASIC Root CA");
        let rogue_att = make_asic_attestation(
            &rogue_ca_sk,
            &rogue_root,
            &device_sk,
            &mask_hash,
            &rec_id,
            REQUIRED_SECURITY_FUSE_MASK,
        );
        assert!(verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &rogue_att, &trust_cfg, &keys).is_err());

        // Negative 4: tampered device enclave_sig must fail
        let mut bad_sig_att = att.clone();
        bad_sig_att.enclave_sig.as_mut().unwrap()[0] ^= 0xff;
        assert!(verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &bad_sig_att, &trust_cfg, &keys).is_err());

        // Negative 5: unfused JTAG bit in ASIC X.509 cert must fail
        let bad_fuse_att = make_asic_attestation(&ca_sk, &root_der, &device_sk, &mask_hash, &rec_id, 0b0000_0110);
        assert!(verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &bad_fuse_att, &trust_cfg, &keys).is_err());

        // Negative 6: attestation bound to a different record id (replay) must fail
        let wrong_subject = Id::from_hash(sha256(b"other-gate-result"));
        let replayed_att = make_asic_attestation(
            &ca_sk,
            &root_der,
            &device_sk,
            &mask_hash,
            &wrong_subject,
            REQUIRED_SECURITY_FUSE_MASK,
        );
        assert!(verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &replayed_att, &trust_cfg, &keys).is_err());

        // Negative 7: wrong photomask digest in ASIC cert must fail
        let wrong_mask = sha256(b"tampered-silicon-mask");
        let wrong_mask_att = make_asic_attestation(
            &ca_sk,
            &root_der,
            &device_sk,
            &wrong_mask,
            &rec_id,
            REQUIRED_SECURITY_FUSE_MASK,
        );
        assert!(verify_jev_e3hw_claim(&spec, &signed_rec, &clf, &wrong_mask_att, &trust_cfg, &keys).is_err());

        // Negative 8: expired certificate at observed_at must fail
        let (expired_rec, expired_id) =
            sign_gate_result(&sk, &cid, input, 0, 251, 218, "2029-05-01T00:00:00Z");
        let expired_att = make_asic_attestation(
            &ca_sk,
            &root_der,
            &device_sk,
            &mask_hash,
            &expired_id,
            REQUIRED_SECURITY_FUSE_MASK,
        );
        assert!(verify_jev_e3hw_claim(&spec, &expired_rec, &clf, &expired_att, &trust_cfg, &keys).is_err());
    }

    #[test]
    fn adjudicate_jev_dispute_wasm_det_fixed_cycle_replay() {
        let wasm = wat::parse_str(JEV_Q4_WASM_WAT).unwrap();
        let (spec, mask_hash, clf, cid) = sample_fixture(&wasm);
        let sk = SecretKey::from_seed(&[0x42; 32]);
        let ca_sk = SecretKey::from_seed(&[0x11; 32]);
        let device_sk = SecretKey::from_seed(&[0x22; 32]);
        let root_der = build_ca_cert_der(&ca_sk, "Sample ASIC Root CA");
        let trust_cfg = AsicTrustConfig::new(vec![root_der.clone()]);
        let keys = PinnedKeys::new(vec![sk.public()]);

        // Case A: Feature vector [120, -40, 80, 16] -> authoritative Q4 class 0 (CLASS_APPROVE)
        let input_a = br#"{"features":[120,-40,80,16]}"#;
        let logits_a = matvec_q4(&[120, -40, 80, 16], &WEIGHTS_5X4, 5, 4, &BIAS_5).unwrap();
        let ref_a = classify_q8_logits(&logits_a, TIER_A_MIN, TIER_B_MIN).unwrap();
        assert_eq!(ref_a.discriminant, 0);

        // Tier-0 honest ASIC claim verifies under E3-HW.
        let (honest_rec, honest_id) = sign_gate_result(
            &sk,
            &cid,
            input_a,
            ref_a.discriminant,
            ref_a.confidence_q8,
            ref_a.margin_q8,
            "2026-11-28T21:15:00Z",
        );
        let honest_att = make_asic_attestation(
            &ca_sk,
            &root_der,
            &device_sk,
            &mask_hash,
            &honest_id,
            REQUIRED_SECURITY_FUSE_MASK,
        );
        verify_jev_e3hw_claim(&spec, &honest_rec, &clf, &honest_att, &trust_cfg, &keys).unwrap();

        // Tier-2 wasm-det/1 replay upholds the honest claim and slashes the challenger.
        let upheld = adjudicate_jev_dispute(
            &spec,
            &honest_rec,
            input_a,
            JevReplayBackend::WasmDet { wasm_bytes: &wasm, max_fuel: 100_000 },
        )
        .unwrap();
        assert_eq!(upheld, JevDisputeOutcome::ClaimUpheldSlashChallenger);

        // Tier-0 defective ASIC claims discriminant 1 on the same committed input.
        let (bad_asic_rec, bad_asic_id) = sign_gate_result(
            &sk,
            &cid,
            input_a,
            1,
            210,
            150,
            "2026-11-28T21:16:00Z",
        );
        let bad_asic_att = make_asic_attestation(
            &ca_sk,
            &root_der,
            &device_sk,
            &mask_hash,
            &bad_asic_id,
            REQUIRED_SECURITY_FUSE_MASK,
        );
        verify_jev_e3hw_claim(&spec, &bad_asic_rec, &clf, &bad_asic_att, &trust_cfg, &keys).unwrap();

        // Tier-2 wasm-det/1 replay detects the divergence and slashes the operator.
        let reversed = adjudicate_jev_dispute(
            &spec,
            &bad_asic_rec,
            input_a,
            JevReplayBackend::WasmDet { wasm_bytes: &wasm, max_fuel: 100_000 },
        )
        .unwrap();
        assert_eq!(
            reversed,
            JevDisputeOutcome::ClaimReversedSlashOperator {
                authoritative_discriminant: 0,
                claimed_discriminant: 1,
            }
        );

        // Case B: Feature vector [-100, 120, -60, 0] -> authoritative Q4 class 1 (CLASS_CAP_EXCEEDED)
        let input_b = br#"{"features":[-100,120,-60,0]}"#;
        let logits_b = matvec_q4(&[-100, 120, -60, 0], &WEIGHTS_5X4, 5, 4, &BIAS_5).unwrap();
        let ref_b = classify_q8_logits(&logits_b, TIER_A_MIN, TIER_B_MIN).unwrap();
        assert_eq!(ref_b.discriminant, 1);

        let (false_approve_rec, _) = sign_gate_result(
            &sk,
            &cid,
            input_b,
            0,
            240,
            210,
            "2026-11-28T21:17:00Z",
        );
        let reversed_b = adjudicate_jev_dispute(
            &spec,
            &false_approve_rec,
            input_b,
            JevReplayBackend::WasmDet { wasm_bytes: &wasm, max_fuel: 100_000 },
        )
        .unwrap();
        assert_eq!(
            reversed_b,
            JevDisputeOutcome::ClaimReversedSlashOperator {
                authoritative_discriminant: 1,
                claimed_discriminant: 0,
            }
        );

        // Negative checks: mismatched input_digest, tampered Wasm artifact, and out-of-fuel trap
        assert!(adjudicate_jev_dispute(
            &spec,
            &honest_rec,
            br#"{"features":[1,2,3,4]}"#,
            JevReplayBackend::WasmDet { wasm_bytes: &wasm, max_fuel: 100_000 },
        )
        .is_err());

        let mut bad_wasm = wasm.clone();
        bad_wasm.push(0x00);
        assert!(adjudicate_jev_dispute(
            &spec,
            &honest_rec,
            input_a,
            JevReplayBackend::WasmDet { wasm_bytes: &bad_wasm, max_fuel: 100_000 },
        )
        .is_err());

        assert!(adjudicate_jev_dispute(
            &spec,
            &honest_rec,
            input_a,
            JevReplayBackend::WasmDet { wasm_bytes: &wasm, max_fuel: 10 },
        )
        .is_err());
    }

    #[test]
    fn adjudicate_jev_dispute_q4_reference_matches_wasm_det() {
        let wasm = wat::parse_str(JEV_Q4_WASM_WAT).unwrap();
        let (spec, _, _, cid) = sample_fixture(&wasm);
        let sk = SecretKey::from_seed(&[0x77; 32]);
        let input = br#"{"features":[10,20,-90,40]}"#;

        let logits = matvec_q4(&[10, 20, -90, 40], &WEIGHTS_5X4, 5, 4, &BIAS_5).unwrap();
        let cls = classify_q8_logits(&logits, TIER_A_MIN, TIER_B_MIN).unwrap();
        assert_eq!(cls.discriminant, 2); // CLASS_SCOPE_MISMATCH

        let (honest_rec, _) = sign_gate_result(
            &sk,
            &cid,
            input,
            cls.discriminant,
            cls.confidence_q8,
            cls.margin_q8,
            "2026-11-28T21:20:00Z",
        );
        let (divergent_rec, _) = sign_gate_result(
            &sk,
            &cid,
            input,
            0,
            230,
            210,
            "2026-11-28T21:21:00Z",
        );

        let q4_backend = || JevReplayBackend::Q4Reference {
            weights: &WEIGHTS_5X4,
            rows: 5,
            cols: 4,
            bias: &BIAS_5,
            tier_a_min_margin_q8: TIER_A_MIN,
            tier_b_min_margin_q8: TIER_B_MIN,
        };
        let wasm_backend = || JevReplayBackend::WasmDet { wasm_bytes: &wasm, max_fuel: 100_000 };

        assert_eq!(
            adjudicate_jev_dispute(&spec, &honest_rec, input, q4_backend()).unwrap(),
            JevDisputeOutcome::ClaimUpheldSlashChallenger
        );
        assert_eq!(
            adjudicate_jev_dispute(&spec, &honest_rec, input, wasm_backend()).unwrap(),
            JevDisputeOutcome::ClaimUpheldSlashChallenger
        );
        assert_eq!(
            adjudicate_jev_dispute(&spec, &divergent_rec, input, q4_backend()).unwrap(),
            JevDisputeOutcome::ClaimReversedSlashOperator {
                authoritative_discriminant: 2,
                claimed_discriminant: 0,
            }
        );
        assert_eq!(
            adjudicate_jev_dispute(&spec, &divergent_rec, input, wasm_backend()).unwrap(),
            JevDisputeOutcome::ClaimReversedSlashOperator {
                authoritative_discriminant: 2,
                claimed_discriminant: 0,
            }
        );
    }
}
