//! A small Groth16 circuit for the E1 vectors: knowledge of `x` with `x² = y`, with
//! public inputs `[statement_hi, statement_lo, y]` (spec sec. 5.2). The two statement
//! inputs are constrained, so the proof is bound to one statement id.

use ark_bn254::{Bn254, Fr};
use ark_ec::AffineRepr;
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ark_std::rand::SeedableRng;
use envelope::digest::Id;

#[derive(Clone)]
struct Square {
    stmt: [Fr; 2],
    y: Fr,
    x: Fr,
    constrain_statement: bool,
}

impl ConstraintSynthesizer<Fr> for Square {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let s_hi = cs.new_input_variable(|| Ok(self.stmt[0]))?;
        let s_lo = cs.new_input_variable(|| Ok(self.stmt[1]))?;
        let y = cs.new_input_variable(|| Ok(self.y))?;
        let x = cs.new_witness_variable(|| Ok(self.x))?;
        cs.enforce_constraint(lc!() + x, lc!() + x, lc!() + y)?;
        if self.constrain_statement {
            // s-1 = s: the statement inputs appear in a constraint.
            cs.enforce_constraint(lc!() + s_hi, lc!() + ark_relations::r1cs::Variable::One, lc!() + s_hi)?;
            cs.enforce_constraint(lc!() + s_lo, lc!() + ark_relations::r1cs::Variable::One, lc!() + s_lo)?;
        }
        Ok(())
    }
}

fn rng() -> ark_std::rand::rngs::StdRng {
    ark_std::rand::rngs::StdRng::seed_from_u64(20261029)
}

/// Deterministic setup (fixed RNG, for vectors only: a real ceremony is required in production).
pub fn setup(constrain: bool) -> (Vec<u8>, ProvingKey<Bn254>) {
    let c = Square { stmt: [Fr::from(0u64); 2], y: Fr::from(0u64), x: Fr::from(0u64), constrain_statement: constrain };
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(c, &mut rng()).unwrap();
    let mut b = Vec::new();
    vk.serialize_compressed(&mut b).unwrap();
    (b, pk)
}

pub fn prove(pk: &ProvingKey<Bn254>, stmt: &Id, y: u64, x: u64) -> Vec<u8> {
    let c = Square { stmt: rito::exec::id_to_fields(stmt), y: Fr::from(y), x: Fr::from(x), constrain_statement: true };
    let proof = Groth16::<Bn254>::prove(pk, c, &mut rng()).unwrap();
    let mut b = Vec::new();
    proof.serialize_compressed(&mut b).unwrap();
    b
}

/// The same verifying key with its first input point replaced by the point at infinity.
pub fn infinity_vk(vk_bytes: &[u8]) -> Vec<u8> {
    let mut vk = VerifyingKey::<Bn254>::deserialize_compressed(vk_bytes).unwrap();
    vk.gamma_abc_g1[1] = ark_bn254::G1Affine::zero();
    let mut b = Vec::new();
    vk.serialize_compressed(&mut b).unwrap();
    b
}

#[derive(Clone)]
struct StmtOnly {
    stmt: [Fr; 2],
    x: Fr,
}

impl ConstraintSynthesizer<Fr> for StmtOnly {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let s_hi = cs.new_input_variable(|| Ok(self.stmt[0]))?;
        let s_lo = cs.new_input_variable(|| Ok(self.stmt[1]))?;
        let x = cs.new_witness_variable(|| Ok(self.x))?;
        // x² = 1522756, and both statement halves are constrained.
        cs.enforce_constraint(lc!() + x, lc!() + x, lc!() + (Fr::from(1522756u64), ark_relations::r1cs::Variable::One))?;
        cs.enforce_constraint(lc!() + s_hi, lc!() + ark_relations::r1cs::Variable::One, lc!() + s_hi)?;
        cs.enforce_constraint(lc!() + s_lo, lc!() + ark_relations::r1cs::Variable::One, lc!() + s_lo)?;
        Ok(())
    }
}

/// A circuit whose only public inputs are the statement halves (the Sui binding's
/// commitment-only layout with zero commitments).
pub fn stmt_only_setup() -> (Vec<u8>, ProvingKey<Bn254>) {
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(StmtOnly { stmt: [Fr::from(0u64); 2], x: Fr::from(0u64) }, &mut rng()).unwrap();
    let mut b = Vec::new();
    vk.serialize_compressed(&mut b).unwrap();
    (b, pk)
}

pub fn stmt_only_prove(pk: &ProvingKey<Bn254>, stmt: &Id) -> Vec<u8> {
    let proof = Groth16::<Bn254>::prove(pk, StmtOnly { stmt: rito::exec::id_to_fields(stmt), x: Fr::from(1234u64) }, &mut rng()).unwrap();
    let mut b = Vec::new();
    proof.serialize_compressed(&mut b).unwrap();
    b
}
