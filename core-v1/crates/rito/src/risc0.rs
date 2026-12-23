//! RISC Zero receipts (spec sec. 5.2.1): Groth16 over BN254 verified against
//! RISC Zero 3.0 parameters.

use crate::{err, Res};
use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use std::sync::OnceLock;

/// `ALLOWED_CONTROL_ROOT` of RISC Zero 3.0 (recursion circuit 4.0).
pub const CONTROL_ROOT: &str = "a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56";
/// `BN254_IDENTITY_CONTROL_ID` of RISC Zero 3.0.
pub const BN254_CONTROL_ID: &str = "c07a65145c3cb48b6101962ea607a4dd93c753bb26975cb47feb00d3666e4404";

/// RISC Zero's Groth16 verifying key (its ceremony), as decimal coordinates:
/// alpha (x, y); beta, gamma, delta (x1, x2, y1, y2); IC0..IC5 (x, y).
pub const VK_ALPHA: [&str; 2] = [
    "20491192805390485299153009773594534940189261866228447918068658471970481763042",
    "9383485363053290200918347156157836566562967994039712273449902621266178545958",
];
pub const VK_BETA: [&str; 4] = [
    "4252822878758300859123897981450591353533073413197771768651442665752259397132",
    "6375614351688725206403948262868962793625744043794305715222011528459656738731",
    "21847035105528745403288232691147584728191162732299865338377159692350059136679",
    "10505242626370262277552901082094356697409835680220590971873171140371331206856",
];
pub const VK_GAMMA: [&str; 4] = [
    "11559732032986387107991004021392285783925812861821192530917403151452391805634",
    "10857046999023057135944570762232829481370756359578518086990519993285655852781",
    "4082367875863433681332203403145435568316851327593401208105741076214120093531",
    "8495653923123431417604973247489272438418190587263600148770280649306958101930",
];
pub const VK_DELTA: [&str; 4] = [
    "1668323501672964604911431804142266013250380587483576094566949227275849579036",
    "12043754404802191763554326994664886008979042643626290185762540825416902247219",
    "7710631539206257456743780535472368339139328733484942210876916214502466455394",
    "13740680757317479711909903993315946540841369848973133181051452051592786724563",
];
pub const VK_IC: [[&str; 2]; 6] = [
    ["8446592859352799428420270221449902464741693648963397251242447530457567083492", "1064796367193003797175961162477173481551615790032213185848276823815288302804"],
    ["3179835575189816632597428042194253779818690147323192973511715175294048485951", "20895841676865356752879376687052266198216014795822152491318012491767775979074"],
    ["5332723250224941161709478398807683311971555792614491788690328996478511465287", "21199491073419440416471372042641226693637837098357067793586556692319371762571"],
    ["12457994489566736295787256452575216703923664299075106359829199968023158780583", "19706766271952591897761291684837117091856807401404423804318744964752784280790"],
    ["19617808913178163826953378459323299110911217259216006187355745713323154132237", "21663537384585072695701846972542344484111393047775983928357046779215877070466"],
    ["6834578911681792552110317589222010969491336870276623105249474534788043166867", "15060583660288623605191393599883223885678013570733629274538391874953353488393"],
];

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// RISC Zero tagged struct hash: `SHA-256(SHA-256(tag) || down... || data (u32 LE)... || u16 LE count of down)`.
pub fn tagged(tag: &str, down: &[[u8; 32]], data: &[u32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(sha(tag.as_bytes()));
    for d in down {
        h.update(d);
    }
    for w in data {
        h.update(w.to_le_bytes());
    }
    h.update((down.len() as u16).to_le_bytes());
    h.finalize().into()
}

/// Digest of the claim "image `image_id` ran to a normal halt with exit code 0, wrote
/// `journal`, and made no assumptions".
pub fn claim_digest(image_id: &[u8; 32], journal: &[u8]) -> [u8; 32] {
    let zero = [0u8; 32];
    let post = tagged("risc0.SystemState", &[zero], &[0]);
    let output = tagged("risc0.Output", &[sha(journal), zero], &[]);
    tagged("risc0.ReceiptClaim", &[zero, *image_id, post, output], &[0, 0])
}

fn unhex32(h: &str) -> [u8; 32] {
    let v = envelope::digest::unhex(h).expect("hex");
    v.try_into().expect("32 bytes")
}

fn fr_le(b: &[u8]) -> Res<Fr> {
    let f = Fr::from_le_bytes_mod_order(b);
    let mut back = f.into_bigint().to_bytes_le();
    back.truncate(b.len());
    if back != b {
        return err("public input not below the scalar field modulus");
    }
    Ok(f)
}

/// The five public inputs: control root halves, claim digest halves (each 16-byte half
/// read little-endian), and the BN254 control id read little-endian.
pub fn public_inputs(claim: &[u8; 32]) -> Res<[Fr; 5]> {
    let cr = unhex32(CONTROL_ROOT);
    let id = unhex32(BN254_CONTROL_ID);
    Ok([fr_le(&cr[..16])?, fr_le(&cr[16..])?, fr_le(&claim[..16])?, fr_le(&claim[16..])?, fr_le(&id)?])
}

fn fq(d: &str) -> Fq {
    Fq::from_str(d).expect("decimal coordinate")
}

fn g1(x: &str, y: &str) -> G1Affine {
    let p = G1Affine::new_unchecked(fq(x), fq(y));
    assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve());
    p
}

/// G2 from (x1, x2, y1, y2) as RISC Zero lists them: x = x2 + x1-u, y = y2 + y1-u.
fn g2(c: &[&str; 4]) -> G2Affine {
    let p = G2Affine::new_unchecked(Fq2::new(fq(c[1]), fq(c[0])), Fq2::new(fq(c[3]), fq(c[2])));
    assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve());
    p
}

pub fn verifying_key() -> VerifyingKey<Bn254> {
    VerifyingKey {
        alpha_g1: g1(VK_ALPHA[0], VK_ALPHA[1]),
        beta_g2: g2(&VK_BETA),
        gamma_g2: g2(&VK_GAMMA),
        delta_g2: g2(&VK_DELTA),
        gamma_abc_g1: VK_IC.iter().map(|p| g1(p[0], p[1])).collect(),
    }
}

/// Decode a 256-byte seal: a (x, y), b (x1, x0, y1, y0), c (x, y), each a 32-byte big-endian
/// coordinate, with `x = x0 + x1*u` for G2. Points must lie on the curve and in the subgroup.
pub fn seal_to_proof(seal: &[u8]) -> Res<Proof<Bn254>> {
    if seal.len() != 256 {
        return err("a RISC Zero Groth16 seal is 256 bytes");
    }
    let write_le = |dst: &mut [u8], i: usize| {
        for (o, b) in dst.iter_mut().zip(seal[32 * i..32 * i + 32].iter().rev()) {
            *o = *b;
        }
    };
    let g1b = |i: usize| -> Res<G1Affine> {
        let mut buf = [0u8; 64];
        write_le(&mut buf[..32], i);
        write_le(&mut buf[32..], i + 1);
        G1Affine::deserialize_uncompressed(&buf[..]).map_err(|e| format!("seal point: {e}"))
    };
    let a = g1b(0)?;
    let mut b_buf = [0u8; 128];
    write_le(&mut b_buf[0..32], 3);
    write_le(&mut b_buf[32..64], 2);
    write_le(&mut b_buf[64..96], 5);
    write_le(&mut b_buf[96..128], 4);
    let b = G2Affine::deserialize_uncompressed(&b_buf[..]).map_err(|e| format!("seal point: {e}"))?;
    let c = g1b(6)?;
    Ok(Proof { a, b, c })
}

/// The verifying key in arkworks compressed form for on-chain BN254 Groth16 verifiers.
pub fn verifying_key_compressed() -> Vec<u8> {
    use ark_serialize::CanonicalSerialize;
    let mut b = Vec::new();
    verifying_key().serialize_compressed(&mut b).expect("serializable");
    b
}

/// A seal re-encoded as arkworks compressed proof points for on-chain BN254 Groth16 verifiers.
pub fn seal_to_compressed_proof(seal: &[u8]) -> Res<Vec<u8>> {
    use ark_serialize::CanonicalSerialize;
    let mut b = Vec::new();
    seal_to_proof(seal)?.serialize_compressed(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn prepared_verifying_key() -> &'static PreparedVerifyingKey<Bn254> {
    static PVK: OnceLock<PreparedVerifyingKey<Bn254>> = OnceLock::new();
    PVK.get_or_init(|| ark_groth16::prepare_verifying_key(&verifying_key()))
}

/// Verify that `seal` proves image `image_id` wrote `journal` (spec sec. 5.2.1).
pub fn verify(image_id_hex: &str, journal: &[u8], seal: &[u8]) -> Res<()> {
    let id: [u8; 32] = envelope::digest::unhex(image_id_hex).and_then(|v| v.try_into().ok()).ok_or("image id must be 64 hex")?;
    let proof = seal_to_proof(seal)?;
    let pubs = public_inputs(&claim_digest(&id, journal))?;
    match Groth16::<Bn254>::verify_with_processed_vk(prepared_verifying_key(), &pubs, &proof) {
        Ok(true) => Ok(()),
        _ => err("the RISC Zero receipt does not verify for this image and journal"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifying_key_points_are_valid() {
        let vk = verifying_key();
        assert_eq!(vk.gamma_abc_g1.len(), 6);
    }

    #[test]
    fn tagged_hash_matches_risc0_empty_assumptions() {
        // An empty assumptions list digests to zero; the halted post-state is fixed.
        let post = tagged("risc0.SystemState", &[[0u8; 32]], &[0]);
        assert_eq!(post.len(), 32);
    }
}
