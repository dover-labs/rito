//! Groth16 stage of RISC Zero proving on the CPU (spec sec. 5.2.1).
//!
//! RISC Zero 3.0 compresses a succinct receipt to Groth16 either with CUDA or with its
//! docker image. This tool does the same work with arkworks and the files of rzup's
//! `risc0-groth16` component (the ceremony's final zkey and the witness graph):
//! identity_p254 -> witness -> Groth16 proof -> a `Groth16Receipt`, which RISC Zero's own
//! verifier then checks.
//!
//! `rito-risc0-shrink <succinct.bin> <out.json>`

use ark_bn254::{Bn254, Fr};
use ark_circom::CircomReduction;
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_std::rand::SeedableRng;
use rito_risc0_methods::WASM_DET_RUNNER_ID;
use risc0_zkvm::sha::Digestible;
use risc0_zkvm::{Groth16Receipt, Groth16ReceiptVerifierParameters, InnerReceipt, Receipt};
use std::time::Instant;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn be32(f: &ark_bn254::Fq) -> Vec<u8> {
    let mut v = f.into_bigint().to_bytes_be();
    while v.len() < 32 {
        v.insert(0, 0);
    }
    v
}

/// The 256-byte seal: a.x, a.y, b.x1, b.x0, b.y1, b.y0, c.x, c.y, big-endian.
fn seal_bytes(p: &ark_groth16::Proof<Bn254>) -> Vec<u8> {
    let (ax, ay) = p.a.xy().unwrap();
    let (bx, by) = p.b.xy().unwrap();
    let (cx, cy) = p.c.xy().unwrap();
    [be32(&ax), be32(&ay), be32(&bx.c1), be32(&bx.c0), be32(&by.c1), be32(&by.c0), be32(&cx), be32(&cy)].concat()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let receipt: Receipt = bincode::deserialize(&std::fs::read(&a[1]).unwrap()).unwrap();
    let succinct = receipt.inner.succinct().expect("a succinct receipt").clone();
    let t = Instant::now();
    let ident = risc0_zkvm::recursion::identity_p254(&succinct).unwrap();
    let inputs = risc0_groth16::prove::to_json(&ident.get_seal_bytes()).unwrap();
    eprintln!("identity_p254 in {}s", t.elapsed().as_secs());
    let root = std::path::PathBuf::from(std::env::var("HOME").unwrap()).join(".risc0/extensions/v0.1.0-risc0-groth16");
    let graph = std::fs::read(root.join("stark_verify_graph.bin")).unwrap();
    let wtns = circom_witnesscalc::calc_witness(&inputs, &graph).unwrap();
    let wf = wtns_file::WtnsFile::<32>::read(std::io::Cursor::new(wtns)).unwrap();
    let witness: Vec<Fr> = wf.witness.0.iter().map(|e| Fr::from_le_bytes_mod_order(e.as_bytes())).collect();
    eprintln!("witness ({} values) in {}s", witness.len(), t.elapsed().as_secs());
    let mut zk = std::io::BufReader::new(std::fs::File::open(root.join("stark_verify_final.zkey")).unwrap());
    let (pk, matrices) = ark_circom::read_zkey(&mut zk).unwrap();
    eprintln!("zkey loaded in {}s", t.elapsed().as_secs());
    // Fresh blinding for zero knowledge; the seal differs per run, the claim does not.
    let mut rng = ark_std::rand::rngs::StdRng::from_entropy();
    let r: Fr = ark_std::UniformRand::rand(&mut rng);
    let s: Fr = ark_std::UniformRand::rand(&mut rng);
    let proof = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(&pk, r, s, &matrices, matrices.num_instance_variables, matrices.num_constraints, &witness).unwrap();
    eprintln!("Groth16 proof in {}s", t.elapsed().as_secs());
    let seal = seal_bytes(&proof);
    let g = Groth16Receipt::new(seal.clone(), succinct.claim.clone(), Groth16ReceiptVerifierParameters::default().digest());
    let out = Receipt::new(InnerReceipt::Groth16(g), receipt.journal.bytes.clone());
    out.verify(WASM_DET_RUNNER_ID).expect("RISC Zero's verifier accepts the Groth16 receipt");
    let claim = out.claim().unwrap().digest();
    let id: risc0_zkvm::Digest = WASM_DET_RUNNER_ID.into();
    let js = |s: &str| format!("\"{s}\"");
    let journal = String::from_utf8(out.journal.bytes.clone()).unwrap().replace('\\', "\\\\").replace('"', "\\\"");
    std::fs::write(
        &a[2],
        format!(
            "{{\"claim_digest\":{},\"image_id\":{},\"journal\":\"{}\",\"seal\":{}}}\n",
            js(&hex(claim.as_bytes())),
            js(&hex(id.as_bytes())),
            journal,
            js(&hex(&seal))
        ),
    )
    .unwrap();
    eprintln!("verified Groth16 receipt written in {}s", t.elapsed().as_secs());
}
