//! Prove a `wasm-det/1` run for Rito's `e1` route.
//!
//! `rito-risc0-host image-id` prints the runner's image id (64 hex).
//! `rito-risc0-host execute <job.json> <module.wasm>` runs without proving and
//! prints the journal and cycle count.
//! `rito-risc0-host prove <job.json> <module.wasm> <out.json>` proves to a Groth16
//! receipt, verifies it with RISC Zero's own verifier, and writes
//! `{"image_id", "journal", "seal", "claim_digest", ...}`: the 256-byte seal is the
//! evidence Rito verifiers check (spec sec. 5.2), and `receipt_b64` keeps the whole
//! receipt in bincode for RISC Zero tooling.

use base64::Engine;
use rito_risc0_methods::{WASM_DET_RUNNER_ELF, WASM_DET_RUNNER_ID};
use risc0_zkvm::sha::Digestible;
use risc0_zkvm::{default_executor, default_prover, Digest, ExecutorEnv, ProverOpts};

fn image_id() -> String {
    hex(Digest::from(WASM_DET_RUNNER_ID).as_bytes())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn env<'a>(job: &'a [u8], module: &'a [u8]) -> ExecutorEnv<'a> {
    ExecutorEnv::builder().write(&job.to_vec()).unwrap().write(&module.to_vec()).unwrap().build().unwrap()
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("image-id") => println!("{}", image_id()),
        Some("execute") => {
            let (job, module) = (std::fs::read(&a[2]).unwrap(), std::fs::read(&a[3]).unwrap());
            let s = default_executor().execute(env(&job, &module), WASM_DET_RUNNER_ELF).unwrap();
            println!("cycles {} segments {}", s.cycles(), s.segments.len());
            println!("{}", String::from_utf8(s.journal.bytes).unwrap());
        }
        Some("prove-succinct") => {
            // Stage 1: a succinct receipt, saved so the Groth16 stage can be rerun alone.
            let (job, module) = (std::fs::read(&a[2]).unwrap(), std::fs::read(&a[3]).unwrap());
            let t = std::time::Instant::now();
            let info = default_prover().prove_with_opts(env(&job, &module), WASM_DET_RUNNER_ELF, &ProverOpts::succinct()).unwrap();
            info.receipt.verify(WASM_DET_RUNNER_ID).unwrap();
            std::fs::write(&a[4], bincode::serialize(&info.receipt).unwrap()).unwrap();
            eprintln!("succinct receipt in {}s, {} cycles", t.elapsed().as_secs(), info.stats.total_cycles);
        }
        Some("prove") => {
            let (job, module) = (std::fs::read(&a[2]).unwrap(), std::fs::read(&a[3]).unwrap());
            let t = std::time::Instant::now();
            let info = default_prover().prove_with_opts(env(&job, &module), WASM_DET_RUNNER_ELF, &ProverOpts::groth16()).unwrap();
            let r = info.receipt;
            r.verify(WASM_DET_RUNNER_ID).unwrap();
            let g = r.inner.groth16().expect("a Groth16 receipt");
            let claim = r.claim().unwrap().digest();
            let bytes = bincode::serialize(&r).unwrap();
            let out = format!(
                "{{\"claim_digest\":{},\"image_id\":{},\"journal\":{},\"prove_seconds\":{},\"receipt_b64\":{},\"seal\":{},\"total_cycles\":{}}}\n",
                json_str(&hex(claim.as_bytes())),
                json_str(&image_id()),
                json_str(std::str::from_utf8(&r.journal.bytes).unwrap()),
                t.elapsed().as_secs(),
                json_str(&base64::engine::general_purpose::STANDARD.encode(&bytes)),
                json_str(&hex(&g.seal)),
                info.stats.total_cycles
            );
            std::fs::write(&a[4], out).unwrap();
            eprintln!("proved in {}s, receipt {} bytes", t.elapsed().as_secs(), bytes.len());
        }
        _ => eprintln!("usage: rito-risc0-host image-id | execute <job> <module> | prove <job> <module> <out>"),
    }
}
