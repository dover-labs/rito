// RISC Zero receipts on Sui (Rito spec sec. 5.2.1): a Groth16 proof over BN254 checked
// with `sui::groth16` against RISC Zero 3.0's verifier parameters. The claim digest
// is rebuilt on chain from the image id and the journal, so the journal binds.
module rito_core::risc0;

use std::hash::sha2_256;
use sui::groth16;

/// `ALLOWED_CONTROL_ROOT` of RISC Zero 3.0.
const CONTROL_ROOT: vector<u8> = x"a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56";
/// `BN254_IDENTITY_CONTROL_ID` of RISC Zero 3.0, read little-endian as a scalar.
const BN254_CONTROL_ID: vector<u8> = x"c07a65145c3cb48b6101962ea607a4dd93c753bb26975cb47feb00d3666e4404";
/// RISC Zero's Groth16 verifying key, arkworks compressed (from `rito::risc0::verifying_key`).
const VK: vector<u8> = x"e2f26dbea299f5223b646cb1fb33eadb059d9407559d7441dfd902e3a79a4d2dabb73dc17fbc13021e2471e0c08bd67d8401f52b73d6d07483794cad4778180e0c06f33bbc4c79a9cadef253a68084d382f17788f885c9afd176f7cb2f036789edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e1933033e7fea1f40604eaacf699d4be9aacc577054a0db22d9129a1728ff85a01a1c3af829b62bf4914c0bcf2c81a4bd577190eff5f194ee9bac95faefd53cb0030600000000000000e43bdc655d0f9d730535554d9caa611ddd152c081a06a932a8e1d5dc259aac123f42a188f683d869873ccc4c119442e57b056e03e2fa92f2028c97bc20b9078747c30f85444697fdf436e348711c011115963f855197243e4b39e6cbe236ca8ba7f2042e11f9255afbb6c6e2c3accb88e401f2aac21c097c92b3fbdb99f98a9b0dcd6c075ada6ed0ddfece1d4a2d005f61a7d5df0b75c18a5b2374d64e495fab93d4c4b1200394d5253cce2f25a59b862ee8e4cd43686603faa09d5d0d3c1c8f";

/// `SHA-256(SHA-256(tag) || down... || data (u32 LE)... || u16 LE count of down)`.
public fun tagged(tag: vector<u8>, down: vector<vector<u8>>, data: vector<u32>): vector<u8> {
    let mut all = sha2_256(tag);
    let mut i = 0;
    while (i < down.length()) {
        all.append(down[i]);
        i = i + 1;
    };
    let mut k = 0;
    while (k < data.length()) {
        let w = data[k];
        let mut b: u8 = 0;
        while (b < 4) {
            all.push_back(((w >> (8 * b)) & 255) as u8);
            b = b + 1;
        };
        k = k + 1;
    };
    let n = down.length();
    all.push_back((n & 255) as u8);
    all.push_back(((n >> 8) & 255) as u8);
    sha2_256(all)
}

fun zero32(): vector<u8> {
    let mut z = vector[];
    let mut i = 0u64;
    while (i < 32) {
        z.push_back(0);
        i = i + 1;
    };
    z
}

/// The claim "image `image_id` halted with exit code 0, wrote `journal`, assumed nothing".
public fun claim_digest(image_id: &vector<u8>, journal: &vector<u8>): vector<u8> {
    let post = tagged(b"risc0.SystemState", vector[zero32()], vector[0]);
    let output = tagged(b"risc0.Output", vector[sha2_256(*journal), zero32()], vector[]);
    tagged(b"risc0.ReceiptClaim", vector[zero32(), *image_id, post, output], vector[0, 0])
}

/// A 16-byte half read little-endian, as a 32-byte little-endian scalar.
fun half(b: &vector<u8>, from: u64): vector<u8> {
    let mut out = vector[];
    let mut i = 0u64;
    while (i < 16) {
        out.push_back(b[from + i]);
        i = i + 1;
    };
    let mut z = 0u64;
    while (z < 16) {
        out.push_back(0);
        z = z + 1;
    };
    out
}

/// The five public inputs for a claim digest.
public fun public_inputs(claim: &vector<u8>): vector<u8> {
    let cr = CONTROL_ROOT;
    let mut v = half(&cr, 0);
    v.append(half(&cr, 16));
    v.append(half(claim, 0));
    v.append(half(claim, 16));
    v.append(BN254_CONTROL_ID);
    v
}

public fun prepared_key(): groth16::PreparedVerifyingKey {
    let vk = VK;
    groth16::prepare_verifying_key(&groth16::bn254(), &vk)
}

/// Whether `proof` (the seal as arkworks compressed points) shows image `image_id`
/// wrote exactly `journal`.
public fun verify(pvk: &groth16::PreparedVerifyingKey, image_id: &vector<u8>, journal: &vector<u8>, proof: vector<u8>): bool {
    assert!(image_id.length() == 32, 1);
    groth16::verify_groth16_proof(
        &groth16::bn254(),
        pvk,
        &groth16::public_proof_inputs_from_bytes(public_inputs(&claim_digest(image_id, journal))),
        &groth16::proof_points_from_bytes(proof),
    )
}
