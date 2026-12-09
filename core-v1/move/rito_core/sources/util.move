// Rito core v1 Sui binding: canonical encodings shared with the Rust engine
// (Envelope sec. 2-sec. 3 under the `rito/v1/` prefix).
module rito_core::util;

use std::hash::sha2_256;

const HEX: vector<u8> = b"0123456789abcdef";

/// Lowercase hex of bytes.
public fun hex(bytes: &vector<u8>): vector<u8> {
    let digits = HEX;
    let mut out = vector[];
    let mut i = 0;
    while (i < bytes.length()) {
        let b = bytes[i];
        out.push_back(digits[(b >> 4) as u64]);
        out.push_back(digits[(b & 15) as u64]);
        i = i + 1;
    };
    out
}

/// `"sha256:" || hex(h)`: an Envelope identifier string.
public fun id_string(h: &vector<u8>): vector<u8> {
    let mut s = b"sha256:";
    s.append(hex(h));
    s
}

/// Decimal digits of a u64.
public fun dec(mut n: u64): vector<u8> {
    if (n == 0) return b"0";
    let mut rev = vector[];
    while (n > 0) {
        rev.push_back(((n % 10) as u8) + 48);
        n = n / 10;
    };
    rev.reverse();
    rev
}

/// `digest("rito", 1, kind, value)` over already-canonical JSON bytes.
public fun digest(kind: vector<u8>, canonical_json: vector<u8>): vector<u8> {
    let mut m = b"rito/v1/";
    m.append(kind);
    m.push_back(0);
    m.append(canonical_json);
    sha2_256(m)
}

/// Canonical JSON string literal for ASCII text without characters that need escaping.
public fun jstr(s: vector<u8>): vector<u8> {
    let mut out = b"\"";
    out.append(s);
    out.push_back(34);
    out
}

fun merkle_h(tag: u8, data: vector<u8>): vector<u8> {
    let mut m = b"rito/v1/merkle";
    m.push_back(0);
    m.push_back(tag);
    m.append(data);
    sha2_256(m)
}

/// Envelope counted root (sec. 3.5) over 32-byte digests, as identifiers under `rito/v1/`.
/// For an empty list, Rito's no-inputs digest (spec sec. 6.3).
public fun inputs_root(ids: &vector<vector<u8>>): vector<u8> {
    let n = ids.length();
    if (n == 0) return digest(b"no-inputs", b"{}");
    let mut level = vector[];
    let mut i = 0;
    while (i < n) {
        level.push_back(merkle_h(0, id_string(&ids[i])));
        i = i + 1;
    };
    while (level.length() > 1) {
        let mut next = vector[];
        let mut k = 0;
        while (k + 1 < level.length()) {
            let mut lr = level[k];
            lr.append(level[k + 1]);
            next.push_back(merkle_h(1, lr));
            k = k + 2;
        };
        if (level.length() % 2 == 1) next.push_back(level[level.length() - 1]);
        level = next;
    };
    let mut data = vector[];
    let mut j = 8u64;
    while (j > 0) {
        j = j - 1;
        data.push_back((((n as u64) >> ((j * 8) as u8)) & 255) as u8);
    };
    data.append(level[0]);
    merkle_h(3, data)
}

/// The step statement id (spec sec. 6.3), built as canonical JSON with sorted keys.
public fun statement_id(
    deployment: &vector<u8>,
    procedure: &vector<u8>,
    case_id: &vector<u8>,
    round: u64,
    step: vector<u8>,
    inputs_root: &vector<u8>,
    output: &vector<u8>,
): vector<u8> {
    let mut j = b"{\"case\":";
    j.append(jstr(id_string(case_id)));
    j.append(b",\"deployment\":");
    j.append(jstr(id_string(deployment)));
    j.append(b",\"inputs_root\":");
    j.append(jstr(id_string(inputs_root)));
    j.append(b",\"output\":");
    j.append(jstr(id_string(output)));
    j.append(b",\"procedure\":");
    j.append(jstr(id_string(procedure)));
    j.append(b",\"round\":");
    j.append(dec(round));
    j.append(b",\"step\":");
    j.append(jstr(step));
    j.push_back(125);
    digest(b"step-statement", j)
}

/// The adjudication statement (spec sec. 8.3), canonical JSON with sorted keys.
public fun adjudication_statement(
    deployment: &vector<u8>,
    case_id: &vector<u8>,
    round: u64,
    step: vector<u8>,
    challenge: &vector<u8>,
    accepted_output: &vector<u8>,
): vector<u8> {
    let mut j = b"{\"accepted_output\":";
    j.append(jstr(id_string(accepted_output)));
    j.append(b",\"case\":");
    j.append(jstr(id_string(case_id)));
    j.append(b",\"challenge\":");
    j.append(jstr(id_string(challenge)));
    j.append(b",\"deployment\":");
    j.append(jstr(id_string(deployment)));
    j.append(b",\"round\":");
    j.append(dec(round));
    j.append(b",\"step\":");
    j.append(jstr(step));
    j.push_back(125);
    digest(b"adjudication-statement", j)
}

/// The `e1` runner's journal (spec sec. 8.2): `{"artifact","max_fuel","statement"}`.
public fun runner_journal(artifact: vector<u8>, max_fuel: u64, statement: &vector<u8>): vector<u8> {
    let mut j = b"{\"artifact\":";
    j.append(jstr(artifact));
    j.append(b",\"max_fuel\":");
    j.append(dec(max_fuel));
    j.append(b",\"statement\":");
    j.append(jstr(id_string(statement)));
    j.push_back(125);
    j
}

/// The failure reasons of `wasm-det/1` (spec sec. 5.3).
public fun failure_reasons(): vector<vector<u8>> {
    vector[
        b"unreachable",
        b"out-of-fuel",
        b"memory-out-of-bounds",
        b"divide-by-zero",
        b"integer-overflow",
        b"undefined-element",
        b"indirect-call-type-mismatch",
        b"call-stack-exhausted",
        b"value-stack-exhausted",
        b"bad-abi",
        b"non-canonical-output",
        b"module-refused",
    ]
}

/// Output digest of the failure object `{"failure": reason}`.
public fun failure_digest(reason: vector<u8>): vector<u8> {
    let mut j = b"{\"failure\":";
    j.append(jstr(reason));
    j.push_back(125);
    digest(b"output", j)
}

/// Whether an output digest is a failure object's (spec sec. 6.4): status follows it.
public fun is_failure_digest(output: &vector<u8>): bool {
    let rs = failure_reasons();
    let mut i = 0;
    while (i < rs.length()) {
        if (&failure_digest(rs[i]) == output) return true;
        i = i + 1;
    };
    false
}

/// Printable ASCII without `"` or `\`, so `jstr` gives canonical JSON.
public fun is_plain(s: &vector<u8>): bool {
    let mut i = 0;
    while (i < s.length()) {
        let b = s[i];
        if (b < 32 || b > 126 || b == 34 || b == 92) return false;
        i = i + 1;
    };
    true
}

/// `digest("vote", {statement, decision})` (spec sec. 5.5).
public fun vote_digest(statement: &vector<u8>, decision: &vector<u8>): vector<u8> {
    let mut j = b"{\"decision\":";
    j.append(jstr(id_string(decision)));
    j.append(b",\"statement\":");
    j.append(jstr(id_string(statement)));
    j.push_back(125);
    digest(b"vote", j)
}

/// Envelope signature message `rito/v1/<domain> || 0x00 || ascii(id)`.
public fun message(domain: vector<u8>, id: &vector<u8>): vector<u8> {
    let mut m = b"rito/v1/";
    m.append(domain);
    m.push_back(0);
    m.append(id_string(id));
    m
}

/// `digest("deployment", {"chain", "package"})`.
public fun deployment_id(chain: vector<u8>, package: vector<u8>): vector<u8> {
    let mut j = b"{\"chain\":";
    j.append(jstr(chain));
    j.append(b",\"package\":");
    j.append(jstr(package));
    j.push_back(125);
    digest(b"deployment", j)
}

/// Ed25519 key id: `"ed25519:" || hex(SHA-256(pk))`, as raw 32-byte hash.
public fun key_hash(pk: &vector<u8>): vector<u8> {
    sha2_256(*pk)
}
