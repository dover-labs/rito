"""RISC Zero 3.0 Groth16 receipts (Rito core spec sec. 5.2.1).

Written from sec. 5.2.1 alone, plus RISC Zero's published verifier parameters:
- control root and BN254 control id: given in sec. 5.2.1 (they equal ALLOWED_CONTROL_ROOT
  and BN254_IDENTITY_CONTROL_ID in risc0 v3.0.x, risc0/circuit/recursion/src/control_id.rs);
- the Groth16 verifying key: sec. 5.2.1 does not write it out. It says the key is the one
  in RISC Zero's Groth16Verifier.sol (it points at ../crates/rito/src/risc0.rs for a
  copy, which this checker does not read). The decimals below were taken
  from risc0-ethereum v3.0.0 contracts/src/groth16/Groth16Verifier.sol, the release
  whose ControlID.sol carries sec. 5.2.1's control root, and cross-checked against
  risc0 v3.0.0 risc0/groth16/src/verifier.rs (all 26 constants equal).

G2 points in the Solidity file are (x1, x2, y1, y2) with x = x2 + x1-u, y = y2 + y1-u.
"""

import hashlib

from py_ecc import optimized_bn128 as bn
from py_ecc.fields import optimized_bn128_FQ as FQ, optimized_bn128_FQ2 as FQ2

import bn254

P = bn254.P
R = bn254.R

CONTROL_ROOT = bytes.fromhex("a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56")
BN254_CONTROL_ID = bytes.fromhex("c07a65145c3cb48b6101962ea607a4dd93c753bb26975cb47feb00d3666e4404")

_ALPHA = (20491192805390485299153009773594534940189261866228447918068658471970481763042,
          9383485363053290200918347156157836566562967994039712273449902621266178545958)
_BETA = (4252822878758300859123897981450591353533073413197771768651442665752259397132,
         6375614351688725206403948262868962793625744043794305715222011528459656738731,
         21847035105528745403288232691147584728191162732299865338377159692350059136679,
         10505242626370262277552901082094356697409835680220590971873171140371331206856)
_GAMMA = (11559732032986387107991004021392285783925812861821192530917403151452391805634,
          10857046999023057135944570762232829481370756359578518086990519993285655852781,
          4082367875863433681332203403145435568316851327593401208105741076214120093531,
          8495653923123431417604973247489272438418190587263600148770280649306958101930)
_DELTA = (1668323501672964604911431804142266013250380587483576094566949227275849579036,
          12043754404802191763554326994664886008979042643626290185762540825416902247219,
          7710631539206257456743780535472368339139328733484942210876916214502466455394,
          13740680757317479711909903993315946540841369848973133181051452051592786724563)
_IC = [
    (8446592859352799428420270221449902464741693648963397251242447530457567083492,
     1064796367193003797175961162477173481551615790032213185848276823815288302804),
    (3179835575189816632597428042194253779818690147323192973511715175294048485951,
     20895841676865356752879376687052266198216014795822152491318012491767775979074),
    (5332723250224941161709478398807683311971555792614491788690328996478511465287,
     21199491073419440416471372042641226693637837098357067793586556692319371762571),
    (12457994489566736295787256452575216703923664299075106359829199968023158780583,
     19706766271952591897761291684837117091856807401404423804318744964752784280790),
    (19617808913178163826953378459323299110911217259216006187355745713323154132237,
     21663537384585072695701846972542344484111393047775983928357046779215877070466),
    (6834578911681792552110317589222010969491336870276623105249474534788043166867,
     15060583660288623605191393599883223885678013570733629274538391874953353488393),
]


class BadSeal(ValueError):
    pass


def sha256(b):
    return hashlib.sha256(b).digest()


def tagged(tag, down, data):
    """tagged(tag, down, data) = SHA-256(SHA-256(tag) || down... || data(u32le)... || u16le(len(down)))."""
    for d in down:
        assert len(d) == 32
    return sha256(sha256(tag.encode("ascii")) + b"".join(down)
                  + b"".join(x.to_bytes(4, "little") for x in data) + len(down).to_bytes(2, "little"))


def claim_digest(image_id: bytes, journal: bytes) -> bytes:
    z = bytes(32)
    post = tagged("risc0.SystemState", [z], [0])
    output = tagged("risc0.Output", [sha256(journal), z], [])
    return tagged("risc0.ReceiptClaim", [z, image_id, post, output], [0, 0])


def public_inputs(claim: bytes):
    le = lambda b: int.from_bytes(b, "little")  # noqa: E731
    ins = [le(CONTROL_ROOT[:16]), le(CONTROL_ROOT[16:]), le(claim[:16]), le(claim[16:]), le(BN254_CONTROL_ID)]
    if ins[4] >= R:
        raise BadSeal("bn254_control_id is not below the scalar modulus")
    return ins


def _g1(x, y):
    if not (x < P and y < P):
        raise BadSeal("G1 coordinate not below p")
    pt = (FQ(x), FQ(y), FQ(1))
    if not bn.is_on_curve(pt, bn.b):
        raise BadSeal("G1 point not on the curve")
    return pt                       # G1 has cofactor 1


def _g2(x_re, x_im, y_re, y_im):
    if not all(v < P for v in (x_re, x_im, y_re, y_im)):
        raise BadSeal("G2 coordinate not below p")
    pt = (FQ2([x_re, x_im]), FQ2([y_re, y_im]), FQ2.one())
    if not bn.is_on_curve(pt, bn.b2):
        raise BadSeal("G2 point not on the curve")
    if not bn.is_inf(bn.multiply(pt, R)):
        raise BadSeal("G2 point not in the prime-order subgroup")
    return pt


def _sol_g2(t):
    x1, x2, y1, y2 = t
    return _g2(x2, x1, y2, y1)


_VK = None


def verifying_key():
    global _VK
    if _VK is None:
        vk = bn254.VerifyingKey()
        vk.alpha = _g1(*_ALPHA)
        vk.beta = _sol_g2(_BETA)
        vk.gamma = _sol_g2(_GAMMA)
        vk.delta = _sol_g2(_DELTA)
        vk.gamma_abc = [_g1(*p) for p in _IC]
        _VK = vk
    return _VK


def parse_seal(seal: bytes):
    """256 bytes: a.x, a.y, b.x1, b.x0, b.y1, b.y0, c.x, c.y, each 32-byte big-endian."""
    if len(seal) != 256:
        raise BadSeal("seal is not 256 bytes")
    w = [int.from_bytes(seal[32 * i:32 * i + 32], "big") for i in range(8)]
    a = _g1(w[0], w[1])
    b = _g2(w[3], w[2], w[5], w[4])
    c = _g1(w[6], w[7])
    return a, b, c


def verify(seal: bytes, image_id: bytes, journal: bytes):
    """Returns (ok, reason)."""
    if len(image_id) != 32:
        return False, "image id is not 32 bytes"
    try:
        proof = parse_seal(seal)
        ins = public_inputs(claim_digest(image_id, journal))
    except BadSeal as e:
        return False, str(e)
    if not bn254.verify(verifying_key(), proof, ins):
        return False, "Groth16 equation does not hold"
    return True, "ok"
