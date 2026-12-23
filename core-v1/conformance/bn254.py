"""Groth16 over BN254 with arkworks compressed serialization (Rito sec. 5.2).

Point format (arkworks `CanonicalSerialize`, compressed, short Weierstrass):
- G1: the x coordinate as 32 little-endian bytes; flags in the two top bits of
  the last byte: 0x40 point at infinity, 0x80 "y is negative", meaning
  y > -y as integers in [0, p) (otherwise y is the smaller root).
- G2: x = c0 + c1-u as c0 (32 bytes LE) then c1 (32 bytes LE), flags in the
  last byte; Fq2 elements are ordered by c1, then c0.
- VerifyingKey: alpha_g1, beta_g2, gamma_g2, delta_g2, then gamma_abc_g1 as a
  u64 little-endian length followed by the points.
- Proof: a (G1), b (G2), c (G1).
Deserialization validates: canonical coordinates, on the curve, in the
prime-order subgroup (G2 needs the check; G1 has cofactor 1).

Pairings use py_ecc's optimized_bn128.
"""

from py_ecc import optimized_bn128 as bn
from py_ecc.fields import optimized_bn128_FQ as FQ, optimized_bn128_FQ2 as FQ2, optimized_bn128_FQ12 as FQ12

P = bn.field_modulus
R = bn.curve_order


class BadEncoding(ValueError):
    pass



def _fq_sqrt(a):
    y = pow(a, (P + 1) // 4, P)
    return y if y * y % P == a % P else None


def _f2_mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def _f2_add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def _f2_neg(a):
    return ((-a[0]) % P, (-a[1]) % P)


def _f2_pow(a, e):
    r = (1, 0)
    while e:
        if e & 1:
            r = _f2_mul(r, a)
        a = _f2_mul(a, a)
        e >>= 1
    return r


def _f2_sqrt(a):
    """Square root in Fq2 for p = 3 mod 4 (Adj and Rodriguez-Henriquez, alg. 9)."""
    if a == (0, 0):
        return (0, 0)
    a1 = _f2_pow(a, (P - 3) // 4)
    alpha = _f2_mul(_f2_mul(a1, a1), a)
    a0 = _f2_mul(_f2_pow(alpha, P), alpha)
    if a0 == (P - 1, 0):
        return None
    x0 = _f2_mul(a1, a)
    if alpha == (P - 1, 0):
        x = _f2_mul((0, 1), x0)
    else:
        b = _f2_pow(_f2_add((1, 0), alpha), (P - 1) // 2)
        x = _f2_mul(b, x0)
    return x if _f2_mul(x, x) == a else None


def _f2_le(a, b):
    """arkworks order: compare c1 first, then c0."""
    return (a[1], a[0]) <= (b[1], b[0])


_INV82 = pow(82, P - 2, P)
B2 = (27 * _INV82 % P, (-3 * _INV82) % P)      # 3 / (9 + u)



def _split_flags(b: bytes):
    flags = b[-1] & 0xC0
    body = bytearray(b)
    body[-1] &= 0x3F
    if flags == 0xC0:
        raise BadEncoding("both flags set")
    return bytes(body), bool(flags & 0x40), bool(flags & 0x80)


def g1_from_bytes(b: bytes):
    """Returns py_ecc projective point (Z1 for infinity)."""
    if len(b) != 32:
        raise BadEncoding("G1 is not 32 bytes")
    body, inf, neg = _split_flags(b)
    x = int.from_bytes(body, "little")
    if x >= P:
        raise BadEncoding("G1 x not canonical")
    if inf:
        return bn.Z1
    y = _fq_sqrt((x * x * x + 3) % P)
    if y is None:
        raise BadEncoding("G1 x not on the curve")
    ny = (-y) % P
    small, large = (y, ny) if y <= ny else (ny, y)
    y = large if neg else small
    pt = (FQ(x), FQ(y), FQ(1))
    if not bn.is_on_curve(pt, bn.b):
        raise BadEncoding("G1 not on the curve")
    return pt


def g2_from_bytes(b: bytes):
    if len(b) != 64:
        raise BadEncoding("G2 is not 64 bytes")
    body, inf, neg = _split_flags(b)
    c0 = int.from_bytes(body[:32], "little")
    c1 = int.from_bytes(body[32:], "little")
    if c0 >= P or c1 >= P:
        raise BadEncoding("G2 x not canonical")
    if inf:
        return bn.Z2
    x = (c0, c1)
    rhs = _f2_add(_f2_mul(_f2_mul(x, x), x), B2)
    y = _f2_sqrt(rhs)
    if y is None:
        raise BadEncoding("G2 x not on the curve")
    ny = _f2_neg(y)
    small, large = (y, ny) if _f2_le(y, ny) else (ny, y)
    y = large if neg else small
    pt = (FQ2([x[0], x[1]]), FQ2([y[0], y[1]]), FQ2.one())
    if not bn.is_on_curve(pt, bn.b2):
        raise BadEncoding("G2 not on the curve")
    if not bn.is_inf(bn.multiply(pt, R)):
        raise BadEncoding("G2 not in the prime-order subgroup")
    return pt


def is_inf(pt):
    return bn.is_inf(pt)


class VerifyingKey:
    pass


def parse_vk(b: bytes) -> VerifyingKey:
    if len(b) < 32 + 64 * 3 + 8:
        raise BadEncoding("verifying key too short")
    vk = VerifyingKey()
    vk.alpha = g1_from_bytes(b[0:32])
    vk.beta = g2_from_bytes(b[32:96])
    vk.gamma = g2_from_bytes(b[96:160])
    vk.delta = g2_from_bytes(b[160:224])
    n = int.from_bytes(b[224:232], "little")
    if len(b) != 232 + 32 * n:
        raise BadEncoding("verifying key length does not match gamma_abc count")
    vk.gamma_abc = [g1_from_bytes(b[232 + 32 * i:264 + 32 * i]) for i in range(n)]
    return vk


def parse_proof(b: bytes):
    if len(b) != 128:
        raise BadEncoding("proof is not 128 bytes")
    return g1_from_bytes(b[0:32]), g2_from_bytes(b[32:96]), g1_from_bytes(b[96:128])


def verify(vk: VerifyingKey, proof, inputs):
    """Groth16: e(A,B) = e(alpha,beta) e(vk_x,gamma) e(C,delta)."""
    if len(inputs) + 1 != len(vk.gamma_abc):
        return False
    if any(not (0 <= x < R) for x in inputs):
        return False
    a, b, c = proof
    acc = vk.gamma_abc[0]
    for x, g in zip(inputs, vk.gamma_abc[1:]):
        acc = bn.add(acc, bn.multiply(g, x))
    f = (bn.pairing(b, a, final_exponentiate=False)
         * bn.pairing(vk.beta, bn.neg(vk.alpha), final_exponentiate=False)
         * bn.pairing(vk.gamma, bn.neg(acc), final_exponentiate=False)
         * bn.pairing(vk.delta, bn.neg(c), final_exponentiate=False))
    return bn.final_exponentiate(f) == FQ12.one()
