"""Ed25519 verification with the exact rules of spec sec. 4.2, in pure Python.

- S must be canonical (S < L);
- A and R must be canonical encodings of curve points (decode, re-encode, compare);
- A and R must not be of small order ([8]P is the identity);
- cofactorless equation [S]B = R + [k]A with k = SHA-512(R || A || M) mod L.

OpenSSL (via `cryptography`) is deliberately not used for verification because it
does not apply the small-order and canonical-encoding rules.
"""

import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

# Extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, xy = T/Z
IDENT = (0, 1, 1, 0)


def _add(p1, p2):
    X1, Y1, Z1, T1 = p1
    X2, Y2, Z2, T2 = p2
    A = (Y1 - X1) * (Y2 - X2) % P
    B = (Y1 + X1) * (Y2 + X2) % P
    C = 2 * T1 * T2 * D % P
    Dd = 2 * Z1 * Z2 % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(k, pt):
    q = IDENT
    while k > 0:
        if k & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        k >>= 1
    return q


def _eq(p1, p2):
    X1, Y1, Z1, _ = p1
    X2, Y2, Z2, _ = p2
    return (X1 * Z2 - X2 * Z1) % P == 0 and (Y1 * Z2 - Y2 * Z1) % P == 0


def _is_identity(pt):
    return _eq(pt, IDENT)


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def encode(pt) -> bytes:
    X, Y, Z, _ = pt
    zi = pow(Z, P - 2, P)
    x, y = X * zi % P, Y * zi % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def decode_canonical(b: bytes):
    """Decode a 32-byte point; None unless the encoding is canonical."""
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    pt = (x, y, 1, x * y % P)
    if encode(pt) != b:
        return None
    return pt


def is_small_order(pt) -> bool:
    return _is_identity(_mul(8, pt))


_By = 4 * pow(5, P - 2, P) % P
_Bx = _recover_x(_By, 0)
BASE = (_Bx, _By, 1, _Bx * _By % P)


def verify(public: bytes, message: bytes, sig: bytes):
    """Return (ok, reason)."""
    if len(public) != 32:
        return False, "public key is not 32 bytes"
    if len(sig) != 64:
        return False, "signature is not 64 bytes"
    A = decode_canonical(public)
    if A is None:
        return False, "public key is not a canonical point encoding"
    Rb = sig[:32]
    R = decode_canonical(Rb)
    if R is None:
        return False, "R is not a canonical point encoding"
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False, "S is not canonical (S >= L)"
    if is_small_order(A):
        return False, "public key has small order"
    if is_small_order(R):
        return False, "R has small order"
    k = int.from_bytes(hashlib.sha512(Rb + public + message).digest(), "little") % L
    lhs = _mul(S, BASE)
    rhs = _add(R, _mul(k, A))
    if not _eq(lhs, rhs):
        return False, "equation [S]B = R + [k]A does not hold"
    return True, "ok"


def public_from_seed(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return encode(_mul(int.from_bytes(bytes(a), "little"), BASE))
