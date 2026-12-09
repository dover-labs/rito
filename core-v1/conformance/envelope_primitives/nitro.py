"""aws-nitro/1 attestation verification (spec sec. 9.4).

A small CBOR decoder is included so that duplicate map keys and trailing bytes
can be detected (cbor2 silently keeps the last duplicate); cbor2 is used to
encode the COSE Sig_structure.
"""

import hashlib
import struct

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import SignatureAlgorithmOID

AWS_ROOT_SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"


class NitroError(ValueError):
    pass



class CborMap:
    def __init__(self, pairs):
        self.pairs = pairs

    def keys(self):
        return [k for k, _ in self.pairs]


class CborTag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


class _Undefined:
    pass


UNDEFINED = _Undefined()


def _key(k):
    if isinstance(k, (int, str, bytes)) and not isinstance(k, bool):
        return (type(k).__name__, k)
    raise NitroError("unsupported CBOR map key type")


def cbor_decode(data: bytes, pos: int = 0):
    """Decode one CBOR item; returns (value, new_pos)."""
    if pos >= len(data):
        raise NitroError("CBOR: unexpected end")
    ib = data[pos]
    pos += 1
    major, ai = ib >> 5, ib & 0x1F

    def arg(ai, pos):
        if ai < 24:
            return ai, pos
        size = {24: 1, 25: 2, 26: 4, 27: 8}.get(ai)
        if size is None:
            raise NitroError("CBOR: reserved/indefinite additional info")
        if pos + size > len(data):
            raise NitroError("CBOR: truncated argument")
        return int.from_bytes(data[pos:pos + size], "big"), pos + size

    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        if ai == 23:
            return UNDEFINED, pos
        if ai == 25:
            if pos + 2 > len(data):
                raise NitroError("CBOR: truncated float")
            return struct.unpack(">e", data[pos:pos + 2])[0], pos + 2
        if ai == 26:
            if pos + 4 > len(data):
                raise NitroError("CBOR: truncated float")
            return struct.unpack(">f", data[pos:pos + 4])[0], pos + 4
        if ai == 27:
            if pos + 8 > len(data):
                raise NitroError("CBOR: truncated float")
            return struct.unpack(">d", data[pos:pos + 8])[0], pos + 8
        raise NitroError("CBOR: unsupported simple value")

    if ai == 31:
        if major in (2, 3):
            chunks = []
            while True:
                if pos >= len(data):
                    raise NitroError("CBOR: unterminated indefinite string")
                if data[pos] == 0xFF:
                    pos += 1
                    break
                c, pos = cbor_decode(data, pos)
                if type(c) is not (bytes if major == 2 else str):
                    raise NitroError("CBOR: bad indefinite string chunk")
                chunks.append(c)
            return (b"" if major == 2 else "").join(chunks), pos
        if major in (4, 5):
            items = []
            while True:
                if pos >= len(data):
                    raise NitroError("CBOR: unterminated indefinite container")
                if data[pos] == 0xFF:
                    pos += 1
                    break
                it, pos = cbor_decode(data, pos)
                items.append(it)
            if major == 4:
                return items, pos
            if len(items) % 2:
                raise NitroError("CBOR: odd indefinite map")
            return _mk_map(list(zip(items[0::2], items[1::2]))), pos
        raise NitroError("CBOR: indefinite length not allowed here")

    n, pos = arg(ai, pos)
    if major == 0:
        return n, pos
    if major == 1:
        return -1 - n, pos
    if major in (2, 3):
        if pos + n > len(data):
            raise NitroError("CBOR: truncated string")
        raw = data[pos:pos + n]
        pos += n
        if major == 2:
            return bytes(raw), pos
        try:
            return raw.decode("utf-8"), pos
        except UnicodeDecodeError:
            raise NitroError("CBOR: invalid UTF-8 text")
    if major == 4:
        items = []
        for _ in range(n):
            it, pos = cbor_decode(data, pos)
            items.append(it)
        return items, pos
    if major == 5:
        pairs = []
        for _ in range(n):
            k, pos = cbor_decode(data, pos)
            v, pos = cbor_decode(data, pos)
            pairs.append((k, v))
        return _mk_map(pairs), pos
    if major == 6:
        v, pos = cbor_decode(data, pos)
        return CborTag(n, v), pos
    raise NitroError("CBOR: unknown major type")


def _mk_map(pairs):
    seen = set()
    for k, _ in pairs:
        kk = _key(k)
        if kk in seen:
            raise NitroError(f"CBOR: duplicate map key {k!r}")
        seen.add(kk)
    return CborMap(pairs)


def cbor_decode_all(data: bytes):
    v, pos = cbor_decode(data, 0)
    if pos != len(data):
        raise NitroError("CBOR: trailing bytes")
    return v



class NitroDoc:
    pass


def _is_uint(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def parse_cose(evidence: bytes):
    """sec. 9.4 steps 1-2. Returns NitroDoc."""
    top = cbor_decode_all(evidence)
    if isinstance(top, CborTag):
        if top.tag != 18:
            raise NitroError("COSE: tag is not 18")
        top = top.value
    if not isinstance(top, list) or len(top) != 4:
        raise NitroError("COSE_Sign1 is not an array of four items")
    protected, unprotected, payload, signature = top
    if not isinstance(protected, bytes):
        raise NitroError("COSE: protected header is not a byte string")
    ph = cbor_decode_all(protected)
    if not isinstance(ph, CborMap) or len(ph.pairs) != 1:
        raise NitroError("COSE: protected header is not a one-entry map")
    (k, v), = ph.pairs
    if not (type(k) is int and k == 1 and type(v) is int and v == -35):
        raise NitroError("COSE: protected header is not {1: -35}")
    if not isinstance(unprotected, CborMap):
        raise NitroError("COSE: unprotected header is not a map")
    if not isinstance(payload, bytes) or not (1 <= len(payload) <= 16383):
        raise NitroError("COSE: payload is not 1..16383 bytes")
    if not isinstance(signature, bytes) or len(signature) != 96:
        raise NitroError("COSE: signature is not 96 bytes")

    m = cbor_decode_all(payload)
    if not isinstance(m, CborMap):
        raise NitroError("document is not a map")
    doc = {}
    for k, v in m.pairs:
        if not isinstance(k, str):
            raise NitroError("document has a non-text key")
        doc[k] = v

    d = NitroDoc()
    d.protected, d.payload, d.signature = protected, payload, signature

    mid = doc.get("module_id")
    if not isinstance(mid, str) or not mid:
        raise NitroError("module_id missing or empty")
    if doc.get("digest") != "SHA384" or not isinstance(doc.get("digest"), str):
        raise NitroError("digest is not SHA384")
    ts = doc.get("timestamp")
    if not _is_uint(ts) or ts == 0:
        raise NitroError("timestamp is not a non-zero unsigned integer")
    pcrs = doc.get("pcrs")
    if not isinstance(pcrs, CborMap) or not (1 <= len(pcrs.pairs) <= 32):
        raise NitroError("pcrs is not a map of 1..32 entries")
    pcr = {}
    for k, v in pcrs.pairs:
        if not _is_uint(k) or k > 31:
            raise NitroError("pcr index out of range")
        if not isinstance(v, bytes) or len(v) not in (32, 48, 64):
            raise NitroError("pcr value has a bad length")
        pcr[k] = v
    cert = doc.get("certificate")
    if not isinstance(cert, bytes) or not (1 <= len(cert) <= 1024):
        raise NitroError("certificate is not 1..1024 bytes")
    cab = doc.get("cabundle")
    if not isinstance(cab, list) or not (1 <= len(cab) <= 9):
        raise NitroError("cabundle is not an array of 1..9 items")
    for c in cab:
        if not isinstance(c, bytes) or not (1 <= len(c) <= 1024):
            raise NitroError("cabundle entry is not 1..1024 bytes")
    opt = {}
    for name, lim in (("public_key", 1024), ("user_data", 512), ("nonce", 512)):
        if name in doc:
            v = doc[name]
            if v is not None and not (isinstance(v, bytes) and len(v) <= lim):
                raise NitroError(f"{name} is not bytes of at most {lim} or null")
            opt[name] = v
        else:
            opt[name] = None
    d.module_id, d.timestamp_ms, d.pcrs = mid, ts, pcr
    d.certificate, d.cabundle = cert, cab
    d.public_key, d.user_data, d.nonce = opt["public_key"], opt["user_data"], opt["nonce"]
    return d



def _ms(dt):
    return int(dt.timestamp() * 1000)


def verify_chain(doc: NitroDoc, at_ms: int, roots_der):
    """sec. 9.4 step 3 at time `at_ms`. `roots_der`: accepted root certificates (DER).
    Raises NitroError; returns the leaf certificate."""
    ders = list(doc.cabundle) + [doc.certificate]
    if len(ders) > 10:
        raise NitroError("chain longer than 10 certificates")
    if not any(ders[0] == r for r in roots_der):
        raise NitroError("first certificate is neither the AWS Nitro root nor a configured test root")
    certs = []
    for der in ders:
        try:
            certs.append(x509.load_der_x509_certificate(der))
        except Exception as e:  # noqa: BLE001
            raise NitroError(f"certificate does not parse: {e}")
    n = len(certs)
    for i, c in enumerate(certs):
        is_leaf = i == n - 1
        nb, na = _ms(c.not_valid_before_utc), _ms(c.not_valid_after_utc)
        if not (nb <= at_ms <= na):
            raise NitroError(f"certificate {i} is not valid at {at_ms} ms")
        try:
            ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            raise NitroError(f"certificate {i} has no key usage extension")
        if is_leaf:
            if not ku.digital_signature:
                raise NitroError("leaf lacks digitalSignature")
        elif not ku.key_cert_sign:
            raise NitroError(f"certificate {i} lacks keyCertSign")
        try:
            bce = c.extensions.get_extension_for_class(x509.BasicConstraints)
        except x509.ExtensionNotFound:
            bce = None
        if is_leaf:
            if bce is not None and bce.value.ca:
                raise NitroError("leaf is a CA")
        else:
            if bce is None or not bce.critical or not bce.value.ca:
                raise NitroError(f"certificate {i} lacks critical basicConstraints cA=true")
            pl = bce.value.path_length
            if pl is not None and (n - i - 2) > pl:
                raise NitroError(f"certificate {i} pathLenConstraint exceeded")
        if i > 0:
            parent = certs[i - 1]
            if c.issuer.public_bytes() != parent.subject.public_bytes():
                raise NitroError(f"certificate {i} issuer is not certificate {i-1} subject")
            if c.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA384:
                raise NitroError(f"certificate {i} is not signed with ecdsa-with-SHA384")
            pk = parent.public_key()
            if not isinstance(pk, ec.EllipticCurvePublicKey) or pk.curve.name != "secp384r1":
                raise NitroError(f"certificate {i-1} key is not P-384")
            try:
                pk.verify(c.signature, c.tbs_certificate_bytes, ec.ECDSA(hashes.SHA384()))
            except InvalidSignature:
                raise NitroError(f"certificate {i} signature does not verify")
    return certs[-1]


def verify_cose_signature(doc: NitroDoc, leaf):
    """sec. 9.4 step 4."""
    pk = leaf.public_key()
    if not isinstance(pk, ec.EllipticCurvePublicKey) or pk.curve.name != "secp384r1":
        raise NitroError("leaf key is not P-384")
    sig_structure = cbor2.dumps(["Signature1", doc.protected, b"", doc.payload])
    r = int.from_bytes(doc.signature[:48], "big")
    s = int.from_bytes(doc.signature[48:], "big")
    try:
        pk.verify(encode_dss_signature(r, s), sig_structure, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        raise NitroError("COSE signature does not verify")


def measurement(doc: NitroDoc):
    """sec. 9.4 step 5. Returns (measurement string, is_debug)."""
    for i in (0, 1, 2):
        v = doc.pcrs.get(i)
        if v is None or len(v) != 48:
            raise NitroError(f"PCR{i} missing or not 48 bytes")
    m = "nitro:sha384:" + ":".join(doc.pcrs[i].hex() for i in (0, 1, 2))
    return m, doc.pcrs[0] == bytes(48)


def accepted_roots(cabundle, test_root_der=None):
    """The pinned AWS root is not in the vectors. It is identified by its SHA-256
    fingerprint (spec sec. 9.4), so a cabundle[0] with that fingerprint is taken to be
    byte-identical to it. The test root is added only when configured."""
    roots = []
    if cabundle and hashlib.sha256(cabundle[0]).hexdigest() == AWS_ROOT_SHA256:
        roots.append(cabundle[0])
    if test_root_der is not None:
        roots.append(test_root_der)
    return roots


def verify_document(evidence: bytes, at_ms=None, test_root_der=None):
    """Steps 1-5 (binding is the caller's). Returns (doc, measurement).
    Raises NitroError with the first failure."""
    doc = parse_cose(evidence)
    roots = accepted_roots(doc.cabundle, test_root_der)
    leaf = verify_chain(doc, doc.timestamp_ms if at_ms is None else at_ms, roots)
    verify_cose_signature(doc, leaf)
    m, debug = measurement(doc)
    if debug:
        raise NitroError("PCR0 is all zeros: debug-mode enclave")
    return doc, m
