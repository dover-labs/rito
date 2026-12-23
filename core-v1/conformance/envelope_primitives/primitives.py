"""Encoding helpers, digests, identifiers, Merkle trees and signature inputs
(spec sec. 2.3-2.5, sec. 3, sec. 4)."""

import base64
import binascii
import calendar
import hashlib
import re
from datetime import datetime, timezone

from strictjson import canonical
import ed25519_strict

NS_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}\Z")
KIND_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}\Z")
ID_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{64}\Z")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
DECIMAL_RE = re.compile(r"^-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?\Z")
TS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z\Z")



def is_decimal_string(s) -> bool:
    return isinstance(s, str) and s != "-0" and DECIMAL_RE.match(s) is not None


def parse_timestamp(s):
    """Seconds since the epoch, or None when `s` is not a sec. 2.4 timestamp."""
    if not isinstance(s, str):
        return None
    m = TS_RE.match(s)
    if not m:
        return None
    try:
        dt = datetime(*(int(g) for g in m.groups()), tzinfo=timezone.utc)
    except ValueError:
        return None
    return calendar.timegm(dt.utctimetuple())


def format_timestamp(secs: int) -> str:
    return datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def b64decode_canonical(s):
    """Standard base64 with padding; None unless canonical (sec. 2.5)."""
    if not isinstance(s, str) or not s.isascii():
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(raw).decode("ascii") != s:
        return None
    return raw


def b64encode(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")



def prefix(ns: str, major: int) -> bytes:
    if not isinstance(ns, str) or not NS_RE.match(ns):
        raise ValueError(f"bad namespace {ns!r}")
    if not isinstance(major, int) or isinstance(major, bool) or major < 1:
        raise ValueError(f"bad major {major!r}")
    return f"{ns}/v{major}/".encode("ascii")


ENVELOPE_PREFIX = prefix("envelope", 1)


def digest(ns, major, kind, value) -> str:
    if not isinstance(kind, str) or not KIND_RE.match(kind):
        raise ValueError(f"bad kind {kind!r}")
    h = hashlib.sha256(prefix(ns, major) + kind.encode("ascii") + b"\x00" + canonical(value))
    return "sha256:" + h.hexdigest()


def is_id(s) -> bool:
    return isinstance(s, str) and ID_RE.match(s) is not None


class Merkle:
    """sec. 3.3-3.5 Merkle tree under a domain prefix."""

    def __init__(self, pfx: bytes):
        self.P = pfx + b"merkle\x00"

    def leaf(self, s: str) -> bytes:
        return hashlib.sha256(self.P + b"\x00" + s.encode("ascii")).digest()

    def node(self, l: bytes, r: bytes) -> bytes:
        return hashlib.sha256(self.P + b"\x01" + l + r).digest()

    def empty(self) -> bytes:
        return hashlib.sha256(self.P + b"\x02").digest()

    def top(self, ids):
        if not ids:
            return self.empty()
        level = [self.leaf(s) for s in ids]
        while len(level) > 1:
            nxt = [self.node(level[k], level[k + 1]) for k in range(0, len(level) - 1, 2)]
            if len(level) % 2:
                nxt.append(level[-1])
            level = nxt
        return level[0]

    def root(self, ids) -> str:
        return "sha256:" + self.top(ids).hex()

    def counted_from_top(self, n: int, top: bytes) -> str:
        return "sha256:" + hashlib.sha256(self.P + b"\x03" + n.to_bytes(8, "big") + top).hexdigest()

    def counted_root(self, ids) -> str:
        if len(ids) < 1:
            raise ValueError("counted root needs n >= 1")
        return self.counted_from_top(len(ids), self.top(ids))

    def proof(self, ids, index):
        level = [self.leaf(s) for s in ids]
        i, path = index, []
        while len(level) > 1:
            n = len(level)
            if not (i == n - 1 and n % 2 == 1):
                path.append(level[i ^ 1].hex())
            nxt = [self.node(level[k], level[k + 1]) for k in range(0, n - 1, 2)]
            if n % 2:
                nxt.append(level[-1])
            level = nxt
            i //= 2
        return {"count": len(ids), "index": index, "path": path}

    @staticmethod
    def proof_shape_ok(proof) -> bool:
        if not isinstance(proof, dict) or set(proof) != {"index", "count", "path"}:
            return False
        i, n, path = proof["index"], proof["count"], proof["path"]
        if not (isinstance(i, int) and not isinstance(i, bool) and isinstance(n, int)
                and not isinstance(n, bool) and isinstance(path, list)):
            return False
        return all(isinstance(h, str) and HEX64_RE.match(h) for h in path)

    def proof_top(self, s: str, proof):
        """sec. 3.4 verification loop; returns the top hash or None."""
        if not self.proof_shape_ok(proof):
            return None
        h = self.leaf(s)
        i, n, path = proof["index"], proof["count"], proof["path"]
        k, j = len(path), 0
        if not (0 <= i < n):
            return None
        while n > 1:
            if i == n - 1 and n % 2 == 1:
                pass
            else:
                if j >= k:
                    return None
                sib = bytes.fromhex(path[j])
                j += 1
                h = self.node(h, sib) if i % 2 == 0 else self.node(sib, h)
            i //= 2
            n = (n + 1) // 2
        if j != k:
            return None
        return h

    def verify_plain(self, s, proof, root: str) -> bool:
        top = self.proof_top(s, proof)
        return top is not None and "sha256:" + top.hex() == root

    def verify_counted(self, s, proof, root: str, n: int) -> bool:
        if not isinstance(n, int) or n < 1:
            return False
        if not self.proof_shape_ok(proof) or proof["count"] != n:
            return False
        top = self.proof_top(s, proof)
        return top is not None and self.counted_from_top(n, top) == root



def key_id(public: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public).hexdigest()


def message(pfx: bytes, domain: str, ident: str) -> bytes:
    return pfx + domain.encode("ascii") + b"\x00" + ident.encode("ascii")


def verify_sig_value(public: bytes, msg: bytes, value_b64):
    """sec. 4.2: the value must be canonical base64 of 64 bytes."""
    sig = b64decode_canonical(value_b64)
    if sig is None or len(sig) != 64:
        return False, "signature value is not canonical base64 of 64 bytes"
    return ed25519_strict.verify(public, msg, sig)
