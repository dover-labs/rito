"""The envelope-log (spec sec. 8): RFC 6962 trees and C2SP signed-note,
tlog-checkpoint and tlog-cosignature."""

import hashlib
import re

from primitives import b64decode_canonical
import ed25519_strict

EM_DASH_PREFIX = "\u2014 "
ORIGIN_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}\Z")
ALG_ED25519 = 0x01
ALG_COSIG_V1 = 0x04



def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(l: bytes, r: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + l + r).digest()


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(hashes):
    """Merkle tree hash over leaf hashes."""
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = _split(n)
    return node_hash(mth(hashes[:k]), mth(hashes[k:]))


def inclusion_path(hashes, m):
    n = len(hashes)
    if n <= 1:
        return []
    k = _split(n)
    if m < k:
        return inclusion_path(hashes[:k], m) + [mth(hashes[k:])]
    return inclusion_path(hashes[k:], m - k) + [mth(hashes[:k])]


def consistency_path(hashes, m):
    def sub(m, d, b):
        n = len(d)
        if m == n:
            return [] if b else [mth(d)]
        k = _split(n)
        if m <= k:
            return sub(m, d[:k], b) + [mth(d[k:])]
        return sub(m - k, d[k:], False) + [mth(d[:k])]
    if m == len(hashes):
        return []
    return sub(m, hashes, True)


def verify_inclusion(leaf_h: bytes, index: int, size: int, path, root: bytes) -> bool:
    """RFC 9162 sec. 2.1.3.2."""
    if not (isinstance(index, int) and isinstance(size, int)) or index < 0 or index >= size:
        return False
    fn, sn, r = index, size - 1, leaf_h
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first: int, second: int, first_hash: bytes, second_hash: bytes, path) -> bool:
    """RFC 9162 sec. 2.1.4.2."""
    if first < 1 or first > second:
        return False
    if first == second:
        return len(path) == 0 and first_hash == second_hash
    path = list(path)
    if first & (first - 1) == 0:
        path = [first_hash] + path
    if not path:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_hash and sr == second_hash and sn == 0



def c2sp_key_hash(name: str, alg: int, public: bytes) -> bytes:
    return hashlib.sha256(name.encode("utf-8") + b"\x0a" + bytes([alg]) + public).digest()[:4]


class VerifierKey:
    def __init__(self, name, key_hash, alg, public):
        self.name, self.key_hash, self.alg, self.public = name, key_hash, alg, public


def parse_vkey(s: str, want_alg: int):
    """`<name>+<hex key id>+<base64(alg || public key)>`; None when malformed."""
    if not isinstance(s, str):
        return None
    parts = s.split("+", 2)  # names contain no '+'; the base64 part may
    if len(parts) != 3:
        return None
    name, h, b = parts
    if not name or any(ch.isspace() for ch in name):
        return None
    if not re.fullmatch(r"[0-9a-f]{8}", h):
        return None
    raw = b64decode_canonical(b)
    if raw is None or len(raw) != 33 or raw[0] != want_alg:
        return None
    pub = raw[1:]
    kh = bytes.fromhex(h)
    if c2sp_key_hash(name, want_alg, pub) != kh:
        return None
    return VerifierKey(name, kh, want_alg, pub)



class NoteError(ValueError):
    pass


def split_note(note: str):
    """Returns (text, [(name, key_hash, sig_bytes), ...]) per C2SP signed-note."""
    if not isinstance(note, str):
        raise NoteError("note is not a string")
    if any(ord(c) < 0x20 and c != "\n" for c in note):
        raise NoteError("control character in note")
    idx = note.rfind("\n\n")
    if idx < 0:
        raise NoteError("no blank line before signatures")
    text, sigs = note[:idx + 1], note[idx + 2:]
    if not sigs or not sigs.endswith("\n"):
        raise NoteError("signature block missing or not newline-terminated")
    lines = []
    for line in sigs[:-1].split("\n"):
        if not line.startswith(EM_DASH_PREFIX):
            raise NoteError("signature line does not start with an em dash")
        rest = line[len(EM_DASH_PREFIX):]
        sp = rest.split(" ")
        if len(sp) != 2:
            raise NoteError("malformed signature line")
        name, b = sp
        if not name or "+" in name or any(ch.isspace() for ch in name):
            raise NoteError("bad key name")
        raw = b64decode_canonical(b)
        if raw is None or len(raw) < 5:
            raise NoteError("bad signature base64")
        lines.append((name, raw[:4], raw[4:]))
    return text, lines


def parse_checkpoint_text(text: str):
    """sec. 8.4 item 1: exactly three lines; origin, size without leading zeros,
    canonical base64 32-byte root. Returns (origin, size, root)."""
    if not text.endswith("\n"):
        raise NoteError("text does not end in newline")
    lines = text[:-1].split("\n")
    if len(lines) != 3:
        raise NoteError(f"checkpoint has {len(lines)} text lines, not 3")
    origin, size_s, root_s = lines
    if not ORIGIN_RE.match(origin):
        raise NoteError("bad origin")
    if not re.fullmatch(r"0|[1-9][0-9]*", size_s):
        raise NoteError("bad tree size")
    root = b64decode_canonical(root_s)
    if root is None or len(root) != 32:
        raise NoteError("bad root hash")
    return origin, int(size_s), root


def cosignature_message(ts: int, text: str) -> bytes:
    return f"cosignature/v1\ntime {ts}\n".encode("ascii") + text.encode("utf-8")


class CheckpointResult:
    def __init__(self):
        self.ok = False
        self.reason = ""
        self.origin = None
        self.size = None
        self.root = None
        self.witness_times = {}   # public key bytes -> timestamp
        self.time_bound = None


def verify_checkpoint(note: str, origin_expected: str, log_vkey: str, witness_vkeys, w: int):
    """sec. 8.4 items 1-3 and time bound. Returns CheckpointResult."""
    res = CheckpointResult()
    try:
        text, sigs = split_note(note)
        origin, size, root = parse_checkpoint_text(text)
    except NoteError as e:
        res.reason = f"checkpoint does not parse: {e}"
        return res
    res.origin, res.size, res.root = origin, size, root
    if origin != origin_expected:
        res.reason = "checkpoint origin differs from log.id"
        return res
    lk = parse_vkey(log_vkey, ALG_ED25519)
    if lk is None:
        res.reason = "log key is not a valid C2SP Ed25519 verifier key"
        return res
    if lk.name != origin:
        res.reason = "log key name differs from origin"
        return res
    wkeys = []
    for wv in witness_vkeys or []:
        k = parse_vkey(wv, ALG_COSIG_V1)
        if k is None:
            res.reason = "a witness key is not a valid C2SP cosignature/v1 verifier key"
            return res
        wkeys.append(k)
    log_ok = False
    times = {}
    for name, kh, sig in sigs:
        if name == lk.name and kh == lk.key_hash:
            ok, why = ed25519_strict.verify(lk.public, text.encode("utf-8"), sig)
            if not ok:
                res.reason = f"log signature by the pinned key fails: {why}"
                return res
            log_ok = True
            continue
        for k in wkeys:
            if name == k.name and kh == k.key_hash:
                if len(sig) != 72:
                    res.reason = f"cosignature by {name} has the wrong length"
                    return res
                ts = int.from_bytes(sig[:8], "big")
                ok, why = ed25519_strict.verify(k.public, cosignature_message(ts, text), sig[8:])
                if not ok:
                    res.reason = f"cosignature by pinned witness {name} fails: {why}"
                    return res
                prev = times.get(k.public)
                times[k.public] = ts if prev is None else min(prev, ts)
    if not log_ok:
        res.reason = "no log signature by the pinned log key"
        return res
    res.witness_times = times
    if w < 1:
        res.reason = "witness threshold below 1"
        return res
    if len(times) < w:
        res.reason = f"{len(times)} distinct witness keys cosigned; {w} required"
        return res
    res.time_bound = sorted(times.values())[w - 1]
    res.ok = True
    res.reason = "ok"
    return res
