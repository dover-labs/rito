"""Strict JSON input (spec sec. 2.6) and canonical form (spec sec. 2.2).

Written from spec/v1.md alone. Values are represented as:
  str, int (never bool), True/False, None, list, dict (keys are str).
"""

MAX_INT = 2**53 - 1
_WS = b" \t\n\r"


class StrictJSONError(ValueError):
    pass


class _Parser:
    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.n = len(text)

    def fail(self, msg):
        raise StrictJSONError(f"{msg} at offset {self.i}")

    def ws(self):
        s, i, n = self.s, self.i, self.n
        while i < n and s[i] in " \t\n\r":
            i += 1
        self.i = i

    def value(self):
        self.ws()
        if self.i >= self.n:
            self.fail("unexpected end of input")
        c = self.s[self.i]
        if c == "{":
            return self.obj()
        if c == "[":
            return self.arr()
        if c == '"':
            return self.string()
        if c == "-" or "0" <= c <= "9":
            return self.number()
        for lit, val in (("true", True), ("false", False), ("null", None)):
            if self.s.startswith(lit, self.i):
                self.i += len(lit)
                return val
        self.fail(f"unexpected character {c!r}")

    def obj(self):
        self.i += 1
        out = {}
        self.ws()
        if self.i < self.n and self.s[self.i] == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            if self.i >= self.n or self.s[self.i] != '"':
                self.fail("expected object key")
            key = self.string()
            if not key.isascii():
                self.fail("non-ASCII object key")
            if key in out:
                self.fail(f"duplicate object key {key!r}")
            self.ws()
            if self.i >= self.n or self.s[self.i] != ":":
                self.fail("expected ':'")
            self.i += 1
            out[key] = self.value()
            self.ws()
            if self.i >= self.n:
                self.fail("unterminated object")
            c = self.s[self.i]
            self.i += 1
            if c == "}":
                return out
            if c != ",":
                self.fail("expected ',' or '}'")

    def arr(self):
        self.i += 1
        out = []
        self.ws()
        if self.i < self.n and self.s[self.i] == "]":
            self.i += 1
            return out
        while True:
            out.append(self.value())
            self.ws()
            if self.i >= self.n:
                self.fail("unterminated array")
            c = self.s[self.i]
            self.i += 1
            if c == "]":
                return out
            if c != ",":
                self.fail("expected ',' or ']'")

    def _hex4(self):
        h = self.s[self.i:self.i + 4]
        if len(h) != 4 or any(ch not in "0123456789abcdefABCDEF" for ch in h):
            self.fail("bad \\u escape")
        self.i += 4
        return int(h, 16)

    def string(self):
        self.i += 1
        s, n = self.s, self.n
        buf = []
        while True:
            if self.i >= n:
                self.fail("unterminated string")
            c = s[self.i]
            if c == '"':
                self.i += 1
                return "".join(buf)
            if ord(c) < 0x20:
                self.fail("control character in string")
            if c != "\\":
                buf.append(c)
                self.i += 1
                continue
            self.i += 1
            if self.i >= n:
                self.fail("unterminated escape")
            e = s[self.i]
            self.i += 1
            simple = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f",
                      "n": "\n", "r": "\r", "t": "\t"}
            if e in simple:
                buf.append(simple[e])
                continue
            if e != "u":
                self.fail("bad escape")
            cp = self._hex4()
            if 0xD800 <= cp <= 0xDBFF:
                if s.startswith("\\u", self.i):
                    self.i += 2
                    lo = self._hex4()
                    if 0xDC00 <= lo <= 0xDFFF:
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                    else:
                        self.fail("unpaired surrogate escape")
                else:
                    self.fail("unpaired surrogate escape")
            elif 0xDC00 <= cp <= 0xDFFF:
                self.fail("unpaired surrogate escape")
            buf.append(chr(cp))

    def number(self):
        s, start = self.s, self.i
        i = self.i
        if s[i] == "-":
            i += 1
        if i >= self.n or not ("0" <= s[i] <= "9"):
            self.i = i
            self.fail("bad number")
        if s[i] == "0":
            i += 1
        else:
            while i < self.n and "0" <= s[i] <= "9":
                i += 1
        if i < self.n and s[i] in ".eE":
            self.i = i
            self.fail("number with fraction or exponent")
        if i < self.n and "0" <= s[i] <= "9":
            self.i = i
            self.fail("leading zero")
        tok = s[start:i]
        self.i = i
        if tok == "-0":
            self.fail("negative zero")
        v = int(tok)
        if abs(v) > MAX_INT:
            self.fail("integer out of range")
        return v


def parse(data: bytes):
    """Parse bytes under sec. 2.6. Raises StrictJSONError."""
    if isinstance(data, str):
        raise TypeError("parse() takes bytes")
    if data.startswith(b"\xef\xbb\xbf"):
        raise StrictJSONError("byte-order mark")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise StrictJSONError(f"invalid UTF-8: {e}")
    p = _Parser(text)
    v = p.value()
    p.ws()
    if p.i != p.n:
        p.fail("trailing content")
    return v


def load(path):
    with open(path, "rb") as f:
        return parse(f.read())




def _esc(s: str, out: list):
    out.append('"')
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        elif 0xD800 <= o <= 0xDFFF:
            raise StrictJSONError("lone surrogate in string")
        else:
            out.append(ch)
    out.append('"')


def _canon(v, out: list):
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, int):
        if abs(v) > MAX_INT:
            raise StrictJSONError("integer out of range")
        out.append(str(v))
    elif isinstance(v, str):
        _esc(v, out)
    elif isinstance(v, list):
        out.append("[")
        for k, x in enumerate(v):
            if k:
                out.append(",")
            _canon(x, out)
        out.append("]")
    elif isinstance(v, dict):
        for k in v:
            if not isinstance(k, str) or not k.isascii():
                raise StrictJSONError("object key is not an ASCII string")
        out.append("{")
        for n, k in enumerate(sorted(v, key=lambda s: s.encode("ascii"))):
            if n:
                out.append(",")
            _esc(k, out)
            out.append(":")
            _canon(v[k], out)
        out.append("}")
    else:
        raise StrictJSONError(f"value of type {type(v).__name__} is not allowed (sec. 2.1)")


def canonical(v) -> bytes:
    out = []
    _canon(v, out)
    return "".join(out).encode("utf-8")


def is_valid_value(v) -> bool:
    try:
        canonical(v)
        return True
    except StrictJSONError:
        return False
