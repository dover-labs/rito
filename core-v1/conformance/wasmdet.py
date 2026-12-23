"""`wasm-det/1` (Rito core spec sec. 5.3), written from that section and
the WebAssembly core specification (binary format, validation, execution).

Profile: WebAssembly 1.0 plus mutable globals, sign extension, multi-value,
bulk memory (memory.copy/fill/init, data.drop) and the reference-types encoding
of call_indirect (a LEB128 table index that must be 0). Every value type
(signatures, locals, globals, block types, typed select) is i32 or i64.
Everything else is refused at load: imports, start, floats, SIMD, threads,
reference-type instructions, table instructions, more than one memory or
table, shared or 64-bit memory, initial memory above 256 pages, non-constant
initializers, element segments that are not active function-index segments on
table 0 or that do not fit in the table.

Values are Python ints held unsigned: i32 in [0, 2^32), i64 in [0, 2^64).
"""

import sys
from bisect import bisect_right

PAGE = 65536
MAX_PAGES = 256           # host memory maximum (16 MiB)
MAX_DEPTH = 1024          # call frames, the exported function counting as one
MAX_STACK = 65536         # value stack entries (locals + operands, all frames)

I32, I64 = 0x7F, 0x7E
M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF

FAILURES = (
    "unreachable", "out-of-fuel", "memory-out-of-bounds", "divide-by-zero",
    "integer-overflow", "undefined-element", "indirect-call-type-mismatch",
    "call-stack-exhausted", "value-stack-exhausted", "bad-abi",
    "non-canonical-output", "module-refused",
)

sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))


class Refused(Exception):
    """The module is outside the profile or invalid (`module-refused`)."""


class Trap(Exception):
    def __init__(self, reason):
        assert reason in FAILURES, reason
        super().__init__(reason)
        self.reason = reason



class Reader:
    def __init__(self, data, pos=0, end=None):
        self.b = data
        self.pos = pos
        self.end = len(data) if end is None else end

    def eof(self):
        return self.pos >= self.end

    def byte(self):
        if self.pos >= self.end:
            raise Refused("unexpected end")
        v = self.b[self.pos]
        self.pos += 1
        return v

    def take(self, n):
        if n < 0 or self.pos + n > self.end:
            raise Refused("unexpected end")
        v = bytes(self.b[self.pos:self.pos + n])
        self.pos += n
        return v

    def uleb(self, bits):
        maxb = (bits + 6) // 7
        res = shift = 0
        for i in range(maxb):
            b = self.byte()
            if i == maxb - 1:
                if b & 0x80:
                    raise Refused("LEB128 too long")
                used = bits - 7 * (maxb - 1)
                if (b & 0x7F) >> used:
                    raise Refused("LEB128 unused bits set")
            res |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return res
        raise Refused("LEB128 too long")

    def sleb(self, bits):
        maxb = (bits + 6) // 7
        res = shift = 0
        for i in range(maxb):
            b = self.byte()
            if i == maxb - 1:
                if b & 0x80:
                    raise Refused("LEB128 too long")
                used = bits - 7 * (maxb - 1)
                payload = b & 0x7F
                sign = (payload >> (used - 1)) & 1
                mask = (0x7F >> used) << used
                if (payload & mask) != (mask if sign else 0):
                    raise Refused("LEB128 unused bits are not a sign extension")
            res |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if b & 0x40:
                    res -= 1 << shift
                return res
        raise Refused("LEB128 too long")

    def u32(self):
        return self.uleb(32)

    def name(self):
        n = self.u32()
        raw = self.take(n)
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise Refused("name is not UTF-8")


def valtype(r):
    t = r.byte()
    if t in (I32, I64):
        return t
    if t in (0x7D, 0x7C):
        raise Refused("floating-point type")
    if t == 0x7B:
        raise Refused("SIMD type")
    if t in (0x70, 0x6F):
        raise Refused("reference value type")
    raise Refused(f"unknown value type 0x{t:02x}")


def limits(r, what):
    flag = r.byte()
    if flag == 0x00:
        return r.u32(), None
    if flag == 0x01:
        mn = r.u32()
        mx = r.u32()
        if mx < mn:
            raise Refused(f"{what} maximum below minimum")
        return mn, mx
    if flag in (0x02, 0x03):
        raise Refused(f"shared {what}")
    raise Refused(f"unsupported {what} limits flag 0x{flag:02x}")


def const_expr(r, want):
    """A single i32.const or i64.const followed by end."""
    op = r.byte()
    if op == 0x41 and want == I32:
        v = r.sleb(32) & M32
    elif op == 0x42 and want == I64:
        v = r.sleb(64) & M64
    else:
        raise Refused("initializer is not a single i32.const or i64.const of the right type")
    if r.byte() != 0x0B:
        raise Refused("initializer is not a single constant")
    return v



class Module:
    pass


SECTION_ORDER = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 12: 10, 10: 11, 11: 12}


def decode(data: bytes) -> Module:
    """Decode, validate and apply the profile. Raises Refused."""
    r = Reader(data)
    if r.take(4) != b"\x00asm":
        raise Refused("bad magic")
    if r.take(4) != b"\x01\x00\x00\x00":
        raise Refused("bad version")
    m = Module()
    m.types, m.funcs, m.tables, m.mems, m.globals = [], [], [], [], []
    m.exports, m.elems, m.datas, m.codes = {}, [], [], []
    m.datacount = None
    m.has_code = False
    last = 0
    func_count_decl = None
    while not r.eof():
        sid = r.byte()
        size = r.u32()
        start = r.pos
        end = start + size
        if end > r.end:
            raise Refused("section overruns module")
        s = Reader(data, start, end)
        if sid == 0:
            s.name()
            r.pos = end
            continue
        if sid not in SECTION_ORDER:
            raise Refused(f"unknown section {sid}")
        order = SECTION_ORDER[sid]
        if order <= last:
            raise Refused("section out of order or repeated")
        last = order
        if sid == 1:
            for _ in range(s.u32()):
                if s.byte() != 0x60:
                    raise Refused("bad function type form")
                ps = tuple(valtype(s) for _ in range(s.u32()))
                rs = tuple(valtype(s) for _ in range(s.u32()))
                m.types.append((ps, rs))
        elif sid == 2:
            if s.u32() != 0:
                raise Refused("imports are not allowed")
        elif sid == 3:
            for _ in range(s.u32()):
                t = s.u32()
                if t >= len(m.types):
                    raise Refused("function type index out of range")
                m.funcs.append(t)
            func_count_decl = len(m.funcs)
        elif sid == 4:
            for _ in range(s.u32()):
                et = s.byte()
                if et != 0x70:
                    raise Refused("table element type is not funcref")
                m.tables.append(limits(s, "table"))
            if len(m.tables) > 1:
                raise Refused("more than one table")
        elif sid == 5:
            for _ in range(s.u32()):
                mn, mx = limits(s, "memory")
                if mn > 65536 or (mx is not None and mx > 65536):
                    raise Refused("memory limits exceed 4 GiB")
                if mn > MAX_PAGES:
                    raise Refused("initial memory above 256 pages")
                m.mems.append((mn, mx))
            if len(m.mems) > 1:
                raise Refused("more than one memory")
        elif sid == 6:
            for _ in range(s.u32()):
                t = valtype(s)
                mut = s.byte()
                if mut not in (0, 1):
                    raise Refused("bad global mutability")
                m.globals.append([t, mut == 1, const_expr(s, t)])
        elif sid == 7:
            for _ in range(s.u32()):
                nm = s.name()
                kind = s.byte()
                idx = s.u32()
                if nm in m.exports:
                    raise Refused("duplicate export name")
                lim = {0: len(m.funcs), 1: len(m.tables), 2: len(m.mems), 3: len(m.globals)}.get(kind)
                if lim is None:
                    raise Refused("bad export kind")
                if idx >= lim:
                    raise Refused("export index out of range")
                m.exports[nm] = (kind, idx)
        elif sid == 8:
            raise Refused("start function is not allowed")
        elif sid == 9:
            for _ in range(s.u32()):
                flag = s.u32()
                if flag == 0:
                    pass
                elif flag == 2:
                    if s.u32() != 0:
                        raise Refused("element segment not on table 0")
                else:
                    raise Refused("element segment is not active with function indices")
                off = const_expr(s, I32)
                if flag == 2 and s.byte() != 0x00:
                    raise Refused("element kind is not funcref")
                idxs = []
                for _ in range(s.u32()):
                    fi = s.u32()
                    if fi >= len(m.funcs):
                        raise Refused("element function index out of range")
                    idxs.append(fi)
                if not m.tables:
                    raise Refused("element segment without a table")
                if off + len(idxs) > m.tables[0][0]:
                    raise Refused("element segment does not fit in the table")
                m.elems.append((off, idxs))
        elif sid == 12:
            m.datacount = s.u32()
        elif sid == 10:
            n = s.u32()
            if n != len(m.funcs):
                raise Refused("function and code counts differ")
            m.has_code = True
            bodies = []
            for _ in range(n):
                sz = s.u32()
                bodies.append((s.pos, s.pos + sz))
                s.pos += sz
                if s.pos > end:
                    raise Refused("code entry overruns section")
            m._bodies = bodies
        elif sid == 11:
            n = s.u32()
            if m.datacount is not None and n != m.datacount:
                raise Refused("data count mismatch")
            for _ in range(n):
                flag = s.u32()
                if flag == 0:
                    if not m.mems:
                        raise Refused("data segment without memory")
                    off = const_expr(s, I32)
                    m.datas.append(("active", off, s.take(s.u32())))
                elif flag == 1:
                    m.datas.append(("passive", None, s.take(s.u32())))
                elif flag == 2:
                    if s.u32() != 0:
                        raise Refused("data segment memory index is not 0")
                    if not m.mems:
                        raise Refused("data segment without memory")
                    off = const_expr(s, I32)
                    m.datas.append(("active", off, s.take(s.u32())))
                else:
                    raise Refused("bad data segment flag")
        if s.pos != end:
            raise Refused(f"section {sid} size mismatch")
        r.pos = end
    if m.funcs and not m.has_code:
        raise Refused("functions without code section")
    if m.datacount is not None and m.datacount != len(m.datas):
        raise Refused("data count without matching data section")
    # Function bodies are validated after all sections are known.
    for fi, (bs, be) in enumerate(getattr(m, "_bodies", [])):
        m.codes.append(_decode_body(data, bs, be, m, m.types[m.funcs[fi]]))
    return m



class Code:
    __slots__ = ("nparams", "locals", "instrs", "maxh", "nresults", "nlocals")


ALIGN = {0x28: 2, 0x29: 3, 0x2C: 0, 0x2D: 0, 0x2E: 1, 0x2F: 1, 0x30: 0, 0x31: 0,
         0x32: 1, 0x33: 1, 0x34: 2, 0x35: 2, 0x36: 2, 0x37: 3, 0x3A: 0, 0x3B: 1,
         0x3C: 0, 0x3D: 1, 0x3E: 2}
LOAD_T = {0x28: I32, 0x29: I64, 0x2C: I32, 0x2D: I32, 0x2E: I32, 0x2F: I32,
          0x30: I64, 0x31: I64, 0x32: I64, 0x33: I64, 0x34: I64, 0x35: I64}
STORE_T = {0x36: I32, 0x37: I64, 0x3A: I32, 0x3B: I32, 0x3C: I64, 0x3D: I64, 0x3E: I64}

# (operand types, result types) for simple numeric operators
NUMERIC = {}
for _op in range(0x46, 0x50):
    NUMERIC[_op] = ((I32, I32), (I32,))
NUMERIC[0x45] = ((I32,), (I32,))
NUMERIC[0x50] = ((I64,), (I32,))
for _op in range(0x51, 0x5B):
    NUMERIC[_op] = ((I64, I64), (I32,))
for _op in (0x67, 0x68, 0x69):
    NUMERIC[_op] = ((I32,), (I32,))
for _op in range(0x6A, 0x79):
    NUMERIC[_op] = ((I32, I32), (I32,))
for _op in (0x79, 0x7A, 0x7B):
    NUMERIC[_op] = ((I64,), (I64,))
for _op in range(0x7C, 0x8B):
    NUMERIC[_op] = ((I64, I64), (I64,))
NUMERIC[0xA7] = ((I64,), (I32,))
NUMERIC[0xAC] = ((I32,), (I64,))
NUMERIC[0xAD] = ((I32,), (I64,))
NUMERIC[0xC0] = ((I32,), (I32,))
NUMERIC[0xC1] = ((I32,), (I32,))
NUMERIC[0xC2] = ((I64,), (I64,))
NUMERIC[0xC3] = ((I64,), (I64,))
NUMERIC[0xC4] = ((I64,), (I64,))

STORE_N = {0x36: 4, 0x37: 8, 0x3A: 1, 0x3B: 2, 0x3C: 1, 0x3D: 2, 0x3E: 4}

FLOAT_OPS = (set([0x2A, 0x2B, 0x38, 0x39, 0x43, 0x44]) | set(range(0x5B, 0x67))
             | set(range(0x8B, 0xA7)) | set(range(0xA8, 0xAC)) | set(range(0xAE, 0xC0)))


class _Ctrl:
    __slots__ = ("op", "ins", "outs", "height", "unreachable", "pc", "else_pc")


def _blocktype(r, m):
    b = r.b[r.pos] if r.pos < r.end else None
    if b is None:
        raise Refused("unexpected end")
    if b == 0x40:
        r.pos += 1
        return (), ()
    if b in (I32, I64):
        r.pos += 1
        return (), (b,)
    if b in (0x7D, 0x7C, 0x7B, 0x70, 0x6F):
        raise Refused("non-integer block type")
    idx = r.sleb(33)
    if idx < 0 or idx >= len(m.types):
        raise Refused("block type index out of range")
    return m.types[idx]


def _decode_body(data, bs, be, m, ftype):
    r = Reader(data, bs, be)
    params, results = ftype
    # Locals are kept run-length encoded: a declared count can be large, and a
    # frame that cannot fit is a value-stack-exhausted trap at call time, not a refusal.
    bounds, ltypes = [], []
    total = 0
    for t in params:
        total += 1
        bounds.append(total)
        ltypes.append(t)
    for _ in range(r.u32()):
        n = r.u32()
        t = valtype(r)
        total += n
        if total >= 2 ** 32:
            raise Refused("too many locals")
        if n:
            bounds.append(total)
            ltypes.append(t)

    def local_type(i):
        if i >= total:
            raise Refused("local index out of range")
        return ltypes[bisect_right(bounds, i)]
    nglob = len(m.globals)
    nfunc = len(m.funcs)
    has_mem = bool(m.mems)

    vals = []
    ctrls = []
    instrs = []
    maxh = 0

    def push(t):
        nonlocal maxh
        vals.append(t)
        if len(vals) > maxh:
            maxh = len(vals)

    def pop(expect=None):
        c = ctrls[-1]
        if len(vals) == c.height:
            if c.unreachable:
                return expect
            raise Refused("operand stack underflow")
        t = vals.pop()
        if expect is not None and t is not None and t != expect:
            raise Refused("operand type mismatch")
        return t if t is not None else expect

    def pops(ts):
        for t in reversed(ts):
            pop(t)

    def pushes(ts):
        for t in ts:
            push(t)

    def push_ctrl(op, ins, outs, pc):
        c = _Ctrl()
        c.op, c.ins, c.outs, c.height, c.unreachable, c.pc, c.else_pc = op, ins, outs, len(vals), False, pc, None
        ctrls.append(c)
        pushes(ins)

    def pop_ctrl():
        c = ctrls[-1]
        pops(c.outs)
        if len(vals) != c.height:
            raise Refused("operand stack height mismatch at end of block")
        ctrls.pop()
        return c

    def label_types(c):
        return c.ins if c.op == 0x03 else c.outs

    def unreachable():
        c = ctrls[-1]
        del vals[c.height:]
        c.unreachable = True

    push_ctrl(0x00, (), results, -1)   # function frame
    ctrls[0].height = 0
    while True:
        if not ctrls:
            break
        op = r.byte()
        pc = len(instrs)
        if op == 0x00:
            instrs.append((0x00,))
            unreachable()
        elif op == 0x01:
            instrs.append((0x01,))
        elif op in (0x02, 0x03):
            ins, outs = _blocktype(r, m)
            pops(ins)
            push_ctrl(op, ins, outs, pc)
            instrs.append([op, None, len(ins), len(outs)])
        elif op == 0x04:
            ins, outs = _blocktype(r, m)
            pop(I32)
            pops(ins)
            push_ctrl(op, ins, outs, pc)
            instrs.append([op, None, None, len(ins), len(outs)])
        elif op == 0x05:
            c = ctrls[-1]
            if c.op != 0x04 or c.else_pc is not None:
                raise Refused("else without if")
            pop_ctrl()
            c.unreachable = False
            ctrls.append(c)
            c.else_pc = pc
            pushes(c.ins)
            instrs[c.pc][1] = pc
            instrs.append([0x05, None])
        elif op == 0x0B:
            c = pop_ctrl()
            if c.op == 0x04 and c.else_pc is None and c.ins != c.outs:
                raise Refused("if without else must have matching types")
            if c.op in (0x02, 0x04):
                instrs[c.pc][2 if c.op == 0x04 else 1] = pc
                if c.op == 0x04 and c.else_pc is not None:
                    instrs[c.else_pc][1] = pc
            pushes(c.outs)
            instrs.append((0x0B,))
            if not ctrls:
                break
        elif op == 0x0C:
            d = r.u32()
            if d >= len(ctrls):
                raise Refused("branch depth out of range")
            pops(label_types(ctrls[-1 - d]))
            instrs.append((0x0C, d))
            unreachable()
        elif op == 0x0D:
            d = r.u32()
            if d >= len(ctrls):
                raise Refused("branch depth out of range")
            pop(I32)
            lt = label_types(ctrls[-1 - d])
            pops(lt)
            pushes(lt)
            instrs.append((0x0D, d))
        elif op == 0x0E:
            n = r.u32()
            if n > 100000:
                raise Refused("br_table too large")
            ds = [r.u32() for _ in range(n)]
            dflt = r.u32()
            pop(I32)
            if dflt >= len(ctrls):
                raise Refused("branch depth out of range")
            arity = len(label_types(ctrls[-1 - dflt]))
            for d in ds:
                if d >= len(ctrls):
                    raise Refused("branch depth out of range")
                lt = label_types(ctrls[-1 - d])
                if len(lt) != arity:
                    raise Refused("br_table arity mismatch")
                pops(lt)
                pushes(lt)
            pops(label_types(ctrls[-1 - dflt]))
            instrs.append((0x0E, tuple(ds), dflt))
            unreachable()
        elif op == 0x0F:
            pops(results)
            instrs.append((0x0F,))
            unreachable()
        elif op == 0x10:
            fi = r.u32()
            if fi >= nfunc:
                raise Refused("call index out of range")
            ps, rs = m.types[m.funcs[fi]]
            pops(ps)
            pushes(rs)
            instrs.append((0x10, fi))
        elif op == 0x11:
            ti = r.u32()
            tab = r.u32()
            if tab != 0:
                raise Refused("call_indirect on a table other than 0")
            if not m.tables:
                raise Refused("call_indirect without a table")
            if ti >= len(m.types):
                raise Refused("type index out of range")
            pop(I32)
            ps, rs = m.types[ti]
            pops(ps)
            pushes(rs)
            instrs.append((0x11, ti))
        elif op == 0x1A:
            pop()
            instrs.append((0x1A,))
        elif op == 0x1B:
            pop(I32)
            t1 = pop()
            t2 = pop()
            if t1 is not None and t2 is not None and t1 != t2:
                raise Refused("select operand types differ")
            push(t1 if t1 is not None else t2)
            instrs.append((0x1B,))
        elif op == 0x1C:
            if r.u32() != 1:
                raise Refused("typed select must name exactly one type")
            t = valtype(r)
            pop(I32)
            pop(t)
            pop(t)
            push(t)
            instrs.append((0x1B,))
        elif op in (0x20, 0x21, 0x22):
            li = r.u32()
            t = local_type(li)
            if op == 0x20:
                push(t)
            elif op == 0x21:
                pop(t)
            else:
                pop(t)
                push(t)
            instrs.append((op, li))
        elif op in (0x23, 0x24):
            gi = r.u32()
            if gi >= nglob:
                raise Refused("global index out of range")
            t = m.globals[gi][0]
            if op == 0x23:
                push(t)
            else:
                if not m.globals[gi][1]:
                    raise Refused("global.set on an immutable global")
                pop(t)
            instrs.append((op, gi))
        elif op in (0x25, 0x26):
            raise Refused("table.get/table.set")
        elif op in LOAD_T or op in STORE_T:
            align = r.u32()
            off = r.u32()
            if not has_mem:
                raise Refused("memory instruction without memory")
            if align > ALIGN[op]:
                raise Refused("alignment larger than natural")
            if op in LOAD_T:
                pop(I32)
                push(LOAD_T[op])
            else:
                pop(STORE_T[op])
                pop(I32)
            instrs.append((op, off))
        elif op in (0x3F, 0x40):
            if r.byte() != 0x00:
                raise Refused("memory index is not 0")
            if not has_mem:
                raise Refused("memory instruction without memory")
            if op == 0x40:
                pop(I32)
            push(I32)
            instrs.append((op,))
        elif op == 0x41:
            v = r.sleb(32) & M32
            push(I32)
            instrs.append((0x41, v))
        elif op == 0x42:
            v = r.sleb(64) & M64
            push(I64)
            instrs.append((0x42, v))
        elif op in NUMERIC:
            ins, outs = NUMERIC[op]
            pops(ins)
            pushes(outs)
            instrs.append((op,))
        elif op in FLOAT_OPS:
            raise Refused("floating-point instruction")
        elif op in (0xD0, 0xD1, 0xD2):
            raise Refused("reference-type instruction")
        elif op == 0xFC:
            sub = r.u32()
            if sub <= 7:
                raise Refused("floating-point instruction (trunc_sat)")
            if sub == 8:
                di = r.u32()
                if r.byte() != 0x00:
                    raise Refused("memory index is not 0")
                if not has_mem:
                    raise Refused("memory.init without memory")
                if m.datacount is None:
                    raise Refused("memory.init needs a data count section")
                if di >= m.datacount:
                    raise Refused("data index out of range")
                pops((I32, I32, I32))
                instrs.append((0xFC08, di))
            elif sub == 9:
                di = r.u32()
                if m.datacount is None:
                    raise Refused("data.drop needs a data count section")
                if di >= m.datacount:
                    raise Refused("data index out of range")
                instrs.append((0xFC09, di))
            elif sub == 10:
                if r.byte() != 0x00 or r.byte() != 0x00:
                    raise Refused("memory index is not 0")
                if not has_mem:
                    raise Refused("memory.copy without memory")
                pops((I32, I32, I32))
                instrs.append((0xFC0A,))
            elif sub == 11:
                if r.byte() != 0x00:
                    raise Refused("memory index is not 0")
                if not has_mem:
                    raise Refused("memory.fill without memory")
                pops((I32, I32, I32))
                instrs.append((0xFC0B,))
            else:
                raise Refused("table or reference instruction (0xFC prefix)")
        elif op == 0xFD:
            raise Refused("SIMD instruction")
        elif op == 0xFE:
            raise Refused("threads instruction")
        else:
            raise Refused(f"unknown opcode 0x{op:02x}")
    if r.pos != be:
        raise Refused("function body size mismatch")
    code = Code()
    code.nparams = len(params)
    code.nresults = len(results)
    code.locals = None
    code.nlocals = total
    code.instrs = [tuple(i) for i in instrs]
    code.maxh = maxh
    return code



def _s32(x):
    return x - 0x100000000 if x & 0x80000000 else x


def _s64(x):
    return x - 0x10000000000000000 if x & 0x8000000000000000 else x


def _clz(x, bits):
    return bits - x.bit_length()


def _ctz(x, bits):
    if x == 0:
        return bits
    return (x & -x).bit_length() - 1


def _sx(x, frm, mask):
    """Sign-extend the low `frm` bits of x, result masked."""
    x &= (1 << frm) - 1
    if x & (1 << (frm - 1)):
        x -= 1 << frm
    return x & mask


class Instance:
    def __init__(self, module: Module, fuel: int):
        self.m = module
        self.fuel = fuel
        self.budget = fuel
        self.depth = 0
        if module.mems:
            mn, mx = module.mems[0]
            self.mem = bytearray(mn * PAGE)
            self.mem_max = MAX_PAGES if mx is None else min(mx, MAX_PAGES)
        else:
            self.mem = None
            self.mem_max = 0
        self.globals = [g[2] for g in module.globals]
        self.table = [None] * (module.tables[0][0] if module.tables else 0)
        self.datas = [d[2] for d in module.datas]
        # Active segments are applied in order; out-of-range traps (bulk-memory semantics).
        for off, idxs in module.elems:
            if off + len(idxs) > len(self.table):
                raise Trap("undefined-element")
            for k, fi in enumerate(idxs):
                self.table[off + k] = fi
        for k, (mode, off, b) in enumerate(module.datas):
            if mode == "active":
                if off + len(b) > len(self.mem):
                    raise Trap("memory-out-of-bounds")
                self.mem[off:off + len(b)] = b
                self.datas[k] = b""

    def fuel_used(self):
        return self.budget - self.fuel

    def export_func(self, name):
        e = self.m.exports.get(name)
        if e is None or e[0] != 0:
            return None
        return e[1]

    def call_export(self, name, args):
        fi = self.export_func(name)
        if fi is None:
            raise KeyError(name)
        ps, rs = self.m.types[self.m.funcs[fi]]
        if len(args) != len(ps):
            raise ValueError("argument count")
        args = [a & (M32 if t == I32 else M64) for a, t in zip(args, ps)]
        if self.depth + 1 > MAX_DEPTH:
            raise Trap("call-stack-exhausted")
        return self._invoke(fi, args, 0)

    # The interpreter. `used` is the number of value-stack entries held by the
    # frames below this one (their locals and operands).
    def _invoke(self, fi, args, used):
        m = self.m
        code = m.codes[fi]
        nloc = code.nlocals
        base = used + nloc
        if base > MAX_STACK:
            raise Trap("value-stack-exhausted")
        checked = base + code.maxh > MAX_STACK
        locs = args + [0] * (nloc - len(args))
        self.depth += 1
        instrs = code.instrs
        st = []
        labels = []
        pc = 0
        fuel = self.fuel
        mem = self.mem
        in_call = False
        try:
            while True:
                ins = instrs[pc]
                op = ins[0]
                if fuel < 1:
                    raise Trap("out-of-fuel")
                fuel -= 1
                pc += 1
                if op == 0x20:
                    st.append(locs[ins[1]])
                elif op == 0x41 or op == 0x42:
                    st.append(ins[1])
                elif op == 0x21:
                    locs[ins[1]] = st.pop()
                elif op == 0x22:
                    locs[ins[1]] = st[-1]
                elif op < 0x20:
                    if op == 0x0D:
                        if st.pop():
                            d = ins[1]
                            if d == len(labels):
                                res = st[len(st) - code.nresults:] if code.nresults else []
                                return res
                            tgt, h, ar, isloop = labels[-1 - d]
                            if ar:
                                vs = st[-ar:]
                                del st[h:]
                                st.extend(vs)
                            else:
                                del st[h:]
                            if isloop:
                                del labels[len(labels) - d:]
                            else:
                                del labels[len(labels) - 1 - d:]
                            pc = tgt
                    elif op == 0x0B:
                        if labels:
                            labels.pop()
                        else:
                            return st[len(st) - code.nresults:] if code.nresults else []
                    elif op == 0x02:
                        labels.append((ins[1] + 1, len(st) - ins[2], ins[3], False))
                    elif op == 0x03:
                        labels.append((pc, len(st) - ins[2], ins[2], True))
                    elif op == 0x0C or op == 0x0E:
                        if op == 0x0C:
                            d = ins[1]
                        else:
                            i = st.pop()
                            ds = ins[1]
                            d = ds[i] if i < len(ds) else ins[2]
                        if d == len(labels):
                            return st[len(st) - code.nresults:] if code.nresults else []
                        tgt, h, ar, isloop = labels[-1 - d]
                        if ar:
                            vs = st[-ar:]
                            del st[h:]
                            st.extend(vs)
                        else:
                            del st[h:]
                        if isloop:
                            del labels[len(labels) - d:]
                        else:
                            del labels[len(labels) - 1 - d:]
                        pc = tgt
                    elif op == 0x04:
                        c = st.pop()
                        if c:
                            labels.append((ins[2] + 1, len(st) - ins[3], ins[4], False))
                        elif ins[1] is not None:
                            labels.append((ins[2] + 1, len(st) - ins[3], ins[4], False))
                            pc = ins[1] + 1
                        else:
                            pc = ins[2] + 1
                    elif op == 0x05:
                        labels.pop()
                        pc = ins[1] + 1
                    elif op == 0x0F:
                        return st[len(st) - code.nresults:] if code.nresults else []
                    elif op == 0x10 or op == 0x11:
                        if op == 0x10:
                            cfi = ins[1]
                        else:
                            ti = st.pop()
                            if ti >= len(self.table) or self.table[ti] is None:
                                raise Trap("undefined-element")
                            cfi = self.table[ti]
                            if m.types[m.funcs[cfi]] != m.types[ins[1]]:
                                raise Trap("indirect-call-type-mismatch")
                        if self.depth + 1 > MAX_DEPTH:
                            raise Trap("call-stack-exhausted")
                        np = len(m.types[m.funcs[cfi]][0])
                        if np:
                            a = st[-np:]
                            del st[-np:]
                        else:
                            a = []
                        self.fuel = fuel
                        in_call = True
                        rv = self._invoke(cfi, a, base + len(st))
                        in_call = False
                        fuel = self.fuel
                        mem = self.mem
                        st.extend(rv)
                    elif op == 0x00:
                        raise Trap("unreachable")
                    elif op == 0x01:
                        pass
                    elif op == 0x1A:
                        st.pop()
                    elif op == 0x1B:
                        c = st.pop()
                        b = st.pop()
                        if not c:
                            st[-1] = b
                    else:
                        raise AssertionError(op)
                elif op < 0x28:
                    if op == 0x23:
                        st.append(self.globals[ins[1]])
                    elif op == 0x24:
                        self.globals[ins[1]] = st.pop()
                    else:
                        raise AssertionError(op)
                elif op <= 0x40:
                    if op <= 0x35:
                        a = st.pop() + ins[1]
                        if op == 0x28:
                            if a + 4 > len(mem):
                                raise Trap("memory-out-of-bounds")
                            st.append(int.from_bytes(mem[a:a + 4], "little"))
                        elif op == 0x29:
                            if a + 8 > len(mem):
                                raise Trap("memory-out-of-bounds")
                            st.append(int.from_bytes(mem[a:a + 8], "little"))
                        else:
                            n = (1, 1, 2, 2, 1, 1, 2, 2, 4, 4)[op - 0x2C]
                            if a + n > len(mem):
                                raise Trap("memory-out-of-bounds")
                            v = int.from_bytes(mem[a:a + n], "little")
                            signed = (op - 0x2C) % 2 == 0
                            mask = M32 if op <= 0x2F else M64
                            if signed:
                                v = _sx(v, 8 * n, mask)
                            st.append(v)
                    elif op <= 0x3E:
                        v = st.pop()
                        a = st.pop() + ins[1]
                        n = STORE_N[op]
                        if a + n > len(mem):
                            raise Trap("memory-out-of-bounds")
                        mem[a:a + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
                    elif op == 0x3F:
                        st.append(len(mem) // PAGE)
                    elif op == 0x40:
                        n = st[-1]
                        cur = len(mem) // PAGE
                        ok = cur + n <= self.mem_max
                        if ok and n:
                            if fuel < n:
                                fuel = 0
                                raise Trap("out-of-fuel")
                            fuel -= n
                        st.pop()
                        if ok:
                            mem.extend(bytes(n * PAGE))
                            st.append(cur)
                        else:
                            st.append(M32)
                    else:
                        raise AssertionError(op)
                elif op <= 0x5A:
                    if op == 0x45:
                        st.append(1 if st.pop() == 0 else 0)
                    elif op == 0x50:
                        st.append(1 if st.pop() == 0 else 0)
                    else:
                        b = st.pop()
                        a = st.pop()
                        k = op - 0x46 if op < 0x50 else op - 0x51
                        if k == 0:
                            r = a == b
                        elif k == 1:
                            r = a != b
                        elif k in (3, 5, 7, 9):
                            r = (a < b, a > b, a <= b, a >= b)[(k - 3) // 2]
                        else:
                            sa, sb = (_s32(a), _s32(b)) if op < 0x50 else (_s64(a), _s64(b))
                            r = (sa < sb, sa > sb, sa <= sb, sa >= sb)[(k - 2) // 2]
                        st.append(1 if r else 0)
                elif op <= 0x78:
                    if op <= 0x69:
                        a = st.pop()
                        if op == 0x67:
                            st.append(_clz(a, 32))
                        elif op == 0x68:
                            st.append(_ctz(a, 32))
                        else:
                            st.append(bin(a).count("1"))
                        continue
                    b = st.pop()
                    a = st.pop()
                    if op == 0x6A:
                        st.append((a + b) & M32)
                    elif op == 0x6B:
                        st.append((a - b) & M32)
                    elif op == 0x6C:
                        st.append((a * b) & M32)
                    elif op == 0x6D or op == 0x6F:
                        if b == 0:
                            raise Trap("divide-by-zero")
                        sa, sb = _s32(a), _s32(b)
                        if op == 0x6D:
                            if sa == -0x80000000 and sb == -1:
                                raise Trap("integer-overflow")
                            q = abs(sa) // abs(sb)
                            if (sa < 0) != (sb < 0):
                                q = -q
                            st.append(q & M32)
                        else:
                            rr = abs(sa) % abs(sb)
                            if sa < 0:
                                rr = -rr
                            st.append(rr & M32)
                    elif op == 0x6E:
                        if b == 0:
                            raise Trap("divide-by-zero")
                        st.append(a // b)
                    elif op == 0x70:
                        if b == 0:
                            raise Trap("divide-by-zero")
                        st.append(a % b)
                    elif op == 0x71:
                        st.append(a & b)
                    elif op == 0x72:
                        st.append(a | b)
                    elif op == 0x73:
                        st.append(a ^ b)
                    elif op == 0x74:
                        st.append((a << (b & 31)) & M32)
                    elif op == 0x75:
                        st.append((_s32(a) >> (b & 31)) & M32)
                    elif op == 0x76:
                        st.append(a >> (b & 31))
                    elif op == 0x77:
                        k = b & 31
                        st.append(((a << k) | (a >> (32 - k))) & M32)
                    else:
                        k = b & 31
                        st.append(((a >> k) | (a << (32 - k))) & M32)
                elif op <= 0x8A:
                    if op <= 0x7B:
                        a = st.pop()
                        if op == 0x79:
                            st.append(_clz(a, 64))
                        elif op == 0x7A:
                            st.append(_ctz(a, 64))
                        else:
                            st.append(bin(a).count("1"))
                        continue
                    b = st.pop()
                    a = st.pop()
                    if op == 0x7C:
                        st.append((a + b) & M64)
                    elif op == 0x7D:
                        st.append((a - b) & M64)
                    elif op == 0x7E:
                        st.append((a * b) & M64)
                    elif op == 0x7F or op == 0x81:
                        if b == 0:
                            raise Trap("divide-by-zero")
                        sa, sb = _s64(a), _s64(b)
                        if op == 0x7F:
                            if sa == -0x8000000000000000 and sb == -1:
                                raise Trap("integer-overflow")
                            q = abs(sa) // abs(sb)
                            if (sa < 0) != (sb < 0):
                                q = -q
                            st.append(q & M64)
                        else:
                            rr = abs(sa) % abs(sb)
                            if sa < 0:
                                rr = -rr
                            st.append(rr & M64)
                    elif op == 0x80:
                        if b == 0:
                            raise Trap("divide-by-zero")
                        st.append(a // b)
                    elif op == 0x82:
                        if b == 0:
                            raise Trap("divide-by-zero")
                        st.append(a % b)
                    elif op == 0x83:
                        st.append(a & b)
                    elif op == 0x84:
                        st.append(a | b)
                    elif op == 0x85:
                        st.append(a ^ b)
                    elif op == 0x86:
                        st.append((a << (b & 63)) & M64)
                    elif op == 0x87:
                        st.append((_s64(a) >> (b & 63)) & M64)
                    elif op == 0x88:
                        st.append(a >> (b & 63))
                    elif op == 0x89:
                        k = b & 63
                        st.append(((a << k) | (a >> (64 - k))) & M64)
                    else:
                        k = b & 63
                        st.append(((a >> k) | (a << (64 - k))) & M64)
                elif op <= 0xC4:
                    a = st.pop()
                    if op == 0xA7:
                        st.append(a & M32)
                    elif op == 0xAC:
                        st.append(_sx(a, 32, M64))
                    elif op == 0xAD:
                        st.append(a)
                    elif op == 0xC0:
                        st.append(_sx(a, 8, M32))
                    elif op == 0xC1:
                        st.append(_sx(a, 16, M32))
                    elif op == 0xC2:
                        st.append(_sx(a, 8, M64))
                    elif op == 0xC3:
                        st.append(_sx(a, 16, M64))
                    elif op == 0xC4:
                        st.append(_sx(a, 32, M64))
                    else:
                        raise AssertionError(op)
                else:
                    if op == 0xFC09:
                        self.datas[ins[1]] = b""
                    else:
                        n = st[-1]
                        extra = (n + 63) // 64
                        if fuel < extra:
                            fuel = 0
                            raise Trap("out-of-fuel")
                        fuel -= extra
                        n = st.pop()
                        if op == 0xFC0B:
                            val = st.pop()
                            d = st.pop()
                            if d + n > len(mem):
                                raise Trap("memory-out-of-bounds")
                            mem[d:d + n] = bytes([val & 0xFF]) * n
                        elif op == 0xFC0A:
                            s = st.pop()
                            d = st.pop()
                            if s + n > len(mem) or d + n > len(mem):
                                raise Trap("memory-out-of-bounds")
                            mem[d:d + n] = mem[s:s + n]
                        elif op == 0xFC08:
                            s = st.pop()
                            d = st.pop()
                            seg = self.datas[ins[1]]
                            if s + n > len(seg) or d + n > len(mem):
                                raise Trap("memory-out-of-bounds")
                            mem[d:d + n] = seg[s:s + n]
                        else:
                            raise AssertionError(op)
                if checked and base + len(st) > MAX_STACK:
                    raise Trap("value-stack-exhausted")
        except Trap as t:
            if t.reason == "out-of-fuel":
                fuel = 0
                in_call = False
            raise
        finally:
            if not in_call:
                self.fuel = fuel
            self.depth -= 1



def call(module_bytes: bytes, export: str, args, fuel: int):
    """Call an export directly (wasm-det.json `calls`).
    Returns (result list | {"trap": reason}, fuel_used)."""
    try:
        mod = decode(module_bytes)
    except Refused:
        return {"trap": "module-refused"}, 0
    try:
        inst = Instance(mod, fuel)
    except Trap as t:
        return {"trap": t.reason}, 0
    try:
        res = inst.call_export(export, list(args))
    except Trap as t:
        return {"trap": t.reason}, inst.fuel_used()
    return list(res), inst.fuel_used()


def run_abi(module_bytes: bytes, input_bytes: bytes, max_fuel: int, canonical_check):
    """sec. 5.3 ABI. `canonical_check(bytes)` returns the parsed value when the bytes
    are canonical JSON, else None. Returns (output value, fuel_used)."""
    def fail(reason, used):
        return {"failure": reason}, used
    try:
        mod = decode(module_bytes)
    except Refused:
        return fail("module-refused", 0)
    try:
        inst = Instance(mod, max_fuel)
    except Trap as t:
        return fail(t.reason, 0)
    me = mod.exports.get("memory")
    fa = inst.export_func("alloc")
    fr = inst.export_func("run")
    if (me is None or me[0] != 2 or fa is None or fr is None
            or mod.types[mod.funcs[fa]] != ((I32,), (I32,))
            or mod.types[mod.funcs[fr]] != ((I32, I32), (I64,))):
        return fail("bad-abi", 0)
    try:
        (ptr,) = inst.call_export("alloc", [len(input_bytes)])
        if ptr + len(input_bytes) > len(inst.mem):
            return fail("bad-abi", inst.fuel_used())
        inst.mem[ptr:ptr + len(input_bytes)] = input_bytes
        (res,) = inst.call_export("run", [ptr, len(input_bytes)])
    except Trap as t:
        return fail(t.reason, inst.fuel_used())
    optr, olen = res >> 32, res & M32
    if optr + olen > len(inst.mem):
        return fail("bad-abi", inst.fuel_used())
    out = bytes(inst.mem[optr:optr + olen])
    v = canonical_check(out)
    if v is None:
        return fail("non-canonical-output", inst.fuel_used())
    return v, inst.fuel_used()
