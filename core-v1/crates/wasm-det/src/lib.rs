//! `wasm-det/1`: deterministic, integer-only WebAssembly (spec sec. 5.3).
//!
//! Meters encoded module operators directly: one unit per executed operator,
//! plus `memory.grow` and bulk-memory costs.

use std::collections::{HashMap, HashSet};
use wasmparser::{
    BlockType, DataKind, ElementItems, ElementKind, ExternalKind, Operator, Parser, Payload, ValType, Validator,
    WasmFeatures,
};

/// Host limits (spec sec. 5.3). They are part of the semantics: every implementation
/// uses the same values.
pub const MAX_PAGES: u32 = 256; // 16 MiB
pub const MAX_CALL_DEPTH: usize = 1024;
pub const MAX_STACK: usize = 1 << 16;
pub const PAGE: usize = 65536;

/// Why a module was refused at load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadError(pub String);

/// Why execution stopped without a result. Every variant is deterministic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trap {
    Unreachable,
    OutOfFuel,
    MemoryOutOfBounds,
    DivideByZero,
    IntegerOverflow,
    UndefinedElement,
    IndirectCallTypeMismatch,
    CallStackExhausted,
    ValueStackExhausted,
    BadAbi(String),
    NonCanonicalOutput,
}

impl Trap {
    pub fn reason(&self) -> String {
        match self {
            Trap::Unreachable => "unreachable".into(),
            Trap::OutOfFuel => "out-of-fuel".into(),
            Trap::MemoryOutOfBounds => "memory-out-of-bounds".into(),
            Trap::DivideByZero => "divide-by-zero".into(),
            Trap::IntegerOverflow => "integer-overflow".into(),
            Trap::UndefinedElement => "undefined-element".into(),
            Trap::IndirectCallTypeMismatch => "indirect-call-type-mismatch".into(),
            Trap::CallStackExhausted => "call-stack-exhausted".into(),
            Trap::ValueStackExhausted => "value-stack-exhausted".into(),
            Trap::BadAbi(s) => format!("bad-abi: {s}"),
            Trap::NonCanonicalOutput => "non-canonical-output".into(),
        }
    }
}

/// The feature set of `wasm-det/1`: WebAssembly 1.0 plus mutable globals, sign
/// extension, multi-value, bulk memory and the reference-types encoding of
/// `call_indirect`, with floating point removed.
pub fn features() -> WasmFeatures {
    WasmFeatures::GC_TYPES
        | WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::REFERENCE_TYPES
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FuncType {
    params: usize,
    results: usize,
    sig: (Vec<ValType>, Vec<ValType>),
}

/// Pre-decoded instruction with resolved control-flow targets.
#[derive(Clone, Debug)]
enum Ins {
    Unreachable,
    Nop,
    Block { params: usize, results: usize, end: usize },
    Loop { params: usize },
    If { params: usize, results: usize, else_: Option<usize>, end: usize },
    Else { end: usize },
    End,
    Br(u32),
    BrIf(u32),
    BrTable(Vec<u32>, u32),
    Return,
    Call(u32),
    CallIndirect(u32),
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    Load { op: LoadOp, offset: u64 },
    Store { op: StoreOp, offset: u64 },
    MemorySize,
    MemoryGrow,
    MemoryCopy,
    MemoryFill,
    MemoryInit(u32),
    DataDrop(u32),
    I32Const(i32),
    I64Const(i64),
    Num(NumOp),
}

#[derive(Clone, Copy, Debug)]
enum LoadOp {
    I32,
    I64,
    I32_8S,
    I32_8U,
    I32_16S,
    I32_16U,
    I64_8S,
    I64_8U,
    I64_16S,
    I64_16U,
    I64_32S,
    I64_32U,
}

#[derive(Clone, Copy, Debug)]
enum StoreOp {
    I32,
    I64,
    I32_8,
    I32_16,
    I64_8,
    I64_16,
    I64_32,
}

#[derive(Clone, Copy, Debug)]
#[allow(non_camel_case_types)]
enum NumOp {
    I32Eqz, I32Eq, I32Ne, I32LtS, I32LtU, I32GtS, I32GtU, I32LeS, I32LeU, I32GeS, I32GeU,
    I64Eqz, I64Eq, I64Ne, I64LtS, I64LtU, I64GtS, I64GtU, I64LeS, I64LeU, I64GeS, I64GeU,
    I32Clz, I32Ctz, I32Popcnt, I32Add, I32Sub, I32Mul, I32DivS, I32DivU, I32RemS, I32RemU,
    I32And, I32Or, I32Xor, I32Shl, I32ShrS, I32ShrU, I32Rotl, I32Rotr,
    I64Clz, I64Ctz, I64Popcnt, I64Add, I64Sub, I64Mul, I64DivS, I64DivU, I64RemS, I64RemU,
    I64And, I64Or, I64Xor, I64Shl, I64ShrS, I64ShrU, I64Rotl, I64Rotr,
    I32WrapI64, I64ExtendI32S, I64ExtendI32U,
    I32Extend8S, I32Extend16S, I64Extend8S, I64Extend16S, I64Extend32S,
}

struct Func {
    ty: usize,
    locals: usize, // non-parameter locals
    code: Vec<Ins>,
}

/// A loaded, validated module.
pub struct Module {
    types: Vec<FuncType>,
    funcs: Vec<Func>,
    table: Vec<Option<u32>>,
    mem_min: u32,
    mem_max: u32,
    globals: Vec<u64>,
    data: Vec<(Option<u32>, Vec<u8>)>, // (active offset, bytes)
    exports: HashMap<String, u32>,
    memory_exports: HashSet<String>,
}

fn const_int(expr: &wasmparser::ConstExpr<'_>) -> Result<i64, LoadError> {
    let mut r = expr.get_operators_reader();
    let v = match r.read().map_err(|e| LoadError(e.to_string()))? {
        Operator::I32Const { value } => value as i64,
        Operator::I64Const { value } => value,
        _ => return Err(LoadError("only constant initializers are supported".into())),
    };
    match r.read().map_err(|e| LoadError(e.to_string()))? {
        Operator::End => Ok(v),
        _ => Err(LoadError("initializer must be one constant".into())),
    }
}

fn block_arity(types: &[FuncType], bt: BlockType) -> (usize, usize) {
    match bt {
        BlockType::Empty => (0, 0),
        BlockType::Type(_) => (0, 1),
        BlockType::FuncType(i) => (types[i as usize].params, types[i as usize].results),
    }
}

fn check_block(bt: BlockType) -> Result<(), LoadError> {
    match bt {
        BlockType::Type(t) if !int_type(&t) => Err(LoadError("value types must be i32 or i64".into())),
        _ => Ok(()),
    }
}

fn int_type(t: &ValType) -> bool {
    matches!(t, ValType::I32 | ValType::I64)
}

impl Module {
    /// Validate and load a module (spec sec. 5.3). Refuses imports, a start function,
    /// any floating point, and any operator outside the supported set.
    pub fn load(bytes: &[u8]) -> Result<Module, LoadError> {
        Validator::new_with_features(features()).validate_all(bytes).map_err(|e| LoadError(format!("validation: {e}")))?;
        let mut types: Vec<FuncType> = Vec::new();
        let mut func_types: Vec<u32> = Vec::new();
        let mut bodies: Vec<wasmparser::FunctionBody<'_>> = Vec::new();
        let mut table: Vec<Option<u32>> = Vec::new();
        let mut has_table = false;
        let (mut mem_min, mut mem_max, mut has_mem) = (0u32, 0u32, false);
        let mut globals = Vec::new();
        let mut exports = HashMap::new();
        let mut memory_exports = HashSet::new();
        let mut data = Vec::new();
        let mut elems: Vec<(u32, Vec<u32>)> = Vec::new();
        for payload in Parser::new(0).parse_all(bytes) {
            match payload.map_err(|e| LoadError(e.to_string()))? {
                Payload::TypeSection(r) => {
                    for t in r.into_iter_err_on_gc_types() {
                        let t = t.map_err(|e| LoadError(e.to_string()))?;
                        if !t.params().iter().chain(t.results()).all(int_type) {
                            return Err(LoadError("value types must be i32 or i64".into()));
                        }
                        types.push(FuncType { params: t.params().len(), results: t.results().len(), sig: (t.params().to_vec(), t.results().to_vec()) });
                    }
                }
                Payload::ImportSection(r) => {
                    if r.count() > 0 {
                        return Err(LoadError("imports are not allowed".into()));
                    }
                }
                Payload::FunctionSection(r) => {
                    for f in r {
                        func_types.push(f.map_err(|e| LoadError(e.to_string()))?);
                    }
                }
                Payload::TableSection(r) => {
                    for t in r {
                        let t = t.map_err(|e| LoadError(e.to_string()))?;
                        if has_table {
                            return Err(LoadError("at most one table".into()));
                        }
                        if t.ty.table64 || !t.ty.element_type.is_func_ref() {
                            return Err(LoadError("table must be 32-bit funcref".into()));
                        }
                        if t.ty.initial > 1 << 20 {
                            return Err(LoadError("table too large".into()));
                        }
                        has_table = true;
                        table = vec![None; t.ty.initial as usize];
                    }
                }
                Payload::MemorySection(r) => {
                    for m in r {
                        let m = m.map_err(|e| LoadError(e.to_string()))?;
                        if m.memory64 || m.shared || has_mem {
                            return Err(LoadError("one 32-bit unshared memory at most".into()));
                        }
                        if m.initial > MAX_PAGES as u64 {
                            return Err(LoadError("initial memory above the host limit".into()));
                        }
                        has_mem = true;
                        mem_min = m.initial as u32;
                        mem_max = m.maximum.map(|x| x.min(MAX_PAGES as u64) as u32).unwrap_or(MAX_PAGES);
                    }
                }
                Payload::GlobalSection(r) => {
                    for g in r {
                        let g = g.map_err(|e| LoadError(e.to_string()))?;
                        if !int_type(&g.ty.content_type) {
                            return Err(LoadError("value types must be i32 or i64".into()));
                        }
                        let v = const_int(&g.init_expr)?;
                        // Zero-extend i32 values so they match i32.const stack representation.
                        globals.push(if g.ty.content_type == ValType::I32 { v as u32 as u64 } else { v as u64 });
                    }
                }
                Payload::ExportSection(r) => {
                    for e in r {
                        let e = e.map_err(|e| LoadError(e.to_string()))?;
                        if e.kind == ExternalKind::Func {
                            exports.insert(e.name.to_string(), e.index);
                        } else if e.kind == ExternalKind::Memory {
                            memory_exports.insert(e.name.to_string());
                        }
                    }
                }
                Payload::StartSection { .. } => return Err(LoadError("a start function is not allowed".into())),
                Payload::ElementSection(r) => {
                    for el in r {
                        let el = el.map_err(|e| LoadError(e.to_string()))?;
                        let offset = match el.kind {
                            ElementKind::Active { table_index, offset_expr } => {
                                if table_index.unwrap_or(0) != 0 {
                                    return Err(LoadError("only table 0".into()));
                                }
                                const_int(&offset_expr)? as u32
                            }
                            _ => return Err(LoadError("only active element segments".into())),
                        };
                        let items = match el.items {
                            ElementItems::Functions(fr) => fr.into_iter().collect::<Result<Vec<u32>, _>>().map_err(|e| LoadError(e.to_string()))?,
                            ElementItems::Expressions(..) => return Err(LoadError("element expressions are not supported".into())),
                        };
                        elems.push((offset, items));
                    }
                }
                Payload::DataSection(r) => {
                    for d in r {
                        let d = d.map_err(|e| LoadError(e.to_string()))?;
                        match d.kind {
                            DataKind::Active { offset_expr, .. } => data.push((Some(const_int(&offset_expr)? as u32), d.data.to_vec())),
                            DataKind::Passive => data.push((None, d.data.to_vec())),
                        }
                    }
                }
                Payload::CodeSectionEntry(body) => bodies.push(body),
                _ => {}
            }
        }
        for (off, items) in elems {
            for (k, f) in items.into_iter().enumerate() {
                let slot = (off as u64).checked_add(k as u64).ok_or_else(|| LoadError("element segment out of table bounds".into()))?;
                if slot >= table.len() as u64 {
                    return Err(LoadError("element segment out of table bounds".into()));
                }
                table[slot as usize] = Some(f);
            }
        }
        if !has_mem && !data.is_empty() {
            return Err(LoadError("data without memory".into()));
        }
        let mut funcs = Vec::new();
        for (i, body) in bodies.into_iter().enumerate() {
            let ty = func_types[i] as usize;
            let mut locals = 0usize;
            for l in body.get_locals_reader().map_err(|e| LoadError(e.to_string()))? {
                let (n, t) = l.map_err(|e| LoadError(e.to_string()))?;
                if !int_type(&t) {
                    return Err(LoadError("value types must be i32 or i64".into()));
                }
                locals = locals.saturating_add(n as usize);
            }
            if locals > 50_000 {
                return Err(LoadError("too many locals".into()));
            }
            let code = decode(&types, body)?;
            funcs.push(Func { ty, locals, code });
        }
        Ok(Module { types, funcs, table, mem_min, mem_max, globals, data, exports, memory_exports })
    }
}

fn decode(types: &[FuncType], body: wasmparser::FunctionBody<'_>) -> Result<Vec<Ins>, LoadError> {
    use Operator as O;
    let mut code: Vec<Ins> = Vec::new();
    let mut open: Vec<usize> = Vec::new(); // indices of Block/Loop/If awaiting End
    let mut r = body.get_operators_reader().map_err(|e| LoadError(e.to_string()))?;
    while !r.eof() {
        let op = r.read().map_err(|e| LoadError(e.to_string()))?;
        let pos = code.len();
        let ins = match op {
            O::Unreachable => Ins::Unreachable,
            O::Nop => Ins::Nop,
            O::Block { blockty } => {
                check_block(blockty)?;
                let (p, q) = block_arity(types, blockty);
                open.push(pos);
                Ins::Block { params: p, results: q, end: 0 }
            }
            O::Loop { blockty } => {
                check_block(blockty)?;
                let (p, _) = block_arity(types, blockty);
                open.push(pos);
                Ins::Loop { params: p }
            }
            O::If { blockty } => {
                check_block(blockty)?;
                let (p, q) = block_arity(types, blockty);
                open.push(pos);
                Ins::If { params: p, results: q, else_: None, end: 0 }
            }
            O::Else => {
                let at = *open.last().ok_or_else(|| LoadError("else outside if".into()))?;
                if let Ins::If { else_, .. } = &mut code[at] {
                    *else_ = Some(pos);
                }
                Ins::Else { end: 0 }
            }
            O::End => {
                if let Some(at) = open.pop() {
                    match &mut code[at] {
                        Ins::Block { end, .. } => *end = pos,
                        Ins::If { end, else_, .. } => {
                            *end = pos;
                            if let Some(e) = *else_ {
                                if let Ins::Else { end } = &mut code[e] {
                                    *end = pos;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ins::End
            }
            O::Br { relative_depth } => Ins::Br(relative_depth),
            O::BrIf { relative_depth } => Ins::BrIf(relative_depth),
            O::BrTable { targets } => {
                let t = targets.targets().collect::<Result<Vec<u32>, _>>().map_err(|e| LoadError(e.to_string()))?;
                Ins::BrTable(t, targets.default())
            }
            O::Return => Ins::Return,
            O::Call { function_index } => Ins::Call(function_index),
            O::CallIndirect { type_index, table_index } => {
                if table_index != 0 {
                    return Err(LoadError("only table 0".into()));
                }
                Ins::CallIndirect(type_index)
            }
            O::Drop => Ins::Drop,
            O::Select => Ins::Select,
            O::TypedSelect { ty } => {
                if !int_type(&ty) {
                    return Err(LoadError("value types must be i32 or i64".into()));
                }
                Ins::Select
            }
            O::LocalGet { local_index } => Ins::LocalGet(local_index),
            O::LocalSet { local_index } => Ins::LocalSet(local_index),
            O::LocalTee { local_index } => Ins::LocalTee(local_index),
            O::GlobalGet { global_index } => Ins::GlobalGet(global_index),
            O::GlobalSet { global_index } => Ins::GlobalSet(global_index),
            O::I32Load { memarg } => Ins::Load { op: LoadOp::I32, offset: memarg.offset },
            O::I64Load { memarg } => Ins::Load { op: LoadOp::I64, offset: memarg.offset },
            O::I32Load8S { memarg } => Ins::Load { op: LoadOp::I32_8S, offset: memarg.offset },
            O::I32Load8U { memarg } => Ins::Load { op: LoadOp::I32_8U, offset: memarg.offset },
            O::I32Load16S { memarg } => Ins::Load { op: LoadOp::I32_16S, offset: memarg.offset },
            O::I32Load16U { memarg } => Ins::Load { op: LoadOp::I32_16U, offset: memarg.offset },
            O::I64Load8S { memarg } => Ins::Load { op: LoadOp::I64_8S, offset: memarg.offset },
            O::I64Load8U { memarg } => Ins::Load { op: LoadOp::I64_8U, offset: memarg.offset },
            O::I64Load16S { memarg } => Ins::Load { op: LoadOp::I64_16S, offset: memarg.offset },
            O::I64Load16U { memarg } => Ins::Load { op: LoadOp::I64_16U, offset: memarg.offset },
            O::I64Load32S { memarg } => Ins::Load { op: LoadOp::I64_32S, offset: memarg.offset },
            O::I64Load32U { memarg } => Ins::Load { op: LoadOp::I64_32U, offset: memarg.offset },
            O::I32Store { memarg } => Ins::Store { op: StoreOp::I32, offset: memarg.offset },
            O::I64Store { memarg } => Ins::Store { op: StoreOp::I64, offset: memarg.offset },
            O::I32Store8 { memarg } => Ins::Store { op: StoreOp::I32_8, offset: memarg.offset },
            O::I32Store16 { memarg } => Ins::Store { op: StoreOp::I32_16, offset: memarg.offset },
            O::I64Store8 { memarg } => Ins::Store { op: StoreOp::I64_8, offset: memarg.offset },
            O::I64Store16 { memarg } => Ins::Store { op: StoreOp::I64_16, offset: memarg.offset },
            O::I64Store32 { memarg } => Ins::Store { op: StoreOp::I64_32, offset: memarg.offset },
            O::MemorySize { .. } => Ins::MemorySize,
            O::MemoryGrow { .. } => Ins::MemoryGrow,
            O::MemoryCopy { .. } => Ins::MemoryCopy,
            O::MemoryFill { .. } => Ins::MemoryFill,
            O::MemoryInit { data_index, .. } => Ins::MemoryInit(data_index),
            O::DataDrop { data_index } => Ins::DataDrop(data_index),
            O::I32Const { value } => Ins::I32Const(value),
            O::I64Const { value } => Ins::I64Const(value),
            other => Ins::Num(num_op(&other).ok_or_else(|| LoadError(format!("unsupported operator {other:?}")))?),
        };
        code.push(ins);
    }
    Ok(code)
}

fn num_op(op: &Operator<'_>) -> Option<NumOp> {
    use NumOp as N;
    use Operator as O;
    Some(match op {
        O::I32Eqz => N::I32Eqz, O::I32Eq => N::I32Eq, O::I32Ne => N::I32Ne, O::I32LtS => N::I32LtS, O::I32LtU => N::I32LtU,
        O::I32GtS => N::I32GtS, O::I32GtU => N::I32GtU, O::I32LeS => N::I32LeS, O::I32LeU => N::I32LeU, O::I32GeS => N::I32GeS, O::I32GeU => N::I32GeU,
        O::I64Eqz => N::I64Eqz, O::I64Eq => N::I64Eq, O::I64Ne => N::I64Ne, O::I64LtS => N::I64LtS, O::I64LtU => N::I64LtU,
        O::I64GtS => N::I64GtS, O::I64GtU => N::I64GtU, O::I64LeS => N::I64LeS, O::I64LeU => N::I64LeU, O::I64GeS => N::I64GeS, O::I64GeU => N::I64GeU,
        O::I32Clz => N::I32Clz, O::I32Ctz => N::I32Ctz, O::I32Popcnt => N::I32Popcnt, O::I32Add => N::I32Add, O::I32Sub => N::I32Sub,
        O::I32Mul => N::I32Mul, O::I32DivS => N::I32DivS, O::I32DivU => N::I32DivU, O::I32RemS => N::I32RemS, O::I32RemU => N::I32RemU,
        O::I32And => N::I32And, O::I32Or => N::I32Or, O::I32Xor => N::I32Xor, O::I32Shl => N::I32Shl, O::I32ShrS => N::I32ShrS,
        O::I32ShrU => N::I32ShrU, O::I32Rotl => N::I32Rotl, O::I32Rotr => N::I32Rotr,
        O::I64Clz => N::I64Clz, O::I64Ctz => N::I64Ctz, O::I64Popcnt => N::I64Popcnt, O::I64Add => N::I64Add, O::I64Sub => N::I64Sub,
        O::I64Mul => N::I64Mul, O::I64DivS => N::I64DivS, O::I64DivU => N::I64DivU, O::I64RemS => N::I64RemS, O::I64RemU => N::I64RemU,
        O::I64And => N::I64And, O::I64Or => N::I64Or, O::I64Xor => N::I64Xor, O::I64Shl => N::I64Shl, O::I64ShrS => N::I64ShrS,
        O::I64ShrU => N::I64ShrU, O::I64Rotl => N::I64Rotl, O::I64Rotr => N::I64Rotr,
        O::I32WrapI64 => N::I32WrapI64, O::I64ExtendI32S => N::I64ExtendI32S, O::I64ExtendI32U => N::I64ExtendI32U,
        O::I32Extend8S => N::I32Extend8S, O::I32Extend16S => N::I32Extend16S, O::I64Extend8S => N::I64Extend8S,
        O::I64Extend16S => N::I64Extend16S, O::I64Extend32S => N::I64Extend32S,
        _ => return None,
    })
}

// Execution

struct Label {
    /// Values a branch to this label carries (loop: params; block/if: results).
    arity: usize,
    /// Value-stack height below the label's operands.
    height: usize,
    /// Where a branch continues.
    target: usize,
    /// For loops, the continuation is the loop body start; for blocks, after `end`.
    is_loop: bool,
}

/// A running instance with its fuel budget.
pub struct Instance<'m> {
    m: &'m Module,
    mem: Vec<u8>,
    globals: Vec<u64>,
    dropped: Vec<bool>,
    fuel_left: u64,
    pub fuel_used: u64,
}

impl<'m> Instance<'m> {
    pub fn new(m: &'m Module, fuel: u64) -> Result<Self, Trap> {
        let mut mem = vec![0u8; m.mem_min as usize * PAGE];
        for (off, bytes) in &m.data {
            if let Some(o) = off {
                let o = *o as usize;
                if o.checked_add(bytes.len()).map(|e| e > mem.len()).unwrap_or(true) {
                    return Err(Trap::MemoryOutOfBounds);
                }
                mem[o..o + bytes.len()].copy_from_slice(bytes);
            }
        }
        // Active segments count as dropped after instantiation.
        let dropped = m.data.iter().map(|(o, _)| o.is_some()).collect();
        Ok(Instance { m, mem, globals: m.globals.clone(), dropped, fuel_left: fuel, fuel_used: 0 })
    }

    fn charge(&mut self, units: u64) -> Result<(), Trap> {
        if self.fuel_left < units {
            self.fuel_used += self.fuel_left;
            self.fuel_left = 0;
            return Err(Trap::OutOfFuel);
        }
        self.fuel_left -= units;
        self.fuel_used += units;
        Ok(())
    }

    pub fn memory(&self) -> &[u8] {
        &self.mem
    }

    pub fn write(&mut self, at: u32, bytes: &[u8]) -> Result<(), Trap> {
        let a = at as usize;
        let e = a.checked_add(bytes.len()).ok_or(Trap::MemoryOutOfBounds)?;
        if e > self.mem.len() {
            return Err(Trap::MemoryOutOfBounds);
        }
        self.mem[a..e].copy_from_slice(bytes);
        Ok(())
    }

    pub fn read(&self, at: u32, len: u32) -> Result<Vec<u8>, Trap> {
        let a = at as usize;
        let e = a.checked_add(len as usize).ok_or(Trap::MemoryOutOfBounds)?;
        if e > self.mem.len() {
            return Err(Trap::MemoryOutOfBounds);
        }
        Ok(self.mem[a..e].to_vec())
    }

    /// Call an exported function with integer arguments.
    pub fn call_export(&mut self, name: &str, args: &[u64]) -> Result<Vec<u64>, Trap> {
        let f = *self.m.exports.get(name).ok_or_else(|| Trap::BadAbi(format!("missing export {name}")))?;
        let ty = &self.m.types[self.m.funcs[f as usize].ty];
        if ty.params != args.len() {
            return Err(Trap::BadAbi(format!("{name} takes {} arguments", ty.params)));
        }
        let mut stack: Vec<u64> = args
            .iter()
            .zip(&ty.sig.0)
            .map(|(&a, t)| if *t == ValType::I32 { a & 0xffff_ffff } else { a })
            .collect();
        self.invoke(f, &mut stack)?;
        Ok(stack)
    }

    fn ea(&self, base: u64, offset: u64, size: usize) -> Result<usize, Trap> {
        let a = (base & 0xffff_ffff).checked_add(offset).ok_or(Trap::MemoryOutOfBounds)?;
        let e = a.checked_add(size as u64).ok_or(Trap::MemoryOutOfBounds)?;
        if e > self.mem.len() as u64 {
            return Err(Trap::MemoryOutOfBounds);
        }
        Ok(a as usize)
    }

    fn invoke(&mut self, f: u32, stack: &mut Vec<u64>) -> Result<(), Trap> {
        // Explicit call stack: host recursion would overflow before MAX_CALL_DEPTH.
        struct Frame {
            func: u32,
            pc: usize,
            locals: Vec<u64>,
            labels: Vec<Label>,
            base: usize,
        }
        let m = self.m;
        let mk = |func: u32, stack: &mut Vec<u64>| -> Frame {
            let fu = &m.funcs[func as usize];
            let ty = &m.types[fu.ty];
            let mut locals: Vec<u64> = stack.split_off(stack.len() - ty.params);
            locals.resize(ty.params + fu.locals, 0);
            let base = stack.len();
            Frame { func, pc: 0, locals, labels: vec![Label { arity: ty.results, height: base, target: fu.code.len() - 1, is_loop: false }], base }
        };
        // The value stack holds every frame's locals and operands (spec sec. 5.3).
        let mut held: usize = 0;
        let mut frames: Vec<Frame> = vec![mk(f, stack)];
        held += frames[0].locals.len();
        if stack.len() + held > MAX_STACK {
            return Err(Trap::ValueStackExhausted);
        }

        macro_rules! pop {
            () => {
                stack.pop().expect("validated")
            };
        }
        macro_rules! push {
            ($v:expr) => {{
                if stack.len() + held >= MAX_STACK {
                    return Err(Trap::ValueStackExhausted);
                }
                stack.push($v)
            }};
        }

        'frames: loop {
            let fr = frames.last_mut().expect("at least one frame");
            let func = &m.funcs[fr.func as usize];
            let ty = &m.types[func.ty];
            let code = &func.code;
            loop {
                self.charge(1)?;
                let pc = fr.pc;
                match &code[pc] {
                    Ins::Unreachable => return Err(Trap::Unreachable),
                    Ins::Nop => {}
                    Ins::Block { params, results, end } => {
                        fr.labels.push(Label { arity: *results, height: stack.len() - params, target: *end, is_loop: false });
                    }
                    Ins::Loop { params, .. } => {
                        fr.labels.push(Label { arity: *params, height: stack.len() - params, target: pc + 1, is_loop: true });
                    }
                    Ins::If { params, results, else_, end } => {
                        let c = pop!() as u32;
                        fr.labels.push(Label { arity: *results, height: stack.len() - params, target: *end, is_loop: false });
                        if c == 0 {
                            match else_ {
                                Some(e) => fr.pc = *e,
                                None => {
                                    fr.labels.pop();
                                    fr.pc = *end;
                                }
                            }
                        }
                    }
                    Ins::Else { end } => {
                        fr.labels.pop();
                        fr.pc = *end;
                    }
                    Ins::End => {
                        if fr.labels.len() == 1 {
                            let n = ty.results;
                            let vals = stack.split_off(stack.len() - n);
                            stack.truncate(fr.base);
                            stack.extend(vals);
                            held -= frames.pop().expect("a frame").locals.len();
                            if frames.is_empty() {
                                return Ok(());
                            }
                            continue 'frames;
                        }
                        fr.labels.pop();
                    }
                    Ins::Br(d) | Ins::BrIf(d) if !matches!(&code[pc], Ins::BrIf(_)) || pop!() as u32 != 0 => {
                        if Self::branch(*d, stack, &mut fr.labels, &mut fr.pc, fr.base, ty.results) {
                            held -= frames.pop().expect("a frame").locals.len();
                            if frames.is_empty() {
                                return Ok(());
                            }
                            continue 'frames;
                        }
                        continue;
                    }
                    Ins::Br(_) | Ins::BrIf(_) => {}
                    Ins::BrTable(t, def) => {
                        let i = pop!() as u32 as usize;
                        let d = if i < t.len() { t[i] } else { *def };
                        if Self::branch(d, stack, &mut fr.labels, &mut fr.pc, fr.base, ty.results) {
                            held -= frames.pop().expect("a frame").locals.len();
                            if frames.is_empty() {
                                return Ok(());
                            }
                            continue 'frames;
                        }
                        continue;
                    }
                    Ins::Return => {
                        let n = ty.results;
                        let vals = stack.split_off(stack.len() - n);
                        stack.truncate(fr.base);
                        stack.extend(vals);
                        held -= frames.pop().expect("a frame").locals.len();
                        if frames.is_empty() {
                            return Ok(());
                        }
                        continue 'frames;
                    }
                    Ins::Call(g) => {
                        fr.pc += 1;
                        if frames.len() >= MAX_CALL_DEPTH {
                            return Err(Trap::CallStackExhausted);
                        }
                        let nf = mk(*g, stack);
                        held += nf.locals.len();
                        if stack.len() + held > MAX_STACK {
                            return Err(Trap::ValueStackExhausted);
                        }
                        frames.push(nf);
                        continue 'frames;
                    }
                    Ins::CallIndirect(tidx) => {
                        let i = pop!() as u32 as usize;
                        let target = m.table.get(i).copied().flatten().ok_or(Trap::UndefinedElement)?;
                        if m.types[m.funcs[target as usize].ty].sig != m.types[*tidx as usize].sig {
                            return Err(Trap::IndirectCallTypeMismatch);
                        }
                        fr.pc += 1;
                        if frames.len() >= MAX_CALL_DEPTH {
                            return Err(Trap::CallStackExhausted);
                        }
                        let nf = mk(target, stack);
                        held += nf.locals.len();
                        if stack.len() + held > MAX_STACK {
                            return Err(Trap::ValueStackExhausted);
                        }
                        frames.push(nf);
                        continue 'frames;
                    }
                    Ins::Drop => {
                        pop!();
                    }
                    Ins::Select => {
                        let c = pop!() as u32;
                        let b = pop!();
                        let a = pop!();
                        push!(if c != 0 { a } else { b });
                    }
                    Ins::LocalGet(i) => push!(fr.locals[*i as usize]),
                    Ins::LocalSet(i) => fr.locals[*i as usize] = pop!(),
                    Ins::LocalTee(i) => fr.locals[*i as usize] = *stack.last().expect("validated"),
                    Ins::GlobalGet(i) => push!(self.globals[*i as usize]),
                    Ins::GlobalSet(i) => self.globals[*i as usize] = pop!(),
                    Ins::Load { op, offset } => {
                        let b = pop!();
                        let size = match op {
                            LoadOp::I32 | LoadOp::I64_32S | LoadOp::I64_32U => 4,
                            LoadOp::I64 => 8,
                            LoadOp::I32_8S | LoadOp::I32_8U | LoadOp::I64_8S | LoadOp::I64_8U => 1,
                            _ => 2,
                        };
                        let a = self.ea(b, *offset, size)?;
                        let mut buf = [0u8; 8];
                        buf[..size].copy_from_slice(&self.mem[a..a + size]);
                        let raw = u64::from_le_bytes(buf);
                        let v = match op {
                            LoadOp::I32 | LoadOp::I32_8U | LoadOp::I32_16U => raw,
                            LoadOp::I64 | LoadOp::I64_8U | LoadOp::I64_16U | LoadOp::I64_32U => raw,
                            LoadOp::I32_8S => (raw as u8 as i8 as i32 as u32) as u64,
                            LoadOp::I32_16S => (raw as u16 as i16 as i32 as u32) as u64,
                            LoadOp::I64_8S => raw as u8 as i8 as i64 as u64,
                            LoadOp::I64_16S => raw as u16 as i16 as i64 as u64,
                            LoadOp::I64_32S => raw as u32 as i32 as i64 as u64,
                        };
                        push!(v);
                    }
                    Ins::Store { op, offset } => {
                        let v = pop!();
                        let b = pop!();
                        let size = match op {
                            StoreOp::I32 | StoreOp::I64_32 => 4,
                            StoreOp::I64 => 8,
                            StoreOp::I32_8 | StoreOp::I64_8 => 1,
                            StoreOp::I32_16 | StoreOp::I64_16 => 2,
                        };
                        let a = self.ea(b, *offset, size)?;
                        self.mem[a..a + size].copy_from_slice(&v.to_le_bytes()[..size]);
                    }
                    Ins::MemorySize => push!((self.mem.len() / PAGE) as u64),
                    Ins::MemoryGrow => {
                        let n = pop!() as u32;
                        let cur = (self.mem.len() / PAGE) as u32;
                        let new = cur as u64 + n as u64;
                        if new > m.mem_max as u64 {
                            push!(0xffff_ffff);
                        } else {
                            self.charge(n as u64)?;
                            self.mem.resize(new as usize * PAGE, 0);
                            push!(cur as u64);
                        }
                    }
                    Ins::MemoryCopy => {
                        let n = pop!() as u32 as usize;
                        let s = pop!() as u32 as usize;
                        let d = pop!() as u32 as usize;
                        self.charge(n.div_ceil(64) as u64)?;
                        let se = s.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                        let de = d.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                        if se > self.mem.len() || de > self.mem.len() {
                            return Err(Trap::MemoryOutOfBounds);
                        }
                        self.mem.copy_within(s..se, d);
                    }
                    Ins::MemoryFill => {
                        let n = pop!() as u32 as usize;
                        let v = pop!() as u8;
                        let d = pop!() as u32 as usize;
                        self.charge(n.div_ceil(64) as u64)?;
                        let de = d.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                        if de > self.mem.len() {
                            return Err(Trap::MemoryOutOfBounds);
                        }
                        self.mem[d..de].fill(v);
                    }
                    Ins::MemoryInit(seg) => {
                        let n = pop!() as u32 as usize;
                        let s = pop!() as u32 as usize;
                        let d = pop!() as u32 as usize;
                        self.charge(n.div_ceil(64) as u64)?;
                        let src: &[u8] = if self.dropped[*seg as usize] { &[] } else { &m.data[*seg as usize].1 };
                        let se = s.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                        let de = d.checked_add(n).ok_or(Trap::MemoryOutOfBounds)?;
                        if se > src.len() || de > self.mem.len() {
                            return Err(Trap::MemoryOutOfBounds);
                        }
                        self.mem[d..de].copy_from_slice(&src[s..se]);
                    }
                    Ins::DataDrop(seg) => self.dropped[*seg as usize] = true,
                    Ins::I32Const(v) => push!(*v as u32 as u64),
                    Ins::I64Const(v) => push!(*v as u64),
                    Ins::Num(op) => {
                        let r = exec_num(*op, stack)?;
                        push!(r);
                    }
                }
                fr.pc += 1;
            }
        }
    }

    /// Branch to label `d`. Returns true when the branch leaves the function.
    fn branch(d: u32, stack: &mut Vec<u64>, labels: &mut Vec<Label>, pc: &mut usize, base: usize, results: usize) -> bool {
        let idx = labels.len() - 1 - d as usize;
        if idx == 0 {
            let vals = stack.split_off(stack.len() - results);
            stack.truncate(base);
            stack.extend(vals);
            return true;
        }
        let l = &labels[idx];
        let vals = stack.split_off(stack.len() - l.arity);
        stack.truncate(l.height);
        stack.extend(vals);
        if l.is_loop {
            *pc = l.target;
            labels.truncate(idx + 1);
        } else {
            // continue after the block's `end`; the `end` itself is not executed
            *pc = l.target + 1;
            labels.truncate(idx);
        }
        false
    }
}

fn exec_num(op: NumOp, s: &mut Vec<u64>) -> Result<u64, Trap> {
    use NumOp::*;
    let b = |x: bool| x as u64;
    Ok(match op {
        I32Eqz => b(s.pop().unwrap() as u32 == 0),
        I64Eqz => b(s.pop().unwrap() == 0),
        I32WrapI64 => s.pop().unwrap() as u32 as u64,
        I64ExtendI32S => s.pop().unwrap() as u32 as i32 as i64 as u64,
        I64ExtendI32U => s.pop().unwrap() as u32 as u64,
        I32Extend8S => s.pop().unwrap() as u8 as i8 as i32 as u32 as u64,
        I32Extend16S => s.pop().unwrap() as u16 as i16 as i32 as u32 as u64,
        I64Extend8S => s.pop().unwrap() as u8 as i8 as i64 as u64,
        I64Extend16S => s.pop().unwrap() as u16 as i16 as i64 as u64,
        I64Extend32S => s.pop().unwrap() as u32 as i32 as i64 as u64,
        I32Clz => (s.pop().unwrap() as u32).leading_zeros() as u64,
        I32Ctz => (s.pop().unwrap() as u32).trailing_zeros() as u64,
        I32Popcnt => (s.pop().unwrap() as u32).count_ones() as u64,
        I64Clz => s.pop().unwrap().leading_zeros() as u64,
        I64Ctz => s.pop().unwrap().trailing_zeros() as u64,
        I64Popcnt => s.pop().unwrap().count_ones() as u64,
        _ => {
            let y = s.pop().unwrap();
            let x = s.pop().unwrap();
            let (x32, y32) = (x as u32, y as u32);
            let (sx32, sy32) = (x32 as i32, y32 as i32);
            let (sx, sy) = (x as i64, y as i64);
            match op {
                I32Eq => b(x32 == y32), I32Ne => b(x32 != y32), I32LtS => b(sx32 < sy32), I32LtU => b(x32 < y32),
                I32GtS => b(sx32 > sy32), I32GtU => b(x32 > y32), I32LeS => b(sx32 <= sy32), I32LeU => b(x32 <= y32),
                I32GeS => b(sx32 >= sy32), I32GeU => b(x32 >= y32),
                I64Eq => b(x == y), I64Ne => b(x != y), I64LtS => b(sx < sy), I64LtU => b(x < y),
                I64GtS => b(sx > sy), I64GtU => b(x > y), I64LeS => b(sx <= sy), I64LeU => b(x <= y),
                I64GeS => b(sx >= sy), I64GeU => b(x >= y),
                I32Add => x32.wrapping_add(y32) as u64, I32Sub => x32.wrapping_sub(y32) as u64, I32Mul => x32.wrapping_mul(y32) as u64,
                I32DivS => {
                    if y32 == 0 { return Err(Trap::DivideByZero); }
                    if sx32 == i32::MIN && sy32 == -1 { return Err(Trap::IntegerOverflow); }
                    (sx32 / sy32) as u32 as u64
                }
                I32DivU => { if y32 == 0 { return Err(Trap::DivideByZero); } (x32 / y32) as u64 }
                I32RemS => { if y32 == 0 { return Err(Trap::DivideByZero); } sx32.wrapping_rem(sy32) as u32 as u64 }
                I32RemU => { if y32 == 0 { return Err(Trap::DivideByZero); } (x32 % y32) as u64 }
                I32And => (x32 & y32) as u64, I32Or => (x32 | y32) as u64, I32Xor => (x32 ^ y32) as u64,
                I32Shl => x32.wrapping_shl(y32) as u64, I32ShrS => sx32.wrapping_shr(y32) as u32 as u64, I32ShrU => x32.wrapping_shr(y32) as u64,
                I32Rotl => x32.rotate_left(y32 % 32) as u64, I32Rotr => x32.rotate_right(y32 % 32) as u64,
                I64Add => x.wrapping_add(y), I64Sub => x.wrapping_sub(y), I64Mul => x.wrapping_mul(y),
                I64DivS => {
                    if y == 0 { return Err(Trap::DivideByZero); }
                    if sx == i64::MIN && sy == -1 { return Err(Trap::IntegerOverflow); }
                    (sx / sy) as u64
                }
                I64DivU => { if y == 0 { return Err(Trap::DivideByZero); } x / y }
                I64RemS => { if y == 0 { return Err(Trap::DivideByZero); } sx.wrapping_rem(sy) as u64 }
                I64RemU => { if y == 0 { return Err(Trap::DivideByZero); } x % y }
                I64And => x & y, I64Or => x | y, I64Xor => x ^ y,
                I64Shl => x.wrapping_shl(y as u32), I64ShrS => sx.wrapping_shr(y as u32) as u64, I64ShrU => x.wrapping_shr(y as u32),
                I64Rotl => x.rotate_left((y % 64) as u32), I64Rotr => x.rotate_right((y % 64) as u32),
                _ => unreachable!(),
            }
        }
    })
}

/// Result of running a `wasm-det/1` program (spec sec. 5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    pub output: Result<Vec<u8>, Trap>,
    pub fuel_used: u64,
}

/// Execute the `wasm-det/1` ABI: `alloc(len)`, write input, `run(ptr, len)`, read output.
pub fn run(module: &Module, input: &[u8], max_fuel: u64, canonical: &dyn Fn(&[u8]) -> bool) -> RunResult {
    let mut inst = match Instance::new(module, max_fuel) {
        Ok(i) => i,
        Err(t) => return RunResult { output: Err(t), fuel_used: 0 },
    };
    let out = (|| {
        if !module.memory_exports.contains("memory") {
            return Err(Trap::BadAbi("missing memory export".into()));
        }
        let check_sig = |name: &str, params: &[ValType], results: &[ValType]| -> Result<(), Trap> {
            let f = *module.exports.get(name).ok_or_else(|| Trap::BadAbi(format!("missing export {name}")))?;
            let sig = &module.types[module.funcs[f as usize].ty].sig;
            if sig.0.as_slice() != params || sig.1.as_slice() != results {
                return Err(Trap::BadAbi(format!("wrong signature for {name}")));
            }
            Ok(())
        };
        check_sig("alloc", &[ValType::I32], &[ValType::I32])?;
        check_sig("run", &[ValType::I32, ValType::I32], &[ValType::I64])?;
        if input.len() > u32::MAX as usize {
            return Err(Trap::BadAbi("input too large".into()));
        }
        let r = inst.call_export("alloc", &[input.len() as u64])?;
        let ptr = *r.first().ok_or_else(|| Trap::BadAbi("alloc returns nothing".into()))? as u32;
        inst.write(ptr, input).map_err(|_| Trap::BadAbi("input does not fit at alloc pointer".into()))?;
        let r = inst.call_export("run", &[ptr as u64, input.len() as u64])?;
        let packed = *r.first().ok_or_else(|| Trap::BadAbi("run returns nothing".into()))?;
        let (optr, olen) = ((packed >> 32) as u32, (packed & 0xffff_ffff) as u32);
        let bytes = inst.read(optr, olen).map_err(|_| Trap::BadAbi("output lies outside memory".into()))?;
        if !canonical(&bytes) {
            return Err(Trap::NonCanonicalOutput);
        }
        Ok(bytes)
    })();
    RunResult { output: out, fuel_used: inst.fuel_used }
}
