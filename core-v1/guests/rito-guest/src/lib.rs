//! Guest support for `wasm-det/1` (Rito core spec sec. 5.3): a bump allocator, the ABI
//! (`alloc`, `run`) and strict canonical JSON (Envelope sec. 2) without floating point.
#![no_std]
extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};

// Allocator: bump allocation over memory grown on demand. Programs are short-lived.

pub struct Bump;
static mut NEXT: usize = 0;

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        extern "C" {
            static __heap_base: u8;
        }
        if NEXT == 0 {
            NEXT = core::ptr::addr_of!(__heap_base) as usize;
        }
        let start = (NEXT + l.align() - 1) & !(l.align() - 1);
        let end = start + l.size();
        let have = core::arch::wasm32::memory_size(0) * 65536;
        if end > have {
            let pages = (end - have + 65535) / 65536;
            if core::arch::wasm32::memory_grow(0, pages) == usize::MAX {
                return core::ptr::null_mut();
            }
        }
        NEXT = end;
        start as *mut u8
    }
    unsafe fn dealloc(&self, _p: *mut u8, _l: Layout) {}
}

/// Pack an output slice for the ABI: `(ptr << 32) | len`.
pub fn pack(out: Vec<u8>) -> i64 {
    let len = out.len();
    let ptr = out.leak().as_ptr() as usize;
    ((ptr as i64) << 32) | (len as i64)
}

/// Define the `alloc` and `run` exports for a program `fn(Value) -> Result<Value, String>`.
#[macro_export]
macro_rules! program {
    ($f:path) => {
        #[global_allocator]
        static ALLOC: $crate::Bump = $crate::Bump;

        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo) -> ! {
            core::arch::wasm32::unreachable()
        }

        #[no_mangle]
        pub extern "C" fn alloc(len: i32) -> i32 {
            let mut v = alloc::vec::Vec::<u8>::with_capacity(len as usize);
            let p = v.as_mut_ptr() as i32;
            core::mem::forget(v);
            p
        }

        #[no_mangle]
        pub extern "C" fn run(ptr: i32, len: i32) -> i64 {
            let input = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
            let out = match $crate::parse(input) {
                Some(v) => match $f(v) {
                    Ok(o) => o,
                    Err(e) => $crate::error(&e),
                },
                None => $crate::error("input is not strict JSON"),
            };
            $crate::pack($crate::canonical(&out))
        }
    };
}

// JSON

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Value>),
    Obj(BTreeMap<String, Value>),
}

impl Value {
    pub fn get(&self, k: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.get(k),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }
}

pub fn obj(pairs: &[(&str, Value)]) -> Value {
    Value::Obj(pairs.iter().map(|(k, v)| (String::from(*k), v.clone())).collect())
}

pub fn s(x: &str) -> Value {
    Value::Str(String::from(x))
}

pub fn error(msg: &str) -> Value {
    obj(&[("error", s(msg))])
}

const MAX_SAFE: i64 = (1i64 << 53) - 1;

/// Strict parse (Envelope sec. 2.6). Returns None on any violation.
pub fn parse(b: &[u8]) -> Option<Value> {
    let text = core::str::from_utf8(b).ok()?;
    if text.starts_with('\u{feff}') {
        return None;
    }
    let mut p = P { s: text.as_bytes(), i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    (p.i == p.s.len()).then_some(v)
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn lit(&mut self, l: &[u8], v: Value) -> Option<Value> {
        if self.s[self.i..].starts_with(l) {
            self.i += l.len();
            Some(v)
        } else {
            None
        }
    }
    fn value(&mut self, d: usize) -> Option<Value> {
        if d > 128 {
            return None;
        }
        match self.peek()? {
            b'n' => self.lit(b"null", Value::Null),
            b't' => self.lit(b"true", Value::Bool(true)),
            b'f' => self.lit(b"false", Value::Bool(false)),
            b'"' => self.string().map(Value::Str),
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.i += 1;
                    return Some(Value::Arr(a));
                }
                loop {
                    self.ws();
                    a.push(self.value(d + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(Value::Arr(a));
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut m = BTreeMap::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.i += 1;
                    return Some(Value::Obj(m));
                }
                loop {
                    self.ws();
                    if self.peek()? != b'"' {
                        return None;
                    }
                    let k = self.string()?;
                    if !k.is_ascii() {
                        return None;
                    }
                    self.ws();
                    if self.peek()? != b':' {
                        return None;
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value(d + 1)?;
                    if m.insert(k, v).is_some() {
                        return None;
                    }
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(Value::Obj(m));
                        }
                        _ => return None,
                    }
                }
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }
    fn number(&mut self) -> Option<Value> {
        let st = self.i;
        let neg = self.peek() == Some(b'-');
        if neg {
            self.i += 1;
        }
        match self.peek()? {
            b'0' => {
                self.i += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return None;
                }
            }
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
            return None;
        }
        let t = &self.s[st..self.i];
        if t == b"-0" || t.len() > 17 {
            return None;
        }
        let mut n: i64 = 0;
        for &c in &t[neg as usize..] {
            n = n * 10 + (c - b'0') as i64;
        }
        if n > MAX_SAFE {
            return None;
        }
        Some(Value::Int(if neg { -n } else { n }))
    }
    fn hex4(&mut self) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.peek()?;
            self.i += 1;
            v = v * 16
                + match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    b'A'..=b'F' => c - b'A' + 10,
                    _ => return None,
                } as u32;
        }
        Some(v)
    }
    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if !self.s[self.i..].starts_with(b"\\u") {
                                    return None;
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return None;
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp)?);
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                _ => {
                    let len = match c {
                        0..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    out.push_str(core::str::from_utf8(&self.s[self.i..self.i + len]).ok()?);
                    self.i += len;
                }
            }
        }
    }
}

/// Canonical bytes (Envelope sec. 2.2).
pub fn canonical(v: &Value) -> Vec<u8> {
    let mut o = Vec::new();
    write(v, &mut o);
    o
}

fn write(v: &Value, o: &mut Vec<u8>) {
    match v {
        Value::Null => o.extend_from_slice(b"null"),
        Value::Bool(true) => o.extend_from_slice(b"true"),
        Value::Bool(false) => o.extend_from_slice(b"false"),
        Value::Int(n) => write_int(*n, o),
        Value::Str(s) => write_str(s, o),
        Value::Arr(a) => {
            o.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    o.push(b',');
                }
                write(x, o);
            }
            o.push(b']');
        }
        Value::Obj(m) => {
            o.push(b'{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    o.push(b',');
                }
                write_str(k, o);
                o.push(b':');
                write(x, o);
            }
            o.push(b'}');
        }
    }
}

fn write_int(n: i64, o: &mut Vec<u8>) {
    if n == 0 {
        o.push(b'0');
        return;
    }
    if n < 0 {
        o.push(b'-');
    }
    let mut u = n.unsigned_abs();
    let mut buf = [0u8; 20];
    let mut i = 20;
    while u > 0 {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    o.extend_from_slice(&buf[i..]);
}

fn write_str(s: &str, o: &mut Vec<u8>) {
    const H: &[u8; 16] = b"0123456789abcdef";
    o.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => o.extend_from_slice(b"\\\""),
            '\\' => o.extend_from_slice(b"\\\\"),
            '\u{8}' => o.extend_from_slice(b"\\b"),
            '\u{c}' => o.extend_from_slice(b"\\f"),
            '\n' => o.extend_from_slice(b"\\n"),
            '\r' => o.extend_from_slice(b"\\r"),
            '\t' => o.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                o.extend_from_slice(b"\\u00");
                o.push(H[(c as usize) >> 4]);
                o.push(H[(c as usize) & 15]);
            }
            c => {
                let mut b = [0u8; 4];
                o.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
        }
    }
    o.push(b'"');
}

// Amounts: base-unit decimal strings without fraction (Rito sec. 2), as u128.

pub fn amount(v: &Value) -> Option<u128> {
    let t = v.as_str()?;
    let b = t.as_bytes();
    if b.is_empty() || b.len() > 24 || (b.len() > 1 && b[0] == b'0') || !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut n: u128 = 0;
    for &c in b {
        n = n * 10 + (c - b'0') as u128;
    }
    Some(n)
}

pub fn amount_value(mut n: u128) -> Value {
    if n == 0 {
        return s("0");
    }
    let mut buf = [0u8; 40];
    let mut i = 40;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    Value::Str(String::from(core::str::from_utf8(&buf[i..]).unwrap()))
}
