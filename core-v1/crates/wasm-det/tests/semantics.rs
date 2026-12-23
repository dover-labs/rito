use wasm_det::{run, Instance, Module, Trap};

fn module(src: &str) -> Module {
    Module::load(&wat::parse_str(src).unwrap()).unwrap()
}

fn call(m: &Module, name: &str, args: &[u64], fuel: u64) -> (Result<Vec<u64>, Trap>, u64) {
    let mut i = Instance::new(m, fuel).unwrap();
    let r = i.call_export(name, args);
    (r, i.fuel_used)
}

#[test]
fn exact_fuel_straight_line() {
    let m = module(r#"(module (func (export "f") (result i32) i32.const 1 i32.const 2 i32.add))"#);
    // const, const, add, end
    assert_eq!(call(&m, "f", &[], 100), (Ok(vec![3]), 4));
    assert_eq!(call(&m, "f", &[], 3).0, Err(Trap::OutOfFuel));
    assert_eq!(call(&m, "f", &[], 4).0, Ok(vec![3]));
}

#[test]
fn loops_branches_and_fuel() {
    // sum 1..=n with a loop
    let m = module(
        r#"(module (func (export "sum") (param i32) (result i32) (local i32)
            block
              loop
                local.get 0
                i32.eqz
                br_if 1
                local.get 1
                local.get 0
                i32.add
                local.set 1
                local.get 0
                i32.const 1
                i32.sub
                local.set 0
                br 0
              end
            end
            local.get 1))"#,
    );
    let (r, fuel) = call(&m, "sum", &[10], 10_000);
    assert_eq!(r, Ok(vec![55]));
    // block, loop, then per iteration: 12 ops (get, eqz, br_if, get, get, add, set, get, const, sub, set, br) x 10,
    // final pass: get, eqz, br_if (taken) = 3, then local.get 1, end = 2
    assert_eq!(fuel, 2 + 12 * 10 + 3 + 2);
}

#[test]
fn if_else_and_br_table() {
    let m = module(
        r#"(module
            (func (export "sel") (param i32) (result i32)
              local.get 0
              if (result i32) i32.const 10 else i32.const 20 end)
            (func (export "tbl") (param i32) (result i32)
              block block block
                local.get 0
                br_table 0 1 2
              end i32.const 100 return
              end i32.const 200 return
              end i32.const 300))"#,
    );
    assert_eq!(call(&m, "sel", &[1], 100).0, Ok(vec![10]));
    assert_eq!(call(&m, "sel", &[0], 100).0, Ok(vec![20]));
    // then-branch: get, if, const, else, (skip) = 4, end-of-function = 1
    assert_eq!(call(&m, "sel", &[1], 100).1, 5);
    // else-branch: get, if, const, end(if), end(fn) = 5
    assert_eq!(call(&m, "sel", &[0], 100).1, 5);
    for (i, want) in [(0u64, 100u64), (1, 200), (2, 300), (7, 300)] {
        assert_eq!(call(&m, "tbl", &[i], 100).0, Ok(vec![want]));
    }
}

#[test]
fn traps_are_deterministic() {
    let m = module(
        r#"(module (memory 1 2)
            (func (export "div") (param i32 i32) (result i32) local.get 0 local.get 1 i32.div_s)
            (func (export "oob") (result i32) i32.const 65535 i32.load)
            (func (export "grow") (param i32) (result i32) local.get 0 memory.grow)
            (func (export "rec") (param i32) (result i32) local.get 0 call 3)
            (func (param i32) (result i32) local.get 0 call 3)
            (func (export "un") unreachable))"#,
    );
    assert_eq!(call(&m, "div", &[1, 0], 100).0, Err(Trap::DivideByZero));
    assert_eq!(call(&m, "div", &[0x8000_0000, 0xffff_ffff], 100).0, Err(Trap::IntegerOverflow));
    assert_eq!(call(&m, "div", &[(-7i32) as u32 as u64, 2], 100).0, Ok(vec![(-3i32) as u32 as u64]));
    assert_eq!(call(&m, "oob", &[], 100).0, Err(Trap::MemoryOutOfBounds));
    assert_eq!(call(&m, "grow", &[1], 100), (Ok(vec![1]), 1 + 1 + 1 + 1));
    assert_eq!(call(&m, "grow", &[5], 100).0, Ok(vec![0xffff_ffff]));
    assert_eq!(call(&m, "rec", &[1], u64::MAX).0, Err(Trap::CallStackExhausted));
    assert_eq!(call(&m, "un", &[], 100).0, Err(Trap::Unreachable));
}

#[test]
fn refuses_floats_imports_and_start() {
    let f = wat::parse_str(r#"(module (func (result f32) f32.const 1.0))"#).unwrap();
    assert!(Module::load(&f).is_err());
    let f = wat::parse_str(r#"(module (func (param f64)))"#).unwrap();
    assert!(Module::load(&f).is_err());
    let i = wat::parse_str(r#"(module (import "env" "x" (func)))"#).unwrap();
    assert!(Module::load(&i).is_err());
    let s = wat::parse_str(r#"(module (func) (start 0))"#).unwrap();
    assert!(Module::load(&s).is_err());
}

#[test]
fn abi_echo_and_canonical_check() {
    // alloc returns 1024; run returns (ptr << 32) | len, echoing the input.
    let m = module(
        r#"(module (memory (export "memory") 1)
            (func (export "alloc") (param i32) (result i32) i32.const 1024)
            (func (export "run") (param i32 i32) (result i64)
              local.get 0 i64.extend_i32_u i64.const 32 i64.shl
              local.get 1 i64.extend_i32_u i64.or))"#,
    );
    let canon = |b: &[u8]| b.first() == Some(&b'{');
    let r = run(&m, b"{\"a\":1}", 1000, &canon);
    assert_eq!(r.output, Ok(b"{\"a\":1}".to_vec()));
    let r = run(&m, b"[ 1 ]", 1000, &canon);
    assert_eq!(r.output, Err(Trap::NonCanonicalOutput));
}

#[test]
fn bulk_memory_costs() {
    let m = module(
        r#"(module (memory 1)
            (func (export "fill") (param i32) i32.const 0 i32.const 7 local.get 0 memory.fill)
            (func (export "copy") (param i32) i32.const 100 i32.const 0 local.get 0 memory.copy))"#,
    );
    // const, const, get, fill (+ceil(n/64)), end
    assert_eq!(call(&m, "fill", &[130], 100).1, 5 + 3);
    assert_eq!(call(&m, "fill", &[0], 100).1, 5);
    assert_eq!(call(&m, "copy", &[64], 100).1, 5 + 1);
    assert_eq!(call(&m, "fill", &[70000], 10_000).0, Err(Trap::MemoryOutOfBounds));
}

#[test]
fn value_types_globals_stack_and_abi() {
    // Reject reference types; accept typed select over integers.
    for src in [
        r#"(module (func (param externref)))"#,
        r#"(module (func (local funcref)))"#,
        r#"(module (global externref (ref.null extern)))"#,
        r#"(module (table 1 externref))"#,
        r#"(module (table 0 funcref) (table 0 funcref))"#,
    ] {
        assert!(Module::load(&wat::parse_str(src).unwrap()).is_err(), "{src}");
    }
    let m = module(r#"(module (func (export "f") (param i32) (result i32) i32.const 7 i32.const 9 local.get 0 select (result i32)))"#);
    assert_eq!(call(&m, "f", &[0], 100).0, Ok(vec![9]));
    // An i32 global initialized to -1 reads back as an unsigned 32-bit value.
    let m = module(r#"(module (global i32 (i32.const -1)) (func (export "g") (result i32) global.get 0))"#);
    assert_eq!(call(&m, "g", &[], 100).0, Ok(vec![0xffff_ffff]));
    // Locals count against the 65,536-entry value stack: 40,000 locals in each of two
    // frames exceed it when entering the second frame.
    let m = module(r#"(module
        (func $inner (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64)
                      (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64) (local i64))
        (func (export "f") call $inner))"#);
    assert_eq!(call(&m, "f", &[], 100).0, Ok(vec![]));
    let mut many = String::from("(module (func $inner");
    for _ in 0..40_000 {
        many.push_str(" (local i64)");
    }
    many.push_str(") (func (export \"f\")");
    for _ in 0..40_000 {
        many.push_str(" (local i64)");
    }
    many.push_str(" call $inner))");
    let m = module(&many);
    let (r, fuel) = call(&m, "f", &[], 100);
    assert_eq!(r, Err(Trap::ValueStackExhausted));
    assert_eq!(fuel, 1);

    // Wrong ABI signatures fail with BadAbi and zero fuel used.
    let bad_abi = module(
        r#"(module (memory (export "memory") 1)
            (func (export "alloc") (param i32) (result i32) i32.const 1024)
            (func (export "run") (param i32 i32) (result i32) i32.const 0))"#,
    );
    let r = run(&bad_abi, b"{}", 1000, &|_| true);
    assert!(matches!(r.output, Err(Trap::BadAbi(_))));
    assert_eq!(r.fuel_used, 0);

    // Function export named "memory:memory" does not satisfy memory export check.
    let fake_mem = module(
        r#"(module
            (func (export "memory:memory"))
            (func (export "alloc") (param i32) (result i32) i32.const 0)
            (func (export "run") (param i32 i32) (result i64) i64.const 0))"#,
    );
    let r = run(&fake_mem, b"{}", 1000, &|_| true);
    assert!(matches!(r.output, Err(Trap::BadAbi(_))));
    assert_eq!(r.fuel_used, 0);
}
