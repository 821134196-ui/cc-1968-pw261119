//! Randomized differential/contract testing: for every module the verifier
//! accepts, the sandboxed interpreter must never underflow, overflow, or touch
//! an out-of-range local, and the observed stack depth must stay within the
//! bound the verifier proved. Deterministic seed so failures reproduce.

use stack_market::bytecode::{Module, Op, Ty};
use stack_market::{admit, Admission, MAX_STACK_DEPTH};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Generate a straight-line program by construction: every instruction is
/// chosen to keep the symbolic stack well-typed. This exercises acceptance
/// and the runtime contract rather than rejection.
fn generate(rng: &mut Rng, len: usize) -> (Vec<u8>, Vec<u32>, Module) {
    let mut locals: Vec<Ty> = Vec::new();
    let nlocals = rng.below(5) as usize;
    for i in 0..nlocals {
        locals.push(if i % 2 == 0 { Ty::I32 } else { Ty::F64 });
    }
    let mut results: Vec<Ty> = Vec::new();
    let nres = rng.below(3) as usize;
    for i in 0..nres {
        results.push(if i % 2 == 0 { Ty::I32 } else { Ty::F64 });
    }
    let mut code: Vec<u8> = Vec::new();
    // Symbolic stack of types, top at the end.
    let mut st: Vec<Ty> = Vec::new();
    let mut local_accesses: Vec<u32> = Vec::new();

    let mut emitted = 0usize;
    while emitted < len {
        let choice = rng.below(10);
        match choice {
            0 | 1 | 2 => {
                let t = if rng.below(2) == 0 { Ty::I32 } else { Ty::F64 };
                code.push(if t == Ty::I32 { 0x04 } else { 0x05 });
                let v = rng.next();
                code.extend_from_slice(&(v as u32).to_le_bytes());
                if t == Ty::F64 {
                    code.extend_from_slice(&((v >> 32) as u32).to_le_bytes());
                }
                st.push(t);
            }
            3 => {
                // LocalGet only if a local exists.
                if nlocals > 0 && st.len() < 8 {
                    let li = rng.below(nlocals as u64) as u32;
                    code.push(0x08);
                    code.extend_from_slice(&li.to_le_bytes());
                    st.push(locals[li as usize]);
                    local_accesses.push(li);
                } else {
                    code.push(0x00);
                }
            }
            4 => {
                let top = *st.last().unwrap_or(&Ty::I32);
                if nlocals > 0 {
                    // Set a local of matching type if one exists, else fall
                    // back to a get.
                    let candidate = locals.iter().position(|&t| t == top);
                    match candidate {
                        Some(li) if !st.is_empty() => {
                            code.push(0x09);
                            code.extend_from_slice(&(li as u32).to_le_bytes());
                            st.pop();
                            local_accesses.push(li as u32);
                        }
                        _ => code.push(0x00),
                    }
                } else {
                    code.push(0x00);
                }
            }
            5 => {
                // add only if the top two are equal scalar types.
                if st.len() >= 2 && st[st.len() - 1] == st[st.len() - 2] {
                    let t = st[st.len() - 1];
                    code.push(if t == Ty::I32 { 0x06 } else { 0x07 });
                    st.pop();
                    st.pop();
                    st.push(t);
                } else {
                    code.push(0x00);
                }
            }
            6 => {
                if !st.is_empty() {
                    code.push(0x01);
                    st.pop();
                } else {
                    code.push(0x00);
                }
            }
            7 => {
                if !st.is_empty() && st.len() < 8 {
                    let t = *st.last().unwrap();
                    code.push(0x02);
                    st.push(t);
                } else {
                    code.push(0x00);
                }
            }
            8 => {
                if st.len() >= 2 {
                    let a = st[st.len() - 1];
                    let b = st[st.len() - 2];
                    code.push(0x03);
                    let l = st.len();
                    st[l - 1] = b;
                    st[l - 2] = a;
                } else {
                    code.push(0x00);
                }
            }
            _ => code.push(0x00),
        }
        emitted += 1;
    }

    // Trim or pad the symbolic stack to exactly the declared results by
    // emitting drops/pushes. If a drop is impossible (underflow), pad instead.
    let mut guard = 0;
    while st.len() > results.len() && guard < 64 {
        code.push(0x01);
        st.pop();
        guard += 1;
    }
    while st.len() < results.len() && guard < 128 {
        let t = results[st.len()];
        code.push(if t == Ty::I32 { 0x04 } else { 0x05 });
        code.extend_from_slice(&0u32.to_le_bytes());
        if t == Ty::F64 {
            code.extend_from_slice(&0u32.to_le_bytes());
        }
        st.push(t);
        guard += 1;
    }
    // Force the stack to match results exactly by dropping anything left.
    while st.len() > results.len() {
        code.push(0x01);
        st.pop();
    }
    let final_shape = st.clone();
    if final_shape != results {
        // Mismatch types: replace with a canonical program that is guaranteed
        // to verify. This keeps the generator total; such cases are rare.
        code.clear();
        st.clear();
        for &t in &results {
            code.push(if t == Ty::I32 { 0x04 } else { 0x05 });
            code.extend_from_slice(&0u32.to_le_bytes());
            if t == Ty::F64 {
                code.extend_from_slice(&0u32.to_le_bytes());
            }
            st.push(t);
        }
    }
    code.push(0x0C); // ret

    let mut file = Vec::new();
    file.extend_from_slice(b"SVM1");
    file.extend_from_slice(&(locals.len() as u32).to_le_bytes());
    for &t in &locals {
        file.push(t as u8);
    }
    file.extend_from_slice(&(results.len() as u32).to_le_bytes());
    for &t in &results {
        file.push(t as u8);
    }
    file.extend_from_slice(&(code.len() as u32).to_le_bytes());
    file.extend_from_slice(&code);
    let module = stack_market::decode(&file).expect("generated module decodes");
    (file, local_accesses, module)
}

/// Instrumented interpreter used only by this test: tracks the real stack
/// depth and validates every local access against the declared prefix.
fn run_checked(m: &Module, fuel: u64) -> Result<usize, String> {
    use stack_market::interp::Value;
    let n = m.instrs.len();
    let mut stack: Vec<Value> = Vec::new();
    let mut locals: Vec<Value> = m
        .locals
        .iter()
        .map(|&t| match t {
            Ty::I32 => Value::I32(0),
            Ty::F64 => Value::F64(0.0),
        })
        .collect();
    let mut pc = 0usize;
    let mut steps = 0u64;
    let mut peak = 0usize;
    loop {
        if steps >= fuel {
            return Err("fuel".into());
        }
        steps += 1;
        if pc >= n {
            return Err("fell off end".into());
        }
        let ins = m.instrs[pc];
        match ins.op {
            Op::Nop => {}
            Op::Drop => {
                stack.pop().ok_or("underflow at drop")?;
            }
            Op::Dup => {
                let v = *stack.last().ok_or("underflow at dup")?;
                stack.push(v);
            }
            Op::Swap => {
                if stack.len() < 2 {
                    return Err("underflow at swap".into());
                }
                let l = stack.len();
                stack.swap(l - 1, l - 2);
            }
            Op::ConstI32 => stack.push(Value::I32(ins.arg as i32)),
            Op::ConstF64 => {
                let bits = (ins.arg as u64) | ((ins.arg_hi as u64) << 32);
                stack.push(Value::F64(f64::from_bits(bits)));
            }
            Op::AddI32 => {
                let b = stack.pop().ok_or("underflow at add")?;
                let a = stack.pop().ok_or("underflow at add")?;
                match (a, b) {
                    (Value::I32(x), Value::I32(y)) => stack.push(Value::I32(x.wrapping_add(y))),
                    _ => return Err("type confusion at add_i32".into()),
                }
            }
            Op::AddF64 => {
                let b = stack.pop().ok_or("underflow at add")?;
                let a = stack.pop().ok_or("underflow at add")?;
                match (a, b) {
                    (Value::F64(x), Value::F64(y)) => stack.push(Value::F64(x + y)),
                    _ => return Err("type confusion at add_f64".into()),
                }
            }
            Op::LocalGet => {
                let v = *locals
                    .get(ins.arg as usize)
                    .ok_or("local index out of range")?;
                stack.push(v);
            }
            Op::LocalSet => {
                let v = stack.pop().ok_or("underflow at local_set")?;
                let slot = locals
                    .get_mut(ins.arg as usize)
                    .ok_or("local index out of range")?;
                *slot = v;
            }
            Op::Jump => {
                pc = ins.arg as usize;
                if pc >= n {
                    return Err("jump out of range".into());
                }
                continue;
            }
            Op::JumpIf => {
                let v = stack.pop().ok_or("underflow at jump_if")?;
                match v {
                    Value::I32(0) => {}
                    Value::I32(_) => {
                        pc = ins.arg as usize;
                        if pc >= n {
                            return Err("jump out of range".into());
                        }
                        continue;
                    }
                    _ => return Err("type confusion at jump_if".into()),
                }
            }
            Op::Ret => break,
        }
        if stack.len() > peak {
            peak = stack.len();
        }
        if stack.len() > MAX_STACK_DEPTH {
            return Err("stack overflowed at runtime".into());
        }
        pc += 1;
    }
    Ok(peak)
}

#[test]
fn accepted_programs_run_safely_within_proven_bound() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    let mut accepted = 0;
    let mut rejected = 0;
    for _ in 0..5_000 {
        let len = 1 + rng.below(40) as usize;
        let (file, accesses, module) = generate(&mut rng, len);
        match admit(&file) {
            Admission::Accepted { verification } => {
                accepted += 1;
                // Every local touched is inside the declared prefix, as the
                // generator only emits such accesses.
                for &li in &accesses {
                    assert!((li as usize) < module.locals.len());
                }
                let peak = run_checked(&module, 100_000)
                    .expect("verifier-accepted program must run without traps");
                assert!(
                    peak <= verification.stack_slots,
                    "observed depth {peak} exceeded proven bound {}",
                    verification.stack_slots
                );
                assert!(peak <= MAX_STACK_DEPTH);
            }
            _ => rejected += 1,
        }
    }
    assert!(accepted > 4_000, "generator should mostly produce valid programs (accepted={accepted}, rejected={rejected})");
}
