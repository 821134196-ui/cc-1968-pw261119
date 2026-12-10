//! Deterministic generator for large, well-formed modules used by the
//! performance gate.
//!
//! The generated program is a long linear run of straight-line instructions
//! with a live stack depth of at most four slots, followed by a `ret` whose
//! stack matches the declared result. It is exactly `n` instructions long,
//! which lets the harness assert the verifier's throughput per instruction.

use crate::bytecode::Ty;

pub struct Asm {
    pub locals: Vec<Ty>,
    pub results: Vec<Ty>,
    code: Vec<u8>,
}

impl Asm {
    pub fn new() -> Asm {
        Asm {
            locals: vec![Ty::I32; 4],
            results: vec![Ty::I32],
            code: Vec::new(),
        }
    }

    fn op(&mut self, b: u8) -> &mut Asm {
        self.code.push(b);
        self
    }

    pub fn const_i32(&mut self, v: i32) -> &mut Asm {
        self.op(0x04);
        self.code.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn add_i32(&mut self) -> &mut Asm {
        self.op(0x06)
    }

    pub fn local_get(&mut self, i: u32) -> &mut Asm {
        self.op(0x08);
        self.code.extend_from_slice(&i.to_le_bytes());
        self
    }

    pub fn local_set(&mut self, i: u32) -> &mut Asm {
        self.op(0x09);
        self.code.extend_from_slice(&i.to_le_bytes());
        self
    }

    pub fn nop(&mut self) -> &mut Asm {
        self.op(0x00)
    }

    pub fn dup(&mut self) -> &mut Asm {
        self.op(0x02)
    }

    pub fn drop(&mut self) -> &mut Asm {
        self.op(0x01)
    }

    pub fn ret(&mut self) -> &mut Asm {
        self.op(0x0C)
    }

    pub fn instr_count(&self) -> usize {
        // The generator only emits fixed-width encodings, so count opcodes by
        // walking the buffer. Cheap and exact.
        let mut n = 0;
        let mut off = 0;
        while off < self.code.len() {
            let b = self.code[off];
            let len = match b {
                0x04 => 5,
                0x05 => 9,
                0x08 | 0x09 | 0x0A | 0x0B => 5,
                _ => 1,
            };
            n += 1;
            off += len;
        }
        n
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"SVM1");
        out.extend_from_slice(&(self.locals.len() as u32).to_le_bytes());
        for &t in &self.locals {
            out.push(t as u8);
        }
        out.extend_from_slice(&(self.results.len() as u32).to_le_bytes());
        for &t in &self.results {
            out.push(t as u8);
        }
        out.extend_from_slice(&(self.code.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.code);
        out
    }
}

/// Build a module with exactly `n` instructions, ending in a `ret` that
/// leaves one i32 (the declared result).
///
/// Pattern per 8 instructions keeps depth within 0..=3:
/// `const, dup, add, drop, const, local_set, local_get, drop`.
/// The final `const_i32; ret` pair occupies the last two instruction slots.
pub fn linear_module(n: usize) -> Asm {
    assert!(n >= 12);
    let mut a = Asm::new();
    let body = n - 2; // reserve the final const + ret pair
    let mut emitted = 0usize;
    while emitted + 8 <= body {
        a.const_i32(emitted as i32);
        a.dup();
        a.add_i32();
        a.drop();
        a.const_i32(emitted as i32 + 1);
        a.local_set(0);
        a.local_get(0);
        a.drop();
        emitted += 8;
    }
    while emitted < body {
        a.nop();
        emitted += 1;
    }
    a.const_i32(n as i32);
    a.ret();
    let count = a.instr_count();
    assert_eq!(count, n, "generator must emit exactly {n} instructions");
    a
}

