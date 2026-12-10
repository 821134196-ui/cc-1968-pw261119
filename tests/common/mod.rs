//! Tiny builder for test modules. Produces the binary format directly so
//! tests exercise the same path as untrusted uploads.

use stack_market::bytecode::{Module, Ty};

pub struct Asm {
    pub locals: Vec<Ty>,
    pub results: Vec<Ty>,
    code: Vec<u8>,
}

impl Asm {
    pub fn new() -> Asm {
        Asm {
            locals: Vec::new(),
            results: Vec::new(),
            code: Vec::new(),
        }
    }

    pub fn local(mut self, n: usize, ty: Ty) -> Asm {
        self.locals.extend(std::iter::repeat(ty).take(n));
        self
    }

    /// Declare results bottom-to-top.
    pub fn result(mut self, ty: Ty) -> Asm {
        self.results.push(ty);
        self
    }

    fn op(&mut self, b: u8) -> &mut Asm {
        self.code.push(b);
        self
    }

    pub fn nop(&mut self) -> &mut Asm {
        self.op(0x00)
    }
    pub fn drop(&mut self) -> &mut Asm {
        self.op(0x01)
    }
    pub fn const_i32(&mut self, v: i32) -> &mut Asm {
        self.op(0x04);
        self.code.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn const_f64(&mut self, v: f64) -> &mut Asm {
        self.op(0x05);
        self.code.extend_from_slice(&v.to_bits().to_le_bytes());
        self
    }
    pub fn add_i32(&mut self) -> &mut Asm {
        self.op(0x06)
    }
    pub fn add_f64(&mut self) -> &mut Asm {
        self.op(0x07)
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
    /// Absolute byte offset of the next instruction.
    pub fn here(&self) -> u32 {
        self.code.len() as u32
    }
    pub fn jump(&mut self, target: u32) -> &mut Asm {
        self.op(0x0A);
        self.code.extend_from_slice(&target.to_le_bytes());
        self
    }
    pub fn jump_if(&mut self, target: u32) -> &mut Asm {
        self.op(0x0B);
        self.code.extend_from_slice(&target.to_le_bytes());
        self
    }
    pub fn ret(&mut self) -> &mut Asm {
        self.op(0x0C)
    }
    pub fn raw(&mut self, bytes: &[u8]) -> &mut Asm {
        self.code.extend_from_slice(bytes);
        self
    }

    pub fn code(&self) -> &[u8] {
        &self.code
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

    pub fn module(&self) -> Module {
        stack_market::decode(&self.bytes()).expect("test module decodes")
    }
}

pub fn assert_accepted(bytes: &[u8]) -> stack_market::verify::Verification {
    match stack_market::admit(bytes) {
        stack_market::Admission::Accepted { verification } => verification,
        other => panic!("expected acceptance, got: {}", other.reason()),
    }
}

pub fn assert_rejected(bytes: &[u8], want: stack_market::verify::Code) {
    match stack_market::admit(bytes) {
        stack_market::Admission::RejectedStack(e) => assert_eq!(e.code, want, "{}", e),
        stack_market::Admission::RejectedStructural(e) => {
            panic!("expected stack rejection {want:?}, got structural: {e}")
        }
        stack_market::Admission::Accepted { .. } => {
            panic!("expected stack rejection {want:?}, module was accepted")
        }
    }
}

pub fn assert_structural(bytes: &[u8]) -> stack_market::bytecode::DecodeError {
    match stack_market::admit(bytes) {
        stack_market::Admission::RejectedStructural(e) => e,
        other => panic!("expected structural rejection, got: {}", other.reason()),
    }
}
