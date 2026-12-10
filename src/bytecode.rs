//! Binary module format and structural decoding.
//!
//! Format (all integers little-endian):
//!
//! ```text
//! magic         4 bytes  "SVM1"
//! local_count   u32
//! local_types   local_count bytes (0 = i32, 1 = f64)
//! result_count  u32
//! result_types  result_count bytes
//! code_len      u32
//! code          code_len bytes; every byte belongs to exactly one instruction
//! ```
//!
//! The file must end exactly at the end of the code section. Decoding is the
//! cheap structural gate: it validates magic, section lengths, opcode
//! availability, instruction framing and jump-target alignment. It never
//! allocates more than the declared/limited input.

use std::fmt;

pub const MAGIC: [u8; 4] = *b"SVM1";

/// Hard caps applied before any large allocation. They are *admission*
/// policy: an oversized module is rejected without being decoded.
pub const MAX_FILE_BYTES: usize = 40 * 1024 * 1024;
pub const MAX_CODE_BYTES: usize = 16 * 1024 * 1024;
/// Hard instruction-count cap. Bounds the verifier's per-instruction state
/// arrays so a maximum-size module stays inside the 96 MiB admission budget.
pub const MAX_INSTRS: usize = 2_000_000;
pub const MAX_LOCALS: usize = 1024;
pub const MAX_RESULTS: usize = 64;

/// Type tags as stored in the module header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty {
    I32 = 0,
    F64 = 1,
}

impl Ty {
    pub fn from_byte(b: u8) -> Option<Ty> {
        match b {
            0 => Some(Ty::I32),
            1 => Some(Ty::F64),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Ty::I32 => "i32",
            Ty::F64 => "f64",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Nop,
    Drop,
    Dup,
    Swap,
    ConstI32,
    ConstF64,
    AddI32,
    AddF64,
    LocalGet,
    LocalSet,
    /// Unconditional jump; arg is an instruction index.
    Jump,
    /// Pop i32; jump when non-zero. arg is an instruction index.
    JumpIf,
    /// End of function.
    Ret,
}

impl Op {
    pub fn from_byte(b: u8) -> Option<Op> {
        Some(match b {
            0x00 => Op::Nop,
            0x01 => Op::Drop,
            0x02 => Op::Dup,
            0x03 => Op::Swap,
            0x04 => Op::ConstI32,
            0x05 => Op::ConstF64,
            0x06 => Op::AddI32,
            0x07 => Op::AddF64,
            0x08 => Op::LocalGet,
            0x09 => Op::LocalSet,
            0x0A => Op::Jump,
            0x0B => Op::JumpIf,
            0x0C => Op::Ret,
            _ => return None,
        })
    }

    /// Total encoded size in bytes (opcode included).
    pub fn encoded_len(self) -> usize {
        match self {
            Op::ConstI32 => 5, // byte + i32
            Op::ConstF64 => 9, // byte + f64 bit pattern
            Op::LocalGet | Op::LocalSet | Op::Jump | Op::JumpIf => 5, // byte + u32
            _ => 1,
        }
    }

    pub fn has_arg(self) -> bool {
        self.encoded_len() > 1
    }

    /// True when control cannot fall through to the next instruction.
    pub fn is_terminator(self) -> bool {
        matches!(self, Op::Jump | Op::Ret)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Instr {
    pub op: Op,
    /// Raw immediate. For jumps this is translated to an instruction index
    /// during decoding; for i32 consts the bit pattern; for locals the index.
    pub arg: u32,
    /// High half of the immediate, used only by 64-bit float constants.
    pub arg_hi: u32,
    /// Byte offset of the opcode inside the code section.
    pub offset: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
    FileTooLarge { size: usize },
    TruncatedHeader,
    BadMagic,
    U32Count(u32),
    InvalidLocalType { index: u32, byte: u8 },
    InvalidResultType { index: u32, byte: u8 },
    CodeTooLarge { bytes: u32 },
    SectionLengthMismatch { declared: u32, actual: usize },
    TrailingBytes { extra: usize },
    UnknownOpcode { offset: u32, byte: u8 },
    TruncatedInstruction { offset: u32, op: Op },
    JumpTargetNotBoundary { offset: u32, target: u32 },
    JumpTargetOutOfRange { offset: u32, target: u32 },
    EmptyCode,
    TooManyInstrs { count: usize },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::FileTooLarge { size } => {
                write!(f, "module file is {size} bytes, limit is {MAX_FILE_BYTES}")
            }
            DecodeError::TruncatedHeader => write!(f, "truncated header"),
            DecodeError::BadMagic => write!(f, "bad magic (expected SVM1)"),
            DecodeError::U32Count(n) => write!(f, "invalid count {n}"),
            DecodeError::InvalidLocalType { index, byte } => {
                write!(f, "local {index} has invalid type byte {byte}")
            }
            DecodeError::InvalidResultType { index, byte } => {
                write!(f, "result {index} has invalid type byte {byte}")
            }
            DecodeError::CodeTooLarge { bytes } => {
                write!(f, "code section is {bytes} bytes, limit is {MAX_CODE_BYTES}")
            }
            DecodeError::SectionLengthMismatch { declared, actual } => {
                write!(f, "declared code length {declared}, actual {actual}")
            }
            DecodeError::TrailingBytes { extra } => {
                write!(f, "{extra} trailing byte(s) after the last instruction")
            }
            DecodeError::UnknownOpcode { offset, byte } => {
                write!(f, "unknown opcode 0x{byte:02x} at byte {offset}")
            }
            DecodeError::TruncatedInstruction { offset, op } => {
                write!(f, "instruction {op:?} at byte {offset} runs past end of code")
            }
            DecodeError::JumpTargetNotBoundary { offset, target } => {
                write!(f, "jump at byte {offset} targets {target}, not an instruction start")
            }
            DecodeError::JumpTargetOutOfRange { offset, target } => {
                write!(f, "jump at byte {offset} targets {target}, outside the code section")
            }
            DecodeError::EmptyCode => write!(f, "empty code section"),
            DecodeError::TooManyInstrs { count } => write!(f, "too many instructions ({count})"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A structurally decoded module. No stack-type checking has happened yet.
#[derive(Clone, Debug)]
pub struct Module {
    pub locals: Vec<Ty>,
    pub results: Vec<Ty>,
    pub code: Vec<u8>,
    pub instrs: Vec<Instr>,
}

impl Module {
    /// Byte offset of the first instruction; the decoder rejects empty code.
    pub fn entry(&self) -> usize {
        0
    }
}

fn read_u32(buf: &[u8], pos: usize) -> Result<u32, DecodeError> {
    if pos + 4 > buf.len() {
        return Err(DecodeError::TruncatedHeader);
    }
    Ok(u32::from_le_bytes([
        buf[pos],
        buf[pos + 1],
        buf[pos + 2],
        buf[pos + 3],
    ]))
}

fn read_types(buf: &[u8], pos: &mut usize, count: u32, what: &str) -> Result<Vec<Ty>, DecodeError> {
    if count as usize > if what == "local" { MAX_LOCALS } else { MAX_RESULTS } {
        return Err(DecodeError::U32Count(count));
    }
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let b = *buf.get(*pos).ok_or(DecodeError::TruncatedHeader)?;
        let ty = Ty::from_byte(b).ok_or(if what == "local" {
            DecodeError::InvalidLocalType { index: i, byte: b }
        } else {
            DecodeError::InvalidResultType { index: i, byte: b }
        })?;
        out.push(ty);
        *pos += 1;
    }
    Ok(out)
}

/// Decode a module under the structural admission policy.
pub fn decode(file: &[u8]) -> Result<Module, DecodeError> {
    if file.len() > MAX_FILE_BYTES {
        return Err(DecodeError::FileTooLarge { size: file.len() });
    }
    if file.len() < 4 || file[..4] != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    let mut pos = 4;
    let nlocals = read_u32(file, pos)?;
    pos += 4;
    let locals = read_types(file, &mut pos, nlocals, "local")?;
    let nresults = read_u32(file, pos)?;
    pos += 4;
    let results = read_types(file, &mut pos, nresults, "result")?;
    let code_len = read_u32(file, pos)?;
    pos += 4;
    if code_len as usize > MAX_CODE_BYTES {
        return Err(DecodeError::CodeTooLarge { bytes: code_len });
    }
    let code_end = pos
        .checked_add(code_len as usize)
        .ok_or(DecodeError::TruncatedHeader)?;
    if code_end > file.len() {
        return Err(DecodeError::SectionLengthMismatch {
            declared: code_len,
            actual: file.len().saturating_sub(pos),
        });
    }
    let code = &file[pos..code_end];
    let extra = file.len() - code_end;
    if extra != 0 {
        return Err(DecodeError::TrailingBytes { extra });
    }
    if code.is_empty() {
        return Err(DecodeError::EmptyCode);
    }

    // Opcode framing. Every byte belongs to exactly one instruction, so this
    // pass also proves that no jump can land mid-instruction: a jump target
    // must be one of the recorded start offsets.
    //
    // Capacity is capped by `MAX_INSTRS`; a module whose framable instruction
    // count would exceed the cap is rejected as soon as the cap is hit, so a
    // hostile header cannot force a large allocation.
    let cap = core::cmp::min(code.len() / 2 + 1, MAX_INSTRS);
    let mut instrs: Vec<Instr> = Vec::with_capacity(cap);
    let mut off = 0usize;
    while off < code.len() {
        let byte = code[off];
        let op = Op::from_byte(byte)
            .ok_or(DecodeError::UnknownOpcode { offset: off as u32, byte })?;
        let len = op.encoded_len();
        if off + len > code.len() {
            return Err(DecodeError::TruncatedInstruction {
                offset: off as u32,
                op,
            });
        }
        if instrs.len() >= MAX_INSTRS {
            return Err(DecodeError::TooManyInstrs {
                count: instrs.len(),
            });
        }
        let (arg, arg_hi) = if op == Op::ConstF64 {
            let lo = read_u32(code, off + 1).map_err(|_| DecodeError::TruncatedInstruction {
                offset: off as u32,
                op,
            })?;
            let hi = read_u32(code, off + 5).map_err(|_| DecodeError::TruncatedInstruction {
                offset: off as u32,
                op,
            })?;
            (lo, hi)
        } else if op.has_arg() {
            let raw = read_u32(code, off + 1).map_err(|_| DecodeError::TruncatedInstruction {
                offset: off as u32,
                op,
            })?;
            (raw, 0)
        } else {
            (0, 0)
        };
        instrs.push(Instr {
            op,
            arg,
            arg_hi,
            offset: off as u32,
        });
        off += len;
    }
    debug_assert_eq!(off, code.len(), "framing must consume code exactly");

    // Second pass: jump immediates are absolute byte offsets in the module;
    // translate them to instruction indices. Binary search over the recorded
    // start offsets rejects both out-of-range and mid-instruction targets.
    for i in 0..instrs.len() {
        if matches!(instrs[i].op, Op::Jump | Op::JumpIf) {
            let target = instrs[i].arg;
            if target as usize >= code.len() {
                return Err(DecodeError::JumpTargetOutOfRange {
                    offset: instrs[i].offset,
                    target,
                });
            }
            match instrs[..].binary_search_by_key(&target, |ins| ins.offset) {
                Ok(idx) => instrs[i].arg = idx as u32,
                Err(_) => {
                    return Err(DecodeError::JumpTargetNotBoundary {
                        offset: instrs[i].offset,
                        target,
                    })
                }
            }
        }
    }

    Ok(Module {
        locals,
        results,
        code: code.to_vec(),
        instrs,
    })
}
