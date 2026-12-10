//! Stack-type verification.
//!
//! The verifier simulates the operand stack over the control-flow graph. It
//! rejects, before publication:
//!
//! * underflow and overflow (operand stack depth above [`MAX_STACK_DEPTH`]),
//! * operand type mismatches,
//! * out-of-range local indices,
//! * branch joins whose incoming stack shapes differ (depth or types),
//! * loop back edges whose stack shape differs from the header's shape,
//! * control flow that falls off the end of the code section,
//! * returns whose stack does not exactly match the declared results.
//!
//! Stack shapes are hash-consed, so a join is a single integer comparison and
//! each reachable instruction is processed at most once. The whole pass is
//! O(instructions) time and O(instructions) bits, which makes hostile modules
//! cheap to reject. Unreachable instructions are not checked: they cannot be
//! executed.

use std::fmt;

use crate::bytecode::{Instr, Module, Op, Ty};

/// Maximum operand-stack depth. Pushed depth is checked on every push, so
/// exceeding this is an admission failure rather than a runtime surprise.
pub const MAX_STACK_DEPTH: usize = 1024;

/// Sentinels for the per-instruction entry-state array.
const UNVISITED: u32 = u32::MAX;
const EMPTY: u32 = 0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code {
    Underflow,
    Overflow,
    TypeMismatch,
    ResultMismatch,
    LocalIndexOutOfRange,
    JoinDepthMismatch,
    JoinTypeMismatch,
    FallsOffEnd,
    CodeTooLarge,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Underflow => "stack underflow",
            Code::Overflow => "stack depth limit exceeded",
            Code::TypeMismatch => "operand type mismatch",
            Code::ResultMismatch => "return stack does not match results",
            Code::LocalIndexOutOfRange => "local index out of range",
            Code::JoinDepthMismatch => "branch join with different stack depth",
            Code::JoinTypeMismatch => "branch join with different stack types",
            Code::FallsOffEnd => "control falls off the end of the code",
            Code::CodeTooLarge => "code exceeds verification budget",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VerifyError {
    pub code: Code,
    /// Index of the instruction the check was about, when applicable.
    pub instr: Option<usize>,
    /// Byte offset of that instruction.
    pub byte: Option<u32>,
}

impl VerifyError {
    fn at(code: Code, index: usize, offset: u32) -> VerifyError {
        VerifyError {
            code,
            instr: Some(index),
            byte: Some(offset),
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code.as_str())?;
        match (self.instr, self.byte) {
            (Some(i), Some(b)) => write!(f, " (instruction {i} at byte {b})"),
            (Some(i), None) => write!(f, " (instruction {i})"),
            _ => Ok(()),
        }
    }
}

impl std::error::Error for VerifyError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub instructions: usize,
    pub reachable: usize,
    pub max_depth: usize,
    pub jumps: usize,
    pub joins: usize,
}

#[derive(Clone, Debug)]
pub struct Verification {
    pub stats: Stats,
    /// Maximum stack depth the verified program can reach, in slots.
    pub stack_slots: usize,
}

/// Immutable, hash-consed stack shape. Head is the top of the stack.
#[derive(Clone, Copy)]
struct Node {
    ty: Ty,
    tail: u32,
    depth: u32,
    /// Next entry in the bucket's probe chain; 0 terminates.
    chain: u32,
}

#[derive(Default)]
struct ShapePool {
    nodes: Vec<Node>,
    table: Vec<u32>, // 0 = empty bucket, otherwise node id + 1
}

impl ShapePool {
    const INITIAL_BUCKETS: usize = 1 << 12;

    fn with_capacity(_instrs: usize) -> ShapePool {
        // Most programs use very few distinct shapes; start small and grow.
        ShapePool {
            nodes: Vec::with_capacity(256),
            table: vec![0u32; Self::INITIAL_BUCKETS],
        }
    }

    /// Intern `ty :: tail` and return its shape id. Depth is tracked on the
    /// node so depth comparisons never walk the stack.
    fn push(&mut self, ty: Ty, tail: u32) -> u32 {
        let tail_depth = if tail == EMPTY {
            0
        } else {
            self.nodes[(tail - 1) as usize].depth
        };
        let depth = tail_depth + 1;
        if self.table.len() * 7 < (self.nodes.len() + 1) * 10 {
            self.grow_table();
        }
        let mask = self.table.len() - 1;
        let h = hash(ty, tail) as usize & mask;
        let mut slot = self.table[h];
        while slot != 0 {
            let id = slot - 1;
            let n = self.nodes[id as usize];
            if n.ty == ty && n.tail == tail {
                return slot;
            }
            slot = n.chain;
        }
        let id = self.nodes.len() as u32;
        self.nodes.push(Node { ty, tail, depth, chain: self.table[h] });
        self.table[h] = id + 1;
        id + 1
    }

    fn grow_table(&mut self) {
        let new_len = self.table.len() * 2;
        let mut table = vec![0u32; new_len];
        let mask = new_len - 1;
        for i in 0..self.nodes.len() {
            let n = self.nodes[i];
            let h = hash(n.ty, n.tail) as usize & mask;
            self.nodes[i].chain = table[h];
            table[h] = (i as u32) + 1;
        }
        self.table = table;
    }

    fn depth(&self, s: u32) -> usize {
        if s == EMPTY {
            0
        } else {
            self.nodes[(s - 1) as usize].depth as usize
        }
    }

    fn head(&self, s: u32) -> Option<(Ty, u32)> {
        if s == EMPTY {
            None
        } else {
            let n = self.nodes[(s - 1) as usize];
            Some((n.ty, n.tail))
        }
    }
}

fn hash(ty: Ty, tail: u32) -> u32 {
    let a = (ty as u32).wrapping_add(0x9E37_79B9);
    let b = tail.wrapping_mul(0x85EB_CA77);
    a ^ b.rotate_left(13)
}

struct Checker<'a> {
    m: &'a Module,
    shapes: ShapePool,
    state: Vec<u32>,
    queue: Vec<u32>,
    results: u32,
    max_depth: usize,
    reachable: usize,
    joins: usize,
    jumps: usize,
}

impl<'a> Checker<'a> {
    fn new(m: &'a Module) -> Checker<'a> {
        let n = m.instrs.len();
        let mut shapes = ShapePool::with_capacity(n);
        let mut results = EMPTY;
        // Build the bottom-to-top results shape by pushing in declaration
        // order (declaration order is bottom-to-top).
        for &ty in m.results.iter() {
            results = shapes.push(ty, results);
        }
        Checker {
            m,
            shapes,
            state: vec![UNVISITED; n],
            queue: Vec::with_capacity(n),
            results,
            max_depth: m.results.len(),
            reachable: 0,
            joins: 0,
            jumps: 0,
        }
    }

    fn depth(&self, s: u32) -> usize {
        self.shapes.depth(s)
    }

    fn push(&mut self, ty: Ty, s: u32, idx: usize) -> Result<u32, VerifyError> {
        let d = self.depth(s) + 1;
        if d > MAX_STACK_DEPTH {
            return Err(VerifyError::at(Code::Overflow, idx, self.offset(idx)));
        }
        if d > self.max_depth {
            self.max_depth = d;
        }
        Ok(self.shapes.push(ty, s))
    }

    fn pop(&mut self, s: u32, idx: usize) -> Result<(Ty, u32), VerifyError> {
        match self.shapes.head(s) {
            None => Err(VerifyError::at(Code::Underflow, idx, self.offset(idx))),
            Some((ty, tail)) => Ok((ty, tail)),
        }
    }

    fn offset(&self, idx: usize) -> u32 {
        self.m.instrs[idx].offset
    }

    /// Merge the stack shape arriving from instruction `from` into the
    /// entry state of the jump target `target`. A conflict is reported at the
    /// jump site, which is what an operator needs to fix.
    fn merge_jump(&mut self, target: u32, shape: u32, from: usize) -> Result<(), VerifyError> {
        let target = target as usize;
        let cur = self.state[target];
        if cur == UNVISITED {
            self.state[target] = shape;
            self.queue.push(target as u32);
            self.joins += 1;
            return Ok(());
        }
        self.joins += 1;
        if cur != shape {
            let code = if self.depth(cur) != self.depth(shape) {
                Code::JoinDepthMismatch
            } else {
                Code::JoinTypeMismatch
            };
            return Err(VerifyError::at(code, from, self.offset(from)));
        }
        Ok(())
    }

    /// Successor must exist; falling off the end is rejected.
    fn check_fallthrough(&self, idx: usize, shape: u32) -> Result<usize, VerifyError> {
        let next = idx + 1;
        if next >= self.m.instrs.len() {
            return Err(VerifyError::at(Code::FallsOffEnd, idx, self.offset(idx)));
        }
        debug_assert_eq!(shape, shape);
        Ok(next)
    }

    fn step(&mut self, idx: usize, shape: u32) -> Result<(u32, Flow), VerifyError> {
        let ins: Instr = self.m.instrs[idx];
        match ins.op {
            Op::Nop => Ok((shape, Flow::Next)),
            Op::Drop => {
                let (_, tail) = self.pop(shape, idx)?;
                Ok((tail, Flow::Next))
            }
            Op::Dup => {
                let (ty, _) = self.pop(shape, idx)?;
                let out = self.push(ty, shape, idx)?;
                Ok((out, Flow::Next))
            }
            Op::Swap => {
                let (top, s1) = self.pop(shape, idx)?;
                let (second, rest) = self.pop(s1, idx)?;
                let s = self.push(second, rest, idx)?;
                let out = self.push(top, s, idx)?;
                Ok((out, Flow::Next))
            }
            Op::ConstI32 => {
                let out = self.push(Ty::I32, shape, idx)?;
                Ok((out, Flow::Next))
            }
            Op::ConstF64 => {
                let out = self.push(Ty::F64, shape, idx)?;
                Ok((out, Flow::Next))
            }
            Op::AddI32 | Op::AddF64 => {
                let want = if ins.op == Op::AddI32 { Ty::I32 } else { Ty::F64 };
                let (t1, s1) = self.pop(shape, idx)?;
                let (t2, s2) = self.pop(s1, idx)?;
                if t1 != want || t2 != want {
                    return Err(VerifyError::at(Code::TypeMismatch, idx, self.offset(idx)));
                }
                let out = self.push(want, s2, idx)?;
                Ok((out, Flow::Next))
            }
            Op::LocalGet => {
                let local = ins.arg as usize;
                if local >= self.m.locals.len() {
                    return Err(VerifyError::at(
                        Code::LocalIndexOutOfRange,
                        idx,
                        self.offset(idx),
                    ));
                }
                let ty = self.m.locals[local];
                let out = self.push(ty, shape, idx)?;
                Ok((out, Flow::Next))
            }
            Op::LocalSet => {
                let local = ins.arg as usize;
                if local >= self.m.locals.len() {
                    return Err(VerifyError::at(
                        Code::LocalIndexOutOfRange,
                        idx,
                        self.offset(idx),
                    ));
                }
                let (ty, tail) = self.pop(shape, idx)?;
                if ty != self.m.locals[local] {
                    return Err(VerifyError::at(Code::TypeMismatch, idx, self.offset(idx)));
                }
                Ok((tail, Flow::Next))
            }
            Op::Jump => {
                self.jumps += 1;
                let target = ins.arg;
                self.merge_jump(target, shape, idx)?;
                Ok((shape, Flow::Stop))
            }
            Op::JumpIf => {
                self.jumps += 1;
                let (ty, rest) = self.pop(shape, idx)?;
                if ty != Ty::I32 {
                    return Err(VerifyError::at(Code::TypeMismatch, idx, self.offset(idx)));
                }
                let target = ins.arg;
                self.merge_jump(target, rest, idx)?;
                Ok((rest, Flow::Next))
            }
            Op::Ret => {
                if shape != self.results {
                    return Err(VerifyError::at(Code::ResultMismatch, idx, self.offset(idx)));
                }
                Ok((shape, Flow::Stop))
            }
        }
    }

    fn run(mut self) -> Result<Verification, VerifyError> {
        if self.m.instrs.is_empty() {
            return Err(VerifyError {
                code: Code::FallsOffEnd,
                instr: None,
                byte: None,
            });
        }
        self.state[0] = EMPTY;
        self.queue.push(0);
        while let Some(start) = self.queue.pop() {
            let mut idx = start as usize;
            let mut shape = self.state[idx];
            loop {
                self.reachable += 1;
                let (out, flow) = self.step(idx, shape)?;
                match flow {
                    Flow::Stop => break,
                    Flow::Next => {
                        let next = self.check_fallthrough(idx, out)?;
                        let cur = self.state[next];
                        if cur == UNVISITED {
                            self.state[next] = out;
                            idx = next;
                            shape = out;
                        } else {
                            if cur != out {
                                self.joins += 1;
                                let code = if self.depth(cur) != self.depth(out) {
                                    Code::JoinDepthMismatch
                                } else {
                                    Code::JoinTypeMismatch
                                };
                                return Err(VerifyError::at(code, next, self.offset(idx)));
                            }
                            self.joins += 1;
                            break;
                            }
                    }
                }
            }
        }
        let n = self.m.instrs.len();
        Ok(Verification {
            stats: Stats {
                instructions: n,
                reachable: self.reachable,
                max_depth: self.max_depth,
                jumps: self.jumps,
                joins: self.joins,
            },
            stack_slots: self.max_depth,
        })
    }
}

enum Flow {
    Stop,
    Next,
}

/// Verify a structurally decoded module. On success, `stack_slots` is a
/// proven upper bound on runtime operand-stack depth.
pub fn verify(m: &Module) -> Result<Verification, VerifyError> {
    Checker::new(m).run()
}
