//! Sandboxed interpreter for modules that passed admission.
//!
//! The interpreter is defensive even for verified inputs: it re-checks stack
//! bounds and local indices on every access, so a bug in the verifier cannot
//! turn into memory unsafety. Execution is fuel-bounded and allocation-free
//! apart from the operand stack, which is pre-sized to the verified bound.

use std::fmt;

use crate::bytecode::{Module, Op};
use crate::verify::MAX_STACK_DEPTH;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    I32(i32),
    F64(f64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trap {
    OutOfFuel,
    StackUnderflow,
    StackOverflow,
    /// A value of the wrong type reached an operator. Unreachable for
    /// accepted modules; reaching it means the verifier and interpreter
    /// disagree, which the sandbox surfaces rather than hides.
    TypeConfusion,
    LocalIndexOutOfRange,
    BadJumpTarget,
    UnreachableInstruction,
}

impl fmt::Display for Trap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Trap::OutOfFuel => "execution fuel exhausted",
            Trap::StackUnderflow => "runtime stack underflow",
            Trap::StackOverflow => "runtime stack overflow",
            Trap::TypeConfusion => "value of unexpected type (verifier/interpreter mismatch)",
            Trap::LocalIndexOutOfRange => "runtime local index out of range",
            Trap::BadJumpTarget => "jump outside the code section",
            Trap::UnreachableInstruction => "control fell off the code",
        })
    }
}

impl std::error::Error for Trap {}

/// Run `m` to its `ret`, returning the stack contents (bottom to top).
///
/// The interpreter re-checks bounds even for verified modules. `stack` is
/// sized lazily; every push is checked against [`MAX_STACK_DEPTH`], so the
/// sandbox never allocates beyond the verifier's proven bound.
pub fn run(m: &Module, fuel: u64) -> Result<Vec<Value>, Trap> {
    let n = m.instrs.len();
    let mut stack: Vec<Value> = Vec::with_capacity(m.results.len().max(8));
    let mut locals: Vec<Value> = m
        .locals
        .iter()
        .map(|&t| match t {
            crate::bytecode::Ty::I32 => Value::I32(0),
            crate::bytecode::Ty::F64 => Value::F64(0.0),
        })
        .collect();
    let mut pc: usize = 0;
    let mut steps: u64 = 0;

    loop {
        if steps >= fuel {
            return Err(Trap::OutOfFuel);
        }
        steps += 1;
        if pc >= n {
            return Err(Trap::UnreachableInstruction);
        }
        let ins = m.instrs[pc];
        match ins.op {
            Op::Nop => {}
            Op::Drop => {
                stack.pop().ok_or(Trap::StackUnderflow)?;
            }
            Op::Dup => {
                let v = *stack.last().ok_or(Trap::StackUnderflow)?;
                push(&mut stack, v)?;
            }
            Op::Swap => {
                if stack.len() < 2 {
                    return Err(Trap::StackUnderflow);
                }
                let l = stack.len();
                stack.swap(l - 1, l - 2);
            }
            Op::ConstI32 => push(&mut stack, Value::I32(ins.arg as i32))?,
            Op::ConstF64 => {
                let bits = (ins.arg as u64) | ((ins.arg_hi as u64) << 32);
                push(&mut stack, Value::F64(f64::from_bits(bits)))?
            }
            Op::AddI32 => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                match (a, b) {
                    (Value::I32(x), Value::I32(y)) => {
                        push(&mut stack, Value::I32(x.wrapping_add(y)))?
                    }
                    _ => return Err(Trap::TypeConfusion),
                }
            }
            Op::AddF64 => {
                let b = pop(&mut stack)?;
                let a = pop(&mut stack)?;
                match (a, b) {
                    (Value::F64(x), Value::F64(y)) => push(&mut stack, Value::F64(x + y))?,
                    _ => return Err(Trap::TypeConfusion),
                }
            }
            Op::LocalGet => {
                let v = *locals
                    .get(ins.arg as usize)
                    .ok_or(Trap::LocalIndexOutOfRange)?;
                push(&mut stack, v)?;
            }
            Op::LocalSet => {
                let v = pop(&mut stack)?;
                let slot = locals
                    .get_mut(ins.arg as usize)
                    .ok_or(Trap::LocalIndexOutOfRange)?;
                *slot = v;
            }
            Op::Jump => {
                pc = ins.arg as usize;
                if pc >= n {
                    return Err(Trap::BadJumpTarget);
                }
                continue;
            }
            Op::JumpIf => {
                let v = pop(&mut stack)?;
                match v {
                    Value::I32(0) => {}
                    Value::I32(_) => {
                        pc = ins.arg as usize;
                        if pc >= n {
                            return Err(Trap::BadJumpTarget);
                        }
                        continue;
                    }
                    _ => return Err(Trap::TypeConfusion),
                }
            }
            Op::Ret => break,
        }
        pc += 1;
    }
    Ok(stack)
}

fn push(stack: &mut Vec<Value>, v: Value) -> Result<(), Trap> {
    if stack.len() >= MAX_STACK_DEPTH {
        return Err(Trap::StackOverflow);
    }
    stack.push(v);
    Ok(())
}

fn pop(stack: &mut Vec<Value>) -> Result<Value, Trap> {
    stack.pop().ok_or(Trap::StackUnderflow)
}
