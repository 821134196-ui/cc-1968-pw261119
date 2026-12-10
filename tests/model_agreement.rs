//! Agreement between the implementation and the formal model.
//!
//! The Lean development (`proof/StackMarket.lean`) proves the safety contract
//! for an abstract transfer function. These tests pin the implementation to
//! that model at the boundaries the proof depends on: opcode coverage, the
//! stack depth cap, local bounds, and the exact condition under which the
//! verifier accepts.
//!
//! They cannot prove the two are equal (that would need a semantics link),
//! but they fail loudly if the implementation drifts from the model.

use stack_market::bytecode::{Module, Op, Ty};
use stack_market::{verify, Code, MAX_STACK_DEPTH};

fn op_from_byte_matches_lean_model() {
    // Lean `Op` has exactly 13 constructors; the implementation must accept
    // exactly 13 opcode bytes and reject everything else.
    let mut implemented = 0;
    for b in 0u8..=255 {
        if Op::from_byte(b).is_some() {
            implemented += 1;
        }
    }
    assert_eq!(implemented, 13, "Lean model has 13 opcodes");
}

#[test]
fn opcode_table_is_exactly_the_model() {
    op_from_byte_matches_lean_model();
    // Every opcode in the model maps to a byte and back.
    let ops = [
        (0x00, Op::Nop),
        (0x01, Op::Drop),
        (0x02, Op::Dup),
        (0x03, Op::Swap),
        (0x04, Op::ConstI32),
        (0x05, Op::ConstF64),
        (0x06, Op::AddI32),
        (0x07, Op::AddF64),
        (0x08, Op::LocalGet),
        (0x09, Op::LocalSet),
        (0x0A, Op::Jump),
        (0x0B, Op::JumpIf),
        (0x0C, Op::Ret),
    ];
    for (byte, op) in ops {
        assert_eq!(Op::from_byte(byte), Some(op));
        // Encoded length must fit the model's framing: 1 byte plus immediates.
        assert!(op.encoded_len() == 1 || op.encoded_len() == 5 || op.encoded_len() == 9);
    }
}

#[test]
fn lean_and_rust_share_depth_cap() {
    // `StackMarket.maxStackDepth = 1024` in the proof; the implementation must
    // expose the same cap.
    assert_eq!(MAX_STACK_DEPTH, 1024);
}

#[test]
fn depth_cap_boundary_is_inclusive() {
    // Exactly MAX pushes then a matching number of drops and a ret is legal,
    // as the Lean model requires (`s.length ≤ maxStackDepth` is allowed).
    let mut m = simple_module(MAX_STACK_DEPTH, 0, 1);
    let _ = &mut m;
    assert!(verify(&m).is_ok(), "depth == cap must be accepted");

    // One more push must be rejected: the Lean invariant is vacuous above the
    // cap because `step` never admits a deeper shape.
    let deeper = simple_module(MAX_STACK_DEPTH + 1, 0, 1);
    let err = verify(&deeper).unwrap_err();
    assert_eq!(err.code, Code::Overflow);
}

#[test]
fn local_bound_is_strict() {
    // Lean: `arg < locals.length`. Equal is out of range.
    let n = 3usize;
    for (idx, want_ok) in [(0usize, true), (2, true), (3, false)] {
        let mut code = Vec::new();
        code.extend_from_slice(&[0x04, 0, 0, 0, 0]); // const_i32 0
        code.extend_from_slice(&[0x09]); // local_set idx
        code.extend_from_slice(&(idx as u32).to_le_bytes());
        code.push(0x0C); // ret
        let file = file_with(vec![Ty::I32; n], vec![], code);
        let module = stack_market::decode(&file).unwrap();
        let res = verify(&module);
        if want_ok {
            assert!(res.is_ok(), "local {idx} of {n} must be accepted");
        } else {
            assert_eq!(
                res.unwrap_err().code,
                Code::LocalIndexOutOfRange,
                "local {idx} of {n} must be rejected"
            );
        }
    }
}

#[test]
fn model_has_no_implicit_return() {
    // The Lean model has no fall-through exit: reaching the end without `ret`
    // is a failed transfer. The implementation must reject it the same way.
    let code = vec![0x00]; // a single nop
    let file = file_with(vec![], vec![], code);
    let module = stack_market::decode(&file).unwrap();
    assert_eq!(verify(&module).unwrap_err().code, Code::FallsOffEnd);
}

#[test]
fn ret_shape_must_equal_results_exactly() {
    for (results, stack, ok) in [
        (vec![Ty::I32], vec![Ty::I32], true),
        (vec![Ty::I32], vec![Ty::F64], false),
        (vec![Ty::I32, Ty::F64], vec![Ty::I32, Ty::F64], true),
        (vec![], vec![], true),
        (vec![], vec![Ty::I32], false),
    ] {
        let mut code = Vec::new();
        for &t in &stack {
            code.extend_from_slice(&[0x04, 0, 0, 0, 0]);
            let _ = t; // both const kinds decode to their own type below
        }
        // Re-emit with the right opcode per type.
        code.clear();
        for &t in &stack {
            match t {
                Ty::I32 => code.extend_from_slice(&[0x04, 0, 0, 0, 0]),
                Ty::F64 => code.extend_from_slice(&[0x05, 0, 0, 0, 0, 0, 0, 0, 0]),
            }
        }
        code.push(0x0C);
        let file = file_with(vec![], results, code);
        let module = stack_market::decode(&file).unwrap();
        let res = verify(&module);
        if ok {
            assert!(res.is_ok(), "stack/results {stack:?} should match");
        } else {
            assert_eq!(res.unwrap_err().code, Code::ResultMismatch);
        }
    }
}

fn file_with(locals: Vec<Ty>, results: Vec<Ty>, code: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"SVM1");
    out.extend_from_slice(&(locals.len() as u32).to_le_bytes());
    for t in locals {
        out.push(t as u8);
    }
    out.extend_from_slice(&(results.len() as u32).to_le_bytes());
    for t in results {
        out.push(t as u8);
    }
    out.extend_from_slice(&(code.len() as u32).to_le_bytes());
    out.extend_from_slice(&code);
    out
}

fn simple_module(pushes: usize, results: usize, locals: usize) -> Module {
    let mut code = Vec::new();
    for _ in 0..pushes {
        code.extend_from_slice(&[0x04, 0, 0, 0, 0]);
    }
    for _ in (results..pushes).rev() {
        code.push(0x01); // drop
    }
    code.push(0x0C);
    let file = file_with(vec![Ty::I32; locals], vec![Ty::I32; results], code);
    stack_market::decode(&file).unwrap()
}
