mod common;

use common::*;
use stack_market::bytecode::DecodeError;
use stack_market::verify::Code;
use stack_market::{admit, Admission};

#[test]
fn accepts_arithmetic() {
    let mut a = Asm::new()
        .local(1, stack_market::Ty::I32)
        .result(stack_market::Ty::I32);
    a.const_i32(40);
    a.const_i32(2);
    a.add_i32();
    a.local_set(0);
    a.local_get(0);
    a.ret();
    let v = assert_accepted(&a.bytes());
    assert_eq!(v.stack_slots, 2);
    assert_eq!(v.stats.instructions, 6);
}

#[test]
fn accepts_loops_with_stable_shape() {
    // A counted loop over a local. The loop header is entered with an empty
    // stack from the start and from the back edge, so the join is stable.
    let mut a = Asm::new().local(1, stack_market::Ty::I32);
    a.const_i32(5);
    a.local_set(0);
    let header = a.here();
    a.local_get(0);
    let exit_if = a.here();
    a.jump_if(0); // patched to `end`
    // body: counter -= 1
    a.local_get(0);
    a.const_i32(1);
    a.add_i32();
    a.local_set(0);
    a.jump(header);
    let end = a.here();
    a.ret();
    let bytes = patch_bytes(&a, |code| {
        let off = (exit_if as usize) + 1;
        code[off..off + 4].copy_from_slice(&end.to_le_bytes());
    });
    assert!(admit(&bytes).is_accepted());
}

#[test]
fn rejects_underflow() {
    let mut a = Asm::new();
    a.drop();
    a.ret();
    assert_rejected(&a.bytes(), Code::Underflow);
}

#[test]
fn rejects_operand_type_mismatch() {
    let mut a = Asm::new();
    a.const_i32(1);
    a.const_f64(2.0);
    a.add_i32();
    a.ret();
    assert_rejected(&a.bytes(), Code::TypeMismatch);
}

#[test]
fn rejects_add_f64_on_ints() {
    let mut a = Asm::new();
    a.const_i32(1);
    a.const_i32(2);
    a.add_f64();
    a.ret();
    assert_rejected(&a.bytes(), Code::TypeMismatch);
}

#[test]
fn rejects_local_index_out_of_range() {
    let mut a = Asm::new();
    a.local_get(0);
    a.ret();
    assert_rejected(&a.bytes(), Code::LocalIndexOutOfRange);
}

#[test]
fn rejects_local_set_type_mismatch() {
    let mut a = Asm::new().local(1, stack_market::Ty::I32);
    a.const_f64(1.0);
    a.local_set(0);
    a.ret();
    assert_rejected(&a.bytes(), Code::TypeMismatch);
}

#[test]
fn rejects_return_shape_mismatch() {
    let mut a = Asm::new().result(stack_market::Ty::I32);
    a.nop();
    a.ret();
    assert_rejected(&a.bytes(), Code::ResultMismatch);
}

#[test]
fn rejects_extra_result_slots() {
    let mut a = Asm::new().result(stack_market::Ty::I32);
    a.const_i32(1);
    a.const_i32(2);
    a.ret();
    assert_rejected(&a.bytes(), Code::ResultMismatch);
}

#[test]
fn rejects_branch_join_depth_mismatch() {
    // Both edges enter a join with different depths.
    let mut a = Asm::new();
    a.const_i32(0); // depth 1
    let cond = a.here();
    a.jump_if(0); // placeholder patched to join
    a.const_i32(1); // then edge depth 2
    let join = a.here();
    a.drop();
    a.ret();
    // else edge (jump_if falls through after popping) arrives with depth 1;
    // then edge arrives with depth 2.
    let bytes = patch_bytes(&a, |code| {
        let off = (cond as usize) + 1;
        code[off..off + 4].copy_from_slice(&join.to_le_bytes());
    });
    // Both arms fall through into the same instruction, so the mismatch is a
    // fallthrough join rather than a jump join; still a depth mismatch.
    assert_rejected(&bytes, Code::JoinDepthMismatch);
}

#[test]
fn rejects_branch_join_type_mismatch() {
    // Both paths reach the join with one value, but of different types.
    let mut a = Asm::new().result(stack_market::Ty::F64);
    a.const_i32(1); // condition, depth 1
    let cond = a.here();
    a.jump_if(0); // patched to the `i32` arm
    a.const_f64(1.5); // false arm leaves one f64, matching the result
    let to_join = a.here();
    a.jump(0); // patched to `join`
    let true_arm = a.here();
    a.const_i32(7); // true arm leaves one i32
    let join = a.here();
    a.ret();
    let bytes = patch_bytes(&a, |code| {
        let off = (cond as usize) + 1;
        code[off..off + 4].copy_from_slice(&true_arm.to_le_bytes());
        let off = (to_join as usize) + 1;
        code[off..off + 4].copy_from_slice(&join.to_le_bytes());
    });
    assert_rejected(&bytes, Code::JoinTypeMismatch);
}

#[test]
fn rejects_loop_backedge_shape_mismatch() {
    // Loop header expects empty, back edge supplies one i32.
    let mut a = Asm::new();
    let header = a.here();
    a.nop();
    a.const_i32(1);
    a.const_i32(1);
    a.jump_if(header); // consumes cond, leaves one i32 at back edge
    a.ret();
    // `ret` is reached only by falling through with one i32 while no results
    // are declared, so the first failure would be the result mismatch; declare
    // one i32 result so the back-edge mismatch is the failure under test.
    let mut b = Asm::new().result(stack_market::Ty::I32);
    b.raw(a.code());
    assert_rejected(&b.bytes(), Code::JoinDepthMismatch);
}

#[test]
fn rejects_fall_off_end() {
    let mut a = Asm::new();
    a.const_i32(1);
    let bytes = a.bytes(); // no ret, and one value left on the stack
    assert_rejected(&bytes, Code::FallsOffEnd);
}

#[test]
fn rejects_overflow() {
    let mut deep = Asm::new();
    // 1025 pushes followed by 1025 drops and a ret.
    for _ in 0..1025 {
        deep.const_i32(0);
    }
    for _ in 0..1025 {
        deep.drop();
    }
    deep.ret();
    assert_rejected(&deep.bytes(), Code::Overflow);
}

#[test]
fn unreachable_garbage_does_not_fail_verification() {
    let mut a = Asm::new();
    a.ret();
    // Never executed: an underflowing drop.
    a.drop();
    a.ret();
    assert!(admit(&a.bytes()).is_accepted());
}

#[test]
fn rejects_bad_magic() {
    let mut bytes = Asm::new().bytes();
    bytes[0] = b'X';
    assert_structural(&bytes);
}

#[test]
fn rejects_unknown_opcode() {
    let mut a = Asm::new();
    a.ret();
    a.raw(&[0xFF]);
    let mut bytes = a.bytes();
    // Append inside code section by rebuilding: adjust code length.
    let n = bytes.len();
    bytes.truncate(n);
    // Simplest: rebuild module whose code ends with 0xFF.
    let mut a2 = Asm::new();
    a2.raw(&[0xFF]);
    assert_structural(&a2.bytes());
}

#[test]
fn rejects_truncated_instruction() {
    let mut a = Asm::new();
    a.raw(&[0x04, 0x01]); // const_i32 with a short immediate
    assert_structural(&a.bytes());
}

#[test]
fn rejects_jump_into_middle_of_instruction() {
    let mut a = Asm::new();
    a.const_i32(7); // bytes 0..5
    a.nop(); // byte 5
    a.jump(0);
    let mut bytes = a.bytes();
    // Code starts after the 16-byte header. Point the jump at code byte 2,
    // inside the const immediate.
    let jump_off = 16 + 6 + 1;
    bytes[jump_off..jump_off + 4].copy_from_slice(&2u32.to_le_bytes());
    let e = assert_structural(&bytes);
    assert!(matches!(e, DecodeError::JumpTargetNotBoundary { target: 2, .. }));
}

#[test]
fn rejects_jump_out_of_range() {
    let mut a = Asm::new();
    a.jump(0);
    let mut bytes = a.bytes();
    let off = 16 + 1;
    bytes[off..off + 4].copy_from_slice(&999u32.to_le_bytes());
    let e = assert_structural(&bytes);
    assert!(matches!(e, DecodeError::JumpTargetOutOfRange { target: 999, .. }));
}

#[test]
fn rejects_last_instruction_at_file_end_without_ret() {
    // The final instruction is inside the code section, but control runs off
    // the end: this must be rejected, not treated as an implicit return.
    let mut a = Asm::new();
    a.const_i32(1);
    a.drop();
    let bytes = a.bytes();
    assert_rejected(&bytes, Code::FallsOffEnd);
}

#[test]
fn rejects_trailing_bytes_after_code() {
    let mut bytes = Asm::new().ret().bytes();
    bytes.push(0x00);
    let e = assert_structural(&bytes);
    assert!(matches!(e, DecodeError::TrailingBytes { extra: 1 }));
}

#[test]
fn rejects_declared_length_past_file_end() {
    let mut bytes = Asm::new().ret().bytes();
    let n = bytes.len();
    // code_len field is 12 bytes into the header (8 header + 0 locals/results
    // counts) — recompute: magic 4 + locals 4 + results 4 = 12.
    bytes[12..16].copy_from_slice(&99u32.to_le_bytes());
    assert!(matches!(
        assert_structural(&bytes),
        DecodeError::SectionLengthMismatch { declared: 99, .. }
    ));
    assert!(n > 16);
}

#[test]
fn oversized_file_rejected_before_decode() {
    // The size cap is checked from the length alone, before any decode work.
    // Exercise it with a sparse allocation that never touches most pages.
    let size = stack_market::bytecode::MAX_FILE_BYTES + 1;
    let mut big = Vec::with_capacity(size);
    big.extend_from_slice(b"SVM1");
    big.resize(size, 0);
    assert!(matches!(
        assert_structural(&big),
        DecodeError::FileTooLarge { size: s } if s == size
    ));
}

/// Patch immediates in place inside an already-built module, preserving the
/// declared locals and results.
fn patch_bytes(a: &Asm, patch: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut bytes = a.bytes();
    let code_start = bytes.len() - a.code().len();
    patch(&mut bytes[code_start..]);
    bytes
}

#[test]
fn sandbox_runs_accepted_program() {
    let mut a = Asm::new().result(stack_market::Ty::I32);
    a.const_i32(6);
    a.const_i32(7);
    a.add_i32();
    a.ret();
    let (adm, values) = stack_market::admit_and_run(&a.bytes(), 10_000).unwrap();
    assert!(adm.is_accepted());
    assert_eq!(values, vec![stack_market::interp::Value::I32(13)]);
}

#[test]
fn sandbox_executes_loop_and_respects_fuel() {
    // Infinite loop: fuel must stop it.
    let mut a = Asm::new();
    let top = a.here();
    a.const_i32(1);
    a.drop();
    a.jump(top);
    let module = a.module();
    let v = stack_market::verify::verify(&module).unwrap();
    let _ = v;
    let err = stack_market::interp::run(&module, 10_000).unwrap_err();
    assert_eq!(err, stack_market::interp::Trap::OutOfFuel);
}

#[test]
fn catalog_only_lists_published_plugins() {
    let mut cat = stack_market::catalog::Catalog::new();
    let mut good = Asm::new();
    good.ret();
    cat.publish("good", good.bytes()).unwrap();
    let mut bad = Asm::new();
    bad.drop();
    bad.ret();
    assert!(cat.publish("bad", bad.bytes()).is_err());
    assert_eq!(cat.rejected_count(), 1);
    let listing = cat.listing();
    assert_eq!(listing.len(), 1);
    assert_eq!(listing[0].name, "good");
}

#[test]
fn admission_reports_reason() {
    let mut bad = Asm::new();
    bad.drop();
    bad.ret();
    let a = admit(&bad.bytes());
    assert!(matches!(a, Admission::RejectedStack(_)));
    assert!(a.reason().starts_with("rejected (stack)"));
}
