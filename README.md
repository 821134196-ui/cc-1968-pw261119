# stack-market

Admission control for a stack-bytecode plugin marketplace.

A plugin module is published only after passing two stages, both of which run
**before** the module is stored or executed:

1. **Structural decode** — magic, section framing, opcode availability,
   instruction framing, jump targets, trailing bytes, size caps.
2. **Stack-type verification** — abstract simulation of the operand stack over
   the control-flow graph.

Modules that pass are handed to a fuel-bounded sandboxed interpreter (`interp`);
modules that fail are rejected with a reason and never enter the catalogue,
so a flood of invalid uploads cannot slow `/plugins`.

The verifier's contract is proved in Lean 4 (`proof/StackMarket.lean`):
a successful admission means no reachable instruction can underflow or
overflow the operand stack, access a local outside the declared prefix, or
return with a stack shape different from the declared results.

## Layout

| Path | Purpose |
| --- | --- |
| `src/bytecode.rs` | Module format and structural decoder (stage 1) |
| `src/verify.rs` | Stack-type verifier (stage 2) |
| `src/interp.rs` | Fuel-bounded sandbox; every access re-checks bounds |
| `src/catalog.rs` | Publishing, rejection counters, catalogue listing |
| `src/lib.rs` | `admit`, `admit_module`, `admit_and_run` |
| `src/bench.rs` | Extension-independent performance gate |
| `src/gen.rs` | Well-formed module generator used by the gate and tests |
| `src/bin/svm.rs` | CLI: `check`, `run`, `bench` |
| `src/bin/marketd.rs` | Minimal HTTP marketplace (std TCP) |
| `tests/` | Admission, generator, model-agreement, and service tests |
| `proof/` | Lean 4.9.0 formalization and axiom audit (`Check.lean`) |

## Module format (`SVM1`)

All integers are little-endian. There is exactly one function per module.

```text
magic          4 bytes   "SVM1"
local_count    u32
local_types    local_count bytes  (0 = i32, 1 = f64)
result_count   u32
result_types   result_count bytes (0 = i32, 1 = f64)
code_len       u32
code           code_len bytes, one instruction stream
```

The file must end exactly at the end of `code`: trailing bytes, a short
`code_len`, or a declared length running past the input are all rejected.
Execution starts at instruction index 0 with an empty operand stack and must
end via `ret`; there is **no implicit return** and no fall-off-the-end.

Jump immediates are absolute byte offsets into `code`. The decoder translates
them to instruction indices and requires each target to be the first byte of
an instruction; a target past the code is rejected.

### Opcodes

| Byte | Op | Immediates | Stack effect |
| --- | --- | --- | --- |
| `0x00` | `nop` | — | — |
| `0x01` | `drop` | — | `t` → |
| `0x02` | `dup` | — | `t` → `t t` |
| `0x03` | `swap` | — | `a b` → `b a` |
| `0x04` | `const_i32` | i32 | → `i32` |
| `0x05` | `const_f64` | f64 bits | → `f64` |
| `0x06` | `add_i32` | — | `i32 i32` → `i32` |
| `0x07` | `add_f64` | — | `f64 f64` → `f64` |
| `0x08` | `local_get` | u32 index | → `locals[i]` |
| `0x09` | `local_set` | u32 index | `locals[i]` → |
| `0x0A` | `jump` | u32 target | — (unconditional) |
| `0x0B` | `jump_if` | u32 target | `i32` → (jump if non-zero) |
| `0x0C` | `ret` | — | stack must equal results |

## Admission rules

Structural (rejection is cheap and happens before any verification work):

- bad magic, unknown opcode, truncated immediate or truncated code section;
- jump target not on an instruction boundary, or out of range;
- bytes after `code`, `code_len` past the end of the file;
- `MAX_FILE_BYTES` 40 MiB, `MAX_CODE_BYTES` 16 MiB, `MAX_INSTRS` 2,000,000,
  `MAX_LOCALS` 1024, `MAX_RESULTS` 64.

Verification (over reachable instructions only; each is processed once):

- **underflow** — popping from an empty (or too-shallow) stack;
- **overflow** — a push past `MAX_STACK_DEPTH` (1024);
- **type mismatch** — operand kinds don't match the opcode;
- **local index out of range** — index ≥ declared local count;
- **branch join mismatch** — two paths reach one instruction with different
  stack depth or types;
- **loop back-edge mismatch** — the back edge produces a shape different from
  the loop header's entry shape (this is the same join rule applied at the
  header);
- **falls off end** — reachable control escapes the instruction stream;
- **result mismatch** — a reachable `ret` sees a stack different from the
  declared results.

Stack shapes are hash-consed, so a join is one integer comparison. Unreachable
instructions are not checked because they cannot execute.

## Build, test, benchmark

The Rust toolchain lives in `~/.cargo` with a local C sysroot; the Lean
toolchain is the stock 4.9.0 release. In this environment:

```sh
source /tmp/env.sh                      # PATH / LD_LIBRARY_PATH for cargo + cc
cd /workspace

cargo build --release
cargo test --release                    # admission, contract, model, service

# Performance gate: 1M instructions < 85 ms, peak RSS < 96 MiB,
# and catalogue listing unaffected by 10,000 rejected uploads.
./target/release/svm bench 1000000 85 96
```

Typical gate output:

```text
instructions=1000000 code_bytes=3000009
decode_verify_ms=20.433
hostile_decode_reject_ms=15.438
peak_rss_mib=29.8
listing_ms_before=0.0002 listing_ms_after=0.0001
gate_time=pass gate_memory=pass gate_catalog=pass
```

CLI:

```sh
svm check plugin.svm        # exit 0 accepted / 1 rejected, reason printed
svm run   plugin.svm [fuel] # admit, then execute in the sandbox
svm bench [n] [target_ms] [target_mib]
```

Service:

```sh
./target/release/marketd 127.0.0.1:8765

GET  /plugins             # {"name","size","stack_slots","instructions"} × published
POST /plugins/<name>      # body = module bytes; 201 accepted, 422 rejected + reason
GET  /plugins/<name>/run  # sandboxed execution of a published module
```

Uploads are verified **outside** the catalogue lock and concurrency is capped,
so hostile uploads cannot stall listings; rejected uploads are counted only and
never stored.

## Lean proof

`proof/StackMarket.lean` models the opcodes, the `stepInstr`/`step` transfer
functions, the `Safe` certificate (an entry-shape map plus per-point transfer
and successor conditions), and the reachability relation `Reach`. Theorems:

| Theorem | Statement |
| --- | --- |
| `reach_entry` | every reachable state matches the certificate's entry shape |
| `reach_step` | every reachable instruction has a successful transfer |
| `reach_depth_bound` | every reachable stack is ≤ 1024 slots |
| `reach_in_code` | every reachable `pc` is inside the code |
| `reach_ret_results` | a reachable `ret` leaves exactly the declared results |
| `step_local_ok` | any executed local access has an in-range index |
| `reach_shape_agrees` | two executions meeting at one point agree on the shape |
| `no_certificate_on_shape_conflict` | a shape conflict at one point makes no certificate possible — precisely the join/back-edge check |

Build and audit:

```sh
export PATH=/home/node/tools/lean/lean-4.9.0-linux/bin:$PATH
cd /workspace/proof
lake build
LEAN_PATH=.lake/build/lib/lean lean Check.lean
```

`Check.lean` `#check`s all eight theorems and prints `#print axioms`. Expected
audit: all theorems are axiom-free except `reach_in_code` and `step_local_ok`,
which depend only on `propext`. `tests/model_agreement.rs` pins the Rust
implementation to the model (opcode table, depth cap boundary, strict local
bound, mandatory `ret`, exact result shape).
