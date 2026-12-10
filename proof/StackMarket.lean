/-
  Stack-market admission: formal core.

  This file models the stack bytecode, the verifier's transfer function, and
  a certificate (`Safe`) corresponding to a successful verifier run. It then
  proves the safety contract the marketplace relies on:

  * every executed instruction sees exactly the stack shape recorded in the
    certificate (simulation invariant),
  * therefore the runtime operand stack never exceeds `maxStackDepth`,
  * a local access that executes is inside the declared local prefix,
  * a `ret` executes only with exactly the declared result shape,
  * branch joins and loop back edges agree on the stack shape: a shape
    conflict at one program point makes the certificate impossible, which is
    precisely the verifier's join/back-edge check.

  The certificate is the abstract form of the verifier's output: a map from
  reachable program points to the stack shape on entry, together with the
  per-point transfer checks. A module is rejected exactly when no such
  certificate exists.
-/

namespace StackMarket

inductive Ty where
  | i32
  | f64
  deriving DecidableEq, Repr

inductive Op where
  | nop
  | drop
  | dup
  | swap
  | constI32
  | constF64
  | addI32
  | addF64
  | localGet
  | localSet
  | jump
  | jumpIf
  | ret
  deriving DecidableEq, Repr

structure Instr where
  op : Op
  arg : Nat
  deriving Repr

structure Module where
  locals : List Ty
  results : List Ty
  code : List Instr
  deriving Repr

/-- The operand stack shape: the types of live slots, top first. -/
abbrev Shape := List Ty

/-- Hard operand-stack limit enforced by the verifier on every push. -/
def maxStackDepth : Nat := 1024

/-! ## Transfer function -/

/-- Transfer function for a single instruction. Mirrors the Rust verifier's
`Checker::step` and fails (`none`) on exactly the same conditions: underflow,
type mismatch, undeclared local. The successor point is `some 0` for
fall-through instructions and the raw immediate for jumps; `step` substitutes
the real successor. -/
def stepInstr (m : Module) (ins : Instr) (s : Shape) : Option (Shape × Option Nat) :=
  match ins.op with
  | .nop => some (s, some 0)
  | .drop =>
      match s with
      | [] => none
      | _ :: rest => some (rest, some 0)
  | .dup =>
      match s with
      | [] => none
      | t :: _ => some (t :: s, some 0)
  | .swap =>
      match s with
      | t1 :: t2 :: rest => some (t2 :: t1 :: rest, some 0)
      | _ => none
  | .constI32 => some (.i32 :: s, some 0)
  | .constF64 => some (.f64 :: s, some 0)
  | .addI32 =>
      match s with
      | .i32 :: .i32 :: rest => some (.i32 :: rest, some 0)
      | _ => none
  | .addF64 =>
      match s with
      | .f64 :: .f64 :: rest => some (.f64 :: rest, some 0)
      | _ => none
  | .localGet =>
      match m.locals.get? ins.arg with
      | some t => some (t :: s, some 0)
      | none => none
  | .localSet =>
      match s with
      | [] => none
      | t :: rest =>
          match m.locals.get? ins.arg with
          | some lt => if lt = t then some (rest, some 0) else none
          | none => none
  | .jump => some (s, some ins.arg)
  | .jumpIf =>
      match s with
      | .i32 :: rest => some (rest, some ins.arg)
      | _ => none
  | .ret => some (s, none)

/-- One well-typed transfer at program point `pc`. Returns the successor
shape and successor point, or `none` if `pc` is outside the code or the
instruction is ill-typed. `ret` has no successor; jump immediates are
program points. -/
def step (m : Module) (pc : Nat) (s : Shape) : Option (Shape × Option Nat) :=
  match m.code.get? pc with
  | none => none
  | some ins =>
      match stepInstr m ins s with
      | none => none
      | some (s', _) => some (s', match ins.op with
          | .jump => some ins.arg
          | .jumpIf => some ins.arg
          | .ret => none
          | _ => some (pc + 1))

/-! ## Certificate -/

/--
A verifier certificate.

`entry pc = some s` records that every execution reaching `pc` does so with
stack shape `s`. Because `entry` is a function, two predecessors that produce
different shapes cannot both be recorded: this is exactly the join and
back-edge consistency check. `step_ok` additionally requires the recorded
shape to be well-typed and the successor to be in range with a matching
recorded shape.
-/
structure Safe (m : Module) where
  entry : Nat → Option Shape
  entry_zero : entry 0 = some []
  depth_ok : ∀ pc s, entry pc = some s → s.length ≤ maxStackDepth
  step_ok : ∀ pc s, entry pc = some s →
      ∃ s' next,
        step m pc s = some (s', next) ∧
          match next with
          | some j => j < m.code.length ∧ entry j = some s'
          | none => s' = m.results

/-- States reachable by well-typed execution from the entry point. -/
inductive Reach (m : Module) : Nat → Shape → Prop where
  | start : Reach m 0 []
  | next {pc s s' j} :
      Reach m pc s →
      step m pc s = some (s', some j) →
      Reach m j s'

/-! ## Simulation invariant -/

/-- Every reachable state is predicted exactly by the certificate. -/
theorem reach_entry {m : Module} (cert : Safe m) :
    ∀ {pc s}, Reach m pc s → cert.entry pc = some s := by
  intro pc s h
  induction h with
  | start => exact cert.entry_zero
  | next _ hstep ih =>
      obtain ⟨s', next, hstep', hnext⟩ := cert.step_ok _ _ ih
      rw [hstep] at hstep'
      cases hstep'
      exact hnext.2

/-- Reachable states always have a successful transfer: execution never gets
stuck on an ill-typed instruction, and never falls off the end. -/
theorem reach_step {m : Module} (cert : Safe m) :
    ∀ {pc s}, Reach m pc s → ∃ s' next, step m pc s = some (s', next) := by
  intro pc s h
  have he := reach_entry cert h
  obtain ⟨s', next, hstep, _⟩ := cert.step_ok _ _ he
  exact ⟨s', next, hstep⟩

/-- Reachable states never exceed the verifier's depth bound. -/
theorem reach_depth_bound {m : Module} (cert : Safe m) :
    ∀ {pc s}, Reach m pc s → s.length ≤ maxStackDepth := by
  intro pc s h
  exact cert.depth_ok _ _ (reach_entry cert h)

/-- Reachable states are inside the code: `step` succeeding at `pc` means an
instruction was fetched at `pc`, which is the definition of a valid point. -/
theorem reach_in_code {m : Module} (cert : Safe m) :
    ∀ {pc s}, Reach m pc s → pc < m.code.length := by
  intro pc s h
  obtain ⟨s', next, hstep, _⟩ := cert.step_ok _ _ (reach_entry cert h)
  unfold step at hstep
  cases hcode : m.code.get? pc with
  | none => rw [hcode] at hstep; exact absurd hstep (by simp)
  | some ins =>
      exact (List.get?_eq_some.mp hcode).1

/-- A reachable `ret` leaves exactly the declared result shape. -/
theorem reach_ret_results {m : Module} (cert : Safe m) :
    ∀ {pc s}, Reach m pc s →
      (∃ ins, m.code.get? pc = some ins ∧ ins.op = .ret) → s = m.results := by
  intro pc s h hret
  obtain ⟨ins, hins, hop⟩ := hret
  obtain ⟨s', next, hstep, hnext⟩ := cert.step_ok _ _ (reach_entry cert h)
  simp only [step, hins, hop, stepInstr] at hstep
  cases hstep
  simpa using hnext

/-! ## Locals are always in range -/

/--
A successful transfer at a local-access instruction implies that the local is
declared. `stepInstr` only returns `some` for `localGet` and `localSet` when
`locals.get? ins.arg` is defined; `List.get?_eq_some` turns that into a
bounds proof. All other opcodes never touch a local. -/
theorem step_local_ok {m : Module} {op : Op} {arg : Nat} {s : Shape}
    {r : Shape × Option Nat}
    (hr : stepInstr m ⟨op, arg⟩ s = some r)
    (hop : op = Op.localGet ∨ op = Op.localSet) :
    arg < m.locals.length := by
  rcases hop with hget | hset
  · rw [hget] at hr
    simp only [stepInstr] at hr
    split at hr
    · rename_i t ht
      exact (List.get?_eq_some.mp ht).1
    · exact absurd hr (by simp)
  · rw [hset] at hr
    simp only [stepInstr] at hr
    -- Unpack the stack and the local lookup without asking `split` to guess
    -- case order; the successful branch must have a declared local.
    cases hs : s with
    | nil =>
        rw [hs] at hr
        exact absurd hr (by simp)
    | cons t rest =>
        cases hl : m.locals.get? arg with
        | none =>
            rw [hs, hl] at hr
            exact absurd hr (by simp)
        | some lt =>
            rw [hs, hl] at hr
            simp only at hr
            split at hr
            · exact (List.get?_eq_some.mp hl).1
            · exact absurd hr (by simp)

/-! ## Join and back-edge consistency -/

/--
If one program point is reachable by two executions with different stack
shapes, no certificate can exist. This is the abstract content of the
verifier's join and loop back-edge checks: a shape conflict at `j` makes
`entry j` contradictory.
-/
theorem no_certificate_on_shape_conflict {m : Module} {j : Nat} {s₁ s₂ : Shape}
    (h₁ : Reach m j s₁) (h₂ : Reach m j s₂) (hne : s₁ ≠ s₂) :
    ¬ Nonempty (Safe m) := by
  intro ⟨cert⟩
  have e1 := reach_entry cert h₁
  have e2 := reach_entry cert h₂
  exact hne (Option.some.inj (e1.symm.trans e2))

/--
Equivalently, any two executions that meet at the same program point must
agree on the stack shape. A loop back edge is the special case where the
meeting points are the header before and after the loop body.
-/
theorem reach_shape_agrees {m : Module} (cert : Safe m) {j : Nat} {s₁ s₂ : Shape}
    (h₁ : Reach m j s₁) (h₂ : Reach m j s₂) : s₁ = s₂ := by
  have e1 := reach_entry cert h₁
  have e2 := reach_entry cert h₂
  exact Option.some.inj (e1.symm.trans e2)


end StackMarket
