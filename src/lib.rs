//! Admission control for a stack-bytecode plugin marketplace.
//!
//! A plugin module is admitted only after passing both stages:
//!
//! 1. [`bytecode::decode`] — framing, opcode, immediate and jump-target checks.
//! 2. [`verify::verify`] — stack-type simulation over the control-flow graph.
//!
//! Modules that pass are safe to hand to the sandboxed interpreter: no
//! instruction can underflow or overflow the operand stack, and no instruction
//! can read or write a local outside the declared prefix. Rejected modules are
//! never published, so a hostile plugin cannot affect the online catalogue.
//!
//! The size and instruction budgets are enforced during decoding, before any
//! large allocation, and the verifier visits each reachable instruction at
//! most once.

pub mod bench;
pub mod bytecode;
pub mod catalog;
/// Module generator for the performance gate and tests.
pub mod gen;
pub mod interp;
pub mod verify;

pub use bytecode::{decode, DecodeError, Module, Op, Ty};
pub use verify::{verify, Code, Stats, Verification, VerifyError, MAX_STACK_DEPTH};

/// Outcome of the full admission pipeline.
#[derive(Clone, Debug)]
pub enum Admission {
    Accepted {
        verification: Verification,
    },
    RejectedStructural(DecodeError),
    RejectedStack(VerifyError),
}

impl Admission {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Admission::Accepted { .. })
    }

    /// One-line human-readable reason, suitable for a marketplace log.
    pub fn reason(&self) -> String {
        match self {
            Admission::Accepted { .. } => "accepted".to_string(),
            Admission::RejectedStructural(e) => format!("rejected (structure): {e}"),
            Admission::RejectedStack(e) => format!("rejected (stack): {e}"),
        }
    }
}

/// Run the full pre-publication check on a raw module file.
pub fn admit(file: &[u8]) -> Admission {
    match admit_module(file) {
        Ok((_, verification)) => Admission::Accepted { verification },
        Err(AdmissionError::Structural(e)) => Admission::RejectedStructural(e),
        Err(AdmissionError::Stack(e)) => Admission::RejectedStack(e),
    }
}

/// Why a module was refused, at the stage that refused it.
#[derive(Clone, Copy, Debug)]
pub enum AdmissionError {
    Structural(DecodeError),
    Stack(VerifyError),
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdmissionError::Structural(e) => write!(f, "rejected (structure): {e}"),
            AdmissionError::Stack(e) => write!(f, "rejected (stack): {e}"),
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Decode once and verify the decoded module. Callers that want to publish
/// the module (the catalogue does) must use this rather than decoding a
/// second time: decoding is deterministic, but doing it twice is wasted work
/// and a chance for the two results to disagree.
pub fn admit_module(file: &[u8]) -> Result<(Module, Verification), AdmissionError> {
    let module = decode(file).map_err(AdmissionError::Structural)?;
    let verification = verify(&module).map_err(AdmissionError::Stack)?;
    Ok((module, verification))
}

/// Admit and then run to completion inside the sandbox, returning the values
/// the program left on its stack. Only call this on accepted modules.
pub fn admit_and_run(file: &[u8], fuel: u64) -> Result<(Admission, Vec<interp::Value>), interp::Trap> {
    match admit(file) {
        Admission::Accepted { verification } => {
            // `admit` decoded this exact slice already; decoding is
            // deterministic, so this cannot fail.
            let module = decode(file).expect("admit guarantees decodable bytes");
            let values = interp::run(&module, fuel)?;
            Ok((Admission::Accepted { verification }, values))
        }
        other => Ok((other, Vec::new())),
    }
}
