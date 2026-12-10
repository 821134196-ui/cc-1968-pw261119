//! `svm` — admission checker and sandbox runner for plugin modules.
//!
//! ```text
//! svm check  <file>            exit 0 = accepted, 1 = rejected (prints reason)
//! svm run    <file> [fuel]     admit, then execute in the sandbox
//! svm bench  [n] [ms] [mib]    run the 1M-instruction performance gate
//! ```

use std::process::ExitCode;
use std::time::Instant;

use stack_market::{admit, interp, Admission};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("check") => {
            let Some(path) = args.get(2) else {
                eprintln!("usage: svm check <file>");
                return ExitCode::from(2);
            };
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("read {path}: {e}");
                    return ExitCode::from(2);
                }
            };
            let t0 = Instant::now();
            let admission = admit(&bytes);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            match &admission {
                Admission::Accepted { verification } => {
                    println!(
                        "accepted: {} instructions, {} reachable, stack slots {}, {:.3} ms",
                        verification.stats.instructions,
                        verification.stats.reachable,
                        verification.stack_slots,
                        ms
                    );
                    ExitCode::SUCCESS
                }
                other => {
                    println!("{}", other.reason());
                    ExitCode::from(1)
                }
            }
        }
        Some("run") => {
            let Some(path) = args.get(2) else {
                eprintln!("usage: svm run <file> [fuel]");
                return ExitCode::from(2);
            };
            let fuel: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("read {path}: {e}");
                    return ExitCode::from(2);
                }
            };
            match admit(&bytes) {
                Admission::Accepted { verification } => {
                    let module = stack_market::decode(&bytes).expect("accepted module decodes");
                    match interp::run(&module, fuel) {
                        Ok(stack) => {
                            println!(
                                "ran {} instructions (bound {}) within fuel {fuel}",
                                verification.stats.instructions, verification.stack_slots
                            );
                            for v in stack {
                                println!("{v:?}");
                            }
                            ExitCode::SUCCESS
                        }
                        Err(trap) => {
                            println!("trap: {trap}");
                            ExitCode::from(1)
                        }
                    }
                }
                other => {
                    println!("{}", other.reason());
                    ExitCode::from(1)
                }
            }
        }
        Some("bench") => {
            let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
            let target_ms: f64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(85.0);
            let target_mib: f64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(96.0);
            stack_market::bench::run_gate(n, target_ms, target_mib)
        }
        _ => {
            eprintln!("usage: svm check | run | bench ...");
            ExitCode::from(2)
        }
    }
}
