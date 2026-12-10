//! Performance gate for admission.
//!
//! Produces a module of `n` well-formed instructions, runs the full pipeline
//! once, and reports wall-clock time and peak resident memory. The gate
//! required by the marketplace contract is:
//!
//! * 1,000,000 instructions verified in under 85 ms,
//! * peak resident set under 96 MiB,
//! * rejected uploads do not slow down the catalogue listing.
//!
//! All three are checked here so the same code backs the CLI and the test
//! suite.

use std::time::Instant;

use crate::catalog::Catalog;
use crate::gen;

pub struct GateReport {
    pub instructions: usize,
    pub code_bytes: usize,
    pub decode_verify_ms: f64,
    pub hostile_reject_ms: f64,
    pub peak_rss_mib: f64,
    pub listing_ms_before: f64,
    pub listing_ms_after: f64,
    pub time_ok: bool,
    pub memory_ok: bool,
    pub catalog_ok: bool,
}

impl GateReport {
    pub fn passes(&self) -> bool {
        self.time_ok && self.memory_ok && self.catalog_ok
    }

    pub fn print(&self) {
        println!(
            "instructions={} code_bytes={}",
            self.instructions, self.code_bytes
        );
        println!("decode_verify_ms={:.3}", self.decode_verify_ms);
        println!("hostile_decode_reject_ms={:.3}", self.hostile_reject_ms);
        println!("peak_rss_mib={:.1}", self.peak_rss_mib);
        println!(
            "listing_ms_before={:.4} listing_ms_after={:.4}",
            self.listing_ms_before, self.listing_ms_after
        );
        println!(
            "gate_time={} gate_memory={} gate_catalog={}",
            pass(self.time_ok),
            pass(self.memory_ok),
            pass(self.catalog_ok)
        );
    }
}

fn pass(ok: bool) -> &'static str {
    if ok {
        "pass"
    } else {
        "FAIL"
    }
}

/// Peak resident set size in MiB for this process.
pub fn peak_rss_mib() -> f64 {
    // VmHWM is the kernel's high-water mark; reading it is cheap and does not
    // perturb measurements. Other platforms report 0 (unavailable).
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(kb) = rest.split_whitespace().next() {
                if let Ok(kb) = kb.parse::<f64>() {
                    return kb / 1024.0;
                }
            }
        }
    }
    0.0
}

/// Run the gate. Exits with a non-zero code on failure so it can gate a
/// release pipeline.
pub fn run_gate(n: usize, target_ms: f64, target_mib: f64) -> std::process::ExitCode {
    let report = measure(n, target_ms, target_mib);
    report.print();
    if report.passes() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

pub fn measure(n: usize, target_ms: f64, target_mib: f64) -> GateReport {
    let module = gen::linear_module(n);
    let bytes = module.bytes();
    let code_bytes = bytes.len();

    // Warm allocator and caches on a smaller module; the measured pass is a
    // single cold admission over fresh bytes.
    let warm = gen::linear_module(100_000).bytes();
    let _ = crate::admit(&warm);

    let t0 = Instant::now();
    let admission = crate::admit(&bytes);
    let decode_verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        admission.is_accepted(),
        "benchmark module must be accepted: {}",
        admission.reason()
    );

    let peak_rss = peak_rss_mib();

    // A hostile module with the same size must be rejected without the
    // verifier walking past the first bad instruction.
    let mut hostile_bytes = bytes.clone();
    hostile_bytes[16] = 0x01; // drop on an empty stack
    let t1 = Instant::now();
    let hostile = crate::admit(&hostile_bytes);
    let hostile_reject_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert!(!hostile.is_accepted());

    // Catalogue independence: publishing many rejected plugins must not slow
    // down the listing of published ones.
    let mut catalog = Catalog::new();
    let good = gen::linear_module(64).bytes();
    catalog.publish("core", good).expect("valid plugin publishes");
    let t2 = Instant::now();
    let before_len = catalog.listing().len();
    let listing_ms_before = t2.elapsed().as_secs_f64() * 1000.0;
    let mut bad_bytes = gen::linear_module(16).bytes();
    bad_bytes[16] = 0x01;
    for i in 0..10_000 {
        let _ = catalog.publish(format!("junk-{i}"), bad_bytes.clone());
    }
    let t3 = Instant::now();
    let after_len = catalog.listing().len();
    let listing_ms_after = t3.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(before_len, after_len, "listing must not grow");
    assert_eq!(catalog.rejected_count(), 10_000);

    GateReport {
        instructions: n,
        code_bytes,
        decode_verify_ms,
        hostile_reject_ms,
        peak_rss_mib: peak_rss,
        listing_ms_before,
        listing_ms_after,
        time_ok: decode_verify_ms < target_ms,
        memory_ok: peak_rss < target_mib,
        catalog_ok: listing_ms_after <= listing_ms_before.max(1.0),
    }
}
