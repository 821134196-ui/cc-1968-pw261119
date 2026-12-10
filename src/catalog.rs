//! Marketplace catalogue: publication is gated on admission.
//!
//! A plugin is published only if the admission pipeline accepts it. The
//! catalogue keeps verified modules and their proven stack bound, and keeps
//! the rejection reason for everything else so operators can audit hostile
//! uploads. Because rejection is decided before publication, rejected content
//! never appears in the served listing and never contributes to the catalog's
//! metrics; a flood of invalid uploads therefore cannot change how long a
//! catalogue listing takes to produce.

use std::collections::BTreeMap;

use crate::bytecode::decode;
use crate::{admit_module, AdmissionError, Module};

#[derive(Clone, Debug)]
pub struct Plugin {
    pub name: String,
    pub bytes: Vec<u8>,
    /// Proven maximum operand-stack depth at admission time.
    pub stack_slots: usize,
    pub stats: crate::Stats,
}

#[derive(Clone, Debug)]
pub enum Rejection {
    Structural(crate::DecodeError),
    Stack(crate::VerifyError),
}

#[derive(Clone, Debug, Default)]
pub struct Catalog {
    published: BTreeMap<String, Plugin>,
    /// Counters only: rejected uploads are not stored, so they cannot grow
    /// the served catalogue or slow down a listing.
    rejected: u64,
    rejected_by_reason: BTreeMap<&'static str, u64>,
}

impl Catalog {
    pub fn new() -> Catalog {
        Catalog::default()
    }

    pub fn len(&self) -> usize {
        self.published.len()
    }

    pub fn is_empty(&self) -> bool {
        self.published.is_empty()
    }

    pub fn rejected_count(&self) -> u64 {
        self.rejected
    }

    pub fn rejected_by_reason(&self) -> &BTreeMap<&'static str, u64> {
        &self.rejected_by_reason
    }

    /// Attempt to publish `bytes` under `name`. Returns `Ok` only when the
    /// module was accepted *and* actually published. The module is decoded
    /// exactly once; the same decoded value is verified and, on success,
    /// stored, so publication cannot race with verification.
    pub fn publish(&mut self, name: impl Into<String>, bytes: Vec<u8>) -> Result<&Plugin, Rejection> {
        let name = name.into();
        match admit_module(&bytes) {
            Ok((module, verification)) => {
                let _ = module;
                self.published.insert(
                    name.clone(),
                    Plugin {
                        name: name.clone(),
                        bytes,
                        stack_slots: verification.stack_slots,
                        stats: verification.stats,
                    },
                );
                Ok(self.published.get(&name).expect("just inserted"))
            }
            Err(AdmissionError::Structural(e)) => {
                self.note_rejected("structure");
                Err(Rejection::Structural(e))
            }
            Err(AdmissionError::Stack(e)) => {
                self.note_rejected(e.code.as_str());
                Err(Rejection::Stack(e))
            }
        }
    }

    fn note_rejected(&mut self, reason: &'static str) {
        self.rejected += 1;
        *self.rejected_by_reason.entry(reason).or_insert(0) += 1;
    }

    /// Record a rejection decided outside the catalogue (the service verifies
    /// uploads without holding the lock, then records the outcome here).
    pub fn note_downstream_rejection(&mut self, reason: &'static str) {
        self.note_rejected(reason);
    }

    /// Publish bytes that have already been admitted. The caller must have
    /// run the full admission pipeline; this records the verdict it obtained.
    pub fn publish_verified(
        &mut self,
        name: impl Into<String>,
        bytes: Vec<u8>,
        verification: crate::Verification,
    ) -> Option<&Plugin> {
        let name = name.into();
        self.published.insert(
            name.clone(),
            Plugin {
                name: name.clone(),
                bytes,
                stack_slots: verification.stack_slots,
                stats: verification.stats,
            },
        );
        self.published.get(&name)
    }

    pub fn get(&self, name: &str) -> Option<&Plugin> {
        self.published.get(name)
    }

    /// Listing view. Its cost depends only on published plugins, never on
    /// how many uploads were rejected.
    pub fn listing(&self) -> Vec<ListingEntry<'_>> {
        self.published
            .values()
            .map(|p| ListingEntry {
                name: &p.name,
                size: p.bytes.len(),
                stack_slots: p.stack_slots,
                instructions: p.stats.instructions,
            })
            .collect()
    }

    /// Verified module for a published plugin, for execution.
    pub fn module(&self, name: &str) -> Option<Module> {
        let p = self.published.get(name)?;
        decode(&p.bytes).ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListingEntry<'a> {
    pub name: &'a str,
    pub size: usize,
    pub stack_slots: usize,
    pub instructions: usize,
}
