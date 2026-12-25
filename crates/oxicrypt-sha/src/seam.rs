//! Test entry points, compiled only with the `fault-injection` feature or
//! in this crate's own tests: a fault at a named checkpoint, a count of the
//! calls of each compression function and of the permutation, a count of the
//! runs of each implementation of an operation that has several, a count of
//! wipes, a count of the state reads of absorbing calls, and a read of an
//! object's state where it lies.
//!
//! Every count and the armed fault belong to the calling thread, so a test
//! observes only its own calls.

use core::cell::Cell;
use std::vec::Vec;

/// A compression function, or the permutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Function {
    /// The SHA-1 compression function.
    Sha1,
    /// The compression function of SHA-224 and SHA-256.
    Sha256,
    /// The compression function of the SHA-512 family.
    Sha512,
    /// Keccak-f\[1600\]; the four-way permutation counts four calls.
    Keccak,
}

/// An implementation of an operation that has more than one. An accelerated
/// one counts here only the runs of its self-test: its own crate counts the
/// calls it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    /// The portable SHA-256 compression.
    PortableCompression,
    /// An accelerated SHA-256 compression, in its self-test.
    AcceleratedCompression,
    /// The portable four-way permutation.
    PortablePermutation,
    /// An accelerated four-way permutation, in its self-test.
    AcceleratedPermutation,
}

/// What a wipe cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wipe {
    /// The schedule and working variables of one SHA-1 compression.
    Sha1Scratch,
    /// The schedule and working variables of one SHA-256 compression.
    Sha256Scratch,
    /// The schedule and working variables of one SHA-512 compression.
    Sha512Scratch,
    /// The scratch arrays of one permutation.
    KeccakScratch,
    /// A block compressed from an object's own buffer.
    Block,
    /// The chaining value, buffer and message length, or the sponge state,
    /// of an object.
    Object,
    /// The MAC that the verification of an HMAC computed.
    ComputedMac,
}

/// A point inside a call at which [`fail_module_at`] can fail the module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checkpoint {
    /// In the keying of an HMAC, before its inner hash absorbs the padded
    /// key.
    InnerKey,
    /// In the keying of an HMAC, after its inner hash and before its outer
    /// hash absorbs the padded key.
    OuterKey,
    /// Before the release check of an output call, after its last compression
    /// or permutation, or of the verification of an HMAC, after its
    /// comparison.
    Release,
}

const FUNCTIONS: usize = Function::Keccak as usize + 1;
const RUNS: usize = Run::AcceleratedPermutation as usize + 1;
const WIPES: usize = Wipe::ComputedMac as usize + 1;

std::thread_local! {
    static RAN: [Cell<u64>; RUNS] = const { [const { Cell::new(0) }; RUNS] };
    static CALLS: [Cell<u64>; FUNCTIONS] = const { [const { Cell::new(0) }; FUNCTIONS] };
    static CLEARED: [Cell<u64>; WIPES] = const { [const { Cell::new(0) }; WIPES] };
    static ADMISSIONS: Cell<u64> = const { Cell::new(0) };
    static ARMED: Cell<Option<Checkpoint>> = const { Cell::new(None) };
}

fn add<const N: usize>(slots: &[Cell<u64>; N], at: usize, n: u64) {
    if let Some(slot) = slots.get(at) {
        slot.set(slot.get().saturating_add(n));
    }
}

fn read<const N: usize>(slots: &[Cell<u64>; N], at: usize) -> u64 {
    slots.get(at).map_or(0, Cell::get)
}

pub(crate) fn count_calls(function: Function, n: u64) {
    CALLS.with(|slots| add(slots, function as usize, n));
}

/// The calls of `function` made on this thread.
#[must_use]
pub fn calls(function: Function) -> u64 {
    CALLS.with(|slots| read(slots, function as usize))
}

/// The calls of every compression function and of the permutation made on
/// this thread.
#[must_use]
pub fn all_calls() -> u64 {
    CALLS.with(|slots| slots.iter().map(Cell::get).fold(0, u64::saturating_add))
}

pub(crate) fn count_run(run: Run) {
    RAN.with(|slots| add(slots, run as usize, 1));
}

/// The runs of `run` made on this thread.
#[must_use]
pub fn runs(run: Run) -> u64 {
    RAN.with(|slots| read(slots, run as usize))
}

pub(crate) fn count_admission() {
    ADMISSIONS.set(ADMISSIONS.get().saturating_add(1));
}

/// The module-state reads that absorbing calls made on this thread.
#[must_use]
pub fn admissions() -> u64 {
    ADMISSIONS.get()
}

/// Counts a wipe of `what`, if it left zeros.
pub fn count_wipe(what: Wipe, reads_zero: bool) {
    if reads_zero {
        CLEARED.with(|slots| add(slots, what as usize, 1));
    }
}

/// The wipes of `what` made on this thread that left zeros.
#[must_use]
pub fn wipes(what: Wipe) -> u64 {
    CLEARED.with(|slots| read(slots, what as usize))
}

/// Makes the next call on this thread that reaches `checkpoint` put the
/// module in its error state there.
pub fn fail_module_at(checkpoint: Checkpoint) {
    ARMED.with(|armed| armed.set(Some(checkpoint)));
}

/// Marks `checkpoint` in a call, and fails the module if it is armed.
pub fn reach(checkpoint: Checkpoint) {
    ARMED.with(|armed| {
        if armed.get() == Some(checkpoint) {
            armed.set(None);
            oxicrypt_module::enter_error_state("simulated fault");
        }
    });
}

/// Implements [`Inspect`] for a type by its field `inner`.
macro_rules! inspect_inner {
    ($type:ty) => {
        impl $crate::seam::Inspect for $type {
            fn chaining(&self) -> std::vec::Vec<u8> {
                self.inner.chaining()
            }
            fn buffer(&self) -> std::vec::Vec<u8> {
                self.inner.buffer()
            }
            fn fill(&self) -> usize {
                self.inner.fill()
            }
            fn counted(&self) -> u64 {
                self.inner.counted()
            }
        }
    };
}
pub(crate) use inspect_inner;

/// Reads an object's state where it lies.
pub trait Inspect {
    /// The chaining value, or the sponge state.
    fn chaining(&self) -> Vec<u8>;
    /// The whole block buffer; empty for a sponge, which keeps none.
    fn buffer(&self) -> Vec<u8>;
    /// The bytes held in the buffer, or absorbed or squeezed since the last
    /// permutation.
    fn fill(&self) -> usize;
    /// The message bytes counted; 0 for a sponge, which counts none.
    fn counted(&self) -> u64;
    /// Whether the chaining value, the buffer and the message length hold
    /// only zeros.
    fn reads_zero(&self) -> bool {
        self.counted() == 0
            && self
                .chaining()
                .iter()
                .chain(&self.buffer())
                .all(|b| *b == 0)
    }
}
