//! Test seams for the seed path, compiled only with the `fault-injection`
//! feature or in this crate's own tests.
//!
//! Every seam of a `fault-injection` build is process-global. Flags and
//! counters live in atomics; the installed draw, the forced seed choice and
//! the fixed stream each live in a [`SpinCell`] of their own. The seams that
//! exist only in this crate's own tests are per thread: the output flip and
//! the counts of state writes, zeroized drops and, with the feature, the
//! generate temporaries of `crate::wipe`. With no seam armed, the seed path takes
//! its production branch unchanged.
//!
//! An armed fault is consumed by the next call it names. For the entropy
//! source and the operating-system generator it replaces that call's
//! result with an error of the call's own type, so the seed path's
//! production error arm classifies it as it classifies a real failure:
//! the module enters its error state and the draw returns
//! [`RbgError::EntropyUnavailable`].
//!
//! - [`FaultClass::StartupHealth`]: the result of the pipeline's startup
//!   tests, as a health-test failure.
//! - [`FaultClass::ConditionerKat`]: the result of the pipeline's startup
//!   tests, as a conditioning known-answer test failure.
//! - [`FaultClass::ContinuousHealth`]: the result of the next conditioned
//!   block, as a health-test failure.
//! - [`FaultClass::OsGenerator`]: the result of the next platform
//!   generator call, queued through
//!   `oxicrypt_platform::testing::set_os_random_result`.
//! - [`FaultClass::OnDemand`]: in [`crate::entropy_on_demand_test`],
//!   before the test runs.
//! - [`FaultClass::SecondDraw`]: at the second draw of an instantiate.
//!
//! [`FaultClass::DrawBusy`] is not an entropy failure: the next seed-path
//! draw returns [`RbgError::Busy`], as when the seed path's lock is not
//! obtained, and the module stays operational.
//!
//! [`fail_draw_after`] reaches a later draw than the next: the seed-path
//! draw that follows a given number of draws returns [`RbgError::Busy`], or
//! puts the module in its error state and returns
//! [`RbgError::EntropyUnavailable`], whatever the seed path.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use oxicrypt_entropy::timer::{AdequacyReport, InadequacyReason, TimerError};
use oxicrypt_module::RbgError;
use oxicrypt_platform::{SpinCell, SpinGuard};

use crate::seed;
use crate::seed_table::{OsReason, ROWS, SeedChoice, SeedState};

/// A replacement for the seed path's draw.
pub type DrawFn = fn(&mut [u8]) -> Result<(), RbgError>;

/// A class of failure [`fail_next`] can simulate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultClass {
    /// The pipeline's startup health tests fail.
    StartupHealth,
    /// The pipeline's conditioning known-answer test fails.
    ConditionerKat,
    /// A continuous health test fails while a block is drawn.
    ContinuousHealth,
    /// The on-demand test fails.
    OnDemand,
    /// The operating system's generator fails.
    OsGenerator,
    /// The second draw of an instantiate fails.
    SecondDraw,
    /// The next seed-path draw returns [`RbgError::Busy`].
    DrawBusy,
}

impl FaultClass {
    const fn bit(self) -> u8 {
        match self {
            Self::StartupHealth => 1 << 0,
            Self::ConditionerKat => 1 << 1,
            Self::ContinuousHealth => 1 << 2,
            Self::OnDemand => 1 << 3,
            Self::OsGenerator => 1 << 4,
            Self::SecondDraw => 1 << 5,
            Self::DrawBusy => 1 << 6,
        }
    }
}

/// What the draw [`fail_draw_after`] arms returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawFailure {
    /// [`RbgError::Busy`]; the module stays operational.
    Busy,
    /// [`RbgError::EntropyUnavailable`], after the module enters its error
    /// state.
    Entropy,
}

/// Why [`arm_from_env`] refused its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmError {
    /// A comma-separated entry names no seam.
    UnknownSeam,
    /// The `seed-stream=` value is not an even-length hex string.
    BadHex,
    /// The `seed-stream=` value is longer than [`STREAM_CAPACITY`] bytes.
    StreamTooLong,
}

/// The longest stream `seed-stream=<hex>` can install, in bytes.
pub const STREAM_CAPACITY: usize = 4096;

/// The number of spins a parked service makes before it proceeds anyway.
const PARK_BOUND: u64 = 1 << 32;

static DRAWS: AtomicU64 = AtomicU64::new(0);
static WIPED_DRAWS: AtomicU64 = AtomicU64::new(0);
static UNWIPED_DRAWS: AtomicU64 = AtomicU64::new(0);
static CONSTRUCTIONS: AtomicU64 = AtomicU64::new(0);
static OS_DRAWS: AtomicU64 = AtomicU64::new(0);
static FAULTS: AtomicU8 = AtomicU8::new(0);
/// The draws [`fail_draw_after`] lets succeed before its failure, or
/// `u64::MAX` when none is armed.
static DRAWS_BEFORE_FAILURE: AtomicU64 = AtomicU64::new(u64::MAX);
static FAILURE_IS_ENTROPY: AtomicBool = AtomicBool::new(false);
static TIMER_INADEQUATE: AtomicBool = AtomicBool::new(false);
static PARK_ARMED: AtomicBool = AtomicBool::new(false);
static PARKED: AtomicBool = AtomicBool::new(false);
static CORRUPT_NEXT_KEY: AtomicBool = AtomicBool::new(false);
static SLOW_WRITE: AtomicBool = AtomicBool::new(false);
static RESEED_OUTPUT_BITS: AtomicU64 = AtomicU64::new(crate::ctr::RESEED_OUTPUT_BITS);

static DRAW: SpinCell<DrawFn> = SpinCell::new();
static FORCED: SpinCell<SeedChoice> = SpinCell::new();

/// The bytes a `seed-stream=<hex>` draw serves, and how many it has served.
struct Stream {
    bytes: [u8; STREAM_CAPACITY],
    len: usize,
    pos: usize,
}

static STREAM: SpinCell<Stream> = SpinCell::new();

/// Locks a seam cell, retrying while it is busy.
fn locked<T>(cell: &'static SpinCell<T>) -> SpinGuard<'static, T> {
    loop {
        if let Ok(guard) = cell.lock() {
            return guard;
        }
        core::hint::spin_loop();
    }
}

/// Resets every process-global seam, empties the seed-path cell so the next
/// draw decides the path again, and zeroes the process-global counters. The
/// per-thread seams keep their values. Tests call it first.
pub fn clear_all() {
    *locked(&DRAW) = None;
    *locked(&FORCED) = None;
    *locked(&STREAM) = None;
    oxicrypt_platform::testing::set_os_random_result(None);
    FAULTS.store(0, Ordering::SeqCst);
    DRAWS_BEFORE_FAILURE.store(u64::MAX, Ordering::SeqCst);
    FAILURE_IS_ENTROPY.store(false, Ordering::SeqCst);
    TIMER_INADEQUATE.store(false, Ordering::SeqCst);
    PARK_ARMED.store(false, Ordering::SeqCst);
    PARKED.store(false, Ordering::SeqCst);
    CORRUPT_NEXT_KEY.store(false, Ordering::SeqCst);
    SLOW_WRITE.store(false, Ordering::SeqCst);
    RESEED_OUTPUT_BITS.store(crate::ctr::RESEED_OUTPUT_BITS, Ordering::SeqCst);
    *locked(seed::seed_cell()) = None;
    DRAWS.store(0, Ordering::SeqCst);
    WIPED_DRAWS.store(0, Ordering::SeqCst);
    UNWIPED_DRAWS.store(0, Ordering::SeqCst);
    CONSTRUCTIONS.store(0, Ordering::SeqCst);
    OS_DRAWS.store(0, Ordering::SeqCst);
}

/// Replaces the seed path's draw with `draw` until [`clear_all`].
pub fn set_get_entropy(draw: DrawFn) {
    *locked(&DRAW) = Some(draw);
}

/// Removes the draw [`set_get_entropy`] installed, so draws take the seed
/// path again.
pub fn clear_get_entropy() {
    *locked(&DRAW) = None;
}

/// The installed replacement draw, if any.
pub(crate) fn installed_draw() -> Option<DrawFn> {
    *locked(&DRAW)
}

/// The number of seed-path draws made, replaced or not.
pub fn draw_count() -> u64 {
    DRAWS.load(Ordering::SeqCst)
}

pub(crate) fn count_draw() {
    DRAWS.fetch_add(1, Ordering::SeqCst);
}

/// The number of seed-draw buffers of a module-seeded instantiate or reseed
/// that read as all zero when they were dropped, after their wipe.
pub fn wiped_draw_count() -> u64 {
    WIPED_DRAWS.load(Ordering::SeqCst)
}

/// The number of seed-draw buffers that held a non-zero byte when they were
/// dropped, after their wipe.
pub fn unwiped_draw_count() -> u64 {
    UNWIPED_DRAWS.load(Ordering::SeqCst)
}

pub(crate) fn record_draw_dropped(wiped: bool) {
    let counter = if wiped { &WIPED_DRAWS } else { &UNWIPED_DRAWS };
    counter.fetch_add(1, Ordering::SeqCst);
}

// Per thread, so a test reads only the writes of its own generates.
#[cfg(test)]
std::thread_local! {
    static STATE_WRITES: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// Records that a generate has made its last state change, the reseed
/// counter and output count after the final update.
#[cfg(test)]
pub(crate) fn record_state_written() {
    STATE_WRITES.with(|c| c.set(c.get().saturating_add(1)));
}

/// The number of generates on this thread that have made their last state
/// change.
#[cfg(test)]
pub(crate) fn state_writes() -> u64 {
    STATE_WRITES.with(core::cell::Cell::get)
}

// Per thread, so a test reads only the drops of its own instances.
#[cfg(test)]
std::thread_local! {
    static ZEROIZED_DROPS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// Counts a DRBG's drop when the two state values and the output count it
/// leaves behind are zero.
#[cfg(test)]
pub(crate) fn record_drop(first: &[u8], second: &[u8], output_bits: u64) {
    if output_bits == 0 && first.iter().chain(second).all(|&b| b == 0) {
        ZEROIZED_DROPS.with(|c| c.set(c.get().saturating_add(1)));
    }
}

/// The number of DRBGs dropped on this thread that left zeros.
#[cfg(test)]
pub(crate) fn zeroized_drops() -> u64 {
    ZEROIZED_DROPS.with(core::cell::Cell::get)
}

// Per thread, so a flip reaches only the generates of the test that set it.
#[cfg(test)]
std::thread_local! {
    static FLIP_OUTPUT: core::cell::Cell<Option<usize>> = const { core::cell::Cell::new(None) };
}

/// With `Some(at)`, every generate on this thread returns its output with
/// the low bit of byte `at` inverted; with `None`, unchanged.
#[cfg(test)]
pub(crate) fn set_output_flip(at: Option<usize>) {
    FLIP_OUTPUT.with(|c| c.set(at));
}

/// Inverts the low bit of the byte of `out` that [`set_output_flip`] names
/// for this thread, if `out` has that byte.
#[cfg(test)]
pub(crate) fn apply_output_flip(out: &mut [u8]) {
    if let Some(at) = FLIP_OUTPUT.with(core::cell::Cell::get)
        && let Some(byte) = out.get_mut(at)
    {
        *byte ^= 1;
    }
}

/// Counter slots for the generate temporaries; a
/// [`crate::wipe::WipedBuffer`] variant indexes one by its discriminant.
#[cfg(all(test, feature = "fault-injection"))]
const TEMPORARY_SLOTS: usize = 8;

#[cfg(all(test, feature = "fault-injection"))]
const _: () = assert!((crate::wipe::WipedBuffer::CtrGenerateBlock as usize) < TEMPORARY_SLOTS);

// Per thread, so a test reads only the temporaries of its own calls while
// other tests generate alongside it.
#[cfg(all(test, feature = "fault-injection"))]
std::thread_local! {
    static TEMPORARIES: [core::cell::Cell<u64>; TEMPORARY_SLOTS] =
        const { [const { core::cell::Cell::new(0) }; TEMPORARY_SLOTS] };
    static TEMPORARY_WIPES: [core::cell::Cell<u64>; TEMPORARY_SLOTS] =
        const { [const { core::cell::Cell::new(0) }; TEMPORARY_SLOTS] };
    static UNWIPED_TEMPORARIES: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

#[cfg(all(test, feature = "fault-injection"))]
fn bump(slots: &[core::cell::Cell<u64>; TEMPORARY_SLOTS], buffer: crate::wipe::WipedBuffer) {
    if let Some(slot) = slots.get(buffer as usize) {
        slot.set(slot.get().saturating_add(1));
    }
}

#[cfg(all(test, feature = "fault-injection"))]
pub(crate) fn record_temporary(buffer: crate::wipe::WipedBuffer) {
    TEMPORARIES.with(|slots| bump(slots, buffer));
}

#[cfg(all(test, feature = "fault-injection"))]
pub(crate) fn record_wipe(buffer: crate::wipe::WipedBuffer, zero_after: bool) {
    TEMPORARY_WIPES.with(|slots| bump(slots, buffer));
    if !zero_after {
        UNWIPED_TEMPORARIES.with(|c| c.set(c.get().saturating_add(1)));
    }
}

#[cfg(all(test, feature = "fault-injection"))]
pub(crate) fn temporaries(buffer: crate::wipe::WipedBuffer) -> u64 {
    TEMPORARIES.with(|slots| slots.get(buffer as usize).map_or(0, core::cell::Cell::get))
}

#[cfg(all(test, feature = "fault-injection"))]
pub(crate) fn wipes(buffer: crate::wipe::WipedBuffer) -> u64 {
    TEMPORARY_WIPES.with(|slots| slots.get(buffer as usize).map_or(0, core::cell::Cell::get))
}

#[cfg(all(test, feature = "fault-injection"))]
pub(crate) fn unwiped_temporaries() -> u64 {
    UNWIPED_TEMPORARIES.with(core::cell::Cell::get)
}

/// The number of seed-path states constructed, whichever path they chose.
pub fn construction_count() -> u64 {
    CONSTRUCTIONS.load(Ordering::SeqCst)
}

pub(crate) fn count_construction() {
    CONSTRUCTIONS.fetch_add(1, Ordering::SeqCst);
}

/// The number of fills the seed path has asked of the operating system's
/// generator.
pub fn os_draw_count() -> u64 {
    OS_DRAWS.load(Ordering::SeqCst)
}

pub(crate) fn count_os_draw() {
    OS_DRAWS.fetch_add(1, Ordering::SeqCst);
}

/// Every label a decided seed path can report: the operating-system path's
/// first, then each environment row's in table order. `"undecided"` is not
/// among them.
#[must_use]
pub fn seed_path_labels() -> &'static [&'static str] {
    &crate::seed_table::SEED_PATH_LABELS
}

/// Whether the seed-path cell's last reset left every byte of its storage
/// zero before the cell was marked empty, or `None` before its first
/// reset. A forked child's first draw resets the cell.
pub fn seed_cell_reset_was_zero() -> Option<bool> {
    seed::seed_cell().last_reset_was_zero()
}

/// Makes the next seed-path decision `choice`, consumed when it is made.
pub(crate) fn force_seed_choice(choice: SeedChoice) {
    *locked(&FORCED) = Some(choice);
}

/// Makes the next seed-path decision the operating system's generator, as
/// on a target no environment row matches.
pub fn force_operating_system_path() {
    force_seed_choice(SeedChoice::Os(OsReason::NoRow));
}

/// Makes the next seed-path decision the environment-row path under the
/// first row, independent of the running target's own match. The row's
/// timer still runs the adequacy check, and a timer that fails it is an
/// entropy failure.
pub fn force_assessed_path() {
    if let Some(row) = ROWS.first() {
        force_seed_choice(SeedChoice::Assessed(row));
    }
}

pub(crate) fn take_forced_choice() -> Option<SeedChoice> {
    locked(&FORCED).take()
}

/// While `true`, a matching row's timer is treated as failing the
/// adequacy check: a `TimerError::Inadequate` takes the place of the
/// source's construction result, and the seed path classifies it as it
/// classifies a real refusal, as an entropy failure.
pub fn force_timer_inadequate(on: bool) {
    TIMER_INADEQUATE.store(on, Ordering::SeqCst);
}

/// The construction result [`force_timer_inadequate`] simulates: a timer
/// that showed too few distinct deltas.
pub(crate) const INADEQUATE_TIMER: TimerError = TimerError::Inadequate {
    reason: InadequacyReason::TooUniform,
    report: AdequacyReport {
        deltas: 0,
        zero_deltas: 0,
        min_positive_delta: None,
        distinct_deltas: 0,
        backwards_violations: 0,
    },
};

pub(crate) fn timer_inadequate_forced() -> bool {
    TIMER_INADEQUATE.load(Ordering::SeqCst)
}

/// A hold on the seed-path cell, returned by [`hold_seed_cell`]; dropping
/// it releases the cell.
pub struct HeldSeedCell {
    _guard: SpinGuard<'static, SeedState>,
}

/// Holds the seed-path cell, so that another thread's draw spins and then
/// returns [`RbgError::Busy`].
pub fn hold_seed_cell() -> HeldSeedCell {
    HeldSeedCell {
        _guard: locked(seed::seed_cell()),
    }
}

/// [`hold_seed_cell`], under the name this crate's own tests use.
#[cfg(test)]
pub(crate) fn hold_lock() -> HeldSeedCell {
    hold_seed_cell()
}

/// Arms one failure of `class`, consumed by the next point that checks it.
pub fn fail_next(class: FaultClass) {
    if class == FaultClass::OsGenerator {
        oxicrypt_platform::testing::set_os_random_result(Some(Err(
            oxicrypt_platform::OsRandomError::Unavailable,
        )));
        return;
    }
    FAULTS.fetch_or(class.bit(), Ordering::SeqCst);
}

/// Consumes an armed failure of `class`, returning whether it was armed.
pub(crate) fn take_fault(class: FaultClass) -> bool {
    FAULTS.fetch_and(!class.bit(), Ordering::SeqCst) & class.bit() != 0
}

/// Arms one `failure` of the seed-path draw that follows the next `skip`
/// draws, replacing any armed before.
pub fn fail_draw_after(skip: u32, failure: DrawFailure) {
    FAILURE_IS_ENTROPY.store(failure == DrawFailure::Entropy, Ordering::SeqCst);
    DRAWS_BEFORE_FAILURE.store(u64::from(skip), Ordering::SeqCst);
}

/// Counts one draw against [`fail_draw_after`], returning its failure when
/// this is the draw it armed.
pub(crate) fn take_counted_draw_failure() -> Option<DrawFailure> {
    let mut before = DRAWS_BEFORE_FAILURE.load(Ordering::SeqCst);
    loop {
        let next = match before {
            u64::MAX => return None,
            0 => u64::MAX,
            n => n.saturating_sub(1),
        };
        match DRAWS_BEFORE_FAILURE.compare_exchange_weak(
            before,
            next,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(current) => before = current,
        }
    }
    if before != 0 {
        return None;
    }
    Some(if FAILURE_IS_ENTROPY.load(Ordering::SeqCst) {
        DrawFailure::Entropy
    } else {
        DrawFailure::Busy
    })
}

/// Sets the output, in bits, after which a module-seeded instance reseeds
/// before its next generate, until [`clear_all`] restores 2^17.
pub fn set_reseed_output_bits(bits: u64) {
    RESEED_OUTPUT_BITS.store(bits, Ordering::SeqCst);
}

/// The output limit [`set_reseed_output_bits`] set, or `None` while it
/// holds the default of 2^17.
pub(crate) fn changed_reseed_output_bits() -> Option<u64> {
    let bits = RESEED_OUTPUT_BITS.load(Ordering::SeqCst);
    (bits != crate::ctr::RESEED_OUTPUT_BITS).then_some(bits)
}

/// Consumes an armed [`FaultClass::SecondDraw`] failure.
pub(crate) fn take_second_draw_fault() -> bool {
    take_fault(FaultClass::SecondDraw)
}

/// Poisons the seed path: arms [`FaultClass::StartupHealth`] and draws, so
/// a pipeline constructed by that draw fails its startup tests. Returns the
/// draw's result.
pub fn poison_pipeline() -> Result<(), RbgError> {
    fail_next(FaultClass::StartupHealth);
    let mut out = [0_u8; 32];
    let result = seed::get_entropy(&mut out);
    oxicrypt_zeroize::zeroize(&mut out);
    result
}

/// Draws `out` through the seed path, as instantiate and reseed do.
///
/// # Errors
///
/// Returns [`RbgError::Busy`] when the seed path's lock is not obtained,
/// [`RbgError::EntropyUnavailable`] when the entropy source fails,
/// [`RbgError::NotOperational`] when the module leaves its operational
/// state, or the error of the draw [`set_get_entropy`] installed. `out` is
/// then zeroized.
pub fn draw(out: &mut [u8]) -> Result<(), RbgError> {
    seed::get_entropy(out)
}

/// While `true`, the next service to reach its output re-check parks there
/// until [`release_parked`], or until 2^32 spins have passed.
pub fn park_before_output(on: bool) {
    PARK_ARMED.store(on, Ordering::SeqCst);
}

/// Releases a service parked at its output re-check.
pub fn release_parked() {
    PARK_ARMED.store(false, Ordering::SeqCst);
    PARKED.store(false, Ordering::SeqCst);
}

/// Whether a service is parked at its output re-check.
pub fn is_parked() -> bool {
    PARKED.load(Ordering::SeqCst)
}

/// The output re-check point: parks while [`park_before_output`] is armed,
/// for at most a large spin bound, then proceeds.
#[allow(dead_code, reason = "called by `generate` at its output re-check")]
pub(crate) fn output_checkpoint() {
    if !PARK_ARMED.swap(false, Ordering::SeqCst) {
        return;
    }
    PARKED.store(true, Ordering::SeqCst);
    let mut spins: u64 = 0;
    while PARKED.load(Ordering::SeqCst) && spins < PARK_BOUND {
        core::hint::spin_loop();
        spins = spins.saturating_add(1);
    }
    PARKED.store(false, Ordering::SeqCst);
}

/// Whether `corrupt-next-key` was armed through [`arm_from_env`].
pub fn corrupt_next_key_armed() -> bool {
    CORRUPT_NEXT_KEY.load(Ordering::SeqCst)
}

/// Whether `slow-write` was armed through [`arm_from_env`].
pub fn slow_write_armed() -> bool {
    SLOW_WRITE.load(Ordering::SeqCst)
}

/// Sets or clears the flag [`corrupt_next_key_armed`] reports.
pub fn set_corrupt_next_key(on: bool) {
    CORRUPT_NEXT_KEY.store(on, Ordering::SeqCst);
}

/// Sets or clears the flag [`slow_write_armed`] reports.
pub fn set_slow_write(on: bool) {
    SLOW_WRITE.store(on, Ordering::SeqCst);
}

/// Arms the seams named in the value of the `OXI_FAULT` environment
/// variable, which a binary with `std` reads and passes in.
///
/// The value is a comma-separated list of:
///
/// - `seed-stream=<hex>`: the seed path serves the hex bytes in order and
///   refuses a request longer than what is left with
///   [`RbgError::RequestTooLong`].
/// - `poison-entropy`: [`poison_pipeline`].
/// - `corrupt-next-key`: sets [`corrupt_next_key_armed`].
/// - `slow-write`: sets [`slow_write_armed`].
///
/// `None` and an empty value arm nothing.
///
/// # Errors
///
/// An [`ArmError`] for the first entry that cannot be armed; entries
/// before it stay armed.
pub fn arm_from_env(value: Option<&str>) -> Result<(), ArmError> {
    let Some(value) = value else {
        return Ok(());
    };
    for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        if let Some(hex) = entry.strip_prefix("seed-stream=") {
            install_stream(hex)?;
        } else {
            match entry {
                "poison-entropy" => {
                    // The draw's failure is the armed effect.
                    let _ = poison_pipeline();
                }
                "corrupt-next-key" => CORRUPT_NEXT_KEY.store(true, Ordering::SeqCst),
                "slow-write" => SLOW_WRITE.store(true, Ordering::SeqCst),
                _ => return Err(ArmError::UnknownSeam),
            }
        }
    }
    Ok(())
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

fn install_stream(hex: &str) -> Result<(), ArmError> {
    let (pairs, odd) = hex.as_bytes().as_chunks::<2>();
    if !odd.is_empty() {
        return Err(ArmError::BadHex);
    }
    if pairs.len() > STREAM_CAPACITY {
        return Err(ArmError::StreamTooLong);
    }
    let mut stream = Stream {
        bytes: [0; STREAM_CAPACITY],
        len: pairs.len(),
        pos: 0,
    };
    for (slot, &[hi, lo]) in stream.bytes.iter_mut().zip(pairs) {
        let (Some(hi), Some(lo)) = (hex_digit(hi), hex_digit(lo)) else {
            return Err(ArmError::BadHex);
        };
        *slot = (hi << 4) | lo;
    }
    *locked(&STREAM) = Some(stream);
    set_get_entropy(stream_draw);
    Ok(())
}

/// Serves the installed stream in order, refusing a request it cannot
/// serve in full.
fn stream_draw(out: &mut [u8]) -> Result<(), RbgError> {
    let mut guard = locked(&STREAM);
    let served = guard.as_mut().and_then(|stream| {
        let end = stream.pos.checked_add(out.len())?;
        let source = stream.bytes.get(stream.pos..end.min(stream.len))?;
        if source.len() != out.len() {
            return None;
        }
        out.copy_from_slice(source);
        stream.pos = end;
        Some(())
    });
    served.ok_or_else(|| {
        oxicrypt_zeroize::zeroize(out);
        RbgError::RequestTooLong
    })
}

#[cfg(test)]
mod tests {
    use super::{DrawFailure, clear_all, fail_draw_after, take_counted_draw_failure};

    #[test]
    fn counted_draw_failure_fires_once_after_its_skip() {
        let _serial = crate::test_support::serial();
        clear_all();
        assert_eq!(take_counted_draw_failure(), None);

        fail_draw_after(2, DrawFailure::Busy);
        let seen: [_; 5] = core::array::from_fn(|_| take_counted_draw_failure());
        assert_eq!(seen, [None, None, Some(DrawFailure::Busy), None, None]);

        fail_draw_after(0, DrawFailure::Entropy);
        assert_eq!(take_counted_draw_failure(), Some(DrawFailure::Entropy));
        assert_eq!(take_counted_draw_failure(), None);
        clear_all();
    }
}
