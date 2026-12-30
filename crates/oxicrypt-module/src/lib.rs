//! FIPS 140-3 Level 1 module boundary.
//!
//! This crate defines the **cryptographic module boundary** per
//! ISO/IEC 19790:2012 §7.2 and the service-gating plumbing every
//! other crate in the workspace depends on. No algorithm is
//! permitted to produce output until the power-up self-tests have
//! run and the module has entered the `Operational` state; on any
//! self-test failure the module latches into a terminal `Error`
//! state and rejects every subsequent call for the remainder of
//! the process lifetime.
//!
//! # State machine (ISO/IEC 19790:2012 §7.11.4)
//!
//! ```text
//!    ┌──────────┐  initialize_with_tests()  ┌───────────┐  all KATs pass  ┌──────────────┐
//!    │ PowerOff │───────────────────────────▶│ SelfTest  │────────────────▶│ Operational  │
//!    └──────────┘                            └───────────┘                 └──────────────┘
//!                                                   │                              │
//!                                               KAT failure                conditional self-test
//!                                                   │                            failure
//!                                                   ▼                              │
//!                                              ┌─────────┐◀───────────────────────┘
//!                                              │  Error  │
//!                                              └─────────┘
//! ```
//!
//! An empty integrity group moves `SelfTest` to the terminal
//! `IntegrityUnverified` state instead of `Error`: the module was never
//! checked, rather than checked and found wrong. An initialiser called in
//! a child process forked while another thread ran the self-tests moves
//! `SelfTest` to `Error` in the child.
//!
//! # What this crate ships
//!
//! - [`State`] and the transition machine (`PowerOff →
//!   SelfTest → Operational | Error | IntegrityUnverified`).
//! - [`initialize_with_tests`] — the canonical one-shot entry
//!   point that the top-level caller uses to run the integrity
//!   test and every approved algorithm's power-up KAT before
//!   opening the service interface.
//! - [`require_operational`] — the gate that every approved
//!   service in every other crate calls on entry. Returns
//!   [`Error::NotOperational`] (with the observed state) on any
//!   pre-`Operational` or post-`Error` call.
//! - [`require_self_test_started`] — the guard that every public
//!   `*_internal` function calls on entry. It admits `Operational`, and
//!   `SelfTest` on the thread running the power-up self-tests, so those
//!   tests can drive the internals, and refuses everything else.
//! - [`enter_error_state`] — irreversible transition into the
//!   terminal error state, called on a failed pairwise consistency
//!   test, an entropy source failure, a failed software integrity test
//!   or a failed on-demand self-test, and by a hidden form of a hash or
//!   an XOF that refuses a call and can return no error.
//! - [`KatEntry`] and the [`SelfTest`] trait — the registry
//!   shape that algorithm crates use to expose their power-up
//!   KATs.
//! - [`AlgorithmProfile`] — runtime selection of an algorithm
//!   restriction policy (Unrestricted, CNSA 2.0, CNSA 1.0,
//!   Migration).
//!   Set once at initialization via
//!   [`initialize_with_profile`].
//! - [`Acceleration`] — the module-wide choice of whether the listed
//!   accelerated implementations may run. Set once at initialization via
//!   [`initialize_with`] and read back with [`acceleration`].
//! - [`Implementation`] and [`implementation_status`] — the shape in which
//!   an algorithm crate lists the implementations of its operations, and
//!   which of them were self-tested and are in use.
//! - [`secret_eq`] — a comparison of two secret byte strings that does not
//!   stop at the first difference, offered under every profile while the
//!   module is operational. It is not an approved security function. The
//!   hidden `ct_eq` is the same comparison without the state checks, for
//!   the algorithm crates.
//! - [`Service`] — per-algorithm-and-parameter enumeration of
//!   the module's approved services. It also names the AES-ECB testing
//!   interfaces, and AES at each key size with no mode, which are not
//!   services. Used with
//!   [`require_allowed`] to enforce profile restrictions.
//!
//! The test registry is **not** assembled by linker-section
//! tricks: callers pass an explicit `&[KatEntry]` slice. That
//! means the full set of power-up tests is visible in source at
//! every call site, which makes it straightforward to audit the
//! module's power-up inventory against the Security Policy.
//!
//! # Algorithm profiles
//!
//! A single binary serves general FIPS 140-3 consumers
//! and CNSA-restricted deployments via a runtime
//! [`AlgorithmProfile`] selection. The operator passes the
//! desired profile to [`initialize_with_profile`]; subsequent
//! calls to [`require_allowed`] enforce it. Services not
//! permitted by the active profile return
//! [`Error::AlgorithmRestricted`].
//!
//! Four profiles are defined:
//!
//! - **Unrestricted** — every service is available but SHA-1 as a
//!   digest, which no profile permits. This is the default, and the
//!   profile [`initialize_with_tests`] selects.
//! - **CNSA 2.0** — CNSSP-15 (March 2025) Annex B: AES-256,
//!   SHA-384 or SHA-512, ML-KEM-1024, ML-DSA-87, and the
//!   SP 800-208 stateful hash-based signatures for software and
//!   firmware signing, together with the supporting services
//!   those need at matching strength. Every approved LMS
//!   parameter set is permitted; Annex B places no subset
//!   restriction on LMS. No Keccak-family hash or XOF is
//!   permitted: the suite names none for a software module, and
//!   the policy states that algorithms using SHA3 as a component
//!   do not thereby make SHA3 an approved hash function. No
//!   SLH-DSA parameter set is permitted — CNSSP-15 lists none.
//! - **CNSA 1.0** — CNSSP-15 (October 2016) Annex B: AES-256,
//!   ECDH and ECDSA on P-384, SHA-384, and Diffie-Hellman and
//!   RSA at a minimum 3072-bit modulus, with the supporting
//!   services those need at matching strength. The SHA-256 services
//!   are refused: the suite admits SHA-256 only under a near-term
//!   allowance, for UNCLASSIFIED data or community-of-interest
//!   separation, a condition the module cannot evaluate. RSA
//!   signing and RSA-OAEP at 3072 and 4096 bits, which use SHA-256,
//!   are still admitted.
//! - **Migration** — both suites at once, for a deployment
//!   moving between them. It is **not** a CNSA profile and no
//!   standard defines it; it is the union of the two above, and
//!   is narrower than Unrestricted, which refuses only
//!   standalone SHA-1.
//!
//! **The profiles do not nest.** Neither CNSA suite contains the
//! other: CNSA 1.0 admits ECDSA, RSA and Diffie-Hellman that
//! CNSA 2.0 refuses, and CNSA 2.0 admits the post-quantum and
//! stateful hash-based algorithms that CNSA 1.0 refuses. The two
//! overlap in AES-256 and SHA-384 and their matching-strength
//! support, and nowhere else. KATs still run all algorithms
//! regardless of profile — the profile only restricts
//! post-initialization service access.
//!
//! # Acceleration setting
//!
//! [`initialize_with`] takes an [`Acceleration`] beside the profile. It
//! governs the implementations the module lists as [`Implementation`]
//! entries: with `Off` each operation runs its portable implementation,
//! and with `On` the first of its accelerated ones whose own self-test has
//! passed in this process, or the portable one when there is none. The
//! setting is stored and governed as the
//! profile is: once, after every self-test has passed, by the call that
//! initializes the module. Until then it reads `Off`. The module reads no
//! environment variable; no test checks that.
//!
//! # Sensitive security parameters (SSPs)
//!
//! This crate stores **no SSPs**. It gates access to the crates
//! that do, and compares strings that its callers hold. Secret
//! material lives in the algorithm crates that own it (e.g.
//! `oxicrypt-rsa`'s `RsaPrivateKey2048`, `oxicrypt-drbg`'s DRBG
//! states). A comparison
//! reads its caller's strings where they lie, and zeroizes the one byte
//! that accumulates their difference before it returns. The error
//! latch here does not perform SSP zeroization: entering the
//! `Error` state zeroizes nothing, every service then refuses
//! output, and ending the containing process is the recovery.
//!
//! # ISO/IEC 19790 and IG mapping
//!
//! | ISO/IEC 19790:2012 or IG clause | Implementation |
//! |-------------------------|----------------|
//! | §7.10 power-up self-tests | [`initialize_with_tests`] runs every registered [`KatEntry`] sequentially; the first failure latches [`State::Error`]. |
//! | §7.10 conditional self-tests | Algorithm crates call [`enter_error_state`] when a pairwise consistency test, the validation of a new ECDH public key or the entropy source fails. |
//! | IG 2.4.C approved security service indicator | The module state, queryable at runtime through [`is_operational`] / [`state`], and per service the success return of a service whose bounds the module enforces. |
//! | §7.10.2.2 software integrity | Delegated to `oxicrypt-integrity` (separate crate), whose `KATS` the top-level caller runs first: the self-tests of the two algorithms it uses, ML-DSA and SHA-256, then the integrity test. |
//!
//! # Thread safety
//!
//! State is stored in a single `AtomicU64` and is safe to read
//! from any thread. Its low byte is the [`State`]; while the state is
//! `SelfTest`, the bits above it hold the operating system's id for the
//! thread running the self-tests, published in the same word so that no
//! reader sees one without the other. The id comes from
//! `oxicrypt-imageread`: `gettid` on Linux and Android,
//! `pthread_threadid_np` on Darwin, `GetCurrentThreadId` on Windows. A
//! target with none of these cannot own `SelfTest` and does not initialise.
//! A target without 64-bit atomics (`target_has_atomic = "64"`) cannot
//! hold the word, and the crate refuses to compile for it.
//!
//! [`initialize_with_tests`] uses a compare-and-swap to guarantee the
//! self-test phase runs exactly once per process lifetime even under
//! concurrent first-calls. Every self-test runs on the thread that won
//! it, and [`require_self_test_started`] admits `SelfTest` to that thread
//! alone, so another thread's `*_internal` call made while initialisation
//! is running, or paused, is refused. Racing losers wait on the state
//! word, so they do not observe the transient phase, and then receive
//! [`Error::AlreadyInitialized`] or [`Error::AlreadyFailed`]. A self-test
//! that unwinds out of initialisation leaves the module in `Error`.
//!
//! In a child process forked while another thread ran the self-tests, that
//! thread does not exist. An initialiser called there does not wait for
//! it: the call moves the module in the child to `Error` and returns
//! [`Error::AlreadyFailed`]. The parent is not affected. The process id
//! that tells the two apart comes from `oxicrypt-platform`.

#![no_std]
#![forbid(unsafe_code)]

// The state and the initialising thread's id are published as one 64-bit
// atomic word, so a reader never sees one without the other. A target with
// no 64-bit atomics cannot hold that word.
#[cfg(not(target_has_atomic = "64"))]
compile_error!(
    "oxicrypt-module needs 64-bit atomics: the module state and the thread running the \
     power-up self-tests are published as one AtomicU64"
);

use core::ffi::CStr;
use core::fmt;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Module lifecycle state, the finite state model of ISO/IEC 19790:2012 §7.11.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// Module has not yet been initialized. No services are available.
    PowerOff = 0,
    /// Power-up self-tests are currently executing. No services are
    /// available. This state is transient.
    SelfTest = 1,
    /// All power-up self-tests have passed. Approved services are
    /// available.
    Operational = 2,
    /// A self-test has failed (either a power-up KAT or a conditional
    /// test), or an initialiser was called in a child process forked while
    /// another thread ran the self-tests. This state is **terminal**
    /// within a process. Entering it zeroizes nothing; every service then
    /// refuses output, and ending the containing process is the recovery.
    Error = 3,
    /// Initialisation was given an empty `integrity` list, so no self-test
    /// ran and the module was not checked against its integrity signature.
    /// **Terminal**, and no services are offered.
    ///
    /// Distinct from [`State::Error`]: this state says that the module is
    /// unverified, not that a test found it corrupt.
    IntegrityUnverified = 4,
}

impl State {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::PowerOff,
            1 => Self::SelfTest,
            2 => Self::Operational,
            4 => Self::IntegrityUnverified,
            // Any unknown discriminant collapses to `Error` so that a
            // corrupted state byte can never be interpreted as
            // `Operational`.
            _ => Self::Error,
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::PowerOff => "PowerOff",
            Self::SelfTest => "SelfTest",
            Self::Operational => "Operational",
            Self::Error => "Error",
            Self::IntegrityUnverified => "IntegrityUnverified",
        };
        f.write_str(s)
    }
}

/// Global module state, packed with the owner of the `SelfTest` phase.
///
/// Bits 0–7 hold the [`State`] discriminant. Bits 8–63 hold the operating
/// system's id for the thread running the power-up self-tests while the
/// state is `SelfTest`, and are zero in every other state. One word, so no
/// reader can observe a state without its owner or an owner without its
/// state. Written only by [`initialize`] and [`enter_error_state`]; read
/// through [`state`] and the guards.
static STATE: AtomicU64 = AtomicU64::new(POWER_OFF);

/// The width of the state field; the owner occupies the bits above it.
const STATE_BITS: u32 = 8;
const POWER_OFF: u64 = State::PowerOff as u64;
/// The one word in which the approved services run. Its owner field is
/// zero.
const OPERATIONAL: u64 = State::Operational as u64;
const ERROR: u64 = State::Error as u64;
const INTEGRITY_UNVERIFIED: u64 = State::IntegrityUnverified as u64;

/// The word for `SelfTest` owned by the thread whose id is `owner`.
///
/// `owner` is non-zero and below `2^56`, as [`caller_owner_id`] returns it,
/// so the shift loses nothing.
const fn self_test_word(owner: u64) -> u64 {
    owner.wrapping_shl(STATE_BITS) | State::SelfTest as u64
}

/// The state a word encodes.
///
/// A word this module did not write reads as `Error`: an unknown
/// discriminant, `SelfTest` with no owner, or any other state with an
/// owner. None of them can therefore be taken for `Operational` or for a
/// `SelfTest` some thread owns.
const fn decode(word: u64) -> State {
    let [discriminant, ..] = word.to_le_bytes();
    let owned = word.wrapping_shr(STATE_BITS) != 0;
    match (State::from_u8(discriminant), owned) {
        (State::SelfTest, true) => State::SelfTest,
        (State::SelfTest, false) | (_, true) => State::Error,
        (state, false) => state,
    }
}

/// The calling thread's id as the owner field records it.
fn caller_owner_id() -> Option<u64> {
    owner_id(os_thread_id())
}

/// A thread id the owner field can record.
///
/// `None` when the platform offers no thread id, or offers zero or a value
/// of `2^56` or more, none of which the field can record unambiguously.
fn owner_id(raw: Option<u64>) -> Option<u64> {
    raw.filter(|&id| id != 0 && id.leading_zeros() >= STATE_BITS)
}

/// The name [`Error::SelfTestFailed`] carries when initialisation fails
/// because the platform gives the initialising thread no id the module can
/// record, so no thread could own `SelfTest`.
pub const THREAD_ID_CHECK: &str = "initialising thread id: none the module can record";

/// `gettid` on Linux and Android, `pthread_threadid_np` on Darwin,
/// `GetCurrentThreadId` on Windows.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
fn os_thread_id() -> Option<u64> {
    oxicrypt_imageread::current_thread_id().ok()
}

/// No thread id on this target, so no thread can own `SelfTest` and the
/// module cannot be initialised.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn os_thread_id() -> Option<u64> {
    None
}

/// The process id that the last initializer to find the module in
/// `PowerOff` read, or 0 before any did. [`already_left_power_off`]
/// compares it.
static INITIALIZING_PROCESS: AtomicU64 = AtomicU64::new(0);

/// The calling process's id.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
fn process_id() -> u64 {
    #[cfg(test)]
    tests::before_process_id();
    oxicrypt_platform::process_id()
}

/// No process id on this target. No thread can own `SelfTest` here, so
/// there is no owner whose process could differ.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn process_id() -> u64 {
    0
}

/// Returns the current module state.
pub fn state() -> State {
    decode(STATE.load(Ordering::Acquire))
}

/// Returns `true` iff the module has passed its power-up self-tests and is
/// currently in the `Operational` state.
pub fn is_operational() -> bool {
    STATE.load(Ordering::Acquire) == OPERATIONAL
}

/// Guard used at the entry point of every approved service. Returns
/// `Ok(())` only when the module is `Operational`; otherwise returns a
/// [`Error::NotOperational`] describing the current state so callers
/// cannot accidentally ignore it.
pub fn require_operational() -> Result<(), Error> {
    let word = STATE.load(Ordering::Acquire);
    if word == OPERATIONAL {
        Ok(())
    } else {
        Err(Error::NotOperational {
            current: decode(word),
        })
    }
}

/// Guard called by a service before its result is released to the caller:
/// after the computation, or before the step that produces the output.
///
/// It performs a fresh read of the state word and has exactly the
/// semantics of [`require_operational`]: `Ok(())` when the module is
/// `Operational`, otherwise [`Error::NotOperational`] with the observed
/// state. A service that gets `Err` here returns `NotOperational` and
/// releases no output: it zeroizes the result it holds, including any
/// part already written into the caller's exclusively borrowed buffer, so
/// that the call returns no output once the service has observed the
/// failure (ISO/IEC 19790 §7.3.3 and §7.10.1, output inhibition in the
/// error state).
///
/// # Errors
///
/// Returns [`Error::NotOperational`] when the module is not `Operational`.
#[inline]
pub fn require_operational_for_output() -> Result<(), Error> {
    require_operational()
}

/// Guard used at the entry point of every public `*_internal` function.
///
/// The `*_internal` functions perform an approved algorithm without the
/// [`require_operational`] / [`require_allowed`] gates of the approved
/// service, so that the power-up self-tests can drive them while the
/// module is still in [`State::SelfTest`]. They are not approved services.
/// This guard bounds when they run: it returns `Ok(())` in
/// [`State::Operational`] to every thread, and in [`State::SelfTest`] only
/// to the thread running the power-up self-tests. It returns
/// [`Error::NotOperational`] with the observed state to every other thread
/// in `SelfTest`, so a call that arrives while initialisation is running,
/// or paused, is refused, and to every thread in [`State::PowerOff`],
/// [`State::Error`] and [`State::IntegrityUnverified`].
pub fn require_self_test_started() -> Result<(), Error> {
    let word = STATE.load(Ordering::Acquire);
    if word == OPERATIONAL {
        return Ok(());
    }
    let current = decode(word);
    if current == State::SelfTest && caller_owner_id().map(self_test_word) == Some(word) {
        return Ok(());
    }
    Err(Error::NotOperational { current })
}

/// Proof that [`require_self_test_started`] passed for the holder.
///
/// Zero-sized, with no public constructor and no `Clone` or `Copy`: the only
/// way to obtain one is [`require_self_test_started_token`]. A hidden method
/// that takes `&SelfTestStarted` lets an algorithm crate do the state check
/// once at its own entry point and then run a per-block or per-squeeze loop,
/// or a region whose instructions must not change such as the entropy
/// source's timed workload, without repeating it. Holding a token across a
/// transition to `Error` does not matter, because the methods that accept
/// one are hidden and outside the module's defined service interface.
///
/// It is `Sync`, so a call that checked the state on its own thread can lend
/// `&SelfTestStarted` to the worker threads it runs in parallel. A worker
/// calling the guard itself would be refused during `SelfTest`, which admits
/// only the thread running the power-up self-tests.
#[derive(Debug)]
pub struct SelfTestStarted {
    _private: (),
}

/// Lending the proof to worker threads depends on it staying `Sync`.
const _: () = {
    const fn assert_sync<T: Sync>() {}
    assert_sync::<SelfTestStarted>();
};

/// [`require_self_test_started`], returning a [`SelfTestStarted`] proof.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] in `PowerOff`, `Error` and
/// `IntegrityUnverified`, and in `SelfTest` on any thread but the one
/// running the power-up self-tests, exactly as
/// [`require_self_test_started`] does.
pub fn require_self_test_started_token() -> Result<SelfTestStarted, Error> {
    require_self_test_started()?;
    Ok(SelfTestStarted { _private: () })
}

/// Whether `a` and `b` hold the same bytes, for a service that makes its own
/// state checks.
///
/// It reads no module state and is not a service; [`secret_eq`] is the form
/// for a caller. The lengths of the two strings are not hidden: strings of
/// different lengths are unequal, and the answer is given at once. For equal
/// lengths every byte of both is read before the answer is derived. The
/// source has no branch on a byte or on the accumulated difference, and
/// [`core::hint::black_box`] asks the compiler to add none, without a
/// guarantee. The accumulated difference is zeroized before the function
/// returns.
///
/// Two checks outside this crate give evidence that the time does not depend
/// on the bytes, and no proof. `scripts/check-ct-eq-codegen.sh` reads the
/// compiled function of one release build, not its callers, and refuses every
/// conditional branch but the test of the two lengths and those of the loop
/// on the length. The `secret_eq` target of `tools/ct-validation`
/// times [`secret_eq`] on 64-byte strings, equal against different in the
/// first byte, in the last byte and at random; a verdict holds for those
/// inputs on the processor and with the compiler of that run.
#[doc(hidden)]
// Asks for no inlining, so that the compiled code can be found and read.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // `black_box` takes the accumulator by reference: a copy passed by value
    // could be left on the stack, where the wipe does not reach it. It stands
    // in every pass to ask the compiler for one loop, which
    // `scripts/check-ct-eq-codegen.sh` requires of the compiled code.
    let mut difference = [0u8; 1];
    for (x, y) in a.iter().zip(b) {
        let [folded] = core::hint::black_box(&mut difference);
        *folded |= x ^ y;
    }
    let folded = core::hint::black_box(&difference);
    // Zero alone borrows into the top bit.
    let equal = u16::from(folded[0]).wrapping_sub(1) >> 15;
    oxicrypt_zeroize::zeroize(&mut difference);
    #[cfg(any(test, feature = "fault-injection"))]
    seam::count_wipe(difference);
    equal == 1
}

/// Compares two secret byte strings, such as a received MAC and the expected
/// one: `Ok(true)` when they are equal and `Ok(false)` when they are not.
///
/// The bytes are compared without an exit at the first difference. The
/// lengths of the two strings are not hidden: strings of different lengths
/// are unequal, and the call then answers at once.
///
/// The comparison is not an approved security function. It has no
/// [`Service`] value and every [`AlgorithmProfile`] offers it, so its success
/// is not an approved-service indicator.
///
/// # Errors
///
/// [`Error::NotOperational`] when the module is not operational, before
/// anything is compared, and in place of either answer when the module has
/// left the operational state by the end of the comparison.
#[must_use = "the comparison has no effect but its answer"]
pub fn secret_eq(a: &[u8], b: &[u8]) -> Result<bool, Error> {
    require_operational()?;
    let equal = ct_eq(a, b);
    #[cfg(any(test, feature = "fault-injection"))]
    seam::compared();
    require_operational_for_output()?;
    Ok(equal)
}

/// Test entry points of the comparison, compiled only with the
/// `fault-injection` feature or in this crate's own tests. The armed fault
/// and the count belong to the calling thread.
#[cfg(any(test, feature = "fault-injection"))]
#[doc(hidden)]
pub mod seam {
    use core::cell::Cell;

    std::thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static WIPES: Cell<u64> = const { Cell::new(0) };
    }

    /// Makes the next [`secret_eq`](super::secret_eq) on this thread put the
    /// module in its error state after its comparison and before its final
    /// state check.
    pub fn fail_after_comparison() {
        ARMED.set(true);
    }

    /// Marks the point after the comparison, and fails the module if armed.
    pub(super) fn compared() {
        if ARMED.replace(false) {
            super::enter_error_state("simulated fault");
        }
    }

    /// Counts a wipe of the accumulator of [`ct_eq`](super::ct_eq), if it
    /// left zero.
    pub(super) fn count_wipe([left]: [u8; 1]) {
        if left == 0 {
            WIPES.set(WIPES.get().saturating_add(1));
        }
    }

    /// The wipes of an accumulator made on this thread that left zero.
    #[must_use]
    pub fn wipes() -> u64 {
        WIPES.get()
    }
}

/// Errors surfaced by the module boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A service was invoked while the module was not in the
    /// `Operational` state.
    NotOperational {
        /// The state the module was actually in when the call arrived.
        current: State,
    },
    /// A power-up self-test failed. The module is now in the `Error`
    /// state.
    ///
    /// `test` is [`THREAD_ID_CHECK`] when no self-test could run because
    /// the platform gave the initialising thread no id the module can
    /// record.
    SelfTestFailed {
        /// Name of the failing test: its [`KatEntry::name`], or
        /// [`THREAD_ID_CHECK`].
        test: &'static str,
    },
    /// A conditional self-test failed during operation: a pairwise
    /// consistency test, or the validation of a new ECDH public key. The
    /// module is now in the `Error` state.
    ConditionalTestFailed {
        /// Short description of the failing check.
        reason: &'static str,
    },
    /// Initialisation was given an empty `integrity` list, so no self-test
    /// ran. The module is now in the [`State::IntegrityUnverified`] state.
    ///
    /// This is an integration fault rather than a finding about the
    /// module: the caller must pass `oxicrypt_integrity::KATS`.
    IntegrityNotAttested,
    /// [`initialize_with`], [`initialize_with_tests`] or
    /// [`initialize_with_profile`] was called
    /// on a module that is already `Operational`, or that becomes
    /// `Operational` when the initialisation another thread is running
    /// completes. The module is ready; nothing was re-run.
    AlreadyInitialized,
    /// [`initialize_with`], [`initialize_with_tests`] or
    /// [`initialize_with_profile`] was called
    /// on a module whose initialisation has already failed, so that it is
    /// in `Error` or `IntegrityUnverified`, including when the
    /// initialisation another thread was running fails while this call
    /// waits. Also returned in a child process forked while another thread
    /// ran the self-tests, where the call puts the module in `Error`. A
    /// failed initialisation is terminal: no self-test is
    /// re-run, nothing resets the state, and only a process restart
    /// starts the module again.
    AlreadyFailed,
    /// A service was called with an input outside its domain: bytes that
    /// do not encode a valid element (for example, a scalar that is zero
    /// or not less than the group order, or a point that is not a
    /// canonical encoding on the curve), or a length the service does not
    /// accept. This is distinct from a self-test failure: the module is
    /// still operational. Algorithm primitives should return this rather
    /// than silently substituting a default.
    InvalidInput,
    /// A service was invoked that is not permitted under the active
    /// [`AlgorithmProfile`]. The module is still operational. Use an
    /// algorithm the profile permits, or select a profile that permits
    /// this one, which takes a process restart. No profile permits
    /// [`Service::Sha1`].
    AlgorithmRestricted {
        /// The specific service that was blocked.
        service: Service,
    },
    /// No service returns this error; no test checks that.
    NotImplemented,
    /// A DRBG instantiate call was given an entropy input shorter than
    /// the minimum entropy input length (`min_length`) for the
    /// instantiated security strength (SP 800-90A Rev. 1 §8.6.3,
    /// Tables 2 and 3). Distinct from [`Error::InvalidInput`], which a
    /// DRBG returns for over-long input, and CTR_DRBG without a
    /// derivation function for seed material that is not exactly
    /// `seedlen` bytes.
    EntropyInputTooShort,
    /// A DRBG instantiate call was given a nonce shorter than
    /// `security_strength / 2` bits for the instantiated security
    /// strength. The floor is the module's nonce check, which SP 800-90A
    /// Rev. 1 §9.1 step 8 permits; a nonce of that length can meet
    /// §8.6.7(a), and a shorter one that would meet only §8.6.7(b),
    /// the uniqueness condition, is refused.
    NonceTooShort,
    /// A random bit generator refused or failed, or a service could not use
    /// what it returned; the inner value says why.
    Rbg(RbgError),
    /// The random bit generator handed to a service has a security
    /// strength below what that service requires.
    RbgTooWeak,
    /// A key cannot serve the call within the number of invocations its mode
    /// permits under one key, or is a TLS record key that an earlier failure
    /// has closed; establish a new key. An AES-GCM key has reached
    /// its limit, 2^32 encryptions with generated IVs (SP 800-38D §8.3) or
    /// the lower limit it was given, and refuses further encryption. An
    /// AES-CCM key refuses a call that would take its count past 2^61
    /// block-cipher invocations (SP 800-38C §5.1) and leaves the count as it
    /// was, so a shorter message may still succeed. A TLS record key that has
    /// sealed 23,726,566 records or opened 2^64 − 1, or that a failure has
    /// closed, stays so.
    KeyExhausted,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOperational { current } => {
                write!(f, "FIPS module not operational (state = {current})")
            }
            Self::SelfTestFailed { test } => {
                write!(f, "FIPS power-up self-test failed: {test}")
            }
            Self::ConditionalTestFailed { reason } => {
                write!(f, "FIPS conditional self-test failed: {reason}")
            }
            Self::IntegrityNotAttested => f.write_str(
                "this module did not check itself at startup, so it cannot tell whether this \
                 copy is the one that was built and signed. That does not mean the module is \
                 damaged: the program that started it skipped the check.",
            ),
            Self::AlreadyInitialized => f.write_str("FIPS module already initialized"),
            Self::AlreadyFailed => f.write_str(
                "FIPS module initialization already failed; restart the process to retry",
            ),
            Self::InvalidInput => f.write_str("invalid input to FIPS service"),
            Self::AlgorithmRestricted { service } => {
                write!(
                    f,
                    "algorithm {service} is not permitted under the {} profile",
                    active_profile()
                )
            }
            Self::NotImplemented => f.write_str("algorithm not yet implemented"),
            Self::EntropyInputTooShort => f.write_str(
                "DRBG entropy input is shorter than the minimum for the instantiated \
                 security strength (SP 800-90A Rev. 1 Tables 2 and 3)",
            ),
            Self::NonceTooShort => f.write_str(
                "DRBG nonce is shorter than half the instantiated security strength, \
                 the module's nonce floor (SP 800-90A Rev. 1 §9.1 step 8)",
            ),
            Self::Rbg(e) => write!(f, "random bit generator: {e}"),
            Self::RbgTooWeak => f.write_str("random bit generator strength below the requirement"),
            Self::KeyExhausted => f.write_str(
                "the key cannot serve this call within its invocation limit, or is \
                 a TLS record key that an earlier failure closed; \
                 establish a new key",
            ),
        }
    }
}

/// Required by [`Rbg`]. An implementation outside the oxicrypt workspace
/// is not approved.
///
/// The approved implementations of [`Rbg`] are the nine DRBG types of
/// `oxicrypt-drbg` and the generator behind the C `OxiDrbg` handle, which
/// dispatches to one of them. A service that takes an [`Rbg`] is approved
/// only when the generator is one of those DRBGs, seeded by the module;
/// its success with a type outside the workspace that implements this
/// trait is not an approved-service indicator. The trait cannot be sealed
/// against such a type, because `oxicrypt-drbg` depends on the crates
/// whose services take an [`Rbg`].
#[doc(hidden)]
pub trait NotApprovedOutsideWorkspaceSealed {}

/// A random bit generator: the one interface through which every service
/// that takes randomness takes its random bits.
///
/// The nine DRBG types of the `oxicrypt-drbg` crate implement it. Its
/// supertrait is hidden, and a type outside the oxicrypt workspace that
/// implements it is not an approved generator, so an implementation that
/// does not name that supertrait does not compile:
///
/// ```compile_fail,E0277
/// use oxicrypt_module::{Rbg, RbgError};
/// struct Outside;
/// impl Rbg for Outside {
///     fn fill(&mut self, _out: &mut [u8]) -> Result<(), RbgError> { Ok(()) }
///     fn strength_bits(&self) -> u32 { 256 }
/// }
/// ```
pub trait Rbg: NotApprovedOutsideWorkspaceSealed {
    /// Fills `out` with no additional input. On error `out` is zeroized.
    ///
    /// A module-seeded instance reseeds itself from the module once it has
    /// produced 2^17 bits since it was last seeded, or its reseed counter
    /// reaches the SP 800-90A interval, so it never returns
    /// [`RbgError::ReseedRequired`]; a testing-interface instance does.
    ///
    /// # Errors
    ///
    /// In the order they are checked, each before any draw or state change:
    /// [`RbgError::NotOperational`] unless the module is operational,
    /// [`RbgError::Uninstantiated`] for an instance not instantiated, or
    /// seeded by the module in another process, and
    /// [`RbgError::RequestTooLong`] for more than 65,536 bytes. Then from
    /// the automatic reseed [`RbgError::Busy`] (retry after a pause) or
    /// [`RbgError::EntropyUnavailable`], or [`RbgError::ReseedRequired`]
    /// past the reseed interval on an instance that does not reseed itself.
    /// Last, [`RbgError::NotOperational`] when the module is found not
    /// operational after the last computation.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError>;

    /// SP 800-90A security strength the instance was instantiated at.
    fn strength_bits(&self) -> u32;
}

/// Why a [`Rbg`] produced no output, or why a service that draws from one
/// got nothing it could use.
///
/// [`Error`] contains an `RbgError` through [`Error::Rbg`]; `RbgError`
/// contains no [`Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RbgError {
    /// The instance has not been instantiated.
    Uninstantiated,
    /// The reseed counter is past the SP 800-90A interval and the instance
    /// cannot reseed itself.
    ReseedRequired,
    /// The request exceeds the maximum number of bits per request.
    RequestTooLong,
    /// The entropy source failed and the module has entered its error
    /// state.
    EntropyUnavailable,
    /// The module is not operational.
    NotOperational,
    /// The seed path's lock spin bound was exhausted; retry after a pause.
    Busy,
    /// The generator produced output, and the P-256 or P-384 scalar sampler
    /// rejected each of the 64 draws it may make. A working generator does
    /// not cause this; stop using the one that did. The module stays
    /// operational. [`Rbg::fill`] never returns it.
    OutputRejected,
}

impl fmt::Display for RbgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Uninstantiated => "uninstantiated",
            Self::ReseedRequired => "reseed required",
            Self::RequestTooLong => "request too long",
            Self::EntropyUnavailable => "entropy unavailable",
            Self::NotOperational => "not operational",
            Self::Busy => "busy",
            Self::OutputRejected => "output rejected",
        })
    }
}

/// Marker returned by a failing self-test routine.
///
/// It carries no detail, so a failing test cannot put intermediate values
/// in an error. The runner converts it into [`Error::SelfTestFailed`]
/// carrying the failing entry's [`KatEntry::name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfTestFailure;

impl fmt::Display for SelfTestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("self-test failure")
    }
}

/// A single power-up self-test, expressed as a type.
///
/// [`initialize_with_tests`] runs [`KatEntry`] values, so a test written
/// as an implementation of this trait is registered as the entry
/// `KatEntry { name: T::NAME, run: T::run }`.
///
/// Implementations **must** be deterministic, **must not** allocate,
/// and **must not** read from any input the caller controls: the
/// whole point of a KAT is that its inputs and expected outputs are
/// baked into the module binary.
pub trait SelfTest {
    /// Stable, human-readable identifier for this test.
    const NAME: &'static str;

    /// Runs the test. Returns `Ok(())` on success, `Err(SelfTestFailure)`
    /// on any mismatch.
    fn run() -> Result<(), SelfTestFailure>;
}

/// A power-up KAT registered with the module.
///
/// Algorithm crates expose one or more `KatEntry` values that the
/// top-level caller passes into [`initialize_with_tests`] at startup.
/// The runner executes every entry sequentially before the module
/// leaves the `SelfTest` state; a single failure latches the module
/// into `Error` for the remainder of the process lifetime, per
/// ISO/IEC 19790:2012 §7.10.
///
/// The function pointer signature takes no inputs on purpose: a KAT
/// must run against compile-time-baked vectors only, never against
/// caller-supplied data.
#[derive(Debug, Clone, Copy)]
pub struct KatEntry {
    /// Stable identifier for the test. Surfaces in
    /// [`Error::SelfTestFailed`] when the test fails.
    pub name: &'static str,
    /// The test routine itself.
    pub run: fn() -> Result<(), SelfTestFailure>,
}

/// Initializes the module and runs every supplied power-up KAT.
///
/// This is the canonical entry point. It transitions
/// `PowerOff -> SelfTest` and, when `integrity` is empty, on to
/// `IntegrityUnverified` before any test runs. Otherwise it executes every
/// entry in `integrity` and then in `tests`, in order, and transitions to
/// `Operational` on success or to `Error` on the first failure. The returned [`Error::SelfTestFailed`] carries the name
/// of the failing test.
///
/// Concurrent calls are safe: exactly one caller wins the
/// `PowerOff -> SelfTest` CAS and runs the tests on its own thread. A
/// caller that does not win waits for the winner's outcome and receives
/// [`Error::AlreadyInitialized`] if it succeeded or [`Error::AlreadyFailed`]
/// if it failed. A call on a module that has already left `PowerOff` runs
/// no test and, except in the forked child described below, changes
/// nothing: initialisation happens once per process, and a failed one is
/// terminal until the process restarts. A call made from inside a
/// self-test, on the thread running them, returns
/// [`Error::NotOperational`] naming `SelfTest`.
///
/// In a child process forked while another thread ran the self-tests, a
/// call does not wait: it returns [`Error::AlreadyFailed`] at once and
/// leaves the module in the child in `Error`. The parent's initialisation
/// is not affected. The child is recognised by its process id: one that has
/// the id of the process that began the self-tests, as in another process-id
/// namespace, is not recognised, and the call may not return.
///
/// On a platform that gives the calling thread no id the module can
/// record, the winning call latches `Error` and returns
/// [`Error::SelfTestFailed`] naming [`THREAD_ID_CHECK`].
///
/// The slices are passed **by reference** rather than assembled by
/// linker-section registration, so the full set of power-up tests is
/// visible in source at every call site, where it can be audited against
/// the Security Policy's test inventory.
///
/// # Errors
///
/// As [`initialize_with`].
pub fn initialize_with_tests(integrity: &[KatEntry], tests: &[KatEntry]) -> Result<(), Error> {
    initialize_with(
        integrity,
        tests,
        AlgorithmProfile::Unrestricted,
        Acceleration::Off,
    )
}

/// The body of [`initialize_with`], and so of [`initialize_with_tests`] and
/// [`initialize_with_profile`].
///
/// `profile` and `acceleration` are stored only by the caller that wins the
/// `PowerOff -> SelfTest` CAS, and only once its self-tests pass, so a
/// later or concurrent call cannot change what the winning call selected,
/// and a failed initialisation leaves both defaults.
///
/// The winning call publishes `SelfTest` and its own thread id in one
/// word, so [`require_self_test_started`] admits only this thread while
/// the tests run. Every way out of the tests other than success moves
/// that word to a failed state, including an unwinding test, through
/// [`UnwindToError`]; none of them overwrites an `Error` that a
/// conditional self-test latched meanwhile.
///
/// A call that finds another thread's `SelfTest` waits for its outcome,
/// except in a child process forked while that thread ran the self-tests:
/// see [`already_left_power_off`].
fn initialize(
    integrity: &[KatEntry],
    tests: &[KatEntry],
    profile: AlgorithmProfile,
    acceleration: Acceleration,
) -> Result<(), Error> {
    initialize_as(caller_owner_id(), integrity, tests, profile, acceleration)
}

/// [`initialize`] for a caller whose owner id is `owner`, as
/// [`caller_owner_id`] reports it.
fn initialize_as(
    owner: Option<u64>,
    integrity: &[KatEntry],
    tests: &[KatEntry],
    profile: AlgorithmProfile,
    acceleration: Acceleration,
) -> Result<(), Error> {
    // Claim the SelfTest phase. Only the first caller in the process
    // lifetime succeeds. A caller with no thread id to record cannot own
    // the phase, so on a platform without one the claim latches `Error`.
    let claim = owner.map_or(ERROR, self_test_word);
    // The id is read before the state: read after it, a fork between the
    // two would let the child store its own id over that of the process
    // whose thread owns `SelfTest`, and then wait for that thread. It is
    // stored before the claim, so a caller that sees `SelfTest` sees it.
    let process = process_id();
    if STATE.load(Ordering::Acquire) == POWER_OFF {
        INITIALIZING_PROCESS.store(process, Ordering::Release);
    }
    if let Err(observed) =
        STATE.compare_exchange(POWER_OFF, claim, Ordering::AcqRel, Ordering::Acquire)
    {
        return Err(already_left_power_off(observed, claim));
    }
    #[cfg(test)]
    tests::after_the_claim();
    if owner.is_none() {
        return Err(Error::SelfTestFailed {
            test: THREAD_ID_CHECK,
        });
    }
    let _unwind = UnwindToError { claim };

    // The integrity group runs first and cannot be OMITTED: it is a
    // separate parameter rather than an entry in `tests`, so a caller
    // cannot drop it by handing over a shorter list, and an empty group
    // is refused rather than treated as "nothing to check".
    //
    // The check does not establish whose entries these are: `KatEntry` is
    // a public struct, so any non-empty slice passes it. The operator must
    // pass `oxicrypt_integrity::KATS`.
    if integrity.is_empty() {
        settle(claim, INTEGRITY_UNVERIFIED);
        return Err(Error::IntegrityNotAttested);
    }

    for entry in integrity.iter().chain(tests) {
        if (entry.run)().is_err() {
            settle(claim, ERROR);
            return Err(Error::SelfTestFailed { test: entry.name });
        }
    }

    // This call moves the module to `Operational` only after the
    // integrity test list was found non-empty and every test passed, so
    // `require_operational` checks the state alone and does not repeat the
    // integrity requirement.
    //
    // The profile and the acceleration setting are published here, by the
    // call that won the CAS and passed every test, before the state that
    // makes them readable by a service. If that last transition fails, both
    // go back to their defaults before this call returns.
    //
    // The transition is conditional on this call's own claim, so a
    // conditional self-test that latched `Error` while the tests ran is
    // never overwritten.
    PROFILE.store(profile as u8, Ordering::Release);
    ACCELERATION.store(acceleration as u8, Ordering::Release);
    if STATE
        .compare_exchange(claim, OPERATIONAL, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        PROFILE.store(AlgorithmProfile::Unrestricted as u8, Ordering::Release);
        ACCELERATION.store(Acceleration::Off as u8, Ordering::Release);
        return Err(Error::NotOperational { current: state() });
    }
    Ok(())
}

/// Moves `claim`, a `SelfTest` word, to the failed state `to`.
///
/// Conditional on the claim still standing, so it never overwrites an
/// `Error` latched by [`enter_error_state`] in the meantime.
fn settle(claim: u64, to: u64) {
    // A failed exchange leaves the state that replaced the claim.
    let _ = STATE.compare_exchange(claim, to, Ordering::AcqRel, Ordering::Acquire);
}

/// What a call that did not win the `PowerOff` claim reports.
///
/// While another thread owns `SelfTest` the call waits for its outcome,
/// so it never reports the transient phase. A self-test that calls
/// `initialize` on the owning thread is answered at once, rather than
/// waiting on itself, with `NotOperational` naming `SelfTest`: the module
/// is not ready, and the call changes nothing.
///
/// In a child process forked while another thread ran the self-tests, that
/// thread does not exist and no outcome would come, so the call moves the
/// module in the child to `Error`, puts the profile and the acceleration
/// setting back to their defaults and reports `AlreadyFailed`. The child is
/// recognised by its process id, compared on every turn of the wait, so
/// that a call already waiting when a signal handler on its thread forks
/// ends in the child too. The comparison comes before that of the claim,
/// because a thread of the child can have the owner's thread id. It
/// compares process ids only, so a descendant that reuses a parent's
/// process id after the parent exited, or a child in another process-id
/// namespace that has its parent's id, is not recognised, and its call may
/// not return. Windows has no `fork`: a new process there starts with the
/// module in `PowerOff` and takes no state from another, so the ids do not
/// differ.
fn already_left_power_off(mut observed: u64, claim: u64) -> Error {
    #[cfg(test)]
    if decode(observed) == State::SelfTest && observed != claim {
        WAITING_LOSERS.fetch_add(1, Ordering::AcqRel);
    }
    while decode(observed) == State::SelfTest {
        if INITIALIZING_PROCESS.load(Ordering::Acquire) != process_id() {
            settle(observed, ERROR);
            observed = STATE.load(Ordering::Acquire);
            // Only in `Error`, which is terminal: a store made before the
            // transition, or after it failed, could replace the profile of
            // a module that is operational.
            if decode(observed) == State::Error {
                PROFILE.store(AlgorithmProfile::Unrestricted as u8, Ordering::Release);
                ACCELERATION.store(Acceleration::Off as u8, Ordering::Release);
            }
            break;
        }
        if observed == claim {
            break;
        }
        core::hint::spin_loop();
        observed = STATE.load(Ordering::Acquire);
    }
    match decode(observed) {
        State::Operational => Error::AlreadyInitialized,
        State::SelfTest => Error::NotOperational {
            current: State::SelfTest,
        },
        State::PowerOff | State::Error | State::IntegrityUnverified => Error::AlreadyFailed,
    }
}

/// How many calls have found the `SelfTest` of another thread in
/// [`already_left_power_off`], so a test can observe a loser waiting rather
/// than infer it from timing.
#[cfg(test)]
static WAITING_LOSERS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Held by [`initialize`] across the self-tests.
///
/// Every return path settles the claim before this drops, so the exchange
/// below succeeds only when a self-test unwinds out of `initialize`. The
/// module then lands in `Error` rather than being left in a `SelfTest`
/// owned by a thread id that a later thread could be given.
struct UnwindToError {
    claim: u64,
}

impl Drop for UnwindToError {
    fn drop(&mut self) {
        settle(self.claim, ERROR);
    }
}

/// Forces the module into the terminal `Error` state.
///
/// Called on a failed pairwise consistency test, an entropy source
/// failure, a failed software integrity test or a failed on-demand
/// self-test. Once invoked the module will reject every subsequent
/// [`require_operational`] call for the remainder of the process lifetime.
/// The reason is for the reader of the call: it is not stored or reported.
///
/// A hidden form of a hash or an XOF that returns no error also calls it,
/// after filling its output with zeros:
///
/// - `hash message length bound`: a by-value finalize of a hash object
///   whose message passed the length bound of its function, or that an
///   update refused for the module state.
/// - `sponge call order`: a squeeze of a sponge before it is finalized,
///   after a call out of order or for the module state, or a four-way
///   squeeze into outputs of unequal length.
///
/// The transition is irreversible: recovery is a process restart.
/// ISO/IEC 19790:2012 §7.10.1 forbids cryptographic operations and the
/// output of control and data in an error state.
pub fn enter_error_state(_reason: &'static str) {
    STATE.store(ERROR, Ordering::Release);
}

/// The fixed message the ML-DSA pairwise consistency test signs and
/// verifies after key generation (FIPS 140-3 IG 10.3.A).
///
/// 32 bytes: the 29 ASCII bytes of `oxicrypt pairwise consistency`
/// followed by three zero bytes.
pub const PCT_MESSAGE: [u8; 32] = *b"oxicrypt pairwise consistency\0\0\0";

/// The fixed `m` the ML-KEM pairwise consistency test encapsulates with
/// after key generation (FIPS 140-3 IG 10.3.A).
///
/// 32 bytes: the SHA-256 digest of the 31 ASCII bytes of
/// `oxicrypt pairwise consistency m`.
pub const PCT_M: [u8; 32] = [
    0x19, 0xe5, 0x17, 0xbe, 0x7e, 0x1d, 0x42, 0x7a, 0xd6, 0xe0, 0xad, 0x26, 0xe3, 0x15, 0xd8, 0xbf,
    0xbd, 0x4a, 0xa7, 0xf4, 0xa0, 0x40, 0xec, 0x0c, 0xf3, 0x2d, 0x45, 0xc7, 0xde, 0x81, 0xb4, 0x6b,
];

/// Algorithm restriction profile selected at module initialization.
///
/// A single binary can serve general FIPS 140-3 consumers
/// (`Unrestricted`) and CNSA-restricted deployments (`Cnsa2`,
/// `Cnsa1`) by choosing the appropriate profile at init time.
///
/// The profile is immutable once set: it is stored when the module
/// becomes `Operational` and cannot be changed without restarting the
/// process (which resets the state machine). A module that fails
/// initialisation reports the default, `Unrestricted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AlgorithmProfile {
    /// Every service but SHA-1 as a digest ([`Service::Sha1`]), which no
    /// profile permits. This is the default, and the profile
    /// [`initialize_with_tests`] selects.
    Unrestricted = 0,
    /// CNSA 2.0 — CNSSP-15 (March 2025) Annex B: AES-256, ML-KEM-1024,
    /// ML-DSA-87, SHA-384 or SHA-512, and the SP 800-208 stateful
    /// hash-based signatures for software and firmware signing, with the
    /// supporting services those need at matching strength. The suite
    /// names no Keccak-family algorithm for a software module, so none is
    /// permitted here. Everything else returns
    /// [`Error::AlgorithmRestricted`].
    Cnsa2 = 1,
    /// CNSA 1.0 — CNSSP-15 (October 2016) Annex B: AES-256, ECDH and
    /// ECDSA on P-384, SHA-384, and Diffie-Hellman and RSA at a minimum
    /// 3072-bit modulus, with the supporting services those need at
    /// matching strength. The SHA-256 services, and the HMAC, DRBG and KDF
    /// services over it, are refused: the suite admits SHA-256 only under a
    /// near-term condition, for UNCLASSIFIED data or community-of-interest
    /// separation, which a module cannot evaluate. RSA signing and RSA-OAEP
    /// at 3072 and 4096 bits, which use SHA-256, are admitted.
    Cnsa1 = 2,
    /// Both suites at once — **not a CNSA profile and not defined by any
    /// standard.** This is oxicrypt's own union of CNSA 1.0 and CNSA 2.0,
    /// for a deployment migrating between them that must run classical and
    /// post-quantum algorithms side by side.
    ///
    /// It is narrower than [`Unrestricted`](Self::Unrestricted): SHA-256,
    /// AES-128, RSA-2048 and P-256 are all refused here. It admits no
    /// Keccak-family algorithm, because neither suite does.
    Migration = 3,
}

impl AlgorithmProfile {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Unrestricted,
            2 => Self::Cnsa1,
            3 => Self::Migration,
            // 1 is `Cnsa2`. An unknown discriminant maps to it too, so it
            // selects a restricted profile, never `Unrestricted`.
            _ => Self::Cnsa2,
        }
    }
}

impl fmt::Display for AlgorithmProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Unrestricted => "Unrestricted",
            Self::Cnsa2 => "CNSA 2.0",
            Self::Cnsa1 => "CNSA 1.0",
            Self::Migration => "Migration (CNSA 1.0 + CNSA 2.0)",
        };
        f.write_str(s)
    }
}

/// Global algorithm profile. Written by the initialising call that wins the
/// `PowerOff -> SelfTest` transition, once its self-tests pass, and reset to
/// the default if that call then fails to reach `Operational`, or by an
/// initialiser that [`already_left_power_off`] fails in a forked child; read
/// by [`require_allowed`] and [`active_profile`].
static PROFILE: AtomicU8 = AtomicU8::new(AlgorithmProfile::Unrestricted as u8);

/// Returns the active algorithm profile.
pub fn active_profile() -> AlgorithmProfile {
    AlgorithmProfile::from_u8(PROFILE.load(Ordering::Acquire))
}

/// Initializes the module with a specific algorithm profile and runs
/// every supplied power-up KAT.
///
/// This is the profile-aware entry point. The call that wins the
/// `PowerOff -> SelfTest` transition runs the KATs and, on success, stores
/// the selected profile and transitions to `Operational`. On failure the
/// module latches a terminal state and the profile stays the default. KATs
/// always run all algorithms regardless of the profile — the profile
/// only restricts post-initialization service access via
/// [`require_allowed`].
///
/// A call that does not win that transition, whether it comes later or
/// races the winner, leaves the active profile unchanged and returns
/// [`Error::AlreadyInitialized`] when the winner succeeded, or
/// [`Error::AlreadyFailed`] when it failed, as [`initialize_with_tests`]
/// describes. In a child process forked while another thread ran the
/// self-tests, the call fails and the profile is
/// [`AlgorithmProfile::Unrestricted`].
///
/// [`initialize_with_tests`] is this function with
/// [`AlgorithmProfile::Unrestricted`].
///
/// # Errors
///
/// As [`initialize_with`].
///
/// # Calling context
///
/// While the self-tests run, [`require_self_test_started`] admits the
/// calling thread, so code the application runs on that thread during
/// initialisation must not call the module. Do not call module services
/// from a global allocator, panic hook or other callback that can run
/// during initialisation, and do not call this function from a task inside
/// a shared work-stealing pool, whose worker may run unrelated tasks while
/// it waits. Initialise from a dedicated thread, then use the module once
/// this function returns `Ok`.
pub fn initialize_with_profile(
    integrity: &[KatEntry],
    tests: &[KatEntry],
    profile: AlgorithmProfile,
) -> Result<(), Error> {
    initialize_with(integrity, tests, profile, Acceleration::Off)
}

/// The module-wide choice, made at initialization, of whether the listed
/// accelerated implementations may run.
///
/// It governs the implementations listed as [`Implementation`] entries, all
/// of them at once: there is no choice per algorithm or per implementation.
/// It is fixed once set, as the [`AlgorithmProfile`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Acceleration {
    /// Each operation runs its portable implementation. This is the
    /// default, and the setting [`initialize_with_tests`] and
    /// [`initialize_with_profile`] select.
    Off = 0,
    /// Each operation runs the first of its accelerated implementations, in
    /// list order, whose own self-test has passed in this process, and its
    /// portable implementation when there is none.
    On = 1,
}

impl Acceleration {
    /// The setting a stored byte encodes. Any byte but 1 reads as `Off`.
    const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::On,
            _ => Self::Off,
        }
    }
}

/// Global acceleration setting. Written where [`PROFILE`] is, by the
/// initialising call that wins the `PowerOff -> SelfTest` transition once
/// its self-tests pass, and reset to `Off` where the profile is reset; read
/// by [`acceleration`].
static ACCELERATION: AtomicU8 = AtomicU8::new(Acceleration::Off as u8);

/// Returns the stored acceleration setting.
///
/// Accepted in every module state. It is `Off` until an initialization that
/// selected `On` has passed every self-test, so it is `Off` while the
/// self-tests run, and it is `Off` once a failed initialization has
/// returned. While such a call is failing, because the module entered its
/// error state during the self-tests, another thread can read `On` beside
/// [`State::Error`] until that call returns.
pub fn acceleration() -> Acceleration {
    Acceleration::from_u8(ACCELERATION.load(Ordering::Acquire))
}

/// Initializes the module with an algorithm profile and an acceleration
/// setting, and runs every supplied power-up KAT.
///
/// This is [`initialize_with_profile`] with the setting added; that
/// function and [`initialize_with_tests`] pass [`Acceleration::Off`]. The
/// calling context [`initialize_with_profile`] describes applies here too.
///
/// The first initialization is authoritative. The call that wins the
/// `PowerOff -> SelfTest` transition stores `profile` and `acceleration`
/// once, after every self-test has passed; a later call that names another
/// profile or setting returns [`Error::AlreadyInitialized`] and changes
/// neither. Once a failed initialization has returned, the profile is
/// `Unrestricted` and the setting `Off`.
///
/// # Errors
///
/// - [`Error::IntegrityNotAttested`] — `integrity` is empty.
/// - [`Error::SelfTestFailed`] — naming the first entry that failed, or
///   [`THREAD_ID_CHECK`] on a platform that gives the calling thread no id
///   the module can record.
/// - [`Error::NotOperational`] — a self-test made this call on the thread
///   running the self-tests, or the module entered its error state before
///   the self-tests finished.
/// - [`Error::AlreadyInitialized`] — an earlier or concurrent call
///   succeeded.
/// - [`Error::AlreadyFailed`] — an earlier or concurrent call failed, or
///   this process was forked while another thread ran the self-tests.
///
/// # Examples
///
/// ```no_run
/// use oxicrypt_module::{Acceleration, AlgorithmProfile, KatEntry, acceleration, initialize_with};
///
/// # fn start(integrity: &[KatEntry], tests: &[KatEntry]) -> Result<(), oxicrypt_module::Error> {
/// initialize_with(integrity, tests, AlgorithmProfile::Unrestricted, Acceleration::On)?;
/// assert_eq!(acceleration(), Acceleration::On);
/// # Ok(())
/// # }
/// ```
pub fn initialize_with(
    integrity: &[KatEntry],
    tests: &[KatEntry],
    profile: AlgorithmProfile,
    acceleration: Acceleration,
) -> Result<(), Error> {
    initialize(integrity, tests, profile, acceleration)
}

/// One implementation of an operation that has more than one.
///
/// An algorithm crate with such an operation lists its implementations in a
/// constant beside its `KATS`. The entries of one operation stand in the
/// order they are tried, the portable one last.
#[derive(Debug, Clone, Copy)]
pub struct Implementation {
    /// The operation. Entries with equal names here are implementations of
    /// one operation.
    pub algorithm: &'static CStr,
    /// The implementation: `portable` for a portable one, and a name unique
    /// in the module for an accelerated one.
    pub name: &'static CStr,
    /// Whether the implementation uses processor instructions that only
    /// some processors have.
    pub accelerated: bool,
    /// Whether the implementation's own self-test has passed in this
    /// process.
    pub tested: fn() -> bool,
    /// The [`KatEntry::name`] of the self-test that runs this
    /// implementation.
    pub self_test: &'static str,
}

/// What [`implementation_status`] reports of an [`Implementation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ImplementationStatus {
    /// The implementation's own self-test has not passed in this process:
    /// the processor cannot run it, or the self-tests the module was
    /// initialized with did not include it. An accelerated implementation
    /// in this status is not used. A portable one still is.
    NotTested = 0,
    /// Its self-test passed, and its operation runs another implementation
    /// under the stored [`Acceleration`].
    Tested = 1,
    /// Its self-test passed, and it is the one its operation runs under the
    /// stored [`Acceleration`].
    Selected = 2,
}

/// Reports whether `entry` was self-tested and whether its operation runs
/// it.
///
/// `entry` is an element of `list`, and `list` holds every implementation
/// of its operation. The status is computed from the entries' `tested`
/// functions and the stored [`acceleration`]. With the setting on, the
/// first entry of the operation whose `tested` returns true is
/// [`ImplementationStatus::Selected`]; with it off, the portable entry is,
/// if its `tested` returns true.
///
/// # Errors
///
/// [`Error::NotOperational`] unless the module is operational, because the
/// setting is stored only then.
pub fn implementation_status(
    list: &[Implementation],
    entry: &Implementation,
) -> Result<ImplementationStatus, Error> {
    require_operational()?;
    if !(entry.tested)() {
        return Ok(ImplementationStatus::NotTested);
    }
    let selected = match acceleration() {
        Acceleration::Off => !entry.accelerated,
        // Compared by name, not by address: the address of a constant slice
        // may differ between two uses of it.
        Acceleration::On => list
            .iter()
            .find(|other| other.algorithm == entry.algorithm && (other.tested)())
            .is_some_and(|first| first.name == entry.name),
    };
    Ok(if selected {
        ImplementationStatus::Selected
    } else {
        ImplementationStatus::Tested
    })
}

/// `cargo kani -p oxicrypt-module`.
#[cfg(kani)]
mod proofs {
    use super::{Acceleration, ct_eq};

    /// For every byte, the stored setting decodes to `On` exactly when the
    /// byte is 1.
    #[kani::proof]
    fn acceleration_decodes_every_byte() {
        let raw: u8 = kani::any();
        let on = Acceleration::from_u8(raw) == Acceleration::On;
        assert_eq!(on, raw == 1);
    }

    /// For every pair of byte strings of up to 8 bytes each, of equal or
    /// different lengths, `ct_eq` answers as `==` does. The unwinding bound
    /// is one more than the longest string.
    #[kani::proof]
    #[kani::unwind(9)]
    fn ct_eq_equals_slice_equality() {
        let (a, b): ([u8; 8], [u8; 8]) = (kani::any(), kani::any());
        let (a_len, b_len): (usize, usize) = (kani::any(), kani::any());
        kani::assume(a_len <= a.len() && b_len <= b.len());
        let (a, b) = (&a[..a_len], &b[..b_len]);
        assert_eq!(ct_eq(a, b), a == b);
    }
}

/// Enumeration of the module's approved services, at the
/// algorithm-and-parameter level, with six values that are not services.
///
/// `Aes128Ecb`, `Aes192Ecb` and `Aes256Ecb` are not services. They gate
/// the ECB functions of `oxicrypt-aes`, which compile only with that
/// crate's `testing-interfaces` feature. `Aes128`, `Aes192` and `Aes256`
/// are not services, and no function is gated on them.
///
/// Each variant represents a specific algorithm instantiation (e.g.
/// `Aes128Cbc` not just `Aes`). This granularity is necessary
/// because CNSA restrictions operate at the key-size and hash-size
/// level.
///
/// Algorithm crates pass the appropriate `Service` variant to
/// [`require_allowed`] at their public entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[allow(missing_docs)]
pub enum Service {
    // ----- oxicrypt-sha: FIPS 180-4 / FIPS 202 -----
    Sha1 = 0,
    Sha224 = 1,
    Sha256 = 2,
    Sha384 = 3,
    Sha512 = 4,
    Sha512_224 = 5,
    Sha512_256 = 6,

    Sha3_224 = 10,
    Sha3_256 = 11,
    Sha3_384 = 12,
    Sha3_512 = 13,

    // ----- oxicrypt-xof: FIPS 202 / SP 800-185 -----
    Shake128 = 20,
    Shake256 = 21,
    CShake128 = 22,
    CShake256 = 23,
    Kmac128 = 24,
    Kmac256 = 25,
    KmacXof128 = 26,
    KmacXof256 = 27,
    TupleHash128 = 28,
    TupleHash256 = 29,
    TupleHashXof128 = 30,
    TupleHashXof256 = 31,
    ParallelHash128 = 32,
    ParallelHash256 = 33,
    ParallelHashXof128 = 34,
    ParallelHashXof256 = 35,

    // ----- oxicrypt-hmac: FIPS 198-1 -----
    HmacSha1 = 40,
    HmacSha224 = 41,
    HmacSha256 = 42,
    HmacSha384 = 43,
    HmacSha512 = 44,
    HmacSha512_224 = 45,
    HmacSha512_256 = 46,
    HmacSha3_224 = 47,
    HmacSha3_256 = 48,
    HmacSha3_384 = 49,
    HmacSha3_512 = 50,

    // ----- oxicrypt-cmac: SP 800-38B -----
    CmacAes128 = 60,
    CmacAes192 = 61,
    CmacAes256 = 62,

    // ----- oxicrypt-aes: FIPS 197 / SP 800-38A/C/D/E/F -----
    Aes128Ecb = 70,
    Aes128Cbc = 71,
    Aes128Ctr = 72,
    Aes128Gcm = 73,
    Aes128Ccm = 74,
    Aes128Kw = 75,
    Aes128Kwp = 76,
    /// XTS-AES-128, whose key is two AES-128 keys (32 bytes).
    Aes128Xts = 77,
    /// AES-128-GCM protection of TLS 1.3 records.
    Aes128GcmTls13 = 78,
    /// AES-128-GCM protection of TLS 1.2 records.
    Aes128GcmTls12 = 79,
    Aes192Ecb = 80,
    Aes192Cbc = 81,
    Aes192Ctr = 82,
    Aes192Gcm = 83,
    Aes192Ccm = 84,
    Aes192Kw = 85,
    Aes192Kwp = 86,
    /// XTS-AES-256, whose key is two AES-256 keys (64 bytes). There is no
    /// XTS-AES-192.
    Aes256Xts = 87,
    /// AES-256-GCM protection of TLS 1.3 records.
    Aes256GcmTls13 = 88,
    /// AES-256-GCM protection of TLS 1.2 records.
    Aes256GcmTls12 = 89,
    Aes256Ecb = 90,
    Aes256Cbc = 91,
    Aes256Ctr = 92,
    Aes256Gcm = 93,
    Aes256Ccm = 94,
    Aes256Kw = 95,
    Aes256Kwp = 96,

    /// AES-128 at no particular mode. No function is gated on it.
    Aes128 = 97,
    /// AES-192 at no particular mode. No function is gated on it.
    Aes192 = 98,
    /// AES-256 at no particular mode. No function is gated on it.
    Aes256 = 99,

    // ----- oxicrypt-drbg: SP 800-90A -----
    CtrDrbgAes128 = 100,
    CtrDrbgAes192 = 101,
    CtrDrbgAes256 = 102,
    HashDrbgSha256 = 103,
    HashDrbgSha384 = 104,
    HashDrbgSha512 = 105,
    HmacDrbgSha256 = 106,
    HmacDrbgSha384 = 107,
    HmacDrbgSha512 = 108,

    // ----- oxicrypt-kdf: SP 800-56C / SP 800-108 / SP 800-132 -----
    // Values 120, 133, 134 and 135 are retired and not reused.
    HkdfSha256 = 121,
    HkdfSha384 = 122,
    HkdfSha512 = 123,
    KbkdfHmacSha256 = 130,
    KbkdfHmacSha384 = 131,
    KbkdfHmacSha512 = 132,
    Pbkdf2HmacSha1 = 140,
    Pbkdf2HmacSha224 = 141,
    Pbkdf2HmacSha256 = 142,
    Pbkdf2HmacSha384 = 143,
    Pbkdf2HmacSha512 = 144,
    // 390..=415 continue after 380.
    HkdfSha224 = 390,
    HkdfSha512_224 = 391,
    HkdfSha512_256 = 392,
    HkdfSha3_224 = 393,
    HkdfSha3_256 = 394,
    HkdfSha3_384 = 395,
    HkdfSha3_512 = 396,
    KbkdfHmacSha1 = 400,
    KbkdfHmacSha224 = 401,
    KbkdfHmacSha512_224 = 402,
    KbkdfHmacSha512_256 = 403,
    KbkdfHmacSha3_224 = 404,
    KbkdfHmacSha3_256 = 405,
    KbkdfHmacSha3_384 = 406,
    KbkdfHmacSha3_512 = 407,
    Pbkdf2HmacSha512_224 = 410,
    Pbkdf2HmacSha512_256 = 411,
    Pbkdf2HmacSha3_224 = 412,
    Pbkdf2HmacSha3_256 = 413,
    Pbkdf2HmacSha3_384 = 414,
    Pbkdf2HmacSha3_512 = 415,

    // ----- oxicrypt-rsa: FIPS 186-5 / SP 800-56Br2 -----
    RsaKeygen2048 = 150,
    RsaPkcs1v15Sign2048 = 151,
    RsaPssSign2048 = 152,
    RsaOaep2048 = 153,
    RsaPkcs1v15Verify2048Sha256 = 154,
    RsaPssVerify2048Sha256 = 155,
    RsaPkcs1v15Verify2048Sha384 = 156,
    RsaPkcs1v15Verify2048Sha512 = 157,
    RsaPssVerify2048Sha384 = 158,
    RsaPssVerify2048Sha512 = 159,
    RsaKeygen3072 = 160,
    RsaPkcs1v15Sign3072 = 161,
    RsaPssSign3072 = 162,
    RsaOaep3072 = 163,
    RsaPkcs1v15Verify3072Sha256 = 164,
    RsaPssVerify3072Sha256 = 165,
    RsaPkcs1v15Verify3072Sha384 = 166,
    RsaPkcs1v15Verify3072Sha512 = 167,
    RsaPssVerify3072Sha384 = 168,
    RsaPssVerify3072Sha512 = 169,
    RsaKeygen4096 = 170,
    RsaPkcs1v15Sign4096 = 171,
    RsaPssSign4096 = 172,
    RsaOaep4096 = 173,
    RsaPkcs1v15Verify4096Sha256 = 174,
    RsaPssVerify4096Sha256 = 175,
    RsaPkcs1v15Verify4096Sha384 = 176,
    RsaPkcs1v15Verify4096Sha512 = 177,
    RsaPssVerify4096Sha384 = 178,
    RsaPssVerify4096Sha512 = 179,

    // ----- oxicrypt-ecdsa: FIPS 186-5 -----
    EcdsaP256Sign = 200,
    EcdsaP256Verify = 201,
    EcdsaP256Keygen = 202,
    EcdsaP384Sign = 210,
    EcdsaP384Verify = 211,
    EcdsaP384Keygen = 212,

    // ----- oxicrypt-ecdh: SP 800-56Ar3 -----
    EcdhP256 = 220,
    EcdhP384 = 221,

    // ----- oxicrypt-eddsa: FIPS 186-5 / RFC 8032 -----
    Ed25519Sign = 230,
    Ed25519Verify = 231,
    Ed25519Keygen = 232,

    // ----- oxicrypt-tls-kdf: SP 800-135r1 + RFC 8446 §7.1 -----
    // Values 240 and 241 are reserved and unassigned.
    Tls12KdfSha256 = 242,
    Tls12KdfSha384 = 243,
    Tls12KdfSha512 = 244,
    Tls13KdfSha256 = 245,
    Tls13KdfSha384 = 246,

    // ----- oxicrypt-ml-kem: FIPS 203 -----
    MlKem1024Encaps = 300,
    MlKem1024Decaps = 301,
    MlKem1024Keygen = 302,
    MlKem512Encaps = 303,
    MlKem512Decaps = 304,
    MlKem512Keygen = 305,
    MlKem768Encaps = 306,
    MlKem768Decaps = 307,
    MlKem768Keygen = 308,
    // 660..=665 continue after 659.
    MlKem512ExpandKey = 660,
    MlKem768ExpandKey = 661,
    MlKem1024ExpandKey = 662,

    // ----- oxicrypt-ml-dsa: FIPS 204 -----
    MlDsa87Sign = 310,
    MlDsa87Verify = 311,
    MlDsa87Keygen = 312,
    MlDsa44Sign = 313,
    MlDsa44Verify = 314,
    MlDsa44Keygen = 315,
    MlDsa65Sign = 316,
    MlDsa65Verify = 317,
    MlDsa65Keygen = 318,
    MlDsa44ExpandKey = 663,
    MlDsa65ExpandKey = 664,
    MlDsa87ExpandKey = 665,

    // ----- oxicrypt-slh-dsa: FIPS 205 (12 parameter sets × 3 ops = 36 variants) -----
    // SHA-2 256s holds 320-322, then the rest of the
    // SHA-2 family (128s/f, 192s/f, 256f), then the SHAKE family. No SLH-DSA
    // parameter set is permitted under either CNSA profile.
    SlhDsaSha2256sKeygen = 320,
    SlhDsaSha2256sSign = 321,
    SlhDsaSha2256sVerify = 322,
    SlhDsaSha2128sKeygen = 323,
    SlhDsaSha2128sSign = 324,
    SlhDsaSha2128sVerify = 325,
    SlhDsaSha2128fKeygen = 326,
    SlhDsaSha2128fSign = 327,
    SlhDsaSha2128fVerify = 328,
    SlhDsaSha2192sKeygen = 329,
    SlhDsaSha2192sSign = 330,
    SlhDsaSha2192sVerify = 331,
    SlhDsaSha2192fKeygen = 332,
    SlhDsaSha2192fSign = 333,
    SlhDsaSha2192fVerify = 334,
    SlhDsaSha2256fKeygen = 335,
    SlhDsaSha2256fSign = 336,
    SlhDsaSha2256fVerify = 337,
    SlhDsaShake128sKeygen = 338,
    SlhDsaShake128sSign = 339,
    SlhDsaShake128sVerify = 340,
    SlhDsaShake128fKeygen = 341,
    SlhDsaShake128fSign = 342,
    SlhDsaShake128fVerify = 343,
    SlhDsaShake192sKeygen = 344,
    SlhDsaShake192sSign = 345,
    SlhDsaShake192sVerify = 346,
    SlhDsaShake192fKeygen = 347,
    SlhDsaShake192fSign = 348,
    SlhDsaShake192fVerify = 349,
    SlhDsaShake256sKeygen = 350,
    SlhDsaShake256sSign = 351,
    SlhDsaShake256sVerify = 352,
    SlhDsaShake256fKeygen = 353,
    SlhDsaShake256fSign = 354,
    SlhDsaShake256fVerify = 355,

    // ----- oxicrypt-lms: SP 800-208 §4.1–§4.4, verification only -----
    // 80 per-pair entries on the odd discriminants 501-659.
    // Layout: 501-539 SHA-256/M=32, 541-579 SHA-256/M=24,
    // 581-619 SHAKE/M=32, 621-659 SHAKE/M=24.
    // Within each family: (H ascending, W ascending). The even values in
    // 500-658 are unassigned: SP 800-208 §8.1 confines LMS signing to
    // hardware modules, so no signing service exists to hold them.
    // The odd values in the block hold nothing but LMS, which is what lets
    // `is_lms_service` test the block arithmetically;
    // `lms_discriminant_slots_are_complete_and_pure` and a build-time
    // assertion pin that. All 80 pairs are permitted under CNSA 2.0,
    // Migration and Unrestricted, and refused under CNSA 1.0.

    // SHA-256 / N=32 family (SP 800-208 §4.1)
    LmsSha256M32H5W1Verify = 501,
    LmsSha256M32H5W2Verify = 503,
    LmsSha256M32H5W4Verify = 505,
    LmsSha256M32H5W8Verify = 507,
    LmsSha256M32H10W1Verify = 509,
    LmsSha256M32H10W2Verify = 511,
    LmsSha256M32H10W4Verify = 513,
    LmsSha256M32H10W8Verify = 515,
    LmsSha256M32H15W1Verify = 517,
    LmsSha256M32H15W2Verify = 519,
    LmsSha256M32H15W4Verify = 521,
    LmsSha256M32H15W8Verify = 523,
    LmsSha256M32H20W1Verify = 525,
    LmsSha256M32H20W2Verify = 527,
    LmsSha256M32H20W4Verify = 529,
    LmsSha256M32H20W8Verify = 531,
    LmsSha256M32H25W1Verify = 533,
    LmsSha256M32H25W2Verify = 535,
    LmsSha256M32H25W4Verify = 537,
    LmsSha256M32H25W8Verify = 539,

    // SHA-256 / N=24 family (SP 800-208 §4.2)
    LmsSha256M24H5W1Verify = 541,
    LmsSha256M24H5W2Verify = 543,
    LmsSha256M24H5W4Verify = 545,
    LmsSha256M24H5W8Verify = 547,
    LmsSha256M24H10W1Verify = 549,
    LmsSha256M24H10W2Verify = 551,
    LmsSha256M24H10W4Verify = 553,
    LmsSha256M24H10W8Verify = 555,
    LmsSha256M24H15W1Verify = 557,
    LmsSha256M24H15W2Verify = 559,
    LmsSha256M24H15W4Verify = 561,
    LmsSha256M24H15W8Verify = 563,
    LmsSha256M24H20W1Verify = 565,
    LmsSha256M24H20W2Verify = 567,
    LmsSha256M24H20W4Verify = 569,
    LmsSha256M24H20W8Verify = 571,
    LmsSha256M24H25W1Verify = 573,
    LmsSha256M24H25W2Verify = 575,
    LmsSha256M24H25W4Verify = 577,
    LmsSha256M24H25W8Verify = 579,

    // SHAKE-256 / N=32 family (SP 800-208 §4.3)
    LmsShakeM32H5W1Verify = 581,
    LmsShakeM32H5W2Verify = 583,
    LmsShakeM32H5W4Verify = 585,
    LmsShakeM32H5W8Verify = 587,
    LmsShakeM32H10W1Verify = 589,
    LmsShakeM32H10W2Verify = 591,
    LmsShakeM32H10W4Verify = 593,
    LmsShakeM32H10W8Verify = 595,
    LmsShakeM32H15W1Verify = 597,
    LmsShakeM32H15W2Verify = 599,
    LmsShakeM32H15W4Verify = 601,
    LmsShakeM32H15W8Verify = 603,
    LmsShakeM32H20W1Verify = 605,
    LmsShakeM32H20W2Verify = 607,
    LmsShakeM32H20W4Verify = 609,
    LmsShakeM32H20W8Verify = 611,
    LmsShakeM32H25W1Verify = 613,
    LmsShakeM32H25W2Verify = 615,
    LmsShakeM32H25W4Verify = 617,
    LmsShakeM32H25W8Verify = 619,

    // SHAKE-256 / N=24 family (SP 800-208 §4.4)
    LmsShakeM24H5W1Verify = 621,
    LmsShakeM24H5W2Verify = 623,
    LmsShakeM24H5W4Verify = 625,
    LmsShakeM24H5W8Verify = 627,
    LmsShakeM24H10W1Verify = 629,
    LmsShakeM24H10W2Verify = 631,
    LmsShakeM24H10W4Verify = 633,
    LmsShakeM24H10W8Verify = 635,
    LmsShakeM24H15W1Verify = 637,
    LmsShakeM24H15W2Verify = 639,
    LmsShakeM24H15W4Verify = 641,
    LmsShakeM24H15W8Verify = 643,
    LmsShakeM24H20W1Verify = 645,
    LmsShakeM24H20W2Verify = 647,
    LmsShakeM24H20W4Verify = 649,
    LmsShakeM24H20W8Verify = 651,
    LmsShakeM24H25W1Verify = 653,
    LmsShakeM24H25W2Verify = 655,
    LmsShakeM24H25W4Verify = 657,
    LmsShakeM24H25W8Verify = 659,

    // ----- oxicrypt-xmss: SP 800-208, verification only -----
    XmssVerify = 371,

    // ----- oxicrypt-dh: SP 800-56Ar3 / RFC 3526 -----
    Dh3072 = 380,
}

impl fmt::Display for Service {
    // The match arm count is proportional to the number of approved
    // services in the module; there is no natural factoring that
    // would reduce it.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Sha1 => "SHA-1",
            Self::Sha224 => "SHA-224",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha512_224 => "SHA-512/224",
            Self::Sha512_256 => "SHA-512/256",
            Self::Sha3_224 => "SHA3-224",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
            Self::Shake128 => "SHAKE128",
            Self::Shake256 => "SHAKE256",
            Self::CShake128 => "cSHAKE128",
            Self::CShake256 => "cSHAKE256",
            Self::Kmac128 => "KMAC128",
            Self::Kmac256 => "KMAC256",
            Self::KmacXof128 => "KMACXOF128",
            Self::KmacXof256 => "KMACXOF256",
            Self::TupleHash128 => "TupleHash128",
            Self::TupleHash256 => "TupleHash256",
            Self::TupleHashXof128 => "TupleHashXOF128",
            Self::TupleHashXof256 => "TupleHashXOF256",
            Self::ParallelHash128 => "ParallelHash128",
            Self::ParallelHash256 => "ParallelHash256",
            Self::ParallelHashXof128 => "ParallelHashXOF128",
            Self::ParallelHashXof256 => "ParallelHashXOF256",
            Self::HmacSha1 => "HMAC-SHA-1",
            Self::HmacSha224 => "HMAC-SHA-224",
            Self::HmacSha256 => "HMAC-SHA-256",
            Self::HmacSha384 => "HMAC-SHA-384",
            Self::HmacSha512 => "HMAC-SHA-512",
            Self::HmacSha512_224 => "HMAC-SHA-512/224",
            Self::HmacSha512_256 => "HMAC-SHA-512/256",
            Self::HmacSha3_224 => "HMAC-SHA3-224",
            Self::HmacSha3_256 => "HMAC-SHA3-256",
            Self::HmacSha3_384 => "HMAC-SHA3-384",
            Self::HmacSha3_512 => "HMAC-SHA3-512",
            Self::CmacAes128 => "CMAC-AES-128",
            Self::CmacAes192 => "CMAC-AES-192",
            Self::CmacAes256 => "CMAC-AES-256",
            Self::Aes128Ecb => "AES-128-ECB",
            Self::Aes128Cbc => "AES-128-CBC",
            Self::Aes128Ctr => "AES-128-CTR",
            Self::Aes128Gcm => "AES-128-GCM",
            Self::Aes128Ccm => "AES-128-CCM",
            Self::Aes128Kw => "AES-128-KW",
            Self::Aes128Kwp => "AES-128-KWP",
            Self::Aes128Xts => "XTS-AES-128",
            Self::Aes128GcmTls13 => "AES-128-GCM under TLS 1.3",
            Self::Aes128GcmTls12 => "AES-128-GCM under TLS 1.2",
            Self::Aes192Ecb => "AES-192-ECB",
            Self::Aes192Cbc => "AES-192-CBC",
            Self::Aes192Ctr => "AES-192-CTR",
            Self::Aes192Gcm => "AES-192-GCM",
            Self::Aes192Ccm => "AES-192-CCM",
            Self::Aes192Kw => "AES-192-KW",
            Self::Aes192Kwp => "AES-192-KWP",
            Self::Aes256Ecb => "AES-256-ECB",
            Self::Aes256Cbc => "AES-256-CBC",
            Self::Aes256Ctr => "AES-256-CTR",
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Aes256Ccm => "AES-256-CCM",
            Self::Aes256Kw => "AES-256-KW",
            Self::Aes256Kwp => "AES-256-KWP",
            Self::Aes256Xts => "XTS-AES-256",
            Self::Aes256GcmTls13 => "AES-256-GCM under TLS 1.3",
            Self::Aes256GcmTls12 => "AES-256-GCM under TLS 1.2",
            Self::Aes128 => "AES-128",
            Self::Aes192 => "AES-192",
            Self::Aes256 => "AES-256",
            Self::CtrDrbgAes128 => "CTR_DRBG-AES-128",
            Self::CtrDrbgAes192 => "CTR_DRBG-AES-192",
            Self::CtrDrbgAes256 => "CTR_DRBG-AES-256",
            Self::HashDrbgSha256 => "Hash_DRBG-SHA-256",
            Self::HashDrbgSha384 => "Hash_DRBG-SHA-384",
            Self::HashDrbgSha512 => "Hash_DRBG-SHA-512",
            Self::HmacDrbgSha256 => "HMAC_DRBG-SHA-256",
            Self::HmacDrbgSha384 => "HMAC_DRBG-SHA-384",
            Self::HmacDrbgSha512 => "HMAC_DRBG-SHA-512",
            Self::HkdfSha256 => "HKDF-SHA-256",
            Self::HkdfSha384 => "HKDF-SHA-384",
            Self::HkdfSha512 => "HKDF-SHA-512",
            Self::KbkdfHmacSha256 => "KBKDF-HMAC-SHA-256",
            Self::KbkdfHmacSha384 => "KBKDF-HMAC-SHA-384",
            Self::KbkdfHmacSha512 => "KBKDF-HMAC-SHA-512",
            Self::Pbkdf2HmacSha1 => "PBKDF2-HMAC-SHA-1",
            Self::Pbkdf2HmacSha224 => "PBKDF2-HMAC-SHA-224",
            Self::Pbkdf2HmacSha256 => "PBKDF2-HMAC-SHA-256",
            Self::Pbkdf2HmacSha384 => "PBKDF2-HMAC-SHA-384",
            Self::Pbkdf2HmacSha512 => "PBKDF2-HMAC-SHA-512",
            Self::HkdfSha224 => "HKDF-SHA-224",
            Self::HkdfSha512_224 => "HKDF-SHA-512/224",
            Self::HkdfSha512_256 => "HKDF-SHA-512/256",
            Self::HkdfSha3_224 => "HKDF-SHA3-224",
            Self::HkdfSha3_256 => "HKDF-SHA3-256",
            Self::HkdfSha3_384 => "HKDF-SHA3-384",
            Self::HkdfSha3_512 => "HKDF-SHA3-512",
            Self::KbkdfHmacSha1 => "KBKDF-HMAC-SHA-1",
            Self::KbkdfHmacSha224 => "KBKDF-HMAC-SHA-224",
            Self::KbkdfHmacSha512_224 => "KBKDF-HMAC-SHA-512/224",
            Self::KbkdfHmacSha512_256 => "KBKDF-HMAC-SHA-512/256",
            Self::KbkdfHmacSha3_224 => "KBKDF-HMAC-SHA3-224",
            Self::KbkdfHmacSha3_256 => "KBKDF-HMAC-SHA3-256",
            Self::KbkdfHmacSha3_384 => "KBKDF-HMAC-SHA3-384",
            Self::KbkdfHmacSha3_512 => "KBKDF-HMAC-SHA3-512",
            Self::Pbkdf2HmacSha512_224 => "PBKDF2-HMAC-SHA-512/224",
            Self::Pbkdf2HmacSha512_256 => "PBKDF2-HMAC-SHA-512/256",
            Self::Pbkdf2HmacSha3_224 => "PBKDF2-HMAC-SHA3-224",
            Self::Pbkdf2HmacSha3_256 => "PBKDF2-HMAC-SHA3-256",
            Self::Pbkdf2HmacSha3_384 => "PBKDF2-HMAC-SHA3-384",
            Self::Pbkdf2HmacSha3_512 => "PBKDF2-HMAC-SHA3-512",
            Self::RsaKeygen2048 => "RSA-2048 keygen",
            Self::RsaPkcs1v15Sign2048 => "RSA-PKCS1v1.5-Sign-2048",
            Self::RsaPssSign2048 => "RSA-PSS-Sign-2048",
            Self::RsaOaep2048 => "RSA-OAEP-2048",
            Self::RsaPkcs1v15Verify2048Sha256 => "RSA-PKCS1v1.5-Verify-2048 (SHA-256)",
            Self::RsaPssVerify2048Sha256 => "RSA-PSS-Verify-2048 (SHA-256)",
            Self::RsaPkcs1v15Verify2048Sha384 => "RSA-PKCS1v1.5-Verify-2048 (SHA-384)",
            Self::RsaPkcs1v15Verify2048Sha512 => "RSA-PKCS1v1.5-Verify-2048 (SHA-512)",
            Self::RsaPssVerify2048Sha384 => "RSA-PSS-Verify-2048 (SHA-384)",
            Self::RsaPssVerify2048Sha512 => "RSA-PSS-Verify-2048 (SHA-512)",
            Self::RsaKeygen3072 => "RSA-3072 keygen",
            Self::RsaPkcs1v15Sign3072 => "RSA-PKCS1v1.5-Sign-3072",
            Self::RsaPssSign3072 => "RSA-PSS-Sign-3072",
            Self::RsaOaep3072 => "RSA-OAEP-3072",
            Self::RsaPkcs1v15Verify3072Sha256 => "RSA-PKCS1v1.5-Verify-3072 (SHA-256)",
            Self::RsaPssVerify3072Sha256 => "RSA-PSS-Verify-3072 (SHA-256)",
            Self::RsaPkcs1v15Verify3072Sha384 => "RSA-PKCS1v1.5-Verify-3072 (SHA-384)",
            Self::RsaPkcs1v15Verify3072Sha512 => "RSA-PKCS1v1.5-Verify-3072 (SHA-512)",
            Self::RsaPssVerify3072Sha384 => "RSA-PSS-Verify-3072 (SHA-384)",
            Self::RsaPssVerify3072Sha512 => "RSA-PSS-Verify-3072 (SHA-512)",
            Self::RsaKeygen4096 => "RSA-4096 keygen",
            Self::RsaPkcs1v15Sign4096 => "RSA-PKCS1v1.5-Sign-4096",
            Self::RsaPssSign4096 => "RSA-PSS-Sign-4096",
            Self::RsaOaep4096 => "RSA-OAEP-4096",
            Self::RsaPkcs1v15Verify4096Sha256 => "RSA-PKCS1v1.5-Verify-4096 (SHA-256)",
            Self::RsaPssVerify4096Sha256 => "RSA-PSS-Verify-4096 (SHA-256)",
            Self::RsaPkcs1v15Verify4096Sha384 => "RSA-PKCS1v1.5-Verify-4096 (SHA-384)",
            Self::RsaPkcs1v15Verify4096Sha512 => "RSA-PKCS1v1.5-Verify-4096 (SHA-512)",
            Self::RsaPssVerify4096Sha384 => "RSA-PSS-Verify-4096 (SHA-384)",
            Self::RsaPssVerify4096Sha512 => "RSA-PSS-Verify-4096 (SHA-512)",
            Self::EcdsaP256Sign => "ECDSA-P256 sign",
            Self::EcdsaP256Verify => "ECDSA-P256 verify",
            Self::EcdsaP256Keygen => "ECDSA-P256 keygen",
            Self::EcdsaP384Sign => "ECDSA-P384 sign",
            Self::EcdsaP384Verify => "ECDSA-P384 verify",
            Self::EcdsaP384Keygen => "ECDSA-P384 keygen",
            Self::EcdhP256 => "ECDH-P256",
            Self::EcdhP384 => "ECDH-P384",
            Self::Ed25519Sign => "Ed25519 sign",
            Self::Ed25519Verify => "Ed25519 verify",
            Self::Ed25519Keygen => "Ed25519 keygen",
            Self::Tls12KdfSha256 => "TLS 1.2 KDF (HMAC-SHA-256)",
            Self::Tls12KdfSha384 => "TLS 1.2 KDF (HMAC-SHA-384)",
            Self::Tls12KdfSha512 => "TLS 1.2 KDF (HMAC-SHA-512)",
            Self::Tls13KdfSha256 => "TLS 1.3 KDF (HMAC-SHA-256)",
            Self::Tls13KdfSha384 => "TLS 1.3 KDF (HMAC-SHA-384)",
            Self::MlKem1024Encaps => "ML-KEM-1024 encaps",
            Self::MlKem1024Decaps => "ML-KEM-1024 decaps",
            Self::MlKem1024Keygen => "ML-KEM-1024 keygen",
            Self::MlKem512Encaps => "ML-KEM-512 encaps",
            Self::MlKem512Decaps => "ML-KEM-512 decaps",
            Self::MlKem512Keygen => "ML-KEM-512 keygen",
            Self::MlKem768Encaps => "ML-KEM-768 encaps",
            Self::MlKem768Decaps => "ML-KEM-768 decaps",
            Self::MlKem768Keygen => "ML-KEM-768 keygen",
            Self::MlKem512ExpandKey => "ML-KEM-512 key expansion",
            Self::MlKem768ExpandKey => "ML-KEM-768 key expansion",
            Self::MlKem1024ExpandKey => "ML-KEM-1024 key expansion",
            Self::MlDsa87Sign => "ML-DSA-87 sign",
            Self::MlDsa87Verify => "ML-DSA-87 verify",
            Self::MlDsa87Keygen => "ML-DSA-87 keygen",
            Self::MlDsa44Sign => "ML-DSA-44 sign",
            Self::MlDsa44Verify => "ML-DSA-44 verify",
            Self::MlDsa44Keygen => "ML-DSA-44 keygen",
            Self::MlDsa65Sign => "ML-DSA-65 sign",
            Self::MlDsa65Verify => "ML-DSA-65 verify",
            Self::MlDsa65Keygen => "ML-DSA-65 keygen",
            Self::MlDsa44ExpandKey => "ML-DSA-44 key expansion",
            Self::MlDsa65ExpandKey => "ML-DSA-65 key expansion",
            Self::MlDsa87ExpandKey => "ML-DSA-87 key expansion",
            Self::SlhDsaSha2256sKeygen => "SLH-DSA-SHA2-256s keygen",
            Self::SlhDsaSha2256sSign => "SLH-DSA-SHA2-256s sign",
            Self::SlhDsaSha2256sVerify => "SLH-DSA-SHA2-256s verify",
            Self::SlhDsaSha2128sKeygen => "SLH-DSA-SHA2-128s keygen",
            Self::SlhDsaSha2128sSign => "SLH-DSA-SHA2-128s sign",
            Self::SlhDsaSha2128sVerify => "SLH-DSA-SHA2-128s verify",
            Self::SlhDsaSha2128fKeygen => "SLH-DSA-SHA2-128f keygen",
            Self::SlhDsaSha2128fSign => "SLH-DSA-SHA2-128f sign",
            Self::SlhDsaSha2128fVerify => "SLH-DSA-SHA2-128f verify",
            Self::SlhDsaSha2192sKeygen => "SLH-DSA-SHA2-192s keygen",
            Self::SlhDsaSha2192sSign => "SLH-DSA-SHA2-192s sign",
            Self::SlhDsaSha2192sVerify => "SLH-DSA-SHA2-192s verify",
            Self::SlhDsaSha2192fKeygen => "SLH-DSA-SHA2-192f keygen",
            Self::SlhDsaSha2192fSign => "SLH-DSA-SHA2-192f sign",
            Self::SlhDsaSha2192fVerify => "SLH-DSA-SHA2-192f verify",
            Self::SlhDsaSha2256fKeygen => "SLH-DSA-SHA2-256f keygen",
            Self::SlhDsaSha2256fSign => "SLH-DSA-SHA2-256f sign",
            Self::SlhDsaSha2256fVerify => "SLH-DSA-SHA2-256f verify",
            Self::SlhDsaShake128sKeygen => "SLH-DSA-SHAKE-128s keygen",
            Self::SlhDsaShake128sSign => "SLH-DSA-SHAKE-128s sign",
            Self::SlhDsaShake128sVerify => "SLH-DSA-SHAKE-128s verify",
            Self::SlhDsaShake128fKeygen => "SLH-DSA-SHAKE-128f keygen",
            Self::SlhDsaShake128fSign => "SLH-DSA-SHAKE-128f sign",
            Self::SlhDsaShake128fVerify => "SLH-DSA-SHAKE-128f verify",
            Self::SlhDsaShake192sKeygen => "SLH-DSA-SHAKE-192s keygen",
            Self::SlhDsaShake192sSign => "SLH-DSA-SHAKE-192s sign",
            Self::SlhDsaShake192sVerify => "SLH-DSA-SHAKE-192s verify",
            Self::SlhDsaShake192fKeygen => "SLH-DSA-SHAKE-192f keygen",
            Self::SlhDsaShake192fSign => "SLH-DSA-SHAKE-192f sign",
            Self::SlhDsaShake192fVerify => "SLH-DSA-SHAKE-192f verify",
            Self::SlhDsaShake256sKeygen => "SLH-DSA-SHAKE-256s keygen",
            Self::SlhDsaShake256sSign => "SLH-DSA-SHAKE-256s sign",
            Self::SlhDsaShake256sVerify => "SLH-DSA-SHAKE-256s verify",
            Self::SlhDsaShake256fKeygen => "SLH-DSA-SHAKE-256f keygen",
            Self::SlhDsaShake256fSign => "SLH-DSA-SHAKE-256f sign",
            Self::SlhDsaShake256fVerify => "SLH-DSA-SHAKE-256f verify",
            Self::LmsSha256M32H5W1Verify => "LMS SHA-256 M=32 H=5 W=1 verify",
            Self::LmsSha256M32H5W2Verify => "LMS SHA-256 M=32 H=5 W=2 verify",
            Self::LmsSha256M32H5W4Verify => "LMS SHA-256 M=32 H=5 W=4 verify",
            Self::LmsSha256M32H5W8Verify => "LMS SHA-256 M=32 H=5 W=8 verify",
            Self::LmsSha256M32H10W1Verify => "LMS SHA-256 M=32 H=10 W=1 verify",
            Self::LmsSha256M32H10W2Verify => "LMS SHA-256 M=32 H=10 W=2 verify",
            Self::LmsSha256M32H10W4Verify => "LMS SHA-256 M=32 H=10 W=4 verify",
            Self::LmsSha256M32H10W8Verify => "LMS SHA-256 M=32 H=10 W=8 verify",
            Self::LmsSha256M32H15W1Verify => "LMS SHA-256 M=32 H=15 W=1 verify",
            Self::LmsSha256M32H15W2Verify => "LMS SHA-256 M=32 H=15 W=2 verify",
            Self::LmsSha256M32H15W4Verify => "LMS SHA-256 M=32 H=15 W=4 verify",
            Self::LmsSha256M32H15W8Verify => "LMS SHA-256 M=32 H=15 W=8 verify",
            Self::LmsSha256M32H20W1Verify => "LMS SHA-256 M=32 H=20 W=1 verify",
            Self::LmsSha256M32H20W2Verify => "LMS SHA-256 M=32 H=20 W=2 verify",
            Self::LmsSha256M32H20W4Verify => "LMS SHA-256 M=32 H=20 W=4 verify",
            Self::LmsSha256M32H20W8Verify => "LMS SHA-256 M=32 H=20 W=8 verify",
            Self::LmsSha256M32H25W1Verify => "LMS SHA-256 M=32 H=25 W=1 verify",
            Self::LmsSha256M32H25W2Verify => "LMS SHA-256 M=32 H=25 W=2 verify",
            Self::LmsSha256M32H25W4Verify => "LMS SHA-256 M=32 H=25 W=4 verify",
            Self::LmsSha256M32H25W8Verify => "LMS SHA-256 M=32 H=25 W=8 verify",
            Self::LmsSha256M24H5W1Verify => "LMS SHA-256 M=24 H=5 W=1 verify",
            Self::LmsSha256M24H5W2Verify => "LMS SHA-256 M=24 H=5 W=2 verify",
            Self::LmsSha256M24H5W4Verify => "LMS SHA-256 M=24 H=5 W=4 verify",
            Self::LmsSha256M24H5W8Verify => "LMS SHA-256 M=24 H=5 W=8 verify",
            Self::LmsSha256M24H10W1Verify => "LMS SHA-256 M=24 H=10 W=1 verify",
            Self::LmsSha256M24H10W2Verify => "LMS SHA-256 M=24 H=10 W=2 verify",
            Self::LmsSha256M24H10W4Verify => "LMS SHA-256 M=24 H=10 W=4 verify",
            Self::LmsSha256M24H10W8Verify => "LMS SHA-256 M=24 H=10 W=8 verify",
            Self::LmsSha256M24H15W1Verify => "LMS SHA-256 M=24 H=15 W=1 verify",
            Self::LmsSha256M24H15W2Verify => "LMS SHA-256 M=24 H=15 W=2 verify",
            Self::LmsSha256M24H15W4Verify => "LMS SHA-256 M=24 H=15 W=4 verify",
            Self::LmsSha256M24H15W8Verify => "LMS SHA-256 M=24 H=15 W=8 verify",
            Self::LmsSha256M24H20W1Verify => "LMS SHA-256 M=24 H=20 W=1 verify",
            Self::LmsSha256M24H20W2Verify => "LMS SHA-256 M=24 H=20 W=2 verify",
            Self::LmsSha256M24H20W4Verify => "LMS SHA-256 M=24 H=20 W=4 verify",
            Self::LmsSha256M24H20W8Verify => "LMS SHA-256 M=24 H=20 W=8 verify",
            Self::LmsSha256M24H25W1Verify => "LMS SHA-256 M=24 H=25 W=1 verify",
            Self::LmsSha256M24H25W2Verify => "LMS SHA-256 M=24 H=25 W=2 verify",
            Self::LmsSha256M24H25W4Verify => "LMS SHA-256 M=24 H=25 W=4 verify",
            Self::LmsSha256M24H25W8Verify => "LMS SHA-256 M=24 H=25 W=8 verify",
            Self::LmsShakeM32H5W1Verify => "LMS SHAKE M=32 H=5 W=1 verify",
            Self::LmsShakeM32H5W2Verify => "LMS SHAKE M=32 H=5 W=2 verify",
            Self::LmsShakeM32H5W4Verify => "LMS SHAKE M=32 H=5 W=4 verify",
            Self::LmsShakeM32H5W8Verify => "LMS SHAKE M=32 H=5 W=8 verify",
            Self::LmsShakeM32H10W1Verify => "LMS SHAKE M=32 H=10 W=1 verify",
            Self::LmsShakeM32H10W2Verify => "LMS SHAKE M=32 H=10 W=2 verify",
            Self::LmsShakeM32H10W4Verify => "LMS SHAKE M=32 H=10 W=4 verify",
            Self::LmsShakeM32H10W8Verify => "LMS SHAKE M=32 H=10 W=8 verify",
            Self::LmsShakeM32H15W1Verify => "LMS SHAKE M=32 H=15 W=1 verify",
            Self::LmsShakeM32H15W2Verify => "LMS SHAKE M=32 H=15 W=2 verify",
            Self::LmsShakeM32H15W4Verify => "LMS SHAKE M=32 H=15 W=4 verify",
            Self::LmsShakeM32H15W8Verify => "LMS SHAKE M=32 H=15 W=8 verify",
            Self::LmsShakeM32H20W1Verify => "LMS SHAKE M=32 H=20 W=1 verify",
            Self::LmsShakeM32H20W2Verify => "LMS SHAKE M=32 H=20 W=2 verify",
            Self::LmsShakeM32H20W4Verify => "LMS SHAKE M=32 H=20 W=4 verify",
            Self::LmsShakeM32H20W8Verify => "LMS SHAKE M=32 H=20 W=8 verify",
            Self::LmsShakeM32H25W1Verify => "LMS SHAKE M=32 H=25 W=1 verify",
            Self::LmsShakeM32H25W2Verify => "LMS SHAKE M=32 H=25 W=2 verify",
            Self::LmsShakeM32H25W4Verify => "LMS SHAKE M=32 H=25 W=4 verify",
            Self::LmsShakeM32H25W8Verify => "LMS SHAKE M=32 H=25 W=8 verify",
            Self::LmsShakeM24H5W1Verify => "LMS SHAKE M=24 H=5 W=1 verify",
            Self::LmsShakeM24H5W2Verify => "LMS SHAKE M=24 H=5 W=2 verify",
            Self::LmsShakeM24H5W4Verify => "LMS SHAKE M=24 H=5 W=4 verify",
            Self::LmsShakeM24H5W8Verify => "LMS SHAKE M=24 H=5 W=8 verify",
            Self::LmsShakeM24H10W1Verify => "LMS SHAKE M=24 H=10 W=1 verify",
            Self::LmsShakeM24H10W2Verify => "LMS SHAKE M=24 H=10 W=2 verify",
            Self::LmsShakeM24H10W4Verify => "LMS SHAKE M=24 H=10 W=4 verify",
            Self::LmsShakeM24H10W8Verify => "LMS SHAKE M=24 H=10 W=8 verify",
            Self::LmsShakeM24H15W1Verify => "LMS SHAKE M=24 H=15 W=1 verify",
            Self::LmsShakeM24H15W2Verify => "LMS SHAKE M=24 H=15 W=2 verify",
            Self::LmsShakeM24H15W4Verify => "LMS SHAKE M=24 H=15 W=4 verify",
            Self::LmsShakeM24H15W8Verify => "LMS SHAKE M=24 H=15 W=8 verify",
            Self::LmsShakeM24H20W1Verify => "LMS SHAKE M=24 H=20 W=1 verify",
            Self::LmsShakeM24H20W2Verify => "LMS SHAKE M=24 H=20 W=2 verify",
            Self::LmsShakeM24H20W4Verify => "LMS SHAKE M=24 H=20 W=4 verify",
            Self::LmsShakeM24H20W8Verify => "LMS SHAKE M=24 H=20 W=8 verify",
            Self::LmsShakeM24H25W1Verify => "LMS SHAKE M=24 H=25 W=1 verify",
            Self::LmsShakeM24H25W2Verify => "LMS SHAKE M=24 H=25 W=2 verify",
            Self::LmsShakeM24H25W4Verify => "LMS SHAKE M=24 H=25 W=4 verify",
            Self::LmsShakeM24H25W8Verify => "LMS SHAKE M=24 H=25 W=8 verify",
            Self::XmssVerify => "XMSS verify",
            Self::Dh3072 => "DH-3072",
        };
        f.write_str(name)
    }
}

/// Guard used at the entry point of every approved service, after
/// [`require_operational`], to enforce the active algorithm profile.
///
/// Returns `Ok(())` if the service is permitted under the profile
/// selected at initialization, or
/// `Err(Error::AlgorithmRestricted { .. })` otherwise.
///
/// This gate does **not** check [`State`] — callers must call
/// [`require_operational`] first. The two-gate pattern is:
///
/// ```ignore
/// require_operational()?;
/// require_allowed(Service::Sha256)?;
/// // ... perform the operation
/// ```
pub fn require_allowed(service: Service) -> Result<(), Error> {
    let profile = active_profile();
    if is_allowed(profile, service) {
        Ok(())
    } else {
        Err(Error::AlgorithmRestricted { service })
    }
}

/// Single source of truth for which services are allowed in each
/// profile.
const fn is_allowed(profile: AlgorithmProfile, service: Service) -> bool {
    match profile {
        // SHA-1 is approved here only inside HMAC and the key derivation
        // over it, each a service of its own.
        AlgorithmProfile::Unrestricted => !matches!(service, Service::Sha1),
        AlgorithmProfile::Cnsa2 => is_cnsa2_allowed(service),
        AlgorithmProfile::Cnsa1 => is_cnsa1_allowed(service),
        // Derived from the two suites rather than enumerated a third time:
        // a hand-written union is a third list that could drift from the
        // other two. `is_cnsa2_allowed` already
        // covers the LMS block, so naming it again here would be that third
        // rule in miniature.
        AlgorithmProfile::Migration => is_cnsa1_allowed(service) || is_cnsa2_allowed(service),
    }
}

/// True for every LMS service, matching on the discriminant block the
/// `Service` enum reserves for LMS.
///
/// An arithmetic test rather than 80 enumerated arms: the LMS services
/// occupy every odd value in `501..=659` and nothing else does. That is a
/// property of the enum, not of this function, so it is pinned separately
/// by a build-time check and by `lms_discriminant_slots_are_complete_and_pure`.
const fn is_lms_service(service: Service) -> bool {
    lms_block_contains(service as u16)
}

/// The arithmetic behind [`is_lms_service`], over a raw discriminant: an odd
/// value in `501..=659`.
///
/// Split out so the boundaries can be tested directly. `is_lms_service` takes
/// a `Service`, so a probe through it sees only discriminants some variant
/// holds, and a bound moved into a gap no variant occupies passes it. Over a
/// raw `u16`, both edges and the
/// parity are reachable: `lms_block_boundaries_are_exact` pins
/// 499/500/501/502/658/659/660/661, which fails if the block gains or
/// loses an odd value at either end or the parity test is dropped.
const fn lms_block_contains(discriminant: u16) -> bool {
    discriminant >= Service::LmsSha256M32H5W1Verify as u16
        && discriminant <= Service::LmsShakeM24H25W8Verify as u16
        && discriminant & 1 == 1
}

/// Every LMS service, in discriminant order: one `Verify` per (LMS, LM-OTS)
/// pair of SP 800-208 §4.1–§4.4. Explicit rather than generated: CMVP
/// reviewers read this list, and a macro would hide exactly what it must
/// show.
const LMS_SERVICES: [Service; 80] = [
    // SHA-256 / N=32 family (20 pairs).
    Service::LmsSha256M32H5W1Verify,
    Service::LmsSha256M32H5W2Verify,
    Service::LmsSha256M32H5W4Verify,
    Service::LmsSha256M32H5W8Verify,
    Service::LmsSha256M32H10W1Verify,
    Service::LmsSha256M32H10W2Verify,
    Service::LmsSha256M32H10W4Verify,
    Service::LmsSha256M32H10W8Verify,
    Service::LmsSha256M32H15W1Verify,
    Service::LmsSha256M32H15W2Verify,
    Service::LmsSha256M32H15W4Verify,
    Service::LmsSha256M32H15W8Verify,
    Service::LmsSha256M32H20W1Verify,
    Service::LmsSha256M32H20W2Verify,
    Service::LmsSha256M32H20W4Verify,
    Service::LmsSha256M32H20W8Verify,
    Service::LmsSha256M32H25W1Verify,
    Service::LmsSha256M32H25W2Verify,
    Service::LmsSha256M32H25W4Verify,
    Service::LmsSha256M32H25W8Verify,
    // SHA-256 / N=24 family (20 pairs).
    Service::LmsSha256M24H5W1Verify,
    Service::LmsSha256M24H5W2Verify,
    Service::LmsSha256M24H5W4Verify,
    Service::LmsSha256M24H5W8Verify,
    Service::LmsSha256M24H10W1Verify,
    Service::LmsSha256M24H10W2Verify,
    Service::LmsSha256M24H10W4Verify,
    Service::LmsSha256M24H10W8Verify,
    Service::LmsSha256M24H15W1Verify,
    Service::LmsSha256M24H15W2Verify,
    Service::LmsSha256M24H15W4Verify,
    Service::LmsSha256M24H15W8Verify,
    Service::LmsSha256M24H20W1Verify,
    Service::LmsSha256M24H20W2Verify,
    Service::LmsSha256M24H20W4Verify,
    Service::LmsSha256M24H20W8Verify,
    Service::LmsSha256M24H25W1Verify,
    Service::LmsSha256M24H25W2Verify,
    Service::LmsSha256M24H25W4Verify,
    Service::LmsSha256M24H25W8Verify,
    // SHAKE-256 / N=32 family (20 pairs).
    Service::LmsShakeM32H5W1Verify,
    Service::LmsShakeM32H5W2Verify,
    Service::LmsShakeM32H5W4Verify,
    Service::LmsShakeM32H5W8Verify,
    Service::LmsShakeM32H10W1Verify,
    Service::LmsShakeM32H10W2Verify,
    Service::LmsShakeM32H10W4Verify,
    Service::LmsShakeM32H10W8Verify,
    Service::LmsShakeM32H15W1Verify,
    Service::LmsShakeM32H15W2Verify,
    Service::LmsShakeM32H15W4Verify,
    Service::LmsShakeM32H15W8Verify,
    Service::LmsShakeM32H20W1Verify,
    Service::LmsShakeM32H20W2Verify,
    Service::LmsShakeM32H20W4Verify,
    Service::LmsShakeM32H20W8Verify,
    Service::LmsShakeM32H25W1Verify,
    Service::LmsShakeM32H25W2Verify,
    Service::LmsShakeM32H25W4Verify,
    Service::LmsShakeM32H25W8Verify,
    // SHAKE-256 / N=24 family (20 pairs).
    Service::LmsShakeM24H5W1Verify,
    Service::LmsShakeM24H5W2Verify,
    Service::LmsShakeM24H5W4Verify,
    Service::LmsShakeM24H5W8Verify,
    Service::LmsShakeM24H10W1Verify,
    Service::LmsShakeM24H10W2Verify,
    Service::LmsShakeM24H10W4Verify,
    Service::LmsShakeM24H10W8Verify,
    Service::LmsShakeM24H15W1Verify,
    Service::LmsShakeM24H15W2Verify,
    Service::LmsShakeM24H15W4Verify,
    Service::LmsShakeM24H15W8Verify,
    Service::LmsShakeM24H20W1Verify,
    Service::LmsShakeM24H20W2Verify,
    Service::LmsShakeM24H20W4Verify,
    Service::LmsShakeM24H20W8Verify,
    Service::LmsShakeM24H25W1Verify,
    Service::LmsShakeM24H25W2Verify,
    Service::LmsShakeM24H25W4Verify,
    Service::LmsShakeM24H25W8Verify,
];

// Build-time check that the LMS services fill the odd discriminants
// 501..=659 in order, one per slot, and that `lms_block_contains` admits
// each. A missing, duplicated or moved LMS variant fails compilation.
// Discriminants are unique, so no other variant can sit on one of these
// slots.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
const _: () = {
    let mut i = 0;
    let mut slot: u16 = 501;
    while i < LMS_SERVICES.len() {
        let d = LMS_SERVICES[i] as u16;
        assert!(d == slot, "LMS service out of its slot");
        assert!(lms_block_contains(d), "LMS service outside the LMS block");
        slot += 2;
        i += 1;
    }
    assert!(
        LMS_SERVICES[79] as u16 == 659,
        "LMS block does not end at 659"
    );
};

/// CNSA 2.0 allowed set — CNSSP-15 (March 2025) Annex B.
///
/// The suite names AES-256, ML-KEM-1024, ML-DSA-87, SHA-384 or SHA-512,
/// and the SP 800-208 stateful hash-based signatures for software and
/// firmware signing. It names no Keccak-family hash or XOF: SHA-3
/// appears only as "allowed for internal hardware functionality", and
/// the policy states that algorithms using SHA3 as a component, such as
/// LMS or ML-KEM, do not thereby make SHA3 an approved hash function.
/// This module is software, so no Keccak service is permitted here —
/// ML-KEM and ML-DSA reach Keccak through `new_internal`, which is a
/// component path and not a service.
const fn is_cnsa2_allowed(service: Service) -> bool {
    matches!(
        service,
        // AES-256 all modes
        Service::Aes256Ecb
            | Service::Aes256Cbc
            | Service::Aes256Ctr
            | Service::Aes256Gcm
            | Service::Aes256Ccm
            | Service::Aes256Kw
            | Service::Aes256Kwp
            | Service::Aes256Xts
            | Service::Aes256GcmTls13
            | Service::Aes256GcmTls12
            | Service::Aes256
            // SHA-384 and SHA-512
            | Service::Sha384
            | Service::Sha512
            // No Keccak-family service: Annex B allows SHA3-384/512 only
            // for internal hardware functionality, which a software module
            // cannot claim, and names no SHAKE, KMAC, TupleHash or
            // ParallelHash at all.
            // MACs at matching strength: HMAC with allowed hashes, CMAC-AES-256
            | Service::HmacSha384
            | Service::HmacSha512
            | Service::CmacAes256
            // DRBGs backed by AES-256 or SHA-384/512
            | Service::CtrDrbgAes256
            | Service::HashDrbgSha384
            | Service::HashDrbgSha512
            | Service::HmacDrbgSha384
            | Service::HmacDrbgSha512
            // KDFs with allowed backing
            | Service::HkdfSha384
            | Service::HkdfSha512
            | Service::KbkdfHmacSha384
            | Service::KbkdfHmacSha512
            // No TLS KDF: Annex B names no protocol-specific key derivation
            // function, and none is required in order to operate an algorithm
            // the suite does name. Every TLS KDF service reaches the
            // fail-safe default-block.
            // Post-quantum (CNSA 2.0 core)
            | Service::MlKem1024Encaps
            | Service::MlKem1024Decaps
            | Service::MlKem1024Keygen
            | Service::MlKem1024ExpandKey
            | Service::MlDsa87Sign
            | Service::MlDsa87Verify
            | Service::MlDsa87Keygen
            | Service::MlDsa87ExpandKey
            // XMSS — SP 800-208 verification. §8.1 confines key generation and
            // signing to hardware modules, so the module offers neither.
            | Service::XmssVerify
    )
        // LMS — SP 800-208 stateful HBS for software/firmware signing.
        // CNSSP-15 Annex B states "all parameters appropriate to protect to
        // TOP SECRET", recommending LMS-SHA-256/192, so every approved
        // parameter set the module implements is permitted rather than a
        // subset. Every non-LMS service outside the arms above still reaches
        // the `matches!` fail-safe default-block.
        || is_lms_service(service)
}

/// CNSA 1.0 allowed set — CNSSP-15 (October 2016) Annex B.
///
/// Annex B names seven families with their parameters: AES with 256-bit
/// keys, ECDH on Curve P-384, ECDSA on Curve P-384, SHA-384, Diffie-Hellman
/// with a minimum 3072-bit modulus, RSA with a minimum 3072-bit modulus for
/// key establishment, and RSA with a minimum 3072-bit modulus for digital
/// signatures. It names no hash other than SHA-384 and no Keccak-family
/// algorithm at all — the policy does not cite FIPS PUB 202.
///
/// The suite names no DRBG, MAC or KDF, because it states what protects
/// information rather than every primitive a module needs in order to do
/// so. This gate therefore also admits the supporting services required to
/// operate the named algorithms **at matching strength**: the DRBGs that
/// seed their key generation, and the MACs and KDFs at the SHA-384 /
/// AES-256 security level. The SHA-256 services, and the HMAC, DRBG and KDF
/// services over it, are refused. RSA signing and RSA-OAEP at 3072 and 4096
/// bits, which use SHA-256, are admitted.
///
/// Annex B's Additional Information paragraph permits RSA and Diffie-Hellman
/// at 2048, and SHA-256, "in the near term", but only for deployments
/// protecting UNCLASSIFIED NSS data or providing community-of-interest
/// separation, and it requires consulting NSA before deploying a curve other
/// than P-384. Those conditions turn on the classification of the data and on
/// an external approval, neither of which a module can evaluate, so this gate
/// refuses them. [`AlgorithmProfile::Migration`] is the profile for a
/// deployment that needs both suites at once.
const fn is_cnsa1_allowed(service: Service) -> bool {
    matches!(
        service,
        // AES-256 — FIPS PUB 197, "Use 256 bit keys to protect up to TOP SECRET"
        Service::Aes256
            | Service::Aes256Ecb
            | Service::Aes256Cbc
            | Service::Aes256Ctr
            | Service::Aes256Gcm
            | Service::Aes256Ccm
            | Service::Aes256Kw
            | Service::Aes256Kwp
            | Service::Aes256Xts
            | Service::Aes256GcmTls13
            | Service::Aes256GcmTls12
            // ECDH — SP 800-56A Rev 2, "Use Curve P-384 to protect up to TOP SECRET"
            | Service::EcdhP384
            // ECDSA — FIPS PUB 186-4, "Use Curve P-384 to protect up to TOP SECRET"
            | Service::EcdsaP384Keygen
            | Service::EcdsaP384Sign
            | Service::EcdsaP384Verify
            // SHA — FIPS PUB 180-4, "Use SHA-384 to protect up to TOP SECRET"
            | Service::Sha384
            // Diffie-Hellman — IETF RFC 3526, minimum 3072-bit modulus
            | Service::Dh3072
            // RSA key establishment — SP 800-56B Rev 1, minimum 3072-bit modulus
            | Service::RsaKeygen3072
            | Service::RsaKeygen4096
            | Service::RsaOaep3072
            | Service::RsaOaep4096
            // RSA digital signatures — FIPS PUB 186-4, minimum 3072-bit modulus.
            // A verification is admitted when its hash is the suite's SHA-384.
            | Service::RsaPkcs1v15Sign3072
            | Service::RsaPkcs1v15Sign4096
            | Service::RsaPkcs1v15Verify3072Sha384
            | Service::RsaPkcs1v15Verify4096Sha384
            | Service::RsaPssSign3072
            | Service::RsaPssSign4096
            | Service::RsaPssVerify3072Sha384
            | Service::RsaPssVerify4096Sha384
            // Supporting services at the suite's own strength: the DRBGs that
            // seed key generation for the algorithms above, and the MACs and
            // KDFs at the SHA-384 / AES-256 level.
            | Service::CtrDrbgAes256
            | Service::HashDrbgSha384
            | Service::HmacDrbgSha384
            | Service::HmacSha384
            | Service::CmacAes256
            | Service::HkdfSha384
            | Service::KbkdfHmacSha384
    )
}

// The global `STATE` makes the lifecycle run-once per process. The unit
// tests in this crate exercise several transitions through a reset helper
// that exists only under `cfg(test)`.

/// The test-only state lock, in its own module so the guard cannot be forged.
///
/// The globals are a process singleton and cargo runs unit tests on a parallel
/// thread pool, so without serialisation one test's reset lands inside
/// another's initialize-then-assert window and the second observes a profile it
/// did not install.
///
/// Serialising is deliberate where per-test isolation would be easier: the
/// singleton is the thing under test, and giving each test private state would
/// stop exercising it.
///
/// **Why a module and not merely a private field.** `MutexGuard` carries no
/// identity tying it to a particular static, so a `StateGuard` wrapping *any*
/// mutex would satisfy the type and still reach `reset`. Confining the type
/// here — field private to this module — means the only way to obtain one is
/// [`reset_for_test`], which takes the real lock; a sibling module cannot build
/// a decoy. Editing this module still defeats it.
#[cfg(test)]
pub(crate) mod state_lock {
    use super::{ACCELERATION, Acceleration, AlgorithmProfile, Ordering, PROFILE, STATE, State};

    static STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Proof that the holder owns the state lock. Constructible only by
    /// [`reset_for_test`], because the field is private to this module.
    #[must_use]
    pub(crate) struct StateGuard(
        /// Held for its `Drop`, never read: the lock releases when the guard
        /// leaves the test's scope.
        #[allow(dead_code)]
        std::sync::MutexGuard<'static, ()>,
    );

    impl StateGuard {
        /// Re-reset inside a test that already holds the lock — a loop over
        /// profiles needs fresh state per iteration without releasing it.
        // `&self` is the point: it is the proof the caller holds the lock.
        #[allow(clippy::unused_self)]
        pub(crate) fn reset(&self) {
            STATE.store(State::PowerOff as u64, Ordering::Release);
            PROFILE.store(AlgorithmProfile::Unrestricted as u8, Ordering::Release);
            ACCELERATION.store(Acceleration::Off as u8, Ordering::Release);
        }
    }

    /// Resets the module to power-off and returns the guard that makes the
    /// reset safe. The lock is not a convention a future test has to remember:
    /// this is the only way to obtain a `StateGuard`, and `StateGuard` is the
    /// only way to reach a reset.
    ///
    /// `#[must_use]`: dropping the guard at once releases the lock.
    ///
    /// A panicking test poisons the mutex. The poison carries no meaning here
    /// because the state it protects is unconditionally overwritten on the next
    /// line, so it is recovered rather than propagated.
    pub(crate) fn reset_for_test() -> StateGuard {
        let guard = StateGuard(
            STATE_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        guard.reset();
        guard
    }
}

#[cfg(test)]
extern crate alloc;

#[cfg(any(test, feature = "fault-injection"))]
extern crate std;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::state_lock::reset_for_test;
    use super::{
        Acceleration, AlgorithmProfile, Error, Implementation, ImplementationStatus, KatEntry,
        LMS_SERVICES, PCT_M, PCT_MESSAGE, RbgError, SelfTest, SelfTestFailure, Service, State,
        acceleration, active_profile, ct_eq, enter_error_state, implementation_status,
        initialize_with, initialize_with_profile, initialize_with_tests, is_allowed,
        is_lms_service, is_operational, lms_block_contains, require_allowed, require_operational,
        require_operational_for_output, require_self_test_started, state,
    };
    use alloc::string::ToString;
    use alloc::vec::Vec;
    use core::ffi::CStr;
    use core::sync::atomic::Ordering;
    use oxicrypt_platform::testing::set_process_id_override;

    /// Stands in for the pre-operational integrity test.
    ///
    /// A `cargo test` binary is never signed, so the real integrity test
    /// cannot pass inside one. The module requires an integrity group to
    /// initialise at all, so a test that needs a gated service declares
    /// this stub — visibly, at the call site — rather than the module
    /// offering any way to skip the requirement.
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    // Both of these helpers are used as `fn() -> Result<(), SelfTestFailure>`
    // function pointers in `KatEntry`, so the `Result` wrapper is mandatory
    // even though clippy sees each body as always returning the same variant.
    #[allow(clippy::unnecessary_wraps)]
    fn always_pass() -> Result<(), SelfTestFailure> {
        Ok(())
    }
    fn always_fail() -> Result<(), SelfTestFailure> {
        Err(SelfTestFailure)
    }

    /// How many times [`count_unreached`] has run.
    static UNREACHED_RUNS: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    /// A self-test that only counts its runs.
    #[allow(clippy::unnecessary_wraps)]
    fn count_unreached() -> Result<(), SelfTestFailure> {
        UNREACHED_RUNS.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    // The tests that read or change the global `STATE` take the state lock
    // through `reset_for_test`, which runs them one at a time.

    #[test]
    fn initial_state_is_power_off() {
        let _guard = reset_for_test();
        assert_eq!(state(), State::PowerOff);
        assert!(!is_operational());
    }

    #[test]
    fn initialize_transitions_to_operational() {
        let _guard = reset_for_test();
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
        assert_eq!(state(), State::Operational);
        assert!(is_operational());
        require_operational().unwrap();
    }

    #[test]
    fn second_initialize_reports_already_initialized() {
        let _guard = reset_for_test();
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
        match initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Err(Error::AlreadyInitialized) => {}
            other => panic!("expected AlreadyInitialized, got {other:?}"),
        }
    }

    #[test]
    fn require_operational_rejects_power_off() {
        let _guard = reset_for_test();
        match require_operational() {
            Err(Error::NotOperational {
                current: State::PowerOff,
            }) => {}
            other => panic!("expected NotOperational{{PowerOff}}, got {other:?}"),
        }
    }

    #[test]
    fn enter_error_state_is_terminal_for_require_operational() {
        let _guard = reset_for_test();
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
        assert!(is_operational());
        enter_error_state("unit-test forced failure");
        assert_eq!(state(), State::Error);
        match require_operational() {
            Err(Error::NotOperational {
                current: State::Error,
            }) => {}
            other => panic!("expected NotOperational{{Error}}, got {other:?}"),
        }
    }

    /// A power-up test that passes only if the guard admits the state the
    /// module is in while the self-tests run.
    fn guard_admits_self_test() -> Result<(), SelfTestFailure> {
        if state() != State::SelfTest {
            return Err(SelfTestFailure);
        }
        require_self_test_started().map_err(|_| SelfTestFailure)
    }

    #[test]
    fn require_self_test_started_rejects_power_off() {
        let _guard = reset_for_test();
        assert_eq!(
            require_self_test_started(),
            Err(Error::NotOperational {
                current: State::PowerOff
            })
        );
    }

    #[test]
    fn require_self_test_started_rejects_error_after_failed_init() {
        let _guard = reset_for_test();
        let tests = [KatEntry {
            name: "dummy-fail",
            run: always_fail,
        }];
        assert!(initialize_with_tests(UNSIGNED_TEST_BINARY, &tests).is_err());
        assert_eq!(state(), State::Error);
        assert_eq!(
            require_self_test_started(),
            Err(Error::NotOperational {
                current: State::Error
            })
        );
    }

    #[test]
    fn require_self_test_started_rejects_integrity_unverified() {
        let _guard = reset_for_test();
        assert_eq!(
            initialize_with_tests(&[], &[]),
            Err(Error::IntegrityNotAttested)
        );
        assert_eq!(state(), State::IntegrityUnverified);
        assert_eq!(
            require_self_test_started(),
            Err(Error::NotOperational {
                current: State::IntegrityUnverified
            })
        );
    }

    /// Initialising again after `IntegrityUnverified` reports
    /// `AlreadyFailed`, runs no test, and leaves the state where it was.
    #[test]
    fn initialize_after_integrity_unverified_is_already_failed() {
        let _guard = reset_for_test();
        assert_eq!(
            initialize_with_tests(&[], &[]),
            Err(Error::IntegrityNotAttested)
        );
        assert_eq!(state(), State::IntegrityUnverified);
        let counting = [KatEntry {
            name: "counts its runs",
            run: count_unreached,
        }];
        UNREACHED_RUNS.store(0, Ordering::Release);
        assert_eq!(
            initialize_with_tests(UNSIGNED_TEST_BINARY, &counting),
            Err(Error::AlreadyFailed)
        );
        assert_eq!(UNREACHED_RUNS.load(Ordering::Acquire), 0);
        assert_eq!(state(), State::IntegrityUnverified);
    }

    #[test]
    fn require_self_test_started_admits_self_test_and_operational() {
        let _guard = reset_for_test();
        let tests = [KatEntry {
            name: "guard admits SelfTest",
            run: guard_admits_self_test,
        }];
        initialize_with_tests(UNSIGNED_TEST_BINARY, &tests).unwrap();
        assert_eq!(state(), State::Operational);
        assert_eq!(require_self_test_started(), Ok(()));
    }

    /// Seven words this module never writes read as `Error`, and both guards
    /// refuse them.
    #[test]
    fn a_malformed_state_word_reads_as_error() {
        let guard = reset_for_test();
        let owner = 0x1234_u64 << super::STATE_BITS;
        let malformed = [
            // `SelfTest` with no owner.
            State::SelfTest as u64,
            // `Operational`, `PowerOff` and `IntegrityUnverified` with owner bits.
            State::Operational as u64 | owner,
            State::PowerOff as u64 | owner,
            State::IntegrityUnverified as u64 | owner,
            // Unknown discriminants, with and without owner bits.
            5,
            0xff,
            0xff | owner,
        ];
        assert_eq!(malformed.len(), 7);
        for word in malformed {
            guard.reset();
            super::STATE.store(word, Ordering::Release);
            assert_eq!(state(), State::Error, "word {word:#x}");
            assert!(!is_operational(), "word {word:#x}");
            assert_eq!(
                require_operational(),
                Err(Error::NotOperational {
                    current: State::Error
                }),
                "word {word:#x}"
            );
            assert_eq!(
                require_self_test_started(),
                Err(Error::NotOperational {
                    current: State::Error
                }),
                "word {word:#x}"
            );
        }
        // Control: the well-formed words still decode to themselves.
        guard.reset();
        assert_eq!(state(), State::PowerOff);
        super::STATE.store(State::Operational as u64, Ordering::Release);
        assert_eq!(state(), State::Operational);
    }

    /// Released by [`loser_waits_then_gets_already_failed`] once its loser is
    /// seen waiting.
    static RELEASE_FAILING_WINNER: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    /// Set by the failing winner once it holds `SelfTest`.
    static FAILING_WINNER_PAUSED: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    /// Waits for `done`, failing the test after 30 seconds.
    fn wait_until(what: &str, done: impl Fn() -> bool) {
        let start = std::time::Instant::now();
        while !done() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "timed out waiting for {what}"
            );
            std::thread::yield_now();
        }
    }

    fn paused_then_fails() -> Result<(), SelfTestFailure> {
        FAILING_WINNER_PAUSED.store(true, Ordering::Release);
        wait_until("the release of the failing winner", || {
            RELEASE_FAILING_WINNER.load(Ordering::Acquire)
        });
        Err(SelfTestFailure)
    }

    /// A loser of a winner whose self-tests then fail is seen waiting in
    /// the loser path, and once the winner fails it reports `AlreadyFailed`.
    #[test]
    fn loser_waits_then_gets_already_failed() {
        let _guard = reset_for_test();
        FAILING_WINNER_PAUSED.store(false, Ordering::Release);
        RELEASE_FAILING_WINNER.store(false, Ordering::Release);
        let waiting_before = super::WAITING_LOSERS.load(Ordering::Acquire);
        let winner = std::thread::spawn(|| {
            let tests = [KatEntry {
                name: "pauses, then fails",
                run: paused_then_fails,
            }];
            initialize_with_tests(UNSIGNED_TEST_BINARY, &tests)
        });
        wait_until("the winner to pause", || {
            FAILING_WINNER_PAUSED.load(Ordering::Acquire)
        });
        let loser = std::thread::spawn(|| initialize_with_tests(UNSIGNED_TEST_BINARY, &[]));
        wait_until("the loser to enter its wait", || {
            super::WAITING_LOSERS.load(Ordering::Acquire) > waiting_before
        });
        assert!(!loser.is_finished());
        RELEASE_FAILING_WINNER.store(true, Ordering::Release);
        assert_eq!(
            winner.join().unwrap(),
            Err(Error::SelfTestFailed {
                test: "pauses, then fails"
            })
        );
        assert_eq!(loser.join().unwrap(), Err(Error::AlreadyFailed));
        assert_eq!(state(), State::Error);
    }

    /// How long the parent waits for a forked child to reach the
    /// initializer, and then for the initializer to return. The child does
    /// microseconds of work, so ten seconds is met on a loaded machine, and
    /// both waits together stay below the 30 seconds [`wait_until`] gives
    /// the thread held in its self-test.
    #[cfg(unix)]
    const CHILD_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

    /// The exit code of a child that could not write to the pipe.
    #[cfg(unix)]
    const CHILD_COULD_NOT_REPORT: i32 = 200;

    /// The exit code of a child in which a self-test ran.
    #[cfg(unix)]
    const CHILD_RAN_A_SELF_TEST: i32 = 201;

    /// The exit code that carries what an initializer returned (the tens)
    /// and the module state after it (the units). A child adds
    /// [`CHILD_KEPT_A_SETTING`] to it.
    #[cfg(unix)]
    fn child_code(result: Result<(), Error>, after: State) -> i32 {
        let returned: i32 = match result {
            Ok(()) => 1,
            Err(Error::AlreadyInitialized) => 2,
            Err(Error::AlreadyFailed) => 3,
            Err(Error::NotOperational { .. }) => 4,
            Err(Error::SelfTestFailed { .. }) => 5,
            Err(_) => 6,
        };
        returned.wrapping_mul(10).wrapping_add(after as i32)
    }

    /// Added to the exit code of a child whose profile or acceleration
    /// setting is not the default after the call.
    #[cfg(unix)]
    const CHILD_KEPT_A_SETTING: i32 = 100;

    /// An initializer call made in a forked child, which has been reaped.
    #[cfg(unix)]
    struct ForkedCall {
        /// The child's process id, or -1 when the fork failed.
        child: i32,
        /// The child said that it was about to make the call.
        reached: bool,
        /// How the child ended.
        end: oxicrypt_platform::testing::ChildEnd,
    }

    /// Forks from the calling thread and calls an initializer in the child.
    /// Nothing in the parent between the fork and the wait can unwind.
    ///
    /// Only the calling thread exists in the child, so the child takes no
    /// lock, allocates nothing and leaves by an immediate exit.
    #[cfg(unix)]
    fn initializer_in_a_forked_child() -> ForkedCall {
        use oxicrypt_platform::testing::{
            ForkResult, exit_child_now, fork_for_test, wait_for_child_within,
        };
        use std::io::{Read, Write};

        let (mut reader, mut writer) = std::io::pipe().unwrap();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if reader.read_exact(&mut [0_u8; 1]).is_ok() {
                let _ = tell.send(());
            }
        });
        let child = match fork_for_test() {
            ForkResult::Child => {
                if !matches!(writer.write(&[1]), Ok(1)) {
                    exit_child_now(CHILD_COULD_NOT_REPORT);
                }
                let result = initialize_with_tests(
                    &[KatEntry {
                        name: "must not run in the child",
                        run: || exit_child_now(CHILD_RAN_A_SELF_TEST),
                    }],
                    &[],
                );
                let kept = active_profile() != AlgorithmProfile::Unrestricted
                    || acceleration() != Acceleration::Off;
                let kept = if kept { CHILD_KEPT_A_SETTING } else { 0 };
                exit_child_now(child_code(result, state()).wrapping_add(kept));
            }
            ForkResult::Parent { child } => child,
        };
        drop(writer);
        let reached = told.recv_timeout(CHILD_LIMIT).is_ok();
        let end = wait_for_child_within(child, CHILD_LIMIT);
        ForkedCall {
            child,
            reached,
            end,
        }
    }

    #[cfg(unix)]
    impl ForkedCall {
        /// Requires that the call returned `result` and left the child in
        /// `after` with the default profile and acceleration setting, and
        /// that no self-test ran there.
        fn assert_returned(&self, result: Result<(), Error>, after: State) {
            use oxicrypt_platform::testing::ChildEnd;

            let Self {
                child,
                reached,
                end,
            } = *self;
            assert!(child > 0, "fork failed");
            assert!(
                reached,
                "broken test: child {child} ended as {end:?} without reaching the initializer"
            );
            assert_ne!(
                end,
                ChildEnd::TimedOut,
                "child {child} reached the initializer, which did not return within {CHILD_LIMIT:?}"
            );
            assert_eq!(
                end,
                ChildEnd::Exited(child_code(result, after)),
                "child {child}: see `child_code` for the meaning of the exit code"
            );
        }
    }

    /// Set once the winner of [`held_winner`] is inside its self-test.
    static WINNER_HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    /// Lets that self-test pass.
    static RELEASE_WINNER: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    /// [`held_winner_with`] the default profile and acceleration setting.
    fn held_winner() -> std::thread::JoinHandle<Result<(), Error>> {
        held_winner_with(AlgorithmProfile::Unrestricted, Acceleration::Off)
    }

    /// Starts an initialization on another thread and returns once that
    /// thread is inside a self-test, which passes when [`RELEASE_WINNER`] is
    /// set.
    fn held_winner_with(
        profile: AlgorithmProfile,
        acceleration: Acceleration,
    ) -> std::thread::JoinHandle<Result<(), Error>> {
        WINNER_HELD.store(false, Ordering::Release);
        RELEASE_WINNER.store(false, Ordering::Release);
        let winner = std::thread::spawn(move || {
            let tests = [KatEntry {
                name: "is held, then passes",
                run: || {
                    WINNER_HELD.store(true, Ordering::Release);
                    wait_until("the release of the winner", || {
                        RELEASE_WINNER.load(Ordering::Acquire)
                    });
                    Ok(())
                },
            }];
            initialize_with(UNSIGNED_TEST_BINARY, &tests, profile, acceleration)
        });
        wait_until("the winner to be held", || {
            WINNER_HELD.load(Ordering::Acquire)
        });
        winner
    }

    /// An initializer called in a child forked while another thread runs the
    /// self-tests fails at once and leaves the child in `Error`, and the
    /// parent's initialization succeeds. A child forked afterwards is
    /// `Operational` as its parent. Neither child runs a self-test.
    #[cfg(unix)]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not fork")]
    fn initializer_in_a_child_forked_during_self_test_fails_at_once() {
        let _guard = reset_for_test();
        let winner = held_winner();
        let during = initializer_in_a_forked_child();
        let parent_during = state();
        RELEASE_WINNER.store(true, Ordering::Release);

        assert_eq!(parent_during, State::SelfTest);
        assert_eq!(winner.join().unwrap(), Ok(()));
        assert_eq!(state(), State::Operational);
        initializer_in_a_forked_child()
            .assert_returned(Err(Error::AlreadyInitialized), State::Operational);

        during.assert_returned(Err(Error::AlreadyFailed), State::Error);
    }

    /// Stores the word of a `SelfTest` that the calling thread owns.
    fn own_the_self_test() {
        super::STATE.store(
            super::caller_owner_id().map_or(super::POWER_OFF, super::self_test_word),
            Ordering::Release,
        );
    }

    /// An initializer called in a child forked after the winner stored its
    /// profile and setting, and before its last transition, leaves the child
    /// in `Error` with the defaults. The parent stores the statics as the
    /// winner does to build that state, because no self-test runs between
    /// those steps to hold a thread there.
    #[cfg(unix)]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not fork")]
    fn initializer_in_a_child_forked_before_the_last_transition_restores_the_defaults() {
        let _guard = reset_for_test();
        super::INITIALIZING_PROCESS.store(super::process_id(), Ordering::Release);
        own_the_self_test();
        super::PROFILE.store(AlgorithmProfile::Cnsa2 as u8, Ordering::Release);
        super::ACCELERATION.store(Acceleration::On as u8, Ordering::Release);
        let call = initializer_in_a_forked_child();
        let parent = (state(), active_profile(), acceleration());
        call.assert_returned(Err(Error::AlreadyFailed), State::Error);
        assert_eq!(
            parent,
            (State::SelfTest, AlgorithmProfile::Cnsa2, Acceleration::On)
        );
    }

    /// The process ids that the tests below put in place of the real one:
    /// that of the process whose thread runs the self-tests, and that of its
    /// child.
    const PARENT: u64 = 1;
    const CHILD: u64 = 2;

    /// An initializer called in a forked child, on a thread that has the
    /// thread id of the owner of the inherited `SelfTest`, fails and leaves
    /// the child in `Error`. The test stores that state itself, because the
    /// system chooses the thread id of a real child.
    #[test]
    fn an_initializer_with_the_owners_thread_id_sees_another_process() {
        let _guard = reset_for_test();
        super::INITIALIZING_PROCESS.store(PARENT, Ordering::Release);
        own_the_self_test();
        set_process_id_override(Some(CHILD));
        let result = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
        set_process_id_override(None);
        assert_eq!(result, Err(Error::AlreadyFailed));
        assert_eq!(state(), State::Error);
    }

    /// Waits at most five seconds for `call` to end while the winner is
    /// still held, then lets the winner finish. Returns whether the call
    /// ended in that time, and what it returned.
    fn ends_beside_the_winner(
        call: std::thread::JoinHandle<Result<(), Error>>,
    ) -> (bool, Result<(), Error>) {
        let start = std::time::Instant::now();
        while !call.is_finished() && start.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::yield_now();
        }
        let ended = call.is_finished();
        set_process_id_override(None);
        RELEASE_WINNER.store(true, Ordering::Release);
        (ended, call.join().unwrap())
    }

    /// A call that is already waiting when its process id changes fails and
    /// leaves the module in `Error`. The override stands for a fork by a
    /// signal handler, so the winner is here still present, and its own last
    /// transition fails.
    #[test]
    fn a_waiting_initializer_sees_its_process_change() {
        let _guard = reset_for_test();
        let waiting_before = super::WAITING_LOSERS.load(Ordering::Acquire);
        let winner = held_winner();
        let loser = std::thread::spawn(|| initialize_with_tests(UNSIGNED_TEST_BINARY, &[]));
        wait_until("the loser to enter its wait", || {
            super::WAITING_LOSERS.load(Ordering::Acquire) > waiting_before
        });
        // The loser counts itself just before its first comparison, which
        // this lets pass under the unchanged id.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let waited = !loser.is_finished();
        set_process_id_override(Some(super::process_id().wrapping_add(1)));
        let (ended, loser) = ends_beside_the_winner(loser);
        let winner = winner.join().unwrap();

        assert!(waited, "the loser did not wait under the unchanged id");
        assert!(ended, "the loser still waited after its process id changed");
        assert_eq!(loser, Err(Error::AlreadyFailed));
        assert_eq!(
            winner,
            Err(Error::NotOperational {
                current: State::Error
            })
        );
        assert_eq!(state(), State::Error);
    }

    std::thread_local! {
        /// Run once, by this thread's next call of `process_id`, before it
        /// reads the id.
        static BEFORE_PROCESS_ID: core::cell::Cell<Option<fn()>> =
            const { core::cell::Cell::new(None) };
        /// The recorded process when this thread last claimed `SelfTest`.
        static RECORDED_AT_THE_CLAIM: core::cell::Cell<u64> =
            const { core::cell::Cell::new(0) };
    }

    pub(super) fn before_process_id() {
        if let Some(hook) = BEFORE_PROCESS_ID.take() {
            hook();
        }
    }

    pub(super) fn after_the_claim() {
        RECORDED_AT_THE_CLAIM.set(super::INITIALIZING_PROCESS.load(Ordering::Acquire));
    }

    /// An initializer reads its process id before the module state. When
    /// another thread claims `SelfTest` and the caller is then forked, all
    /// just before the read, the caller finds the parent's record in place
    /// and fails; one that had read the state first would replace the record
    /// and wait.
    #[test]
    fn an_initializer_reads_its_process_id_before_the_state() {
        static WINNER: std::sync::Mutex<Option<std::thread::JoinHandle<Result<(), Error>>>> =
            std::sync::Mutex::new(None);

        let _guard = reset_for_test();
        let caller = std::thread::spawn(|| {
            BEFORE_PROCESS_ID.set(Some(|| {
                set_process_id_override(Some(PARENT));
                *WINNER.lock().unwrap() = Some(held_winner());
                set_process_id_override(Some(CHILD));
            }));
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[])
        });
        let (ended, result) = ends_beside_the_winner(caller);
        // It must not outlive this test, whose state lock it runs under.
        let winner = WINNER.lock().unwrap().take();
        let _ = winner.unwrap().join().unwrap();
        assert!(ended, "the caller waited for a thread of another process");
        assert_eq!(result, Err(Error::AlreadyFailed));
        assert_eq!(state(), State::Error);
    }

    /// An initializer that sees another process recorded, and then finds the
    /// module operational, reports `AlreadyInitialized` and leaves the
    /// profile and the setting that the winner stored. The winner finishes
    /// between the caller's look at the state and its comparison of the
    /// process.
    #[test]
    fn an_initializer_keeps_the_settings_of_an_operational_module() {
        static WINNER: std::sync::Mutex<Option<std::thread::JoinHandle<Result<(), Error>>>> =
            std::sync::Mutex::new(None);

        /// Lets the winner finish, and returns what it returned.
        fn finished_winner() -> Option<Result<(), Error>> {
            RELEASE_WINNER.store(true, Ordering::Release);
            let winner = WINNER.lock().unwrap().take();
            winner.map(|winner| winner.join().unwrap())
        }

        let _guard = reset_for_test();
        let caller = std::thread::spawn(|| {
            BEFORE_PROCESS_ID.set(Some(|| {
                set_process_id_override(Some(PARENT));
                *WINNER.lock().unwrap() =
                    Some(held_winner_with(AlgorithmProfile::Cnsa2, Acceleration::On));
                BEFORE_PROCESS_ID.set(Some(|| {
                    assert_eq!(finished_winner(), Some(Ok(())));
                    set_process_id_override(Some(CHILD));
                }));
            }));
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[])
        });
        let (ended, result) = ends_beside_the_winner(caller);
        assert_eq!(finished_winner(), None, "the comparison was not reached");
        assert!(ended, "the caller waited for a winner that had finished");
        assert_eq!(result, Err(Error::AlreadyInitialized));
        assert_eq!(
            (state(), active_profile(), acceleration()),
            (
                State::Operational,
                AlgorithmProfile::Cnsa2,
                Acceleration::On
            )
        );
    }

    /// The process id is recorded before `SelfTest` is claimed.
    #[test]
    fn an_initializer_records_its_process_before_the_claim() {
        let _guard = reset_for_test();
        super::INITIALIZING_PROCESS.store(PARENT, Ordering::Release);
        set_process_id_override(Some(CHILD));
        let result = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
        set_process_id_override(None);
        assert_eq!(result, Ok(()));
        assert_eq!(RECORDED_AT_THE_CLAIM.get(), CHILD);
    }

    /// The owner field records only a non-zero id below `2^56`.
    #[test]
    fn the_owner_id_filter_admits_only_recordable_ids() {
        assert_eq!(super::owner_id(None), None);
        assert_eq!(super::owner_id(Some(0)), None);
        assert_eq!(super::owner_id(Some(1)), Some(1));
        assert_eq!(super::owner_id(Some((1 << 56) - 1)), Some((1 << 56) - 1));
        assert_eq!(super::owner_id(Some(1 << 56)), None);
        assert_eq!(super::owner_id(Some(u64::MAX)), None);
    }

    /// A caller with no recordable thread id latches `Error`, names the
    /// cause, and runs no self-test.
    #[test]
    fn no_recordable_thread_id_latches_error_with_its_cause() {
        let guard = reset_for_test();
        let tests = [KatEntry {
            name: "must not run",
            run: always_fail,
        }];
        for raw in [None, Some(0), Some(1 << 56)] {
            guard.reset();
            assert_eq!(
                super::initialize_as(
                    super::owner_id(raw),
                    UNSIGNED_TEST_BINARY,
                    &tests,
                    AlgorithmProfile::Unrestricted,
                    super::Acceleration::Off
                ),
                Err(Error::SelfTestFailed {
                    test: super::THREAD_ID_CHECK
                }),
                "raw id {raw:?}"
            );
            assert_eq!(state(), State::Error);
            assert_eq!(
                initialize_with_tests(UNSIGNED_TEST_BINARY, &[]),
                Err(Error::AlreadyFailed)
            );
        }
    }

    #[test]
    fn state_display_is_stable() {
        // The strings are the type's public `Display` output.
        assert_eq!(State::PowerOff.to_string(), "PowerOff");
        assert_eq!(State::SelfTest.to_string(), "SelfTest");
        assert_eq!(State::Operational.to_string(), "Operational");
        assert_eq!(State::Error.to_string(), "Error");
    }

    #[test]
    fn registry_runs_passing_tests_and_reaches_operational() {
        let _guard = reset_for_test();
        let tests = [
            KatEntry {
                name: "dummy-pass-a",
                run: always_pass,
            },
            KatEntry {
                name: "dummy-pass-b",
                run: always_pass,
            },
        ];
        initialize_with_tests(UNSIGNED_TEST_BINARY, &tests).unwrap();
        assert_eq!(state(), State::Operational);
    }

    #[test]
    fn registry_failing_test_latches_error_and_returns_name() {
        let _guard = reset_for_test();
        let tests = [
            KatEntry {
                name: "dummy-pass",
                run: always_pass,
            },
            KatEntry {
                name: "dummy-fail",
                run: always_fail,
            },
            // The runner stops at the first failure, so this entry never runs.
            KatEntry {
                name: "dummy-unreached",
                run: count_unreached,
            },
        ];
        UNREACHED_RUNS.store(0, Ordering::Release);
        match initialize_with_tests(UNSIGNED_TEST_BINARY, &tests) {
            Err(Error::SelfTestFailed { test: "dummy-fail" }) => {}
            other => panic!("expected SelfTestFailed{{dummy-fail}}, got {other:?}"),
        }
        assert_eq!(UNREACHED_RUNS.load(Ordering::Acquire), 0);
        assert_eq!(state(), State::Error);
        assert!(matches!(
            require_operational(),
            Err(Error::NotOperational {
                current: State::Error
            })
        ));
    }

    // A `SelfTest` implementation that passes.
    struct DummyTest;
    impl SelfTest for DummyTest {
        const NAME: &'static str = "dummy-trait-vector";
        fn run() -> Result<(), SelfTestFailure> {
            Ok(())
        }
    }

    #[test]
    fn dummy_self_test_trait_is_usable() {
        assert_eq!(DummyTest::NAME, "dummy-trait-vector");
        DummyTest::run().unwrap();
        let entry = KatEntry {
            name: DummyTest::NAME,
            run: DummyTest::run,
        };
        assert_eq!(entry.name, "dummy-trait-vector");
        (entry.run)().unwrap();
    }

    #[test]
    fn default_profile_is_unrestricted() {
        let _guard = reset_for_test();
        assert_eq!(active_profile(), AlgorithmProfile::Unrestricted);
    }

    #[test]
    fn initialize_with_profile_sets_cnsa2() {
        let _guard = reset_for_test();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
        assert!(is_operational());
    }

    /// A second call on an initialised module, with a different profile,
    /// leaves the first call's profile active.
    #[test]
    fn a_second_call_does_not_change_the_profile() {
        let _guard = reset_for_test();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        match initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Unrestricted) {
            Err(Error::AlreadyInitialized) => {}
            other => panic!("expected AlreadyInitialized, got {other:?}"),
        }
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
        match initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Err(Error::AlreadyInitialized) => {}
            other => panic!("expected AlreadyInitialized, got {other:?}"),
        }
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
    }

    /// Holds the winning call inside its self-tests until the racing call
    /// has been made.
    static RACER_CALLED: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    #[allow(clippy::unnecessary_wraps)]
    fn wait_for_racer() -> Result<(), SelfTestFailure> {
        while !RACER_CALLED.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // The racer sets the flag immediately before it calls in; give that
        // call time to reach the CAS while this one is still in `SelfTest`.
        std::thread::sleep(std::time::Duration::from_millis(50));
        Ok(())
    }

    /// A call made while another is running its self-tests leaves the
    /// running call's profile active once both return.
    #[test]
    fn a_racing_call_does_not_change_the_profile() {
        let _guard = reset_for_test();
        RACER_CALLED.store(false, Ordering::Release);
        let tests = [KatEntry {
            name: "waits for the racing call",
            run: wait_for_racer,
        }];
        let winner = std::thread::spawn(move || {
            initialize_with_profile(UNSIGNED_TEST_BINARY, &tests, AlgorithmProfile::Cnsa2)
        });
        while state() != State::SelfTest {
            std::thread::yield_now();
        }
        RACER_CALLED.store(true, Ordering::Release);
        let racer =
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Unrestricted);
        let winner = winner.join().unwrap();
        assert!(winner.is_ok(), "the first call failed: {winner:?}");
        match racer {
            Err(Error::AlreadyInitialized) => {}
            other => panic!("expected AlreadyInitialized, got {other:?}"),
        }
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
    }

    /// A winning call whose self-tests fail leaves the default profile, so
    /// a module in `Error` does not report the profile it never served.
    #[test]
    fn a_failed_initialisation_leaves_the_default_profile() {
        let guard = reset_for_test();
        let failing = [KatEntry {
            name: "always fails",
            run: always_fail,
        }];
        match initialize_with_profile(UNSIGNED_TEST_BINARY, &failing, AlgorithmProfile::Cnsa2) {
            Err(Error::SelfTestFailed { .. }) => {}
            other => panic!("expected SelfTestFailed, got {other:?}"),
        }
        assert_eq!(state(), State::Error);
        assert_eq!(active_profile(), AlgorithmProfile::Unrestricted);

        guard.reset();
        match initialize_with_profile(&[], &[], AlgorithmProfile::Cnsa1) {
            Err(Error::IntegrityNotAttested) => {}
            other => panic!("expected IntegrityNotAttested, got {other:?}"),
        }
        assert_eq!(active_profile(), AlgorithmProfile::Unrestricted);
    }

    /// Each of the 256 values of the stored byte: 1 is `On`, every other
    /// `Off`.
    #[test]
    fn acceleration_decodes_every_stored_byte() {
        let _guard = reset_for_test();
        for raw in 0..=u8::MAX {
            super::ACCELERATION.store(raw, Ordering::Release);
            let expected = if raw == 1 {
                Acceleration::On
            } else {
                Acceleration::Off
            };
            assert_eq!(acceleration(), expected, "stored byte {raw}");
        }
    }

    #[test]
    fn acceleration_is_stored_with_the_profile() {
        let guard = reset_for_test();
        assert_eq!(acceleration(), Acceleration::Off);
        initialize_with(
            UNSIGNED_TEST_BINARY,
            &[],
            AlgorithmProfile::Cnsa2,
            Acceleration::On,
        )
        .unwrap();
        assert_eq!(acceleration(), Acceleration::On);
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
        assert_eq!(
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa1),
            Err(Error::AlreadyInitialized)
        );
        assert_eq!(acceleration(), Acceleration::On);

        guard.reset();
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
        assert_eq!(acceleration(), Acceleration::Off);
    }

    #[allow(clippy::unnecessary_wraps)]
    fn latches_error_then_passes() -> Result<(), SelfTestFailure> {
        enter_error_state("a conditional self-test fired during initialisation");
        Ok(())
    }

    /// A failed self-test, an empty integrity list and a failed final
    /// transition each leave the setting `Off`.
    #[test]
    fn acceleration_is_off_after_a_failed_initialisation() {
        let guard = reset_for_test();
        let on = |integrity, run| {
            guard.reset();
            let tests = [KatEntry { name: "case", run }];
            let outcome =
                initialize_with(integrity, &tests, AlgorithmProfile::Cnsa2, Acceleration::On);
            assert_eq!(acceleration(), Acceleration::Off);
            assert_eq!(active_profile(), AlgorithmProfile::Unrestricted);
            outcome
        };
        assert_eq!(
            on(UNSIGNED_TEST_BINARY, always_fail),
            Err(Error::SelfTestFailed { test: "case" })
        );
        assert_eq!(on(&[], always_pass), Err(Error::IntegrityNotAttested));
        assert_eq!(
            on(UNSIGNED_TEST_BINARY, latches_error_then_passes),
            Err(Error::NotOperational {
                current: State::Error
            })
        );
    }

    /// Two operations: one with two tested accelerated implementations, one
    /// whose only accelerated implementation is not tested.
    const IMPLEMENTATIONS: &[Implementation] = &[
        implementation(c"one", c"one-a", true, || true),
        implementation(c"one", c"one-b", true, || true),
        implementation(c"one", c"portable", false, || true),
        implementation(c"two", c"two-a", true, || false),
        implementation(c"two", c"portable", false, || true),
    ];

    const fn implementation(
        algorithm: &'static CStr,
        name: &'static CStr,
        accelerated: bool,
        tested: fn() -> bool,
    ) -> Implementation {
        Implementation {
            algorithm,
            name,
            accelerated,
            tested,
            self_test: "a self-test",
        }
    }

    fn statuses() -> Vec<Result<ImplementationStatus, Error>> {
        IMPLEMENTATIONS
            .iter()
            .map(|entry| implementation_status(IMPLEMENTATIONS, entry))
            .collect()
    }

    #[test]
    fn implementation_status_follows_the_setting_and_the_tested_state() {
        use ImplementationStatus::{NotTested, Selected, Tested};
        let guard = reset_for_test();
        let refused = Err(Error::NotOperational {
            current: State::PowerOff,
        });
        assert_eq!(statuses(), [refused; 5]);
        for (setting, expected) in [
            (
                Acceleration::Off,
                [Tested, Tested, Selected, NotTested, Selected],
            ),
            (
                Acceleration::On,
                [Selected, Tested, Tested, NotTested, Selected],
            ),
        ] {
            guard.reset();
            initialize_with(
                UNSIGNED_TEST_BINARY,
                &[],
                AlgorithmProfile::Unrestricted,
                setting,
            )
            .unwrap();
            assert_eq!(statuses(), expected.map(Ok), "{setting:?}");
        }
    }

    #[test]
    fn initialize_with_profile_sets_cnsa1() {
        let _guard = reset_for_test();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa1).unwrap();
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa1);
        assert!(is_operational());
    }

    #[test]
    fn unrestricted_allows_every_service_but_sha1() {
        for svc in ALL_SERVICES {
            assert_eq!(
                is_allowed(AlgorithmProfile::Unrestricted, svc),
                svc != Service::Sha1,
                "{svc}"
            );
        }
    }

    const PROFILES: [AlgorithmProfile; 4] = [
        AlgorithmProfile::Unrestricted,
        AlgorithmProfile::Cnsa2,
        AlgorithmProfile::Cnsa1,
        AlgorithmProfile::Migration,
    ];

    #[test]
    fn profile_none_permits_sha1() {
        for profile in PROFILES {
            assert!(!is_allowed(profile, Service::Sha1), "{profile}");
        }
        assert!(is_allowed(
            AlgorithmProfile::Unrestricted,
            Service::HmacSha1
        ));
    }

    /// The four TLS record services have their identifiers, and every profile
    /// admits each exactly when it admits the GCM service of the same key
    /// size.
    #[test]
    fn record_services_follow_gcm() {
        for (record, value, gcm) in [
            (Service::Aes128GcmTls13, 78, Service::Aes128Gcm),
            (Service::Aes128GcmTls12, 79, Service::Aes128Gcm),
            (Service::Aes256GcmTls13, 88, Service::Aes256Gcm),
            (Service::Aes256GcmTls12, 89, Service::Aes256Gcm),
        ] {
            assert_eq!(record as u16, value, "{record}");
            for profile in PROFILES {
                assert_eq!(
                    is_allowed(profile, record),
                    is_allowed(profile, gcm),
                    "{record} and {gcm} under {profile}"
                );
            }
        }
    }

    #[test]
    fn profile_membership_of_shake_and_hmac() {
        use AlgorithmProfile::{Cnsa1, Cnsa2, Migration, Unrestricted};
        let permitting = |svc| PROFILES.map(|profile| is_allowed(profile, svc));
        for svc in [Service::Shake128, Service::Shake256] {
            assert_eq!(permitting(svc), [true, false, false, false], "{svc}");
        }

        let hmac = [
            Service::HmacSha1,
            Service::HmacSha224,
            Service::HmacSha256,
            Service::HmacSha384,
            Service::HmacSha512,
            Service::HmacSha512_224,
            Service::HmacSha512_256,
            Service::HmacSha3_224,
            Service::HmacSha3_256,
            Service::HmacSha3_384,
            Service::HmacSha3_512,
        ];
        for svc in hmac {
            assert!(is_allowed(Unrestricted, svc), "{svc}");
            let cnsa1 = svc == Service::HmacSha384;
            let cnsa2 = cnsa1 || svc == Service::HmacSha512;
            assert_eq!(is_allowed(Cnsa1, svc), cnsa1, "{svc}");
            assert_eq!(is_allowed(Cnsa2, svc), cnsa2, "{svc}");
            assert_eq!(is_allowed(Migration, svc), cnsa2, "{svc}");
        }
    }

    #[test]
    fn unrestricted_allows_a_service_of_each_kind() {
        let spot = [
            Service::Sha256,
            Service::Aes128Ecb,
            Service::Aes256Gcm,
            Service::CtrDrbgAes128,
            Service::EcdsaP256Sign,
            Service::Ed25519Sign,
            Service::RsaPssSign2048,
            Service::MlKem1024Encaps,
            Service::LmsSha256M32H10W4Verify,
            Service::Dh3072,
            Service::SlhDsaSha2256sSign,
        ];
        for svc in spot {
            assert!(
                is_allowed(AlgorithmProfile::Unrestricted, svc),
                "{svc} should be allowed in Unrestricted"
            );
        }
    }

    #[test]
    fn cnsa2_allows_aes256_and_pq() {
        let allowed = [
            Service::Aes256Gcm,
            Service::Aes256Cbc,
            Service::Sha384,
            Service::Sha512,
            Service::HmacSha384,
            Service::HmacSha512,
            Service::CtrDrbgAes256,
            Service::HashDrbgSha384,
            Service::HmacDrbgSha512,
            Service::MlKem1024Encaps,
            Service::MlKem1024Decaps,
            Service::MlKem1024Keygen,
            Service::MlDsa87Sign,
            Service::MlDsa87Verify,
            Service::MlDsa87Keygen,
            Service::LmsSha256M32H10W4Verify,
            Service::XmssVerify,
        ];
        for svc in allowed {
            assert!(
                is_allowed(AlgorithmProfile::Cnsa2, svc),
                "{svc} should be allowed in CNSA 2.0"
            );
        }
    }

    /// CNSSP-15 (March 2025) Annex B names no Keccak-family hash or XOF.
    /// SHA-3 appears only as "allowed for internal hardware functionality",
    /// and the policy states outright that algorithms using SHA3 as a
    /// component — LMS and ML-KEM are its examples — do not thereby make
    /// SHA3 an approved hash function. This module is software, so the whole
    /// family is refused under CNSA 2.0.
    #[test]
    fn cnsa2_refuses_the_keccak_family() {
        let refused = [
            Service::Shake256,
            Service::CShake256,
            Service::Kmac256,
            Service::KmacXof256,
            Service::TupleHash256,
            Service::TupleHashXof256,
            Service::ParallelHash256,
            Service::ParallelHashXof256,
            Service::Sha3_384,
            Service::Sha3_512,
            Service::HmacSha3_384,
            Service::HmacSha3_512,
        ];
        for svc in refused {
            assert!(
                !is_allowed(AlgorithmProfile::Cnsa2, svc),
                "{svc} is not in CNSA 2.0 and must be refused"
            );
        }
        // Control: the suite's own hash must still pass, or this test would
        // also pass against a gate that refuses everything.
        assert!(is_allowed(AlgorithmProfile::Cnsa2, Service::Sha384));
        // Control: ML-KEM reaches Keccak internally and must be unaffected.
        assert!(is_allowed(
            AlgorithmProfile::Cnsa2,
            Service::MlKem1024Encaps
        ));
    }

    #[test]
    fn cnsa2_blocks_classical_and_small_keys() {
        let blocked = [
            Service::Sha1,
            Service::Sha224,
            Service::Sha256,
            Service::Sha512_224,
            Service::Sha512_256,
            Service::Sha3_224,
            Service::Sha3_256,
            Service::Shake128,
            Service::Kmac128,
            Service::Aes128Ecb,
            Service::Aes128Gcm,
            Service::Aes192Cbc,
            Service::CtrDrbgAes128,
            Service::CtrDrbgAes192,
            Service::HashDrbgSha256,
            Service::HmacDrbgSha256,
            Service::HmacSha1,
            Service::HmacSha256,
            Service::CmacAes128,
            Service::CmacAes192,
            Service::EcdsaP256Sign,
            Service::EcdsaP256Verify,
            Service::EcdhP256,
            Service::Ed25519Sign,
            Service::Ed25519Verify,
            Service::RsaPssSign2048,
            Service::RsaOaep2048,
            // No SLH-DSA parameter set is in CNSA 2.0 — CNSSP-15 lists none.
            Service::SlhDsaSha2128sSign,
            Service::MlDsa44Sign,
            Service::MlDsa44Verify,
            Service::MlDsa44Keygen,
            Service::MlDsa65Sign,
            Service::MlDsa65Verify,
            Service::MlDsa65Keygen,
        ];
        for svc in blocked {
            assert!(
                !is_allowed(AlgorithmProfile::Cnsa2, svc),
                "{svc} should be BLOCKED in CNSA 2.0"
            );
        }
    }

    /// The array of the `Service` variants listed, after a `match` over the
    /// same list that the compiler checks for exhaustiveness.
    macro_rules! every_service {
        ($(Service::$v:ident),+ $(,)?) => {{
            #[allow(dead_code)]
            const fn listed(service: Service) {
                match service {
                    $(Service::$v)|+ => {}
                }
            }
            [$(Service::$v),+]
        }};
    }

    /// Every `Service` variant, so a profile's permitted set can be computed
    /// rather than sampled, which makes the membership comparison exact in
    /// both directions.
    ///
    /// The array type fixes the element count, so the compiler rejects a list
    /// of the wrong length. `every_service!` also writes an exhaustive
    /// `match` with no wildcard over the same names, so a variant added to
    /// `Service` but not listed here does not compile, and a name listed
    /// twice is an unreachable pattern, which `-D warnings` rejects.
    const ALL_SERVICES: [Service; 300] = every_service![
        Service::Sha1,
        Service::Sha224,
        Service::Sha256,
        Service::Sha384,
        Service::Sha512,
        Service::Sha512_224,
        Service::Sha512_256,
        Service::Sha3_224,
        Service::Sha3_256,
        Service::Sha3_384,
        Service::Sha3_512,
        Service::Shake128,
        Service::Shake256,
        Service::CShake128,
        Service::CShake256,
        Service::Kmac128,
        Service::Kmac256,
        Service::KmacXof128,
        Service::KmacXof256,
        Service::TupleHash128,
        Service::TupleHash256,
        Service::TupleHashXof128,
        Service::TupleHashXof256,
        Service::ParallelHash128,
        Service::ParallelHash256,
        Service::ParallelHashXof128,
        Service::ParallelHashXof256,
        Service::HmacSha1,
        Service::HmacSha224,
        Service::HmacSha256,
        Service::HmacSha384,
        Service::HmacSha512,
        Service::HmacSha512_224,
        Service::HmacSha512_256,
        Service::HmacSha3_224,
        Service::HmacSha3_256,
        Service::HmacSha3_384,
        Service::HmacSha3_512,
        Service::CmacAes128,
        Service::CmacAes192,
        Service::CmacAes256,
        Service::Aes128Ecb,
        Service::Aes128Cbc,
        Service::Aes128Ctr,
        Service::Aes128Gcm,
        Service::Aes128Ccm,
        Service::Aes128Kw,
        Service::Aes128Kwp,
        Service::Aes128Xts,
        Service::Aes128GcmTls13,
        Service::Aes128GcmTls12,
        Service::Aes192Ecb,
        Service::Aes192Cbc,
        Service::Aes192Ctr,
        Service::Aes192Gcm,
        Service::Aes192Ccm,
        Service::Aes192Kw,
        Service::Aes192Kwp,
        Service::Aes256Ecb,
        Service::Aes256Cbc,
        Service::Aes256Ctr,
        Service::Aes256Gcm,
        Service::Aes256Ccm,
        Service::Aes256Kw,
        Service::Aes256Kwp,
        Service::Aes256Xts,
        Service::Aes256GcmTls13,
        Service::Aes256GcmTls12,
        Service::Aes128,
        Service::Aes192,
        Service::Aes256,
        Service::CtrDrbgAes128,
        Service::CtrDrbgAes192,
        Service::CtrDrbgAes256,
        Service::HashDrbgSha256,
        Service::HashDrbgSha384,
        Service::HashDrbgSha512,
        Service::HmacDrbgSha256,
        Service::HmacDrbgSha384,
        Service::HmacDrbgSha512,
        Service::HkdfSha256,
        Service::HkdfSha384,
        Service::HkdfSha512,
        Service::KbkdfHmacSha256,
        Service::KbkdfHmacSha384,
        Service::KbkdfHmacSha512,
        Service::Pbkdf2HmacSha1,
        Service::Pbkdf2HmacSha224,
        Service::Pbkdf2HmacSha256,
        Service::Pbkdf2HmacSha384,
        Service::Pbkdf2HmacSha512,
        Service::HkdfSha224,
        Service::HkdfSha512_224,
        Service::HkdfSha512_256,
        Service::HkdfSha3_224,
        Service::HkdfSha3_256,
        Service::HkdfSha3_384,
        Service::HkdfSha3_512,
        Service::KbkdfHmacSha1,
        Service::KbkdfHmacSha224,
        Service::KbkdfHmacSha512_224,
        Service::KbkdfHmacSha512_256,
        Service::KbkdfHmacSha3_224,
        Service::KbkdfHmacSha3_256,
        Service::KbkdfHmacSha3_384,
        Service::KbkdfHmacSha3_512,
        Service::Pbkdf2HmacSha512_224,
        Service::Pbkdf2HmacSha512_256,
        Service::Pbkdf2HmacSha3_224,
        Service::Pbkdf2HmacSha3_256,
        Service::Pbkdf2HmacSha3_384,
        Service::Pbkdf2HmacSha3_512,
        Service::RsaKeygen2048,
        Service::RsaPkcs1v15Sign2048,
        Service::RsaPssSign2048,
        Service::RsaOaep2048,
        Service::RsaPkcs1v15Verify2048Sha256,
        Service::RsaPssVerify2048Sha256,
        Service::RsaPkcs1v15Verify2048Sha384,
        Service::RsaPkcs1v15Verify2048Sha512,
        Service::RsaPssVerify2048Sha384,
        Service::RsaPssVerify2048Sha512,
        Service::RsaKeygen3072,
        Service::RsaPkcs1v15Sign3072,
        Service::RsaPssSign3072,
        Service::RsaOaep3072,
        Service::RsaPkcs1v15Verify3072Sha256,
        Service::RsaPssVerify3072Sha256,
        Service::RsaPkcs1v15Verify3072Sha384,
        Service::RsaPkcs1v15Verify3072Sha512,
        Service::RsaPssVerify3072Sha384,
        Service::RsaPssVerify3072Sha512,
        Service::RsaKeygen4096,
        Service::RsaPkcs1v15Sign4096,
        Service::RsaPssSign4096,
        Service::RsaOaep4096,
        Service::RsaPkcs1v15Verify4096Sha256,
        Service::RsaPssVerify4096Sha256,
        Service::RsaPkcs1v15Verify4096Sha384,
        Service::RsaPkcs1v15Verify4096Sha512,
        Service::RsaPssVerify4096Sha384,
        Service::RsaPssVerify4096Sha512,
        Service::EcdsaP256Sign,
        Service::EcdsaP256Verify,
        Service::EcdsaP256Keygen,
        Service::EcdsaP384Sign,
        Service::EcdsaP384Verify,
        Service::EcdsaP384Keygen,
        Service::EcdhP256,
        Service::EcdhP384,
        Service::Ed25519Sign,
        Service::Ed25519Verify,
        Service::Ed25519Keygen,
        Service::Tls12KdfSha256,
        Service::Tls12KdfSha384,
        Service::Tls12KdfSha512,
        Service::Tls13KdfSha256,
        Service::Tls13KdfSha384,
        Service::MlKem1024Encaps,
        Service::MlKem1024Decaps,
        Service::MlKem1024Keygen,
        Service::MlKem512Encaps,
        Service::MlKem512Decaps,
        Service::MlKem512Keygen,
        Service::MlKem768Encaps,
        Service::MlKem768Decaps,
        Service::MlKem768Keygen,
        Service::MlDsa87Sign,
        Service::MlDsa87Verify,
        Service::MlDsa87Keygen,
        Service::MlDsa44Sign,
        Service::MlDsa44Verify,
        Service::MlDsa44Keygen,
        Service::MlDsa65Sign,
        Service::MlDsa65Verify,
        Service::MlDsa65Keygen,
        Service::MlKem512ExpandKey,
        Service::MlKem768ExpandKey,
        Service::MlKem1024ExpandKey,
        Service::MlDsa44ExpandKey,
        Service::MlDsa65ExpandKey,
        Service::MlDsa87ExpandKey,
        Service::SlhDsaSha2256sKeygen,
        Service::SlhDsaSha2256sSign,
        Service::SlhDsaSha2256sVerify,
        Service::SlhDsaSha2128sKeygen,
        Service::SlhDsaSha2128sSign,
        Service::SlhDsaSha2128sVerify,
        Service::SlhDsaSha2128fKeygen,
        Service::SlhDsaSha2128fSign,
        Service::SlhDsaSha2128fVerify,
        Service::SlhDsaSha2192sKeygen,
        Service::SlhDsaSha2192sSign,
        Service::SlhDsaSha2192sVerify,
        Service::SlhDsaSha2192fKeygen,
        Service::SlhDsaSha2192fSign,
        Service::SlhDsaSha2192fVerify,
        Service::SlhDsaSha2256fKeygen,
        Service::SlhDsaSha2256fSign,
        Service::SlhDsaSha2256fVerify,
        Service::SlhDsaShake128sKeygen,
        Service::SlhDsaShake128sSign,
        Service::SlhDsaShake128sVerify,
        Service::SlhDsaShake128fKeygen,
        Service::SlhDsaShake128fSign,
        Service::SlhDsaShake128fVerify,
        Service::SlhDsaShake192sKeygen,
        Service::SlhDsaShake192sSign,
        Service::SlhDsaShake192sVerify,
        Service::SlhDsaShake192fKeygen,
        Service::SlhDsaShake192fSign,
        Service::SlhDsaShake192fVerify,
        Service::SlhDsaShake256sKeygen,
        Service::SlhDsaShake256sSign,
        Service::SlhDsaShake256sVerify,
        Service::SlhDsaShake256fKeygen,
        Service::SlhDsaShake256fSign,
        Service::SlhDsaShake256fVerify,
        Service::LmsSha256M32H5W1Verify,
        Service::LmsSha256M32H5W2Verify,
        Service::LmsSha256M32H5W4Verify,
        Service::LmsSha256M32H5W8Verify,
        Service::LmsSha256M32H10W1Verify,
        Service::LmsSha256M32H10W2Verify,
        Service::LmsSha256M32H10W4Verify,
        Service::LmsSha256M32H10W8Verify,
        Service::LmsSha256M32H15W1Verify,
        Service::LmsSha256M32H15W2Verify,
        Service::LmsSha256M32H15W4Verify,
        Service::LmsSha256M32H15W8Verify,
        Service::LmsSha256M32H20W1Verify,
        Service::LmsSha256M32H20W2Verify,
        Service::LmsSha256M32H20W4Verify,
        Service::LmsSha256M32H20W8Verify,
        Service::LmsSha256M32H25W1Verify,
        Service::LmsSha256M32H25W2Verify,
        Service::LmsSha256M32H25W4Verify,
        Service::LmsSha256M32H25W8Verify,
        Service::LmsSha256M24H5W1Verify,
        Service::LmsSha256M24H5W2Verify,
        Service::LmsSha256M24H5W4Verify,
        Service::LmsSha256M24H5W8Verify,
        Service::LmsSha256M24H10W1Verify,
        Service::LmsSha256M24H10W2Verify,
        Service::LmsSha256M24H10W4Verify,
        Service::LmsSha256M24H10W8Verify,
        Service::LmsSha256M24H15W1Verify,
        Service::LmsSha256M24H15W2Verify,
        Service::LmsSha256M24H15W4Verify,
        Service::LmsSha256M24H15W8Verify,
        Service::LmsSha256M24H20W1Verify,
        Service::LmsSha256M24H20W2Verify,
        Service::LmsSha256M24H20W4Verify,
        Service::LmsSha256M24H20W8Verify,
        Service::LmsSha256M24H25W1Verify,
        Service::LmsSha256M24H25W2Verify,
        Service::LmsSha256M24H25W4Verify,
        Service::LmsSha256M24H25W8Verify,
        Service::LmsShakeM32H5W1Verify,
        Service::LmsShakeM32H5W2Verify,
        Service::LmsShakeM32H5W4Verify,
        Service::LmsShakeM32H5W8Verify,
        Service::LmsShakeM32H10W1Verify,
        Service::LmsShakeM32H10W2Verify,
        Service::LmsShakeM32H10W4Verify,
        Service::LmsShakeM32H10W8Verify,
        Service::LmsShakeM32H15W1Verify,
        Service::LmsShakeM32H15W2Verify,
        Service::LmsShakeM32H15W4Verify,
        Service::LmsShakeM32H15W8Verify,
        Service::LmsShakeM32H20W1Verify,
        Service::LmsShakeM32H20W2Verify,
        Service::LmsShakeM32H20W4Verify,
        Service::LmsShakeM32H20W8Verify,
        Service::LmsShakeM32H25W1Verify,
        Service::LmsShakeM32H25W2Verify,
        Service::LmsShakeM32H25W4Verify,
        Service::LmsShakeM32H25W8Verify,
        Service::LmsShakeM24H5W1Verify,
        Service::LmsShakeM24H5W2Verify,
        Service::LmsShakeM24H5W4Verify,
        Service::LmsShakeM24H5W8Verify,
        Service::LmsShakeM24H10W1Verify,
        Service::LmsShakeM24H10W2Verify,
        Service::LmsShakeM24H10W4Verify,
        Service::LmsShakeM24H10W8Verify,
        Service::LmsShakeM24H15W1Verify,
        Service::LmsShakeM24H15W2Verify,
        Service::LmsShakeM24H15W4Verify,
        Service::LmsShakeM24H15W8Verify,
        Service::LmsShakeM24H20W1Verify,
        Service::LmsShakeM24H20W2Verify,
        Service::LmsShakeM24H20W4Verify,
        Service::LmsShakeM24H20W8Verify,
        Service::LmsShakeM24H25W1Verify,
        Service::LmsShakeM24H25W2Verify,
        Service::LmsShakeM24H25W4Verify,
        Service::LmsShakeM24H25W8Verify,
        Service::XmssVerify,
        Service::Dh3072,
    ];

    /// CNSA 1.0 permits exactly the CNSSP-15 (October 2016) Annex B suite and
    /// the supporting services it needs at matching strength.
    const EXPECTED_CNSA1: [Service; 36] = [
        Service::Sha384,
        Service::HmacSha384,
        Service::CmacAes256,
        Service::Aes256Ecb,
        Service::Aes256Cbc,
        Service::Aes256Ctr,
        Service::Aes256Gcm,
        Service::Aes256Ccm,
        Service::Aes256Kw,
        Service::Aes256Kwp,
        Service::Aes256Xts,
        Service::Aes256GcmTls13,
        Service::Aes256GcmTls12,
        Service::Aes256,
        Service::CtrDrbgAes256,
        Service::HashDrbgSha384,
        Service::HmacDrbgSha384,
        Service::HkdfSha384,
        Service::KbkdfHmacSha384,
        Service::RsaKeygen3072,
        Service::RsaPkcs1v15Sign3072,
        Service::RsaPssSign3072,
        Service::RsaOaep3072,
        Service::RsaPkcs1v15Verify3072Sha384,
        Service::RsaPssVerify3072Sha384,
        Service::RsaKeygen4096,
        Service::RsaPkcs1v15Sign4096,
        Service::RsaPssSign4096,
        Service::RsaOaep4096,
        Service::RsaPkcs1v15Verify4096Sha384,
        Service::RsaPssVerify4096Sha384,
        Service::EcdsaP384Sign,
        Service::EcdsaP384Verify,
        Service::EcdsaP384Keygen,
        Service::EcdhP384,
        Service::Dh3072,
    ];

    /// CNSA 2.0's non-LMS membership. The 80 LMS services are admitted through
    /// `is_lms_service` rather than listed, because `LMS_SERVICES` already
    /// enumerates them.
    const EXPECTED_CNSA2_NON_LMS: [Service; 34] = [
        Service::Sha384,
        Service::Sha512,
        Service::HmacSha384,
        Service::HmacSha512,
        Service::CmacAes256,
        Service::Aes256Ecb,
        Service::Aes256Cbc,
        Service::Aes256Ctr,
        Service::Aes256Gcm,
        Service::Aes256Ccm,
        Service::Aes256Kw,
        Service::Aes256Kwp,
        Service::Aes256Xts,
        Service::Aes256GcmTls13,
        Service::Aes256GcmTls12,
        Service::Aes256,
        Service::CtrDrbgAes256,
        Service::HashDrbgSha384,
        Service::HashDrbgSha512,
        Service::HmacDrbgSha384,
        Service::HmacDrbgSha512,
        Service::HkdfSha384,
        Service::HkdfSha512,
        Service::KbkdfHmacSha384,
        Service::KbkdfHmacSha512,
        Service::MlKem1024Encaps,
        Service::MlKem1024Decaps,
        Service::MlKem1024Keygen,
        Service::MlKem1024ExpandKey,
        Service::MlDsa87Sign,
        Service::MlDsa87Verify,
        Service::MlDsa87Keygen,
        Service::MlDsa87ExpandKey,
        Service::XmssVerify,
    ];

    /// Assert a profile permits EXACTLY `expected` (plus the LMS block when
    /// `allow_lms`), checked over every variant so a widening cannot hide.
    fn assert_exact_membership(profile: AlgorithmProfile, expected: &[Service], allow_lms: bool) {
        for svc in ALL_SERVICES {
            let want = expected.iter().any(|e| *e as u16 == svc as u16)
                || (allow_lms && is_lms_service(svc));
            assert_eq!(
                is_allowed(profile, svc),
                want,
                "{svc} under {profile}: gate says {}, suite says {want}",
                is_allowed(profile, svc)
            );
        }
    }

    /// `from_u8` inverts `as u8` for every profile, and maps none of four
    /// unknown discriminants to `Unrestricted`.
    #[test]
    fn every_profile_round_trips_through_the_active_profile() {
        for profile in [
            AlgorithmProfile::Unrestricted,
            AlgorithmProfile::Cnsa2,
            AlgorithmProfile::Cnsa1,
            AlgorithmProfile::Migration,
        ] {
            assert_eq!(
                AlgorithmProfile::from_u8(profile as u8),
                profile,
                "{profile} did not survive the round trip through its discriminant"
            );
        }

        // An unknown discriminant must not resolve to a permissive profile.
        // `Unrestricted` refuses SHA-1 alone, so it is the one answer that
        // would turn a corrupted byte into an open module.
        for raw in [4u8, 9, 200, 255] {
            assert_ne!(
                AlgorithmProfile::from_u8(raw),
                AlgorithmProfile::Unrestricted,
                "unknown discriminant {raw} must not open the module"
            );
        }
    }

    /// A profile initialised through the public entry point gates as itself.
    ///
    /// The membership tests reach `is_allowed` directly; this reaches it the
    /// way a caller does, through `initialize_with_profile` and the `PROFILE`
    /// atomic that `require_allowed` reads.
    #[test]
    fn migration_gates_as_itself_through_require_allowed() {
        let guard = reset_for_test();
        guard.reset();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Migration).unwrap();
        assert_eq!(active_profile(), AlgorithmProfile::Migration);

        // Permitted by CNSA 1.0 only — refused if this silently ran as CNSA 2.0.
        assert!(
            require_allowed(Service::EcdsaP384Sign).is_ok(),
            "ECDSA P-384 is in CNSA 1.0 and must pass under Migration"
        );
        assert!(
            require_allowed(Service::Dh3072).is_ok(),
            "DH-3072 is in CNSA 1.0 and must pass under Migration"
        );
        // Permitted by CNSA 2.0 only — refused if this silently ran as CNSA 1.0.
        assert!(
            require_allowed(Service::MlKem1024Encaps).is_ok(),
            "ML-KEM-1024 is in CNSA 2.0 and must pass under Migration"
        );
        // Refused by both, so refused here: Migration is a gate, not Unrestricted.
        assert!(require_allowed(Service::Sha256).is_err());
    }

    /// Exact membership, both directions. A service added to or removed from
    /// any gate fails here.
    #[test]
    fn profile_membership_is_exact() {
        assert_exact_membership(AlgorithmProfile::Cnsa1, &EXPECTED_CNSA1, false);
        assert_exact_membership(AlgorithmProfile::Cnsa2, &EXPECTED_CNSA2_NON_LMS, true);

        // Migration is the union, so a service belongs iff either suite admits
        // it. Expressed against the two gates rather than a third list.
        for svc in ALL_SERVICES {
            let want = is_allowed(AlgorithmProfile::Cnsa1, svc)
                || is_allowed(AlgorithmProfile::Cnsa2, svc);
            assert_eq!(
                is_allowed(AlgorithmProfile::Migration, svc),
                want,
                "{svc}: Migration must permit exactly the union"
            );
        }

        // Control: Unrestricted refuses SHA-1 alone, so a gate that refused
        // everything could not have satisfied the assertions above.
        for svc in ALL_SERVICES {
            assert_eq!(
                is_allowed(AlgorithmProfile::Unrestricted, svc),
                svc != Service::Sha1
            );
        }
    }

    /// The TLS KDF identifiers and printed names, and no service listed in
    /// `ALL_SERVICES` has the reserved value 240 or 241.
    #[test]
    fn tls_service_identifiers() {
        for (svc, value, name) in [
            (Service::Tls12KdfSha256, 242, "TLS 1.2 KDF (HMAC-SHA-256)"),
            (Service::Tls12KdfSha384, 243, "TLS 1.2 KDF (HMAC-SHA-384)"),
            (Service::Tls12KdfSha512, 244, "TLS 1.2 KDF (HMAC-SHA-512)"),
            (Service::Tls13KdfSha256, 245, "TLS 1.3 KDF (HMAC-SHA-256)"),
            (Service::Tls13KdfSha384, 246, "TLS 1.3 KDF (HMAC-SHA-384)"),
        ] {
            assert_eq!(svc as u16, value, "{name}");
            assert_eq!(svc.to_string(), name);
        }
        for svc in ALL_SERVICES {
            assert!(
                !matches!(svc as u16, 240 | 241),
                "{svc} has a reserved value"
            );
        }
    }

    /// The 32 KDF identifiers and printed names, and no service listed in
    /// `ALL_SERVICES` has a retired KDF value: 120 (HKDF over SHA-1), or 133,
    /// 134 or 135 (CMAC KBKDF).
    #[test]
    fn kdf_service_identifiers() {
        let expected = [
            (Service::HkdfSha256, 121, "HKDF-SHA-256"),
            (Service::HkdfSha384, 122, "HKDF-SHA-384"),
            (Service::HkdfSha512, 123, "HKDF-SHA-512"),
            (Service::KbkdfHmacSha256, 130, "KBKDF-HMAC-SHA-256"),
            (Service::KbkdfHmacSha384, 131, "KBKDF-HMAC-SHA-384"),
            (Service::KbkdfHmacSha512, 132, "KBKDF-HMAC-SHA-512"),
            (Service::Pbkdf2HmacSha1, 140, "PBKDF2-HMAC-SHA-1"),
            (Service::Pbkdf2HmacSha224, 141, "PBKDF2-HMAC-SHA-224"),
            (Service::Pbkdf2HmacSha256, 142, "PBKDF2-HMAC-SHA-256"),
            (Service::Pbkdf2HmacSha384, 143, "PBKDF2-HMAC-SHA-384"),
            (Service::Pbkdf2HmacSha512, 144, "PBKDF2-HMAC-SHA-512"),
            (Service::HkdfSha224, 390, "HKDF-SHA-224"),
            (Service::HkdfSha512_224, 391, "HKDF-SHA-512/224"),
            (Service::HkdfSha512_256, 392, "HKDF-SHA-512/256"),
            (Service::HkdfSha3_224, 393, "HKDF-SHA3-224"),
            (Service::HkdfSha3_256, 394, "HKDF-SHA3-256"),
            (Service::HkdfSha3_384, 395, "HKDF-SHA3-384"),
            (Service::HkdfSha3_512, 396, "HKDF-SHA3-512"),
            (Service::KbkdfHmacSha1, 400, "KBKDF-HMAC-SHA-1"),
            (Service::KbkdfHmacSha224, 401, "KBKDF-HMAC-SHA-224"),
            (Service::KbkdfHmacSha512_224, 402, "KBKDF-HMAC-SHA-512/224"),
            (Service::KbkdfHmacSha512_256, 403, "KBKDF-HMAC-SHA-512/256"),
            (Service::KbkdfHmacSha3_224, 404, "KBKDF-HMAC-SHA3-224"),
            (Service::KbkdfHmacSha3_256, 405, "KBKDF-HMAC-SHA3-256"),
            (Service::KbkdfHmacSha3_384, 406, "KBKDF-HMAC-SHA3-384"),
            (Service::KbkdfHmacSha3_512, 407, "KBKDF-HMAC-SHA3-512"),
            (
                Service::Pbkdf2HmacSha512_224,
                410,
                "PBKDF2-HMAC-SHA-512/224",
            ),
            (
                Service::Pbkdf2HmacSha512_256,
                411,
                "PBKDF2-HMAC-SHA-512/256",
            ),
            (Service::Pbkdf2HmacSha3_224, 412, "PBKDF2-HMAC-SHA3-224"),
            (Service::Pbkdf2HmacSha3_256, 413, "PBKDF2-HMAC-SHA3-256"),
            (Service::Pbkdf2HmacSha3_384, 414, "PBKDF2-HMAC-SHA3-384"),
            (Service::Pbkdf2HmacSha3_512, 415, "PBKDF2-HMAC-SHA3-512"),
        ];
        assert_eq!(expected.len(), 32);
        for (svc, value, name) in expected {
            assert_eq!(svc as u16, value, "{name}");
            assert_eq!(svc.to_string(), name);
            assert!(
                ALL_SERVICES.iter().any(|s| *s as u16 == value),
                "{name} is missing from ALL_SERVICES"
            );
        }
        for svc in ALL_SERVICES {
            assert!(
                !matches!(svc as u16, 120 | 133..=135),
                "{svc} has a retired value"
            );
        }
    }

    /// The 18 RSA verification services: the value and the printed name of
    /// each, no two alike and no value retired or reserved, and which profile
    /// admits which. `Unrestricted` admits all, CNSA 1.0 and Migration the
    /// four that hash with SHA-384 at 3072 and 4096 bits, CNSA 2.0 none.
    #[test]
    fn rsa_verify_services() {
        let expected = [
            (Service::RsaPkcs1v15Verify2048Sha256, 154, false),
            (Service::RsaPssVerify2048Sha256, 155, false),
            (Service::RsaPkcs1v15Verify2048Sha384, 156, false),
            (Service::RsaPkcs1v15Verify2048Sha512, 157, false),
            (Service::RsaPssVerify2048Sha384, 158, false),
            (Service::RsaPssVerify2048Sha512, 159, false),
            (Service::RsaPkcs1v15Verify3072Sha256, 164, false),
            (Service::RsaPssVerify3072Sha256, 165, false),
            (Service::RsaPkcs1v15Verify3072Sha384, 166, true),
            (Service::RsaPkcs1v15Verify3072Sha512, 167, false),
            (Service::RsaPssVerify3072Sha384, 168, true),
            (Service::RsaPssVerify3072Sha512, 169, false),
            (Service::RsaPkcs1v15Verify4096Sha256, 174, false),
            (Service::RsaPssVerify4096Sha256, 175, false),
            (Service::RsaPkcs1v15Verify4096Sha384, 176, true),
            (Service::RsaPkcs1v15Verify4096Sha512, 177, false),
            (Service::RsaPssVerify4096Sha384, 178, true),
            (Service::RsaPssVerify4096Sha512, 179, false),
        ];
        let mut values = std::collections::BTreeSet::new();
        let mut names = std::collections::BTreeSet::new();
        for (svc, value, in_cnsa1) in expected {
            assert_eq!(svc as u16, value, "{svc}");
            assert!(
                !matches!(value, 120 | 133..=135 | 240 | 241),
                "{svc} has a retired or reserved value"
            );
            values.insert(value);

            // The printed name states the scheme, size and hash of the
            // variant's own name.
            let variant = std::format!("{svc:?}");
            let (scheme, rest) = variant.split_once("Verify").unwrap();
            let (bits, hash) = rest.split_once("Sha").unwrap();
            let scheme = match scheme {
                "RsaPkcs1v15" => "RSA-PKCS1v1.5",
                "RsaPss" => "RSA-PSS",
                other => panic!("{other}"),
            };
            let name = std::format!("{scheme}-Verify-{bits} (SHA-{hash})");
            assert_eq!(svc.to_string(), name);
            names.insert(name);

            for (profile, admitted) in [
                (AlgorithmProfile::Unrestricted, true),
                (AlgorithmProfile::Cnsa1, in_cnsa1),
                (AlgorithmProfile::Cnsa2, false),
                (AlgorithmProfile::Migration, in_cnsa1),
            ] {
                assert_eq!(is_allowed(profile, svc), admitted, "{svc} under {profile}");
            }
        }
        assert_eq!((values.len(), names.len()), (18, 18));

        // No other service verifies with RSA.
        let listed = ALL_SERVICES
            .iter()
            .map(|svc| std::format!("{svc:?}"))
            .filter(|name| name.starts_with("Rsa") && name.contains("Verify"))
            .count();
        assert_eq!(listed, 18);
    }

    /// Migration is the union of the two suites and nothing more.
    ///
    /// It is not a CNSA profile: no standard defines it, which is why it does
    /// not carry a CNSA name. Its contract is that it permits what either
    /// suite permits, refuses what both refuse, and is strictly narrower than
    /// `Unrestricted`.
    #[test]
    fn migration_is_the_union_of_both_suites() {
        // From CNSA 1.0 alone.
        for svc in [
            Service::EcdsaP384Sign,
            Service::EcdhP384,
            Service::RsaPssSign3072,
            Service::Dh3072,
        ] {
            assert!(
                is_allowed(AlgorithmProfile::Migration, svc),
                "{svc} (CNSA 1.0) must pass"
            );
            assert!(
                !is_allowed(AlgorithmProfile::Cnsa2, svc),
                "{svc} is not CNSA 2.0"
            );
        }

        // From CNSA 2.0 alone.
        for svc in [
            Service::MlKem1024Encaps,
            Service::MlDsa87Sign,
            Service::XmssVerify,
            Service::Sha512,
            Service::LmsSha256M32H10W4Verify,
        ] {
            assert!(
                is_allowed(AlgorithmProfile::Migration, svc),
                "{svc} (CNSA 2.0) must pass"
            );
            assert!(
                !is_allowed(AlgorithmProfile::Cnsa1, svc),
                "{svc} is not CNSA 1.0"
            );
        }

        // Shared by both — the overlap is AES-256 and SHA-384 with their
        // matching-strength support, and nothing else.
        for svc in [Service::Aes256Gcm, Service::Sha384, Service::HmacSha384] {
            assert!(is_allowed(AlgorithmProfile::Cnsa1, svc));
            assert!(is_allowed(AlgorithmProfile::Cnsa2, svc));
            assert!(is_allowed(AlgorithmProfile::Migration, svc));
        }

        // Refused by both, so refused here. This is what makes Migration a
        // gate rather than a synonym for Unrestricted.
        for svc in [
            Service::Sha256,
            Service::Aes128Gcm,
            Service::RsaPssSign2048,
            Service::EcdsaP256Sign,
            Service::Ed25519Sign,
            // Named by neither suite for a software module.
            Service::Sha3_384,
            Service::Shake256,
            Service::Kmac256,
        ] {
            assert!(
                !is_allowed(AlgorithmProfile::Migration, svc),
                "{svc} is in neither suite and must be refused"
            );
            // Control: Unrestricted does permit it, so the refusal above is
            // Migration's doing and not a service that is gated everywhere.
            assert!(is_allowed(AlgorithmProfile::Unrestricted, svc));
        }
    }

    #[test]
    fn cnsa1_allows_the_2016_suite() {
        let allowed = [
            Service::Aes256Gcm,
            Service::Sha384,
            Service::EcdsaP384Sign,
            Service::EcdsaP384Verify,
            Service::EcdsaP384Keygen,
            Service::EcdhP384,
            Service::RsaPssSign3072,
            Service::RsaOaep3072,
            Service::RsaPssSign4096,
            Service::Dh3072,
            // Supporting services at the suite's own strength.
            Service::HmacSha384,
            Service::CtrDrbgAes256,
            Service::HashDrbgSha384,
            Service::KbkdfHmacSha384,
        ];
        for svc in allowed {
            assert!(
                is_allowed(AlgorithmProfile::Cnsa1, svc),
                "{svc} should be allowed in CNSA 1.0"
            );
        }
    }

    #[test]
    fn cnsa1_blocks_small_keys_and_ed25519() {
        let blocked = [
            Service::Sha1,
            Service::Sha224,
            Service::Aes128Ecb,
            Service::Aes192Gcm,
            Service::CtrDrbgAes128,
            Service::EcdsaP256Sign,
            Service::EcdhP256,
            Service::Ed25519Sign,
            Service::Ed25519Verify,
            Service::RsaPssSign2048,
            Service::RsaOaep2048,
            // Weaker than the suite requires. Annex B names SHA-384 alone;
            // SHA-256 appears only in its Additional Information paragraph,
            // as a near-term allowance for UNCLASSIFIED data or
            // community-of-interest separation, which this module cannot
            // evaluate.
            Service::Sha256,
            Service::HmacSha256,
            Service::HashDrbgSha256,
            Service::HkdfSha256,
            // SHA-512 belongs to CNSA 2.0; the 2016 suite does not name it.
            Service::Sha512,
            Service::HmacSha512,
            // Named by neither suite.
            Service::Sha3_256,
            Service::Shake256,
            // Post-quantum and stateful hash-based: CNSA 2.0, not CNSA 1.0.
            Service::MlKem1024Encaps,
            Service::MlDsa87Sign,
            Service::XmssVerify,
            Service::LmsSha256M32H10W4Verify,
        ];
        for svc in blocked {
            assert!(
                !is_allowed(AlgorithmProfile::Cnsa1, svc),
                "{svc} should be BLOCKED in CNSA 1.0"
            );
        }
    }

    #[test]
    fn lms_gating_is_exhaustive_across_all_80_variants() {
        // Enumerates every LMS Service variant (one Verify per (LMS, LM-OTS)
        // pair, 80 entries) and verifies that all 80 are gated as CNSA 2.0
        // permits them and CNSA 1.0 does not: the 2025 Annex B places no
        // subset restriction on LMS, while the 2016 suite names no stateful
        // hash-based scheme at all.
        let all_80 = LMS_SERVICES;
        assert_eq!(all_80.len(), 80, "LMS enumeration drift");

        for svc in all_80 {
            assert!(
                is_allowed(AlgorithmProfile::Unrestricted, svc),
                "{svc} must be allowed in Unrestricted"
            );

            // CNSA 2.0: every approved SP 800-208 parameter set is permitted.
            // CNSSP-15 Annex B places no subset restriction on LMS.
            assert!(
                is_allowed(AlgorithmProfile::Cnsa2, svc),
                "{svc} must be allowed in CNSA 2.0"
            );

            // CNSA 1.0: refused. CNSSP-15 (October 2016) Annex B names no
            // stateful hash-based signature scheme; LMS arrives with CNSA 2.0.
            assert!(
                !is_allowed(AlgorithmProfile::Cnsa1, svc),
                "{svc} is not in CNSA 1.0 and must be refused"
            );

            // Migration: permitted, because CNSA 2.0 permits it.
            assert!(
                is_allowed(AlgorithmProfile::Migration, svc),
                "{svc} must be allowed in Migration"
            );
        }
    }

    #[test]
    fn lms_discriminant_slots_are_complete_and_pure() {
        // `is_lms_service` tests "odd and in `501..=659`" instead of
        // enumerating 80 arms, which is only sound while those 80 slots hold
        // every LMS service and nothing else. Enum discriminants are unique,
        // so proving the 80 LMS variants fill the odd slots exactly also
        // proves no other variant can sit on one.
        let mut discriminants = [0u16; 80];
        for (slot, svc) in discriminants.iter_mut().zip(LMS_SERVICES) {
            *slot = svc as u16;
        }
        discriminants.sort_unstable();

        // Each step after sorting is exactly 2: all 80 are distinct, all
        // share one parity, and no odd slot between them is missing. The
        // comparison count is asserted too, so an empty or short sweep
        // cannot pass this vacuously.
        let mut compared = 0usize;
        for pair in discriminants.windows(2) {
            let [lo, hi] = pair else {
                unreachable!("windows(2) yields two-element slices")
            };
            assert_eq!(*hi, lo + 2, "LMS slot after {lo} is missing or duplicated");
            compared += 1;
        }
        assert_eq!(compared, 79, "slot sweep did not run in full");

        let (Some(&first), Some(&last)) = (discriminants.first(), discriminants.last()) else {
            unreachable!("the array holds 80 elements")
        };
        assert_eq!(first, 501, "LMS block does not start at 501");
        assert_eq!(last, 659, "LMS block does not end at 659");

        for svc in LMS_SERVICES {
            assert!(is_lms_service(svc), "{svc} must be inside the LMS block");
        }

        // No other variant in `ALL_SERVICES` is classed as LMS.
        let lms_count = ALL_SERVICES
            .iter()
            .filter(|svc| is_lms_service(**svc))
            .count();
        assert_eq!(lms_count, 80, "a non-LMS variant sits on an LMS slot");

        // Positive control on the other side of the boundary: non-LMS services
        // on both sides of the block must not be swept in by a widened range.
        for svc in [
            Service::SlhDsaShake256fVerify,
            Service::XmssVerify,
            Service::Dh3072,
            Service::MlKem512ExpandKey,
            Service::MlKem768ExpandKey,
        ] {
            assert!(!is_lms_service(svc), "{svc} must be outside the LMS block");
        }
    }

    #[test]
    fn slh_dsa_gating_is_exhaustive_across_all_36_variants() {
        // Enumerates every SLH-DSA Service variant (12 parameter sets ×
        // {Keygen, Sign, Verify} = 36 entries) and verifies the
        // fail-safe gating: all 36 are blocked under both CNSA profiles,
        // because CNSSP-15 lists no SLH-DSA parameter set at all; all 36
        // are permitted under Unrestricted.
        let all_36 = [
            // SHA-2 family (18 entries).
            Service::SlhDsaSha2256sKeygen,
            Service::SlhDsaSha2256sSign,
            Service::SlhDsaSha2256sVerify,
            Service::SlhDsaSha2128sKeygen,
            Service::SlhDsaSha2128sSign,
            Service::SlhDsaSha2128sVerify,
            Service::SlhDsaSha2128fKeygen,
            Service::SlhDsaSha2128fSign,
            Service::SlhDsaSha2128fVerify,
            Service::SlhDsaSha2192sKeygen,
            Service::SlhDsaSha2192sSign,
            Service::SlhDsaSha2192sVerify,
            Service::SlhDsaSha2192fKeygen,
            Service::SlhDsaSha2192fSign,
            Service::SlhDsaSha2192fVerify,
            Service::SlhDsaSha2256fKeygen,
            Service::SlhDsaSha2256fSign,
            Service::SlhDsaSha2256fVerify,
            // SHAKE family (18 entries).
            Service::SlhDsaShake128sKeygen,
            Service::SlhDsaShake128sSign,
            Service::SlhDsaShake128sVerify,
            Service::SlhDsaShake128fKeygen,
            Service::SlhDsaShake128fSign,
            Service::SlhDsaShake128fVerify,
            Service::SlhDsaShake192sKeygen,
            Service::SlhDsaShake192sSign,
            Service::SlhDsaShake192sVerify,
            Service::SlhDsaShake192fKeygen,
            Service::SlhDsaShake192fSign,
            Service::SlhDsaShake192fVerify,
            Service::SlhDsaShake256sKeygen,
            Service::SlhDsaShake256sSign,
            Service::SlhDsaShake256sVerify,
            Service::SlhDsaShake256fKeygen,
            Service::SlhDsaShake256fSign,
            Service::SlhDsaShake256fVerify,
        ];
        assert_eq!(all_36.len(), 36, "SLH-DSA enumeration drift");

        for svc in all_36 {
            assert!(
                is_allowed(AlgorithmProfile::Unrestricted, svc),
                "{svc} must be allowed in Unrestricted"
            );

            assert!(
                !is_allowed(AlgorithmProfile::Cnsa1, svc),
                "{svc} must be BLOCKED in CNSA 1.0"
            );

            // CNSA 2.0: no SLH-DSA variant is permitted either. CNSSP-15
            // contains no SLH-DSA entry, so admitting one would be a
            // conformance claim the policy does not support.
            assert!(
                !is_allowed(AlgorithmProfile::Cnsa2, svc),
                "{svc} must be BLOCKED in CNSA 2.0"
            );
        }
    }

    #[test]
    fn require_allowed_returns_restricted_error_under_cnsa2() {
        let _guard = reset_for_test();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        match require_allowed(Service::Aes128Ecb) {
            Err(Error::AlgorithmRestricted {
                service: Service::Aes128Ecb,
            }) => {}
            other => panic!("expected AlgorithmRestricted(Aes128Ecb), got {other:?}"),
        }
    }

    #[test]
    fn require_allowed_passes_permitted_services() {
        let _guard = reset_for_test();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        require_allowed(Service::Aes256Gcm).unwrap();
        require_allowed(Service::Sha384).unwrap();
        require_allowed(Service::MlKem1024Encaps).unwrap();
    }

    #[test]
    fn require_allowed_refuses_only_sha1_in_unrestricted() {
        let _guard = reset_for_test();
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
        assert_eq!(
            require_allowed(Service::Sha1),
            Err(Error::AlgorithmRestricted {
                service: Service::Sha1
            })
        );
        require_allowed(Service::HmacSha1).unwrap();
        require_allowed(Service::Aes128Ecb).unwrap();
        require_allowed(Service::Ed25519Sign).unwrap();
        require_allowed(Service::MlKem1024Encaps).unwrap();
    }

    /// Entry-point coverage for the SLH-DSA gating. The exhaustive
    /// `slh_dsa_gating_*` test calls the private `is_allowed` helper directly,
    /// so it says nothing about whether the public gate reaches that helper.
    /// This one goes through `require_allowed`, which is what every approved
    /// service actually calls.
    #[test]
    fn require_allowed_refuses_every_slh_dsa_service_under_cnsa2() {
        let guard = reset_for_test();
        for profile in [AlgorithmProfile::Cnsa2, AlgorithmProfile::Cnsa1] {
            guard.reset();
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
            for svc in [
                Service::SlhDsaSha2256sKeygen,
                Service::SlhDsaSha2256sSign,
                Service::SlhDsaSha2256sVerify,
                Service::SlhDsaShake128fVerify,
            ] {
                match require_allowed(svc) {
                    Err(Error::AlgorithmRestricted { service }) => assert_eq!(service, svc),
                    other => {
                        panic!("expected AlgorithmRestricted({svc}) under {profile}, got {other:?}")
                    }
                }
            }
        }
    }

    /// Entry-point coverage for the LMS gating, on the `M=24` sets.
    /// CNSSP-15 (March 2025) Annex B recommends LMS-SHA-256/192, which is
    /// `M=24`, so the SHA-256 sets here are the ones it names.
    ///
    /// CNSA 1.0 is absent from this list deliberately: the 2016 suite names
    /// no stateful hash-based scheme, so LMS is refused there and permitted
    /// under Migration instead.
    #[test]
    fn require_allowed_admits_lms_m24_under_cnsa2_and_migration() {
        let guard = reset_for_test();
        for profile in [AlgorithmProfile::Cnsa2, AlgorithmProfile::Migration] {
            guard.reset();
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
            for svc in [
                Service::LmsSha256M24H5W1Verify,
                Service::LmsSha256M24H25W8Verify,
                Service::LmsShakeM24H10W4Verify,
                Service::LmsShakeM24H25W8Verify,
            ] {
                require_allowed(svc)
                    .unwrap_or_else(|e| panic!("{svc} must be allowed under {profile}: {e:?}"));
            }
        }
    }

    /// Both edges of the LMS discriminant block, over raw values.
    ///
    /// A `Service`-typed probe sees only discriminants some variant holds, so
    /// a bound moved into a gap no variant occupies passes every such probe.
    /// Testing the arithmetic directly checks each edge whatever the enum's
    /// neighbouring values are.
    #[test]
    fn lms_block_boundaries_are_exact() {
        assert!(!lms_block_contains(499), "499 is below the LMS block");
        assert!(!lms_block_contains(500), "500 is even");
        assert!(lms_block_contains(501), "501 is the first LMS discriminant");
        assert!(!lms_block_contains(502), "502 is even");
        assert!(!lms_block_contains(658), "658 is even");
        assert!(lms_block_contains(659), "659 is the last LMS discriminant");
        assert!(!lms_block_contains(660), "660 is above the LMS block");
        assert!(!lms_block_contains(661), "661 is above the LMS block");

        assert_eq!(Service::LmsSha256M32H5W1Verify as u16, 501);
        assert_eq!(Service::LmsShakeM24H25W8Verify as u16, 659);
    }

    /// The two CNSA profiles are told apart at the entry point. P-384 ECDSA is
    /// the discriminator: CNSA 1.0 permits it, CNSA 2.0 does not.
    #[test]
    fn require_allowed_distinguishes_cnsa1_from_cnsa2() {
        let guard = reset_for_test();

        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa1).unwrap();
        require_allowed(Service::EcdsaP384Sign)
            .unwrap_or_else(|e| panic!("P-384 ECDSA must be permitted under CNSA 1.0: {e:?}"));

        guard.reset();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        match require_allowed(Service::EcdsaP384Sign) {
            Err(Error::AlgorithmRestricted {
                service: Service::EcdsaP384Sign,
            }) => {}
            other => panic!("expected P-384 ECDSA refused under CNSA 2.0, got {other:?}"),
        }
    }

    #[test]
    fn drbg_minimum_length_errors_display_their_cause() {
        let entropy = Error::EntropyInputTooShort.to_string();
        let nonce = Error::NonceTooShort.to_string();
        assert!(
            entropy.contains("entropy input is shorter than the minimum"),
            "{entropy}"
        );
        assert!(nonce.contains("nonce is shorter than half"), "{nonce}");
        assert_ne!(entropy, Error::InvalidInput.to_string());
    }

    #[test]
    fn rbg_error_display_strings() {
        assert_eq!(RbgError::Uninstantiated.to_string(), "uninstantiated");
        assert_eq!(RbgError::ReseedRequired.to_string(), "reseed required");
        assert_eq!(RbgError::RequestTooLong.to_string(), "request too long");
        assert_eq!(
            RbgError::EntropyUnavailable.to_string(),
            "entropy unavailable"
        );
        assert_eq!(RbgError::NotOperational.to_string(), "not operational");
        assert_eq!(RbgError::Busy.to_string(), "busy");
        assert_eq!(
            Error::Rbg(RbgError::Busy).to_string(),
            "random bit generator: busy"
        );
        assert_eq!(
            Error::RbgTooWeak.to_string(),
            "random bit generator strength below the requirement"
        );
    }

    #[test]
    fn rbg_output_rejected_text() {
        assert_eq!(RbgError::OutputRejected.to_string(), "output rejected");
        assert_eq!(
            Error::Rbg(RbgError::OutputRejected).to_string(),
            "random bit generator: output rejected"
        );
    }

    #[test]
    fn key_exhausted_text() {
        let text = Error::KeyExhausted.to_string();
        let end = "cannot serve this call within its invocation limit, or is a TLS record key \
                   that an earlier failure closed; establish a new key";
        assert!(text.ends_with(end), "{end:?} does not end {text:?}");
    }

    #[test]
    fn require_operational_for_output_matches_require_operational() {
        let _guard = reset_for_test();
        assert_eq!(require_operational_for_output(), require_operational());

        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
        assert_eq!(require_operational_for_output(), Ok(()));
        assert_eq!(require_operational_for_output(), require_operational());

        enter_error_state("test");
        let expected = Err(Error::NotOperational {
            current: State::Error,
        });
        assert_eq!(require_operational_for_output(), expected);
        assert_eq!(require_operational(), expected);
    }

    #[test]
    fn algorithm_profile_display() {
        assert_eq!(AlgorithmProfile::Unrestricted.to_string(), "Unrestricted");
        assert_eq!(AlgorithmProfile::Cnsa2.to_string(), "CNSA 2.0");
        assert_eq!(AlgorithmProfile::Cnsa1.to_string(), "CNSA 1.0");
    }

    #[test]
    fn algorithm_restricted_error_display() {
        let _guard = reset_for_test();
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        let err = Error::AlgorithmRestricted {
            service: Service::Aes128Ecb,
        };
        let msg = err.to_string();
        assert!(msg.contains("AES-128-ECB"), "got: {msg}");
        assert!(msg.contains("CNSA 2.0"), "got: {msg}");
    }

    #[test]
    fn not_implemented_error_display() {
        let err = Error::NotImplemented;
        assert_eq!(err.to_string(), "algorithm not yet implemented");
    }

    #[test]
    fn service_display_is_stable() {
        assert_eq!(Service::Sha256.to_string(), "SHA-256");
        assert_eq!(Service::Aes256Gcm.to_string(), "AES-256-GCM");
        assert_eq!(Service::MlKem1024Encaps.to_string(), "ML-KEM-1024 encaps");
        assert_eq!(Service::Ed25519Sign.to_string(), "Ed25519 sign");
    }

    #[test]
    fn pct_constants_pinned() {
        let expected_message: [u8; 32] = [
            0x6f, 0x78, 0x69, 0x63, 0x72, 0x79, 0x70, 0x74, 0x20, 0x70, 0x61, 0x69, 0x72, 0x77,
            0x69, 0x73, 0x65, 0x20, 0x63, 0x6f, 0x6e, 0x73, 0x69, 0x73, 0x74, 0x65, 0x6e, 0x63,
            0x79, 0x00, 0x00, 0x00,
        ];
        let expected_m_hex = "19e517be7e1d427ad6e0ad26e315d8bfbd4aa7f4a040ec0cf32d45c7de81b46b";
        assert_eq!(expected_m_hex.len(), 64);
        let mut expected_m = [0u8; 32];
        for (byte, pair) in expected_m
            .iter_mut()
            .zip(expected_m_hex.as_bytes().chunks(2))
        {
            *byte = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
        }

        assert_eq!(PCT_MESSAGE, expected_message, "PCT_MESSAGE");
        assert_eq!(PCT_M, expected_m, "PCT_M");
    }

    /// For strings of up to 20 bytes: equal ones, ones that differ in one bit
    /// of one byte, at every byte, and ones of which either is a prefix of
    /// the other.
    #[test]
    fn ct_eq_is_equality() {
        let a: [u8; 20] = core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(37));
        for len in 0..=a.len() {
            let (a, _) = a.split_at(len);
            let mut b = a.to_vec();
            assert!(ct_eq(a, &b), "{len} equal bytes");
            for at in 0..len {
                for bit in 0..8 {
                    *b.get_mut(at).unwrap() ^= 1 << bit;
                    assert!(!ct_eq(a, &b), "bit {bit} of byte {at} of {len}");
                    *b.get_mut(at).unwrap() ^= 1 << bit;
                }
                let (prefix, _) = a.split_at(at);
                assert!(!ct_eq(a, prefix), "{len} bytes against {at}");
                assert!(!ct_eq(prefix, a), "{at} bytes against {len}");
            }
            assert!(ct_eq(a, &b), "{len} bytes with every change undone");
        }
    }

    /// Strings of 64 and of 300 bytes, longer than the proof covers: equal
    /// ones, and ones that differ in one byte, at every position. Miri is
    /// slow, so there the test takes the last position and every 37th before
    /// it.
    #[test]
    fn ct_eq_reads_long_strings_to_the_end() {
        let step = if cfg!(miri) { 37 } else { 1 };
        for len in [64, 300] {
            let a = alloc::vec![0xa5; len];
            let mut b = a.clone();
            assert!(ct_eq(&a, &b), "{len} equal bytes");
            for at in (0..len).rev().step_by(step) {
                *b.get_mut(at).unwrap() ^= 1;
                assert!(!ct_eq(&a, &b), "byte {at} of {len}");
                *b.get_mut(at).unwrap() ^= 1;
            }
        }
    }

    /// Differences in several bytes that cancel under exclusive-or or sum to
    /// zero are still differences.
    #[test]
    fn ct_eq_sees_differences_that_cancel() {
        assert!(!ct_eq(&[0x5a, 0x5a], &[0, 0]));
        assert!(!ct_eq(&[0x80, 0x80], &[0, 0]));
        assert!(!ct_eq(&[0xff, 0x01], &[0, 0]));
    }

    /// The strings differ in every bit, so the accumulator is not zero before
    /// its wipe and the count shows the wipe.
    #[test]
    fn ct_eq_wipes_its_accumulator_once() {
        let before = super::seam::wipes();
        assert!(!ct_eq(&[0; 16], &[0xff; 16]));
        assert_eq!(super::seam::wipes(), before + 1);
    }

    #[test]
    fn expand_key_services_follow_keygen_profiles() {
        let pairs = [
            (
                Service::MlKem512ExpandKey,
                Service::MlKem512Keygen,
                660,
                "ML-KEM-512 key expansion",
            ),
            (
                Service::MlKem768ExpandKey,
                Service::MlKem768Keygen,
                661,
                "ML-KEM-768 key expansion",
            ),
            (
                Service::MlKem1024ExpandKey,
                Service::MlKem1024Keygen,
                662,
                "ML-KEM-1024 key expansion",
            ),
            (
                Service::MlDsa44ExpandKey,
                Service::MlDsa44Keygen,
                663,
                "ML-DSA-44 key expansion",
            ),
            (
                Service::MlDsa65ExpandKey,
                Service::MlDsa65Keygen,
                664,
                "ML-DSA-65 key expansion",
            ),
            (
                Service::MlDsa87ExpandKey,
                Service::MlDsa87Keygen,
                665,
                "ML-DSA-87 key expansion",
            ),
        ];
        let profiles = [
            AlgorithmProfile::Unrestricted,
            AlgorithmProfile::Cnsa2,
            AlgorithmProfile::Cnsa1,
            AlgorithmProfile::Migration,
        ];
        assert_eq!(pairs.len(), 6);

        let mut admitted = 0usize;
        let mut refused = 0usize;
        for (expand, keygen, discriminant, display) in pairs {
            assert_eq!(expand as u16, discriminant, "{expand} discriminant");
            assert_eq!(expand.to_string(), display);
            for profile in profiles {
                let allowed = is_allowed(profile, expand);
                assert_eq!(
                    allowed,
                    is_allowed(profile, keygen),
                    "{expand} under {profile} must match {keygen}"
                );
                if allowed {
                    admitted += 1;
                } else {
                    refused += 1;
                }
            }
        }
        // Unrestricted admits all six, CNSA 2.0 and Migration admit the 1024 and
        // 87 sets, CNSA 1.0 admits none: 10 admissions of 24.
        assert_eq!((admitted, refused), (10, 14));
    }
}
