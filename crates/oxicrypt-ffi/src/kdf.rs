//! The bodies of the HKDF, PBKDF2 and SP 800-108 key derivation symbols,
//! shared by the three hashes. Each makes these checks in this order, and the
//! first that fails decides the result:
//!
//! 1. Each pointer, in parameter order: NULL with a non-zero length returns
//!    `NullPointer = 10`; a range that runs past the top of the address
//!    space, or a length above `isize::MAX`, returns `InvalidInput = 5`.
//! 2. An output that shares a byte with an input returns `InvalidInput = 5`.
//! 3. A module that is not operational returns `NotOperational = 1`.
//! 4. A service the active profile does not admit returns
//!    `AlgorithmRestricted = 6`.
//! 5. The input checks of the Rust function, in its order, return
//!    `InvalidInput = 5`.
//! 6. An output longer than the function's maximum returns
//!    `OutputTooLong = 12`.
//!
//! None of these writes to the output. None allocates either, which is
//! tested for check 6 and unproven for checks 1 to 5. The derivation then runs
//! into a buffer of this crate, outside the module boundary, of at most
//! [`KDF_MAX_OUT_LEN`] bytes, which is copied
//! to the caller only on success, after the module state is checked again. A
//! copy refused because the module left the operational state returns
//! `NotOperational = 1` and leaves the output zeroized for its full length
//! (`kdf_copy_refused_zeroes_output`). A failed derivation takes the same
//! path through `staged_output`, which zeroizes the output after any failed
//! fill (`staged_output_failed_fill_zeroizes_len_bytes`).

use crate::aes::{Null, disjoint, input, span};
use crate::error::{OxiResult as R, status_kdf};
use crate::pq::admit;
use core::ffi::c_int;
use oxicrypt_kdf::{
    Hkdf, HkdfPrf, KbkdfPrf, Pbkdf2, Pbkdf2Prf, Sp800_108Counter, Sp800_108DoublePipeline,
    Sp800_108Feedback,
};

/// The longest PBKDF2 or SP 800-108 output, in bytes: 255 × 64, the longest
/// output the HKDF functions stage.
const KDF_MAX_OUT_LEN: usize = 16_320;

/// The shortest PBKDF2 password, in bytes (SP 800-132 Appendix A.1).
const PBKDF2_MIN_PASSWORD_LEN: usize = 10;

/// The shortest PBKDF2 salt, in bytes: 128 bits (SP 800-132 §5.1).
const PBKDF2_MIN_SALT_LEN: usize = 16;

/// The lowest PBKDF2 iteration count (SP 800-132 §5.2).
const PBKDF2_MIN_ITERATIONS: u32 = 1_000;

/// The shortest PBKDF2 output, in bytes: 112 bits (SP 800-132 §5).
const PBKDF2_MIN_OUT_LEN: usize = 14;

/// The shortest SP 800-108 key-derivation key, in bytes: 112 bits
/// (SP 800-131A Rev. 2 §8).
const KBKDF_MIN_KEY_LEN: usize = 14;

/// The longest HKDF output over an `l`-byte PRF: 255 blocks (RFC 5869 §2.3).
pub(crate) const fn hkdf_max_out_len(l: usize) -> usize {
    l.saturating_mul(255)
}

/// Check 6 against `max`, then the derivation into a staged buffer of `len`
/// bytes. The cap of `max + 1` keeps every accepted `len` below it, so a
/// failed derivation zeroizes the output.
///
/// # Safety
///
/// `out` must have passed checks 1 and 2 and be valid for writes of `len`
/// bytes.
pub(crate) unsafe fn staged(
    out: *mut u8,
    len: usize,
    max: usize,
    derive: impl FnOnce(&mut [u8]) -> Result<(), oxicrypt_kdf::KdfError>,
) -> c_int {
    if len > max {
        return R::OutputTooLong as c_int;
    }
    // SAFETY: `out` passed `span` and `disjoint`, so it is non-NULL for its
    // non-zero length and shares no byte with an input; it is valid for
    // writes of `len` bytes by contract.
    unsafe {
        crate::staged_output(out, len, max.saturating_add(1), |buf| {
            status_kdf(derive(buf))
        })
    }
}

/// Checks 1 to 5 for [`hkdf`].
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
fn hkdf_checks<P: HkdfPrf<L>, const L: usize>(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> Result<(), R> {
    disjoint(&[
        span(salt, salt_len, false, Null::RequiredWithLength)?,
        span(ikm, ikm_len, false, Null::RequiredWithLength)?,
        span(info, info_len, false, Null::RequiredWithLength)?,
        span(okm_out, okm_len, true, Null::RequiredWithLength)?,
    ])?;
    admit(P::SERVICE)?;
    if ikm_len == 0 || okm_len == 0 {
        return Err(R::InvalidInput);
    }
    Ok(())
}

/// HKDF in one call under `P` (SP 800-56C Rev. 2 §5, RFC 5869): `okm_len`
/// bytes written to `okm_out`. An empty salt is the default salt of `L` zero
/// bytes (RFC 5869 §2.2).
///
/// # Safety
///
/// `salt`, `ikm` and `info` must each be NULL or valid for reads of their
/// length; `okm_out` NULL or valid for writes of `okm_len` bytes.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
pub(crate) unsafe fn hkdf<P: HkdfPrf<L>, const L: usize>(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> c_int {
    if let Err(e) = hkdf_checks::<P, L>(
        salt, salt_len, ikm, ikm_len, info, info_len, okm_out, okm_len,
    ) {
        return e as c_int;
    }
    // SAFETY: the three inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with the output;
    // each is valid for its length by contract.
    let (salt, ikm, info) = unsafe {
        (
            input(salt, salt_len),
            input(ikm, ikm_len),
            input(info, info_len),
        )
    };
    let salt = (!salt.is_empty()).then_some(salt);
    // SAFETY: `okm_out` passed checks 1 and 2 above and is valid for writes
    // of `okm_len` bytes by contract.
    unsafe {
        staged(okm_out, okm_len, hkdf_max_out_len(L), |okm| {
            Hkdf::<P, L>::derive(salt, ikm, info, okm)
        })
    }
}

/// Checks 1 to 5 for [`pbkdf2`].
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
fn pbkdf2_checks<P: Pbkdf2Prf<L>, const L: usize>(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    key_out: *mut u8,
    key_len: usize,
) -> Result<(), R> {
    disjoint(&[
        span(password, password_len, false, Null::RequiredWithLength)?,
        span(salt, salt_len, false, Null::RequiredWithLength)?,
        span(key_out, key_len, true, Null::RequiredWithLength)?,
    ])?;
    admit(P::SERVICE)?;
    if password_len < PBKDF2_MIN_PASSWORD_LEN
        || salt_len < PBKDF2_MIN_SALT_LEN
        || iterations < PBKDF2_MIN_ITERATIONS
        || key_len < PBKDF2_MIN_OUT_LEN
    {
        return Err(R::InvalidInput);
    }
    Ok(())
}

/// PBKDF2 under `P` (SP 800-132 §5.3): `key_len` bytes of the master key
/// written to `key_out`.
///
/// # Safety
///
/// `password` and `salt` must each be NULL or valid for reads of their
/// length; `key_out` NULL or valid for writes of `key_len` bytes.
pub(crate) unsafe fn pbkdf2<P: Pbkdf2Prf<L>, const L: usize>(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    key_out: *mut u8,
    key_len: usize,
) -> c_int {
    if let Err(e) = pbkdf2_checks::<P, L>(
        password,
        password_len,
        salt,
        salt_len,
        iterations,
        key_out,
        key_len,
    ) {
        return e as c_int;
    }
    // SAFETY: both inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with the output;
    // each is valid for its length by contract.
    let (password, salt) = unsafe { (input(password, password_len), input(salt, salt_len)) };
    // SAFETY: `key_out` passed checks 1 and 2 above and is valid for writes
    // of `key_len` bytes by contract.
    unsafe {
        staged(key_out, key_len, KDF_MAX_OUT_LEN, |key| {
            Pbkdf2::<P, L>::derive(password, salt, iterations, key)
        })
    }
}

/// The SP 800-108 inputs of one call, read once checks 1 and 2 passed.
struct KbkdfInputs<'a> {
    key: &'a [u8],
    iv: &'a [u8],
    label: &'a [u8],
    context: &'a [u8],
}

/// Checks 1 to 5 for the three SP 800-108 modes; `iv` is NULL with length 0
/// for the two modes that take none, and its length is checked against `L`
/// only when `feedback` is set.
///
/// # Safety
///
/// `key`, `iv`, `label` and `context` must each be NULL or valid for reads
/// of their length.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
unsafe fn kbkdf_checks<'a, P: KbkdfPrf<L>, const L: usize>(
    feedback: bool,
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    iv_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> Result<KbkdfInputs<'a>, R> {
    disjoint(&[
        span(key, key_len, false, Null::RequiredWithLength)?,
        span(iv, iv_len, false, Null::RequiredWithLength)?,
        span(label, label_len, false, Null::RequiredWithLength)?,
        span(context, context_len, false, Null::RequiredWithLength)?,
        span(out, out_len, true, Null::RequiredWithLength)?,
    ])?;
    admit(P::SERVICE)?;
    // SAFETY: the four inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with the output;
    // each is valid for its length by contract.
    let inputs = unsafe {
        KbkdfInputs {
            key: input(key, key_len),
            iv: input(iv, iv_len),
            label: input(label, label_len),
            context: input(context, context_len),
        }
    };
    // SP 800-108 Rev. 1 §4 and §6.4: an IV of exactly `L` bytes and a label
    // with no 0x00 byte make the first PRF input one-to-one.
    if key_len < KBKDF_MIN_KEY_LEN
        || (feedback && iv_len != L)
        || inputs.label.contains(&0)
        || out_len == 0
    {
        return Err(R::InvalidInput);
    }
    Ok(inputs)
}

/// SP 800-108 Rev. 1 §4.1 counter mode under `P`: `out_len` bytes written to
/// `out`.
///
/// # Safety
///
/// `key`, `label` and `context` must each be NULL or valid for reads of
/// their length; `out` NULL or valid for writes of `out_len` bytes.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
pub(crate) unsafe fn kbkdf_counter<P: KbkdfPrf<L>, const L: usize>(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every input meets `kbkdf_checks`'s contract, which is this
    // function's, and the IV is empty.
    let checked = unsafe {
        kbkdf_checks::<P, L>(
            false,
            key,
            key_len,
            core::ptr::null(),
            0,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    };
    let inputs = match checked {
        Ok(inputs) => inputs,
        Err(e) => return e as c_int,
    };
    // SAFETY: `out` passed checks 1 and 2 above and is valid for writes of
    // `out_len` bytes by contract.
    unsafe {
        staged(out, out_len, KDF_MAX_OUT_LEN, |buf| {
            Sp800_108Counter::<P, L>::derive(inputs.key, inputs.label, inputs.context, buf)
        })
    }
}

/// SP 800-108 Rev. 1 §4.2 feedback mode under `P`, with no counter and the
/// IV `K(0)` of `L` bytes: `out_len` bytes written to `out`.
///
/// # Safety
///
/// `key`, `iv`, `label` and `context` must each be NULL or valid for reads
/// of their length; `out` NULL or valid for writes of `out_len` bytes.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
pub(crate) unsafe fn kbkdf_feedback<P: KbkdfPrf<L>, const L: usize>(
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    iv_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every input meets `kbkdf_checks`'s contract, which is this
    // function's.
    let checked = unsafe {
        kbkdf_checks::<P, L>(
            true,
            key,
            key_len,
            iv,
            iv_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    };
    let inputs = match checked {
        Ok(inputs) => inputs,
        Err(e) => return e as c_int,
    };
    // SAFETY: `out` passed checks 1 and 2 above and is valid for writes of
    // `out_len` bytes by contract.
    unsafe {
        staged(out, out_len, KDF_MAX_OUT_LEN, |buf| {
            Sp800_108Feedback::<P, L>::derive(
                inputs.key,
                inputs.iv,
                inputs.label,
                inputs.context,
                buf,
            )
        })
    }
}

/// SP 800-108 Rev. 1 §4.3 double-pipeline mode under `P`, with no counter:
/// `out_len` bytes written to `out`.
///
/// # Safety
///
/// `key`, `label` and `context` must each be NULL or valid for reads of
/// their length; `out` NULL or valid for writes of `out_len` bytes.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
pub(crate) unsafe fn kbkdf_double_pipeline<P: KbkdfPrf<L>, const L: usize>(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every input meets `kbkdf_checks`'s contract, which is this
    // function's, and the IV is empty.
    let checked = unsafe {
        kbkdf_checks::<P, L>(
            false,
            key,
            key_len,
            core::ptr::null(),
            0,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    };
    let inputs = match checked {
        Ok(inputs) => inputs,
        Err(e) => return e as c_int,
    };
    // SAFETY: `out` passed checks 1 and 2 above and is valid for writes of
    // `out_len` bytes by contract.
    unsafe {
        staged(out, out_len, KDF_MAX_OUT_LEN, |buf| {
            Sp800_108DoublePipeline::<P, L>::derive(inputs.key, inputs.label, inputs.context, buf)
        })
    }
}

/// The allocator of this crate's test build: it forwards to `System` and,
/// on a thread while armed, counts the allocation requests made and the
/// bytes they request, or refuses one request.
#[cfg(test)]
pub(crate) mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    /// What one thread requested while armed.
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct Counted {
        /// The bytes requested.
        pub(crate) bytes: usize,
        /// The allocation requests made.
        pub(crate) requests: usize,
    }

    thread_local! {
        /// What this thread requested since [`arm`], or `None` when not
        /// armed.
        static COUNTED: Cell<Option<Counted>> = const { Cell::new(None) };

        /// The requests this thread makes before the one that is refused,
        /// or `None` when none is to be.
        static REFUSE_AFTER: Cell<Option<usize>> = const { Cell::new(None) };

        /// The allocation whose release on this thread is to be read, or
        /// NULL.
        static WATCHED: Cell<*mut u8> = const { Cell::new(std::ptr::null_mut()) };

        /// Whether the watched allocation was all zero when it was released,
        /// or `None` while it has not been.
        static WATCHED_WAS_ZERO: Cell<Option<bool>> = const { Cell::new(None) };
    }

    struct Counting;

    /// Reads the watched allocation as it is released.
    ///
    /// # Safety
    ///
    /// `ptr` must be valid for reads of the size of `layout`, with every byte
    /// initialised when it is the watched allocation.
    unsafe fn read_watched(ptr: *mut u8, layout: Layout) {
        let watched = WATCHED.try_with(|w| {
            let hit = !ptr.is_null() && w.get() == ptr;
            if hit {
                w.set(std::ptr::null_mut());
            }
            hit
        });
        if watched == Ok(true) {
            // SAFETY: valid and initialised for the layout's size, by
            // contract.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let zero = bytes.iter().all(|&b| b == 0);
            let _ = WATCHED_WAS_ZERO.try_with(|w| w.set(Some(zero)));
        }
    }

    /// Whether this request is the one [`refuse_after`] chose.
    fn refused() -> bool {
        REFUSE_AFTER
            .try_with(|c| {
                let left = c.get();
                c.set(left.and_then(|n| n.checked_sub(1)));
                left == Some(0)
            })
            .unwrap_or(false)
    }

    fn record(layout: Layout) {
        let _ = COUNTED.try_with(|c| {
            if let Some(n) = c.get() {
                c.set(Some(Counted {
                    bytes: n.bytes.saturating_add(layout.size()),
                    requests: n.requests.saturating_add(1),
                }));
            }
        });
    }

    // SAFETY: forwards every call to `System` unchanged, or returns NULL for
    // a request it refuses, as a full heap does. Its thread-local state is
    // `Cell`s with const initialisers and no destructor, so reading and
    // writing it never allocates.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record(layout);
            if refused() {
                return std::ptr::null_mut();
            }
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record(layout);
            if refused() {
                return std::ptr::null_mut();
            }
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            record(Layout::from_size_align(new_size, layout.align()).unwrap_or(layout));
            if refused() {
                return std::ptr::null_mut();
            }
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.realloc(ptr, layout, new_size) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the allocation is live and has this layout by the
            // caller's guarantees, and `watch` is called only on one whose
            // free path writes every byte.
            unsafe { read_watched(ptr, layout) };
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    /// Starts counting on this thread.
    pub(crate) fn arm() {
        COUNTED.set(Some(Counted::default()));
    }

    /// Stops counting on this thread and returns what it requested since
    /// [`arm`].
    pub(crate) fn disarm() -> Counted {
        COUNTED.replace(None).unwrap_or_default()
    }

    /// Runs `call` and returns what it returns, and the requests it made less
    /// those of `oxicrypt_sha::seam`, which copies the state of each hash
    /// object it sees zeroized into vectors.
    ///
    /// `drop_object` drops an object of the hash function that `call` uses,
    /// which shows how many requests the seam makes for one: the algorithm
    /// crates allocate nothing themselves. The number depends on the
    /// optimisation level.
    #[cfg(feature = "fault-injection")]
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::integer_division,
        clippy::unwrap_used,
        reason = "a count that does not add up fails the test"
    )]
    pub(crate) fn requests_without_seam<T>(
        drop_object: impl FnOnce(),
        call: impl FnOnce() -> T,
    ) -> (T, usize) {
        use oxicrypt_sha::seam::{Wipe, wipes};
        let wiped = || usize::try_from(wipes(Wipe::Object)).unwrap();
        let before = wiped();
        arm();
        drop_object();
        let (requests, objects) = (disarm().requests, wiped() - before);
        assert_eq!(
            requests % objects,
            0,
            "the seam's requests differ by object"
        );
        let per_object = requests / objects;

        let before = wiped();
        arm();
        let returned = call();
        let requests = disarm().requests;
        let seam = (wiped() - before) * per_object;
        (returned, requests.checked_sub(seam).unwrap())
    }

    /// Reads the allocation at `ptr` when this thread releases it. Its free
    /// path must write every byte before the release.
    #[cfg(feature = "fault-injection")]
    pub(crate) fn watch(ptr: *mut u8) {
        WATCHED_WAS_ZERO.set(None);
        WATCHED.set(ptr);
    }

    /// Whether the allocation [`watch`] named was all zero at its release, or
    /// `None` when it has not been released. Watches nothing from here on.
    #[cfg(feature = "fault-injection")]
    pub(crate) fn watched_was_zero() -> Option<bool> {
        WATCHED.set(std::ptr::null_mut());
        WATCHED_WAS_ZERO.replace(None)
    }

    /// Refuses, once, the request this thread makes after `skip` others.
    pub(crate) fn refuse_after(skip: usize) {
        REFUSE_AFTER.set(Some(skip));
    }

    /// Whether the request [`refuse_after`] chose has been made and refused
    /// on this thread. Chooses none from here on.
    pub(crate) fn was_refused() -> bool {
        REFUSE_AFTER.replace(None).is_none()
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use crate::error::OxiResult as R;
    use crate::rbg::WRITES_BEFORE_REFUSAL;
    use core::ffi::c_int;

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// The byte every output buffer is filled with before a call.
    const FILL: u8 = 0xA5;

    /// Bytes past the output that must keep their fill.
    const GUARD: usize = 16;

    /// The output length of the short calls.
    const LEN: usize = 64;

    /// Makes the module operational.
    fn setup() {
        match oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
    }

    /// One call of one function into `out` for the given output length, with
    /// inputs inside its domain. The HKDF-Extract calls take no length.
    type Call = fn(*mut u8, usize) -> c_int;

    const PASSWORD: [u8; 10] = [0x31; 10];
    const SALT: [u8; 16] = [0x32; 16];
    const KEY: [u8; 14] = [0x33; 14];
    const IV: [u8; 64] = [0x34; 64];
    const LABEL: &[u8] = b"label";
    const CONTEXT: &[u8] = b"context";

    macro_rules! hkdf_call {
        ($f:path) => {
            |out, len| {
                // SAFETY: each input is a constant of the length passed, and
                // `out` holds `len` writable bytes.
                unsafe {
                    $f(
                        SALT.as_ptr(),
                        16,
                        KEY.as_ptr(),
                        14,
                        LABEL.as_ptr(),
                        5,
                        out,
                        len,
                    )
                }
            }
        };
    }
    macro_rules! pbkdf2_call {
        ($f:path) => {
            |out, len| {
                // SAFETY: as for `hkdf_call`.
                unsafe { $f(PASSWORD.as_ptr(), 10, SALT.as_ptr(), 16, 1_000, out, len) }
            }
        };
    }
    macro_rules! kbkdf_call {
        ($f:path) => {
            |out, len| {
                // SAFETY: as for `hkdf_call`.
                unsafe {
                    $f(
                        KEY.as_ptr(),
                        14,
                        LABEL.as_ptr(),
                        5,
                        CONTEXT.as_ptr(),
                        7,
                        out,
                        len,
                    )
                }
            }
        };
    }
    macro_rules! feedback_call {
        ($f:path, $h:expr) => {
            |out, len| {
                // SAFETY: as for `hkdf_call`; `IV` holds at least `$h` bytes.
                unsafe {
                    $f(
                        KEY.as_ptr(),
                        14,
                        IV.as_ptr(),
                        $h,
                        LABEL.as_ptr(),
                        5,
                        CONTEXT.as_ptr(),
                        7,
                        out,
                        len,
                    )
                }
            }
        };
    }

    const CALLS: [(&str, Call); 15] = [
        ("oxi_hkdf_sha256", hkdf_call!(crate::oxi_hkdf_sha256)),
        ("oxi_hkdf_sha384", hkdf_call!(crate::oxi_hkdf_sha384)),
        ("oxi_hkdf_sha512", hkdf_call!(crate::oxi_hkdf_sha512)),
        (
            "oxi_pbkdf2_hmac_sha256",
            pbkdf2_call!(crate::oxi_pbkdf2_hmac_sha256),
        ),
        (
            "oxi_pbkdf2_hmac_sha384",
            pbkdf2_call!(crate::oxi_pbkdf2_hmac_sha384),
        ),
        (
            "oxi_pbkdf2_hmac_sha512",
            pbkdf2_call!(crate::oxi_pbkdf2_hmac_sha512),
        ),
        (
            "oxi_kbkdf_counter_hmac_sha256",
            kbkdf_call!(crate::oxi_kbkdf_counter_hmac_sha256),
        ),
        (
            "oxi_kbkdf_counter_hmac_sha384",
            kbkdf_call!(crate::oxi_kbkdf_counter_hmac_sha384),
        ),
        (
            "oxi_kbkdf_counter_hmac_sha512",
            kbkdf_call!(crate::oxi_kbkdf_counter_hmac_sha512),
        ),
        (
            "oxi_kbkdf_feedback_hmac_sha256",
            feedback_call!(crate::oxi_kbkdf_feedback_hmac_sha256, 32),
        ),
        (
            "oxi_kbkdf_feedback_hmac_sha384",
            feedback_call!(crate::oxi_kbkdf_feedback_hmac_sha384, 48),
        ),
        (
            "oxi_kbkdf_feedback_hmac_sha512",
            feedback_call!(crate::oxi_kbkdf_feedback_hmac_sha512, 64),
        ),
        (
            "oxi_kbkdf_double_pipeline_hmac_sha256",
            kbkdf_call!(crate::oxi_kbkdf_double_pipeline_hmac_sha256),
        ),
        (
            "oxi_kbkdf_double_pipeline_hmac_sha384",
            kbkdf_call!(crate::oxi_kbkdf_double_pipeline_hmac_sha384),
        ),
        (
            "oxi_kbkdf_double_pipeline_hmac_sha512",
            kbkdf_call!(crate::oxi_kbkdf_double_pipeline_hmac_sha512),
        ),
    ];

    /// The PRK every HKDF-Expand call reads.
    const PRK: [u8; 64] = [0x35; 64];

    macro_rules! extract_call {
        ($f:path) => {
            |out, _len| {
                // SAFETY: as for `hkdf_call`; `out` holds at least the PRK's
                // length.
                unsafe { $f(SALT.as_ptr(), 16, KEY.as_ptr(), 14, out) }
            }
        };
    }
    macro_rules! expand_call {
        ($f:path) => {
            |out, len| {
                // SAFETY: as for `hkdf_call`; `PRK` holds at least the PRK
                // length of every hash.
                unsafe { $f(PRK.as_ptr(), LABEL.as_ptr(), 5, out, len) }
            }
        };
    }

    /// The four SHA-256 and SHA-384 HKDF-Extract and HKDF-Expand functions,
    /// each with its output length. The two SHA-512 functions derive nothing
    /// and never reach a copy.
    const EXTRACT_EXPAND_CALLS: [(&str, usize, Call); 4] = [
        (
            "oxi_hkdf_sha256_extract",
            32,
            extract_call!(crate::oxi_hkdf_sha256_extract),
        ),
        (
            "oxi_hkdf_sha256_expand",
            LEN,
            expand_call!(crate::oxi_hkdf_sha256_expand),
        ),
        (
            "oxi_hkdf_sha384_extract",
            48,
            extract_call!(crate::oxi_hkdf_sha384_extract),
        ),
        (
            "oxi_hkdf_sha384_expand",
            LEN,
            expand_call!(crate::oxi_hkdf_sha384_expand),
        ),
    ];

    /// When the state check before the copy refuses it, each of the 19 KDF
    /// functions, the fifteen of `CALLS` and the four SHA-256 and SHA-384
    /// HKDF-Extract and HKDF-Expand functions, returns `NotOperational = 1` and its output
    /// holds zeros for its full length; with no refusal, the same call writes
    /// its output. Either way nothing past the output is written.
    #[test]
    fn kdf_copy_refused_zeroes_output() {
        setup();
        let calls: Vec<(&str, usize, Call)> = CALLS
            .iter()
            .map(|&(name, call)| (name, LEN, call))
            .chain(EXTRACT_EXPAND_CALLS)
            .collect();
        assert_eq!(calls.len(), 19, "CALLS and four extract and expand calls");
        let mut ran = 0_usize;
        for refused in [true, false] {
            for &(name, len, call) in &calls {
                let mut buf = [FILL; LEN + GUARD];
                WRITES_BEFORE_REFUSAL.set(refused.then_some(0));
                let code = call(buf.as_mut_ptr(), len);
                let left = WRITES_BEFORE_REFUSAL.replace(None);
                let (out, guard) = buf.split_at(len);
                assert!(
                    guard.iter().all(|&b| b == FILL),
                    "{name}: bytes past the output were written"
                );
                if refused {
                    assert_eq!(code, R::NotOperational as c_int, "{name}");
                    assert_eq!(left, None, "{name}: the refusal was not reached");
                    assert!(
                        out.iter().all(|&b| b == 0),
                        "{name}: the output was not zeroed: {out:?}"
                    );
                } else {
                    assert_eq!(code, R::Ok as c_int, "{name}");
                    assert!(
                        out.iter().any(|&b| b != FILL && b != 0),
                        "{name}: the control wrote no output"
                    );
                }
                ran += 1;
            }
        }
        assert_eq!(ran, 38, "not every case ran");
        // The same refusal at the longest output of each function of `CALLS`
        // zeroes the whole output.
        let mut long = 0_usize;
        for (name, call) in CALLS {
            let max = max_len(name);
            let mut buf = vec![FILL; max + GUARD];
            WRITES_BEFORE_REFUSAL.set(Some(0));
            let code = call(buf.as_mut_ptr(), max);
            let left = WRITES_BEFORE_REFUSAL.replace(None);
            let (out, guard) = buf.split_at(max);
            assert_eq!(code, R::NotOperational as c_int, "{name} at {max}");
            assert_eq!(left, None, "{name} at {max}: the refusal was not reached");
            assert!(
                guard.iter().all(|&b| b == FILL),
                "{name} at {max}: bytes past the output were written"
            );
            assert!(
                out.iter().all(|&b| b == 0),
                "{name} at {max}: the output was not zeroed for its full length"
            );
            long += 1;
        }
        assert_eq!(long, 15, "not every long case ran");
    }

    /// The longest output of the function named `name`, in bytes: 255 hash
    /// lengths for HKDF, 16,320 for PBKDF2 and SP 800-108.
    fn max_len(name: &str) -> usize {
        match name {
            "oxi_hkdf_sha256" => 255 * 32,
            "oxi_hkdf_sha384" => 255 * 48,
            "oxi_hkdf_sha512" => 255 * 64,
            _ => super::KDF_MAX_OUT_LEN,
        }
    }

    /// When the HKDF-Extract derivation fails after admission, the extract
    /// body returns the mapped code and `prk_out` holds zeros for its `L`
    /// bytes, whatever the derivation wrote into this crate's buffer.
    #[test]
    fn hkdf_extract_failure_zeroes_prk_out() {
        use oxicrypt_kdf::KdfError;
        use oxicrypt_module::Service;
        /// One failing extract of `L` bytes into a filled buffer: its code,
        /// and whether the output is all zero and the guard untouched.
        fn run<const L: usize>(service: Service, e: KdfError) -> (c_int, bool, bool) {
            let mut buf = [FILL; LEN + GUARD];
            // SAFETY: each input is a constant of the length passed, and
            // `buf` holds more than `L` writable bytes.
            let code = unsafe {
                crate::hkdf_extract_symbol::<L>(
                    SALT.as_ptr(),
                    16,
                    KEY.as_ptr(),
                    14,
                    buf.as_mut_ptr(),
                    service,
                    |_, _, prk: &mut [u8; L]| {
                        prk.fill(0x5A);
                        Err(e)
                    },
                )
            };
            let (out, guard) = buf.split_at(L);
            (
                code,
                out.iter().all(|&b| b == 0),
                guard.iter().all(|&b| b == FILL),
            )
        }
        setup();
        let not_operational = || {
            KdfError::Module(oxicrypt_module::Error::NotOperational {
                current: oxicrypt_module::State::Error,
            })
        };
        let cases = [
            (
                "SHA-256",
                run::<32>(Service::Tls13KdfSha256, not_operational()),
            ),
            (
                "SHA-384",
                run::<48>(Service::Tls13KdfSha384, not_operational()),
            ),
            (
                "SHA-256, a PRF error",
                run::<32>(Service::Tls13KdfSha256, KdfError::OutputTooLong),
            ),
        ];
        for (i, (name, (code, zeroed, guarded))) in cases.iter().enumerate() {
            let want = if i == 2 {
                R::OutputTooLong
            } else {
                R::NotOperational
            };
            assert_eq!(*code, want as c_int, "{name}");
            assert!(zeroed, "{name}: prk_out was not zeroed");
            assert!(guarded, "{name}: bytes past prk_out were written");
        }
        assert_eq!(cases.len(), 3);
    }

    /// The body of the function `name` in `src`, from its `fn` to the first
    /// closing brace at the start of a line.
    fn fn_body<'a>(src: &'a str, name: &str) -> Option<&'a str> {
        let start = [format!("fn {name}("), format!("fn {name}<")]
            .iter()
            .find_map(|head| src.find(head.as_str()))?;
        let body = &src[start..];
        Some(&body[..body.find("\n}\n").unwrap_or(body.len())])
    }

    /// Whether the body of the function `name` in `src` refuses an
    /// `okm_len` of its stage cap or more with `OutputTooLong` after the
    /// checks that end in `admit` and before `staged_output`.
    fn length_refused_after_admit(src: &str, name: &str) -> bool {
        let Some(body) = fn_body(src, name) else {
            return false;
        };
        let at = |needle: &str| body.find(needle);
        match (
            at("hkdf_expand_checks::<"),
            at("if okm_len >= cap"),
            at("return R::OutputTooLong as c_int;"),
            at("staged_output("),
        ) {
            (Some(a), Some(c), Some(r), Some(s)) => a < c && c < r && r < s,
            _ => false,
        }
    }

    /// The SHA-256 and SHA-384 HKDF-Expand functions refuse an over-long
    /// `okm_len` right after `admit`, before staging, so a module that
    /// leaves the operational state after admission returns
    /// `OutputTooLong = 12` with `okm_out` untouched or `NotOperational = 1`
    /// with it zeroed, never 1 with it untouched. No seam changes the module
    /// state between the two checks, so the order is read from the source:
    /// each of the two calls
    /// `hkdf_expand_symbol`, whose checks end in `admit` and which refuses
    /// the length after them and before staging.
    #[test]
    fn hkdf_expand_refuses_length_after_admit() {
        let src = include_str!("lib.rs");
        let names = ["oxi_hkdf_sha256_expand", "oxi_hkdf_sha384_expand"];
        for name in names {
            assert!(
                fn_body(src, name).is_some_and(|b| b.contains("hkdf_expand_symbol::<")),
                "{name}: does not call hkdf_expand_symbol"
            );
        }
        assert_eq!(names.len(), 2);
        assert!(
            fn_body(src, "hkdf_expand_checks")
                .is_some_and(|b| b.trim_end().ends_with("pq::admit(service)")),
            "hkdf_expand_checks does not end in admit"
        );
        assert!(
            length_refused_after_admit(src, "hkdf_expand_symbol"),
            "hkdf_expand_symbol: no OutputTooLong refusal between admit and staging"
        );
        // Positive controls: the refusal after staging, the refusal missing,
        // and a missing function are each refused.
        let late = "fn f<const L: usize>(\n) -> c_int {\n    hkdf_expand_checks::<L>(s);\n    \
                    staged_output(o);\n    if okm_len >= cap {\n        \
                    return R::OutputTooLong as c_int;\n    }\n}\n";
        assert!(!length_refused_after_admit(late, "f"));
        let missing = "fn f<const L: usize>(\n) -> c_int {\n    hkdf_expand_checks::<L>(s);\n    \
                       staged_output(o);\n}\n";
        assert!(!length_refused_after_admit(missing, "f"));
        assert!(!length_refused_after_admit(src, "oxi_hkdf_sha1_expand"));
        let good = "fn f<const L: usize>(\n) -> c_int {\n    hkdf_expand_checks::<L>(s);\n    \
                    if okm_len >= cap {\n        \
                    return R::OutputTooLong as c_int;\n    }\n    staged_output(o);\n}\n";
        assert!(length_refused_after_admit(good, "f"));
    }

    /// An input check (check 5) is made before the output length (check 6):
    /// a call that fails both returns `InvalidInput = 5`, one per family.
    #[test]
    fn input_checks_come_before_the_output_length() {
        setup();
        let mut out = vec![FILL; super::KDF_MAX_OUT_LEN + 1];
        let over = super::KDF_MAX_OUT_LEN + 1;
        let o = out.as_mut_ptr();
        // SAFETY: each input is a constant at least as long as the length
        // passed, and `out` holds `over` writable bytes, more than any of
        // these calls may write.
        let codes = unsafe {
            [
                (
                    "HKDF, ikm_len 0, okm_len 255 × 32 + 1",
                    crate::oxi_hkdf_sha256(
                        SALT.as_ptr(),
                        16,
                        KEY.as_ptr(),
                        0,
                        LABEL.as_ptr(),
                        5,
                        o,
                        255 * 32 + 1,
                    ),
                ),
                (
                    "PBKDF2, password_len 9, key_len 16,321",
                    crate::oxi_pbkdf2_hmac_sha256(
                        PASSWORD.as_ptr(),
                        9,
                        SALT.as_ptr(),
                        16,
                        1_000,
                        o,
                        over,
                    ),
                ),
                (
                    "counter, key_len 13, out_len 16,321",
                    crate::oxi_kbkdf_counter_hmac_sha256(
                        KEY.as_ptr(),
                        13,
                        LABEL.as_ptr(),
                        5,
                        CONTEXT.as_ptr(),
                        7,
                        o,
                        over,
                    ),
                ),
                (
                    "feedback, iv_len 31, out_len 16,321",
                    crate::oxi_kbkdf_feedback_hmac_sha256(
                        KEY.as_ptr(),
                        14,
                        IV.as_ptr(),
                        31,
                        LABEL.as_ptr(),
                        5,
                        CONTEXT.as_ptr(),
                        7,
                        o,
                        over,
                    ),
                ),
                (
                    "double pipeline, label with 0x00, out_len 16,321",
                    crate::oxi_kbkdf_double_pipeline_hmac_sha256(
                        KEY.as_ptr(),
                        14,
                        b"la\0el".as_ptr(),
                        5,
                        CONTEXT.as_ptr(),
                        7,
                        o,
                        over,
                    ),
                ),
            ]
        };
        assert_eq!(codes.len(), 5, "one case per family");
        for (case, code) in codes {
            assert_eq!(code, R::InvalidInput as c_int, "{case}");
        }
        assert!(out.iter().all(|&b| b == FILL), "a refusal wrote the output");
    }

    use super::counting;

    /// Each function of `CALLS` refuses an output one byte over its maximum with
    /// `OutputTooLong = 12` before it allocates anything; at its maximum the
    /// same call allocates at least the output.
    #[test]
    fn over_long_output_is_refused_before_any_allocation() {
        setup();
        let mut ran = 0_usize;
        for (name, call) in CALLS {
            let max = max_len(name);
            let mut buf = vec![FILL; max + 1];
            counting::arm();
            let code = call(buf.as_mut_ptr(), max);
            let at_max = counting::disarm().bytes;
            assert_eq!(code, R::Ok as c_int, "{name} at {max}");
            assert!(
                at_max >= max,
                "{name}: the control allocated {at_max} bytes at {max}"
            );
            buf.fill(FILL);
            counting::arm();
            let code = call(buf.as_mut_ptr(), max + 1);
            let over = counting::disarm().bytes;
            assert_eq!(code, R::OutputTooLong as c_int, "{name} at {}", max + 1);
            assert_eq!(over, 0, "{name}: allocated {over} bytes before refusing");
            assert!(buf.iter().all(|&b| b == FILL), "{name}: the refusal wrote");
            ran += 1;
        }
        assert_eq!(ran, 15, "not every function ran");
    }
}
