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
//! None of these writes to the output or allocates. The derivation then runs
//! into a module buffer of at most [`KDF_MAX_OUT_LEN`] bytes, which is copied
//! to the caller only on success, after the module state is checked again. A
//! copy refused because the module left the operational state returns
//! `NotOperational = 1` and leaves the output zeroized for its full length
//! (`kdf_copy_refused_zeroes_output`). A failed derivation takes the same
//! path through `staged_output`, which zeroizes the output after any failed
//! fill (`staged_output_failed_fill_zeroizes_len_bytes`).

use crate::aes::{disjoint, input, span};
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
const fn hkdf_max_out_len(l: usize) -> usize {
    l.saturating_mul(255)
}

/// Check 6 against `max`, then the derivation into a buffer staged at one
/// byte over `max`.
///
/// # Safety
///
/// `out` must have passed checks 1 and 2 and be valid for writes of `len`
/// bytes.
unsafe fn staged(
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
        span(salt, salt_len, false)?,
        span(ikm, ikm_len, false)?,
        span(info, info_len, false)?,
        span(okm_out, okm_len, true)?,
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
        span(password, password_len, false)?,
        span(salt, salt_len, false)?,
        span(key_out, key_len, true)?,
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
        span(key, key_len, false)?,
        span(iv, iv_len, false)?,
        span(label, label_len, false)?,
        span(context, context_len, false)?,
        span(out, out_len, true)?,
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

    /// The output length of every call.
    const LEN: usize = 64;

    /// Makes the module operational.
    fn setup() {
        match oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
    }

    /// One call of one function into `out`, with inputs inside its domain.
    type Call = fn(*mut u8) -> c_int;

    const PASSWORD: [u8; 10] = [0x31; 10];
    const SALT: [u8; 16] = [0x32; 16];
    const KEY: [u8; 14] = [0x33; 14];
    const IV: [u8; 64] = [0x34; 64];
    const LABEL: &[u8] = b"label";
    const CONTEXT: &[u8] = b"context";

    macro_rules! hkdf_call {
        ($f:path) => {
            |out| {
                // SAFETY: each input is a constant of the length passed, and
                // `out` holds `LEN` writable bytes.
                unsafe {
                    $f(
                        SALT.as_ptr(),
                        16,
                        KEY.as_ptr(),
                        14,
                        LABEL.as_ptr(),
                        5,
                        out,
                        LEN,
                    )
                }
            }
        };
    }
    macro_rules! pbkdf2_call {
        ($f:path) => {
            |out| {
                // SAFETY: as for `hkdf_call`.
                unsafe { $f(PASSWORD.as_ptr(), 10, SALT.as_ptr(), 16, 1_000, out, LEN) }
            }
        };
    }
    macro_rules! kbkdf_call {
        ($f:path) => {
            |out| {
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
                        LEN,
                    )
                }
            }
        };
    }
    macro_rules! feedback_call {
        ($f:path, $h:expr) => {
            |out| {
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
                        LEN,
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

    /// When the state check before the copy refuses it, each of the fifteen
    /// functions returns `NotOperational = 1` and its output holds zeros for
    /// its full length; with no refusal, the same call writes its output.
    /// Either way nothing past the output is written.
    #[test]
    fn kdf_copy_refused_zeroes_output() {
        setup();
        let mut ran = 0_usize;
        for refused in [true, false] {
            for (name, call) in CALLS {
                let mut buf = [FILL; LEN + GUARD];
                WRITES_BEFORE_REFUSAL.set(refused.then_some(0));
                let code = call(buf.as_mut_ptr());
                let left = WRITES_BEFORE_REFUSAL.replace(None);
                let (out, guard) = buf.split_at(LEN);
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
        assert_eq!(ran, 30, "not every case ran");
    }
}
