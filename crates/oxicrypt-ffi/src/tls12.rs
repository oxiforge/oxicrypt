//! The bodies of the TLS 1.2 key derivation symbols, shared by the three
//! hashes. Each makes these checks in this order, and the first that fails
//! decides the result:
//!
//! 1. Each pointer, in parameter order: a NULL fixed-size pointer, or a
//!    NULL `pre_master_secret` or `key_block_out` with a non-zero length,
//!    returns `NullPointer = 10`; a range that runs past the top of the
//!    address space, or a length above `isize::MAX`, returns
//!    `InvalidInput = 5`.
//! 2. An output that shares a byte with an input returns `InvalidInput = 5`.
//! 3. A module that is not operational returns `NotOperational = 1`.
//! 4. A service the active profile does not admit returns
//!    `AlgorithmRestricted = 6`.
//! 5. An empty pre-master secret, or a key block of 0 or more than 256
//!    bytes, returns `InvalidInput = 5`.
//!
//! None of these writes to the output. The derivation then runs into a
//! staging buffer of this crate, outside the module boundary, which is copied to the caller only on success, after the
//! module state is checked again. A copy refused because the module left the
//! operational state returns `NotOperational = 1` and leaves the output
//! zeroized for its full length (`tls12_copy_refused_zeroes_output`). A
//! failed derivation takes the same path through `staged_output`, which
//! zeroizes the output after any failed fill
//! (`staged_output_failed_fill_zeroizes_len_bytes`); the code it returns
//! there is unproven.

use crate::aes::{disjoint, input, span};
use crate::error::{OxiResult as R, status_module};
use crate::pq::{admit, array};
use core::ffi::c_int;
use oxicrypt_tls_kdf::{MASTER_SECRET_LEN, Tls12Prf};

/// The longest key block, in bytes: twice the 128 bytes RFC 5246 §6.3 names
/// as the most any of its cipher suites requires, the bound
/// `oxicrypt_tls_kdf::tls12_key_expansion` applies.
const KEY_BLOCK_MAX_LEN: usize = 256;

/// Checks 1 to 5 for [`extended_master_secret`].
fn extended_master_secret_checks<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: *const u8,
    pre_master_secret_len: usize,
    session_hash: *const u8,
    master_secret_out: *mut u8,
) -> Result<(), R> {
    disjoint(&[
        span(pre_master_secret, pre_master_secret_len, false)?,
        span(session_hash, L, false)?,
        span(master_secret_out, MASTER_SECRET_LEN, true)?,
    ])?;
    admit(P::SERVICE)?;
    if pre_master_secret_len == 0 {
        return Err(R::InvalidInput);
    }
    Ok(())
}

/// The extended master secret (RFC 7627 §4) under `P`, written to
/// `master_secret_out`.
///
/// # Safety
///
/// `pre_master_secret` must be NULL or valid for reads of
/// `pre_master_secret_len` bytes; `session_hash` NULL or valid for reads of
/// `L` bytes; `master_secret_out` NULL or valid for writes of 48 bytes.
pub(crate) unsafe fn extended_master_secret<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: *const u8,
    pre_master_secret_len: usize,
    session_hash: *const u8,
    master_secret_out: *mut u8,
) -> c_int {
    if let Err(e) = extended_master_secret_checks::<P, L>(
        pre_master_secret,
        pre_master_secret_len,
        session_hash,
        master_secret_out,
    ) {
        return e as c_int;
    }
    // SAFETY: both inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with the output;
    // each is valid for its length by contract.
    let (pre_master_secret, session_hash) = unsafe {
        (
            input(pre_master_secret, pre_master_secret_len),
            input(session_hash, L),
        )
    };
    let Ok(session_hash) = array::<L>(session_hash) else {
        return R::Internal as c_int;
    };
    // SAFETY: `master_secret_out` passed `span` above, so it is non-NULL; it
    // is valid for writes of 48 bytes by contract and shares no byte with an
    // input.
    unsafe {
        crate::staged_output(
            master_secret_out,
            MASTER_SECRET_LEN,
            MASTER_SECRET_LEN.saturating_add(1),
            |staged| {
                let Ok(staged) = <&mut [u8; MASTER_SECRET_LEN]>::try_from(staged) else {
                    return R::Internal as c_int;
                };
                status_module(oxicrypt_tls_kdf::tls12_extended_master_secret::<P, L>(
                    pre_master_secret,
                    session_hash,
                    staged,
                ))
            },
        )
    }
}

/// Checks 1 to 5 for [`key_expansion`].
fn key_expansion_checks<P: Tls12Prf<L>, const L: usize>(
    master_secret: *const u8,
    server_random: *const u8,
    client_random: *const u8,
    key_block_out: *mut u8,
    key_block_len: usize,
) -> Result<(), R> {
    disjoint(&[
        span(master_secret, MASTER_SECRET_LEN, false)?,
        span(server_random, 32, false)?,
        span(client_random, 32, false)?,
        span(key_block_out, key_block_len, true)?,
    ])?;
    admit(P::SERVICE)?;
    if key_block_len == 0 || key_block_len > KEY_BLOCK_MAX_LEN {
        return Err(R::InvalidInput);
    }
    Ok(())
}

/// The key block (RFC 5246 §6.3) under `P`, `key_block_len` bytes written to
/// `key_block_out`.
///
/// # Safety
///
/// `master_secret` must be NULL or valid for reads of 48 bytes;
/// `server_random` and `client_random` NULL or valid for reads of 32 bytes;
/// `key_block_out` NULL or valid for writes of `key_block_len` bytes.
pub(crate) unsafe fn key_expansion<P: Tls12Prf<L>, const L: usize>(
    master_secret: *const u8,
    server_random: *const u8,
    client_random: *const u8,
    key_block_out: *mut u8,
    key_block_len: usize,
) -> c_int {
    if let Err(e) = key_expansion_checks::<P, L>(
        master_secret,
        server_random,
        client_random,
        key_block_out,
        key_block_len,
    ) {
        return e as c_int;
    }
    // SAFETY: the three inputs passed `span` and `disjoint` above, so each is
    // non-NULL and shares no byte with the output; each is valid for its
    // length by contract.
    let inputs = unsafe {
        (
            array::<MASTER_SECRET_LEN>(input(master_secret, MASTER_SECRET_LEN)),
            array::<32>(input(server_random, 32)),
            array::<32>(input(client_random, 32)),
        )
    };
    let (Ok(master_secret), Ok(server_random), Ok(client_random)) = inputs else {
        return R::Internal as c_int;
    };
    // SAFETY: `key_block_out` passed `span` above, so it is non-NULL for its
    // non-zero length; it is valid for writes of `key_block_len` bytes by
    // contract and shares no byte with an input.
    unsafe {
        crate::staged_output(
            key_block_out,
            key_block_len,
            KEY_BLOCK_MAX_LEN.saturating_add(1),
            |staged| {
                status_module(oxicrypt_tls_kdf::tls12_key_expansion::<P, L>(
                    master_secret,
                    server_random,
                    client_random,
                    staged,
                ))
            },
        )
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

    /// Makes the module operational.
    fn setup() {
        match oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
    }

    type MasterSecret = unsafe extern "C" fn(*const u8, usize, *const u8, *mut u8) -> c_int;
    type KeyExpansion =
        unsafe extern "C" fn(*const u8, *const u8, *const u8, *mut u8, usize) -> c_int;

    const MASTER_SECRETS: [(&str, MasterSecret); 3] = [
        (
            "oxi_tls12_extended_master_secret_sha256",
            crate::oxi_tls12_extended_master_secret_sha256,
        ),
        (
            "oxi_tls12_extended_master_secret_sha384",
            crate::oxi_tls12_extended_master_secret_sha384,
        ),
        (
            "oxi_tls12_extended_master_secret_sha512",
            crate::oxi_tls12_extended_master_secret_sha512,
        ),
    ];

    const KEY_EXPANSIONS: [(&str, KeyExpansion); 3] = [
        (
            "oxi_tls12_key_expansion_sha256",
            crate::oxi_tls12_key_expansion_sha256,
        ),
        (
            "oxi_tls12_key_expansion_sha384",
            crate::oxi_tls12_key_expansion_sha384,
        ),
        (
            "oxi_tls12_key_expansion_sha512",
            crate::oxi_tls12_key_expansion_sha512,
        ),
    ];

    /// The output of `len` bytes at the start of `buf` after a call: zeros
    /// when the copy was refused, derived bytes otherwise, and the guard
    /// after it holding its fill either way. `left` is what the call left of
    /// the refusal it was given; a refusal it reached leaves nothing.
    fn check(name: &str, refused: bool, left: Option<u32>, code: c_int, buf: &[u8], len: usize) {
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
    }

    /// When the state check before the copy refuses it, each function
    /// returns `NotOperational = 1` and its output holds zeros for its full
    /// length; with no refusal, the same call writes its output. Either way a
    /// key expansion leaves `master_secret` as it was passed.
    #[test]
    fn tls12_copy_refused_zeroes_output() {
        setup();
        let pre_master_secret = [0x11_u8; 48];
        let session_hash = [0x22_u8; 64];
        let mut master_secret = [0x33_u8; 48];
        let server_random = [0x44_u8; 32];
        let client_random = [0x55_u8; 32];
        let mut ran = 0_usize;
        for refused in [true, false] {
            for (name, f) in MASTER_SECRETS {
                let mut buf = [FILL; 48 + GUARD];
                WRITES_BEFORE_REFUSAL.set(refused.then_some(0));
                // SAFETY: each input is a local at least as long as the
                // function reads, and `buf` holds the 48 bytes it writes.
                let code = unsafe {
                    f(
                        pre_master_secret.as_ptr(),
                        pre_master_secret.len(),
                        session_hash.as_ptr(),
                        buf.as_mut_ptr(),
                    )
                };
                let left = WRITES_BEFORE_REFUSAL.replace(None);
                check(name, refused, left, code, &buf, 48);
                ran += 1;
            }
            for (name, f) in KEY_EXPANSIONS {
                for len in [1_usize, 64, 256] {
                    let mut buf = [FILL; 256 + GUARD];
                    WRITES_BEFORE_REFUSAL.set(refused.then_some(0));
                    // SAFETY: each input is a local of the length the
                    // function reads, and `buf` holds at least `len` bytes.
                    // `master_secret` is passed from a mutable borrow, so a
                    // write through it would be seen by the assertion below.
                    let code = unsafe {
                        f(
                            master_secret.as_mut_ptr().cast_const(),
                            server_random.as_ptr(),
                            client_random.as_ptr(),
                            buf.as_mut_ptr(),
                            len,
                        )
                    };
                    let left = WRITES_BEFORE_REFUSAL.replace(None);
                    check(name, refused, left, code, &buf, len);
                    assert_eq!(
                        master_secret, [0x33_u8; 48],
                        "{name}: master_secret changed"
                    );
                    ran += 1;
                }
            }
        }
        assert_eq!(ran, 24, "not every case ran");
    }
}
