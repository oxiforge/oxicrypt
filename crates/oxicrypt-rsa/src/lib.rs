//! RSA signature generation, verification, and key generation
//! per FIPS 186-5 / RFC 8017.
//!
//! RSA-2048, RSA-3072, and RSA-4096 are fully implemented end-to-end:
//! PKCS#1 v1.5 sign/verify, PSS sign/verify, OAEP encrypt/decrypt,
//! and key generation with CRT components. Each width has its own
//! validated private-key handle ([`RsaPrivateKey2048`],
//! [`rsa3072::RsaPrivateKey3072`], [`rsa4096::RsaPrivateKey4096`])
//! that runs a FIPS 140-3 IG 10.3.A pairwise consistency test on
//! construction and selects the CRT sign path with Bellcore
//! verify-after-sign when CRT material is present.
//!
//! # Approved services
//!
//! | Service | Spec | Entry point |
//! |---------|------|-------------|
//! | RSASSA-PKCS1-v1_5 verify, SHA-256, SHA-384 or SHA-512 | FIPS 186-5 §5.4 / RFC 8017 §8.2 | [`pkcs1_v15_verify_2048`], [`pkcs1_v15_verify_3072`], [`pkcs1_v15_verify_4096`] |
//! | RSASSA-PKCS1-v1_5 sign, SHA-256   | FIPS 186-5 §5.4 / RFC 8017 §8.2 | [`RsaPrivateKey2048::sign_pkcs1_v15_sha256`] |
//! | RSASSA-PSS verify, SHA-256, SHA-384 or SHA-512, MGF1 with the same hash | FIPS 186-5 §5.4 / RFC 8017 §8.1 | [`pss_verify_2048`], [`pss_verify_3072`], [`pss_verify_4096`] |
//! | RSASSA-PSS sign, SHA-256, MGF1    | FIPS 186-5 §5.4 / RFC 8017 §8.1 | [`RsaPrivateKey2048::sign_pss_sha256_with_salt`] and [`RsaPrivateKey2048::sign_pss_sha256`] |
//! | RSA key generation                | FIPS 186-5 §A.1.3 / §B.3.1      | [`RsaPrivateKey2048::generate`] |
//! | RSA CRT sign w/ Bellcore check    | FIPS 186-5 §5.4                 | [`RsaPrivateKey2048::from_components_crt`] |
//! | RSAES-OAEP encrypt and decrypt, SHA-256 | SP 800-56Br2 / RFC 8017 §7.1 | [`rsa_oaep_encrypt_2048_sha256`], [`RsaPrivateKey2048::decrypt_oaep_sha256`] |
//!
//! The signing, key generation and OAEP rows are for 2048 bits. Those for
//! 3072 and 4096 bits are in [`rsa3072`] and [`rsa4096`].
//!
//! ```rust
//! # fn sign_and_verify(n_bytes: [u8; 256], d_bytes: [u8; 256]) -> Result<(), oxicrypt_module::Error> {
//! use oxicrypt_rsa::{RsaHash, RsaPrivateKey2048, SignatureError, pkcs1_v15_verify_2048};
//!
//! // Import a key (runs pairwise consistency test on construction)
//! let key = RsaPrivateKey2048::from_components(&n_bytes, 65537, &d_bytes)?;
//!
//! // Sign with PKCS#1 v1.5
//! let signature = key.sign_pkcs1_v15_sha256(b"message to sign")?;  // [u8; 256]
//!
//! // Verify (standalone function, only needs public key)
//! let (n, e) = (key.modulus_bytes()?, key.public_exponent()?);
//! match pkcs1_v15_verify_2048(RsaHash::Sha256, n, e, b"message to sign", &signature) {
//!     Ok(()) => { /* the signature is valid */ }
//!     Err(SignatureError::Mismatch) => { /* reject the message */ }
//!     // The module refused the call: InvalidInput for an invalid modulus or
//!     // exponent or a signature not below the modulus, NotOperational after a
//!     // failure. Reject the message here too.
//!     Err(e) => { /* reject the message and report e */ }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! A verification takes the hash as an [`RsaHash`], and each scheme, size
//! and hash is a service of its own. It returns `Ok(())` for a valid
//! signature, [`SignatureError::Mismatch`] for one that does not verify and
//! [`SignatureError::Module`] for a refusal, such as a public key with an
//! even `e` or an `e` of at most 2^16. PSS verification accepts a salt of
//! exactly the hash's length.
//!
//! PSS signing uses MGF1-SHA-256 with `sLen = hLen = 32`, and `emBits` is
//! one less than the modulus size (2047, 3071 or 4095), per FIPS 186-5
//! §5.4 and RFC 8017 §9.1. A private-key handle signs in two forms: with a
//! salt that the caller supplies, so that a test can pin the signature, and
//! with a fresh salt drawn from a random bit generator.
//!
//! # FIPS 186-5 §5.1 modulus size
//!
//! `|n| ∈ {2048, 3072, 4096}` bits are accepted at the service
//! layer. Verification of legacy 1024- or 1280-bit RSA signatures
//! is outside the approved boundary and this crate deliberately has
//! no code path for it. RSA-3072 and RSA-4096 are implemented in
//! [`rsa3072`] and [`rsa4096`] respectively, sharing the same
//! `define_rsa_wide` macro for the key struct, CRT sign path,
//! Bellcore check, and all encoding variants.
//!
//! # Power-up self-tests
//!
//! [`KATS`] has four entries. The first is [`self_test`], which runs one
//! pinned PKCS#1 v1.5 sign-and-verify KAT and one pinned PSS
//! sign-and-verify KAT. Both use RSA-2048 with SHA-256, and their
//! verifications do not run the code of the public verification functions.
//! The other three run that code, one at each modulus size: each accepts a
//! signature that NIST publishes, by PKCS#1 v1.5 with SHA-256, and refuses
//! it with one bit changed.
//!
//! All four skip [`oxicrypt_module::require_operational`] so they can
//! execute while the module is still in `SelfTest`; what they run calls
//! [`oxicrypt_module::require_self_test_started`] instead. Keygen is **not** on the
//! power-up path — it is too slow in debug builds — but is
//! regression-covered by a pinned-DRBG-seed KAT in
//! [`keygen`]'s test module.
//!
//! # Testing interfaces
//!
//! `pkcs1_v15_verify_<bits>_internal` and `pss_verify_<bits>_internal`, for
//! 2048, 3072 and 4096 bits, are the six verification functions without the
//! profile gate. They exist only with the `testing-interfaces` feature, for
//! ACVP. Without the feature no block below compiles, and each is a
//! `compile_fail` test; with the feature on, as a workspace build that
//! includes the ACVP harness has it, each is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let hash = oxicrypt_rsa::RsaHash::Sha256;
//! let _ = oxicrypt_rsa::pkcs1_v15_verify_2048_internal(hash, &[1; 256], 65537, b"", &[0; 256]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let hash = oxicrypt_rsa::RsaHash::Sha256;
//! let _ = oxicrypt_rsa::pkcs1_v15_verify_3072_internal(hash, &[1; 384], 65537, b"", &[0; 384]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let hash = oxicrypt_rsa::RsaHash::Sha256;
//! let _ = oxicrypt_rsa::pkcs1_v15_verify_4096_internal(hash, &[1; 512], 65537, b"", &[0; 512]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let hash = oxicrypt_rsa::RsaHash::Sha256;
//! let _ = oxicrypt_rsa::pss_verify_2048_internal(hash, &[1; 256], 65537, b"", &[0; 256]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let hash = oxicrypt_rsa::RsaHash::Sha256;
//! let _ = oxicrypt_rsa::pss_verify_3072_internal(hash, &[1; 384], 65537, b"", &[0; 384]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let hash = oxicrypt_rsa::RsaHash::Sha256;
//! let _ = oxicrypt_rsa::pss_verify_4096_internal(hash, &[1; 512], 65537, b"", &[0; 512]);
//! ```
//!
//! # Conditional self-tests
//!
//! Every private-key handle of each width — whether constructed from
//! components via `from_components` or `from_components_crt`, or
//! freshly generated via `generate` — goes through the
//! **pairwise consistency test** (ISO/IEC 19790 §7.10.3.3, FIPS 140-3
//! IG 10.3.A) before the handle is returned: the constructor signs a
//! fixed probe message with PKCS#1 v1.5 and SHA-256 and verifies the
//! signature with the public key.
//!
//! - When `generate` fails the test, it zeroizes the key (unproven: no
//!   test observes the cleared memory), puts the module in its error
//!   state and returns
//!   `Error::ConditionalTestFailed` with the reason
//!   `RSA pairwise consistency`, for every modulus size; every service
//!   then returns `Error::NotOperational` until the process restarts.
//! - When an imported key fails it in `from_components` or
//!   `from_components_crt`, the key is rejected with
//!   `Error::InvalidInput` and the module stays operational: the
//!   components came from the caller, so the mismatch is an input
//!   error rather than a fault in the module.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! Compiles the `seam` module, for the tests of four paths.
//! `corrupt_next_pk` makes the next key generation's pairwise consistency
//! test fail, `fail_after_verification` puts the module in its error state
//! between the work of the next verification and its final state check,
//! `preset_message_len` makes the hash of the next verification count bytes
//! that were never given, and `fail_self_test` makes the next power-up
//! self-test of verification at one modulus size fail. It links `std` and
//! turns on the `fault-injection` feature of `oxicrypt-sha`. No shipped build
//! enables it.
//!
//! # Sensitive security parameters (SSPs)
//!
//! - **Public key components** (`n`, `e`) — public security parameters
//!   (PSPs).
//! - **Private exponent** (`d`) — CSP. Held inside the private-key handle
//!   of each size as a fixed-width byte array. An operation that uses it
//!   compares it with `n`, then raises to it on the Montgomery ladder of
//!   that size, such as [`mont2048::MontCtx2048::pow_secret`].
//! - **Prime factors and CRT components** (`p`, `q`, `dP`, `dQ`,
//!   `qInv`) — CSPs. Retained inside the private-key handle when
//!   the key is built through [`RsaPrivateKey2048::generate`] or
//!   [`RsaPrivateKey2048::from_components_crt`]. Used only by the
//!   CRT private-key operation, for signing and OAEP decryption;
//!   `p` and `q` enter [`mont1024::MontCtx1024`]
//!   and `dP`/`dQ` are consumed by
//!   [`mont1024::MontCtx1024::pow_secret`] under the same
//!   constant-time contract as the direct `d`-based ladder.
//! - **PSS salt and OAEP seed** — ephemeral CSPs; drawn from the
//!   random bit generator implementing [`Rbg`] that the caller passes,
//!   consumed inside a single signing or encryption operation, and
//!   dropped when the stack frame unwinds.
//!
//! The private-key handles overwrite `d` and the CRT components
//! through `oxicrypt_zeroize` on `Drop` (unproven: no test observes
//! the cleared memory). Short-lived intermediates live on the stack
//! and go away with the frame.
//!
//! # Side-channel posture
//!
//! - Non-CRT signing uses
//!   [`mont2048::MontCtx2048::pow_secret`] — a 4-bit windowed
//!   Montgomery ladder with a fixed schedule, which never branches on
//!   private-exponent bits and never indexes a table with a
//!   secret. [`mont2048`] describes the branch at the end of
//!   `mont_mul` and what is measured.
//! - CRT signing uses
//!   [`mont1024::MontCtx1024::pow_secret`] twice (once mod `p`,
//!   once mod `q`) — the same fixed-schedule 4-bit windowed ladder
//!   at 16-limb width. The Garner recombine step branches on CSP
//!   values (`y_q` against `p`, `y_p` against `y_q mod p`) and is not
//!   constant time; no timing probe covers it. The
//!   reduction of the input mod `p` and mod `q` before the ladders
//!   branches on comparisons with those secret moduli and is not
//!   constant time; no timing probe covers it.
//! - Verification uses `pow_public_u64` of the modulus size, such as
//!   `mont2048::MontCtx2048::pow_public_u64`,
//!   which is explicitly **not** constant-time in the public
//!   exponent `e`; that is acceptable because `e` is public. Its checks
//!   stop at the first that fails, on public values.
//! - Miller-Rabin during keygen uses
//!   [`mont1024::MontCtx1024::pow_public_u1024`], which is
//!   non-constant-time in the exponent, the odd part of the
//!   candidate minus one. The accepted prime goes through it too;
//!   that its timing reveals nothing about the final key is
//!   unproven.
//!
//! # FIPS module gating
//!
//! Every public service routes through
//! [`oxicrypt_module::require_operational`]. A verification holds its
//! result and reads the module state again before it returns any answer, so
//! if the module fails during the call, the answer is `NotOperational`
//! whatever the key and the signature are. The hidden `*_internal`
//! functions, for signing, encryption, decryption and RSA-2048 verification
//! with SHA-256, skip that gate so
//! [`self_test`] can run while the module is still in
//! `SelfTest`. The testing interfaces skip it too. Both return
//! `NotOperational` unless the module is
//! `Operational`, or is in `SelfTest` on the thread running the power-up
//! self-tests ([`oxicrypt_module::require_self_test_started`]). Callers in application code should never need to
//! touch the `*_internal` surface; it is `#[doc(hidden)]`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(test, feature = "fault-injection"))]
extern crate std;

#[doc(hidden)]
pub mod bigint1024;
#[doc(hidden)]
pub mod bigint1536;
#[doc(hidden)]
pub mod bigint2048;
#[doc(hidden)]
pub mod bigint3072;
#[doc(hidden)]
pub mod bigint4096;
mod bigint_impl;
#[doc(hidden)]
pub mod keygen;
#[doc(hidden)]
pub mod keygen3072;
#[doc(hidden)]
pub mod keygen4096;
mod keygen_impl;
#[doc(hidden)]
pub mod mont1024;
#[doc(hidden)]
pub mod mont1536;
#[doc(hidden)]
pub mod mont2048;
#[doc(hidden)]
pub mod mont3072;
#[doc(hidden)]
pub mod mont4096;
mod mont_impl;
#[doc(hidden)]
pub mod oaep;
#[doc(hidden)]
pub mod pkcs1_v15;
#[doc(hidden)]
pub mod pss;
pub mod rsa3072;
pub mod rsa4096;
pub mod rsa_3072_4096_stub;
mod rsa_wide_impl;
/// The test seams for key generation, verification and the power-up
/// self-tests; available with the `fault-injection` feature or in the
/// crate's own tests.
#[cfg(any(test, feature = "fault-injection"))]
pub mod seam;
mod verify;

pub use verify::{
    RsaHash, SignatureError, pkcs1_v15_verify_2048, pkcs1_v15_verify_3072, pkcs1_v15_verify_4096,
    pss_verify_2048, pss_verify_3072, pss_verify_4096,
};
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub use verify::{
    pkcs1_v15_verify_2048_internal, pkcs1_v15_verify_3072_internal, pkcs1_v15_verify_4096_internal,
    pss_verify_2048_internal, pss_verify_3072_internal, pss_verify_4096_internal,
};

/// Marks the point of a verification at which its result is held and its
/// final state check has not run. Nothing in a build without the seam.
pub(crate) fn verification_held() {
    #[cfg(any(test, feature = "fault-injection"))]
    seam::verification_held();
}

/// Whether the test seam armed this key generation, read and cleared at
/// the entry of `generate` so that an early error cannot leave it armed;
/// `false` in a build without the seam.
pub(crate) fn take_corrupt_next_pk() -> bool {
    #[cfg(any(test, feature = "fault-injection"))]
    {
        seam::take_corrupt_next_pk()
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    {
        false
    }
}

use bigint1024::{BYTES as U1024_BYTES, LIMBS as LIMBS1024, U1024};
use bigint2048::{BYTES as U2048_BYTES, LIMBS as LIMBS2048, U2048};
use mont1024::MontCtx1024;
use mont2048::MontCtx2048;
use oxicrypt_module::{
    Error, KatEntry, Rbg, SelfTestFailure, Service, require_allowed, require_operational,
    require_self_test_started,
};
use oxicrypt_sha::sha256::DIGEST_SIZE as SHA256_DIGEST_SIZE;

/// Fixed byte length of each 1024-bit half (`p`, `q`, `dP`, `dQ`,
/// `qInv`) in the CRT-form private key.
pub const RSA_2048_CRT_HALF_BYTES: usize = U1024_BYTES;

/// Fixed modulus byte length for RSA-2048.
pub const RSA_2048_MODULUS_BYTES: usize = U2048_BYTES;
/// Fixed signature byte length for RSA-2048 (equal to the modulus
/// length per PKCS#1 §8.2).
pub const RSA_2048_SIGNATURE_BYTES: usize = U2048_BYTES;

/// Security strength, in bits, a random bit generator must report
/// through [`Rbg::strength_bits`] before an RSA-2048 key generation,
/// PSS signature or OAEP encryption draws from it: the strength
/// SP 800-57 Part 1 Rev. 5 Table 2 assigns to IFC with `k` = 2048.
pub const RSA_2048_RBG_STRENGTH_BITS: u32 = 112;

/// Security strength, in bits, a random bit generator must report
/// before an RSA-3072 key generation, PSS signature or OAEP encryption
/// draws from it: the strength SP 800-57 Part 1 Rev. 5 Table 2 assigns
/// to IFC with `k` = 3072.
pub const RSA_3072_RBG_STRENGTH_BITS: u32 = 128;

/// Security strength, in bits, a random bit generator must report
/// before an RSA-4096 key generation, PSS signature or OAEP encryption
/// draws from it. SP 800-57 Part 1 Rev. 5 Table 2 tabulates IFC at
/// `k` = 3072 (128 bits) and `k` = 7680 (192 bits) and has no row for
/// 4096, so the requirement is the next tabulated row above the
/// modulus, 192 bits.
pub const RSA_4096_RBG_STRENGTH_BITS: u32 = 192;

/// The `reason` of a pairwise consistency failure in key generation, for
/// every modulus size.
pub(crate) const RSA_PCT_REASON: &str = "RSA pairwise consistency";

// ------------------------------------------------------------------
// Core verify primitive (no operational gate)
// ------------------------------------------------------------------

/// RSASSA-PKCS1-v1_5 verify for RSA-2048 / SHA-256, skipping the
/// operational and profile gates and the check on `e`. For the power-up
/// self-test and test tools; a service call is [`pkcs1_v15_verify_2048`].
///
/// Returns `true` iff:
///   * `n` is a valid 2048-bit odd integer with the top bit set
///     (accepted by [`MontCtx2048::new`]),
///   * `s < n` where `s` is the signature integer,
///   * `RSAVP1(s) = s^e mod n = EM`, and
///   * `EM` matches the canonical EMSA-PKCS1-v1_5 encoding of
///     `SHA-256(msg)` at length 256 bytes.
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
#[doc(hidden)]
pub fn rsa_pkcs1_v15_verify_2048_sha256_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    msg: &[u8],
    sig_bytes: &[u8; RSA_2048_SIGNATURE_BYTES],
) -> Result<bool, Error> {
    require_self_test_started()?;
    rsa_pkcs1_v15_verify_2048_sha256_internal_unguarded(n_bytes, e, msg, sig_bytes)
}

/// Body of [`rsa_pkcs1_v15_verify_2048_sha256_internal`], run once its guard has passed.
fn rsa_pkcs1_v15_verify_2048_sha256_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    msg: &[u8],
    sig_bytes: &[u8; RSA_2048_SIGNATURE_BYTES],
) -> Result<bool, Error> {
    // Decode the modulus and build a Montgomery context. `MontCtx2048::new`
    // enforces oddness and the strict-2048-bit size requirement from
    // FIPS 186-5 §5.1.
    let n = U2048::from_be_bytes(n_bytes);
    let Some(ctx) = MontCtx2048::new(n) else {
        return Ok(false);
    };

    // RFC 8017 §8.2.2 step 1: length check is implicit in the fixed
    // array sizes. Step 2a: convert signature to integer `s`.
    let s = U2048::from_be_bytes(sig_bytes);

    // RFC 8017 §5.2.2 RSAVP1 step 1: s must be in `[0, n-1]`. An
    // attacker-controlled `s ≥ n` would otherwise be accepted by the
    // Montgomery ladder (which reduces mod n and forgets the top
    // bits), so `s + n`, when it fits 256 bytes, would be a second
    // valid signature.
    if s.ct_lt(&ctx.n) != 1 {
        return Ok(false);
    }

    // RSAVP1 / RSAEP: m = s^e mod n. `pow_public_u64` is explicitly
    // non-constant-time in `e`, which is fine here because `e` is
    // part of the public key.
    let m = ctx.pow_public_u64(&s, e);
    let em_recovered = m.to_be_bytes();

    let digest = pkcs1_v15::sha256_digest(msg)?;
    let mut em_expected = [0u8; RSA_2048_MODULUS_BYTES];
    if pkcs1_v15::encode_sha256(&digest, &mut em_expected).is_none() {
        return Ok(false);
    }
    Ok(oxicrypt_module::ct_eq(&em_recovered, &em_expected))
}

// ------------------------------------------------------------------
// Core sign primitive (no operational gate)
// ------------------------------------------------------------------

/// RSASSA-PKCS1-v1_5 sign for RSA-2048 / SHA-256, skipping the operational
/// and profile gates and the pairwise consistency test. For the power-up
/// self-test and test tools.
///
/// Returns [`Error::InvalidInput`] if `n` is not a valid 2048-bit modulus accepted by
/// [`MontCtx2048::new`], if `d >= n` (which would let the ladder
/// silently wrap), if the message is longer than SHA-256 accepts, or
/// if the EMSA encoding step fails (it cannot
/// fail for an RSA-2048 SHA-256 configuration; the error is
/// propagated for symmetry with the verify path).
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn rsa_pkcs1_v15_sign_2048_sha256_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    msg: &[u8],
) -> Result<[u8; RSA_2048_SIGNATURE_BYTES], Error> {
    require_self_test_started()?;
    rsa_pkcs1_v15_sign_2048_sha256_internal_unguarded(n_bytes, d_bytes, msg)?
        .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_pkcs1_v15_sign_2048_sha256_internal`], run once its guard has passed.
fn rsa_pkcs1_v15_sign_2048_sha256_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    msg: &[u8],
) -> Result<Option<[u8; RSA_2048_SIGNATURE_BYTES]>, Error> {
    let n = U2048::from_be_bytes(n_bytes);
    let Some(ctx) = MontCtx2048::new(n) else {
        return Ok(None);
    };

    let d = U2048::from_be_bytes(d_bytes);
    // FIPS 186-5 §5.1 / PKCS#1 §3.2 require d ∈ [1, n−1]. Reject
    // d ≥ n here so the ladder never accepts an out-of-range secret.
    if d.ct_lt(&ctx.n) != 1 {
        return Ok(None);
    }

    let digest = pkcs1_v15::sha256_digest(msg)?;
    let mut em = [0u8; RSA_2048_MODULUS_BYTES];
    if pkcs1_v15::encode_sha256(&digest, &mut em).is_none() {
        return Ok(None);
    }

    // RFC 8017 §8.2.1 step 2a: convert EM → m, §5.2.1 RSASP1: s = m^d mod n.
    // The message representative always satisfies m < n because the
    // canonical EM starts with 0x00 0x01 and n has its top bit set.
    let m = U2048::from_be_bytes(&em);
    let s = ctx.pow_secret(&m, &d);
    Ok(Some(s.to_be_bytes()))
}

// ------------------------------------------------------------------
// Core PSS sign primitive (no operational gate)
// ------------------------------------------------------------------

/// RSASSA-PSS sign for RSA-2048 / SHA-256 with `sLen = hLen = 32`,
/// skipping the operational and profile gates. For the power-up self-test
/// and test tools.
///
/// The caller supplies the salt. The KAT path passes a pinned salt;
/// production callers supply fresh randomness. Returns [`Error::InvalidInput`] for the
/// same reasons as [`rsa_pkcs1_v15_sign_2048_sha256_internal`]
/// (bad modulus, `d ≥ n`, a message longer than SHA-256 accepts, or
/// EMSA-PSS encode failure, which again
/// cannot happen for the pinned parameter triple but is plumbed for
/// symmetry).
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn rsa_pss_sign_2048_sha256_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    msg: &[u8],
    salt: &[u8; pss::SLEN],
) -> Result<[u8; RSA_2048_SIGNATURE_BYTES], Error> {
    require_self_test_started()?;
    rsa_pss_sign_2048_sha256_internal_unguarded(n_bytes, d_bytes, msg, salt)?
        .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_pss_sign_2048_sha256_internal`], run once its guard has passed.
fn rsa_pss_sign_2048_sha256_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    msg: &[u8],
    salt: &[u8; pss::SLEN],
) -> Result<Option<[u8; RSA_2048_SIGNATURE_BYTES]>, Error> {
    let n = U2048::from_be_bytes(n_bytes);
    let Some(ctx) = MontCtx2048::new(n) else {
        return Ok(None);
    };

    let d = U2048::from_be_bytes(d_bytes);
    if d.ct_lt(&ctx.n) != 1 {
        return Ok(None);
    }

    let digest = pkcs1_v15::sha256_digest(msg)?;
    let mut em = [0u8; pss::EM_LEN];
    if pss::emsa_pss_encode(&digest, salt, &mut em)?.is_none() {
        return Ok(None);
    }

    // RFC 8017 §8.1.1 step 2a/b: m = OS2IP(EM), s = RSASP1(K, m).
    // The top bit of EM is cleared (emBits = 2047 < 8·emLen = 2048),
    // so m < 2^2047 < n and the ladder never wraps.
    let m = U2048::from_be_bytes(&em);
    let s = ctx.pow_secret(&m, &d);
    Ok(Some(s.to_be_bytes()))
}

// ------------------------------------------------------------------
// CRT sign primitive with Bellcore fault-detection (no operational gate)
// ------------------------------------------------------------------

/// CRT-form private-key material used by the Garner-recombine sign
/// primitive. Byte layouts mirror the public API: big-endian, fixed
/// width. All five components are CSPs.
#[derive(Clone, Copy)]
struct CrtComponentsRaw<'a> {
    p: &'a [u8; U1024_BYTES],
    q: &'a [u8; U1024_BYTES],
    dp: &'a [u8; U1024_BYTES],
    dq: &'a [u8; U1024_BYTES],
    qinv: &'a [u8; U1024_BYTES],
}

/// Zero-extend a `U1024` into the low half of a `U2048`. Used by the
/// CRT recombine step to add `q · h` (a 2048-bit product) to `s_q` (a
/// 1024-bit value).
#[inline]
fn u1024_into_u2048_low(x: &U1024) -> U2048 {
    let mut limbs = [0u64; LIMBS2048];
    limbs[..LIMBS1024].copy_from_slice(&x.limbs);
    U2048 { limbs }
}

/// Core CRT private-exponent primitive: raise a 256-byte input
/// representative `x` to `d mod n` via the Chinese-Remainder
/// decomposition and run a Bellcore / Shamir verify-after-exponent
/// check before returning.
///
/// # Shared math for sign and decrypt
///
/// RSASSA sign (`s = EM^d mod n`) and RSAES decrypt (`m = C^d mod n`)
/// are the same primitive up to the name of the input buffer. This
/// routine is the single implementation both paths dispatch through.
/// The Bellcore check is symmetric as well: sign verifies
/// `s^e mod n == EM`, decrypt verifies `m^e mod n == C`. In both cases
/// a single fault on either CRT half flips exactly one of the two
/// congruences and is caught.
///
/// # Mathematics
///
/// Given the CRT key material `(p, q, dP, dQ, qInv)` with
/// `dP = d mod (p − 1)`, `dQ = d mod (q − 1)`, and
/// `qInv = q^(−1) mod p`, Garner's recombine formula computes
///
/// ```text
///   x_p  = x mod p
///   x_q  = x mod q
///   y_p  = x_p^dP mod p         — constant-time mont1024 ladder
///   y_q  = x_q^dQ mod q         — constant-time mont1024 ladder
///   h    = qInv · (y_p − y_q mod p) mod p
///   y    = y_q + q · h
/// ```
///
/// which satisfies `y ≡ x^d (mod n)` by the CRT. `y_q` is first
/// reduced mod `p` before the subtraction (`q` and `p` have equal
/// bit-length, so at most one conditional subtract is required).
///
/// # Bellcore / Shamir countermeasure
///
/// CRT sign/decrypt is vulnerable to single-fault attacks: if either
/// `x_p^dP` or `x_q^dQ` is corrupted (a bit-flip injected by the
/// attacker, cosmic ray, etc.), the recombined `y` satisfies
/// `y ≡ x^d (mod p)` but `y ≢ x^d (mod q)` (or vice versa), and
/// `gcd(y^e − x, n)` yields `p` or `q` — an immediate full-key
/// recovery.
///
/// The output is re-verified before returning: compute
/// `x_check = y^e mod n` using the non-CRT public ladder and compare
/// against the original `x`. A single fault on either half diverges
/// the check. That it catches a correlated fault on both halves is
/// unproven.
///
/// # Returns
///
/// `None` on any of: bad modulus, bad prime factor, `x ≥ n`, or a
/// failed Bellcore check (indicating either an injected fault or a
/// structurally inconsistent key). The caller converts `None` into
/// [`Error::InvalidInput`].
#[doc(hidden)]
#[allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::single_char_lifetime_names
)]
fn rsa_crt_2048_private_exp_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    crt: CrtComponentsRaw<'_>,
    input: &[u8; RSA_2048_MODULUS_BYTES],
) -> Option<[u8; RSA_2048_MODULUS_BYTES]> {
    // 1. Build Montgomery contexts for n, p, q. `MontCtx*::new`
    //    enforces top-bit-set / odd. It does not check the FIPS 186-5
    //    §A.1.1 lower bound `√2 · 2^1023` on `p` and `q`.
    let n = U2048::from_be_bytes(n_bytes);
    let ctx_n = MontCtx2048::new(n)?;

    let p = U1024::from_be_bytes(crt.p);
    let q = U1024::from_be_bytes(crt.q);
    let ctx_p = MontCtx1024::new(p)?;
    let ctx_q = MontCtx1024::new(q)?;

    let dp = U1024::from_be_bytes(crt.dp);
    let dq = U1024::from_be_bytes(crt.dq);
    let qinv = U1024::from_be_bytes(crt.qinv);

    // 2. Load the input representative and range-check.
    let x = U2048::from_be_bytes(input);
    if x.ct_lt(&ctx_n.n) != 1 {
        return None;
    }

    // 3. Reduce x mod p and x mod q. The reducer is not constant time:
    //    `x` is EM or a ciphertext, not a secret, but it branches on
    //    comparisons with the secret `p` and `q`. No timing probe
    //    covers it.
    let x_p = keygen::u2048_mod_u1024(&x, &p);
    let x_q = keygen::u2048_mod_u1024(&x, &q);

    // 4. Secret-exponent exponentiations mod p and mod q via the
    //    constant-time 4-bit windowed ladder.
    let y_p = ctx_p.pow_secret(&x_p, &dp);
    let y_q = ctx_q.pow_secret(&x_q, &dq);

    // 5. Garner recombine.
    //
    //    `y_q` is in `[0, q)`. Reduce mod p with at most one subtract:
    //    p and q are both strictly 1024-bit (top bit set), so
    //    `q < 2^1024 ≤ 2·p`.
    let y_q_mod_p = if y_q.ct_lt(&p) == 1 {
        y_q
    } else {
        y_q.subtracting(&p).0
    };

    //    `diff = (y_p − y_q_mod_p) mod p`.
    let diff = if y_p.ct_lt(&y_q_mod_p) == 1 {
        let (sum, _) = y_p.adding(&p);
        sum.subtracting(&y_q_mod_p).0
    } else {
        y_p.subtracting(&y_q_mod_p).0
    };

    //    `h = (qInv · diff) mod p` via the Montgomery context on p.
    let diff_mont = ctx_p.to_mont(&diff);
    let qinv_mont = ctx_p.to_mont(&qinv);
    let h_mont = ctx_p.mont_mul(&qinv_mont, &diff_mont);
    let h = ctx_p.from_mont(&h_mont);

    //    `y = y_q + q · h`, where `q · h` is a 2048-bit product and
    //    `y_q` is zero-extended into the low half.
    let qh = q.widening_mul(&h);
    let yq_wide = u1024_into_u2048_low(&y_q);
    let (y, _carry) = qh.adding(&yq_wide);

    // 6. Bellcore / Shamir verify-after-exponent: recompute `x` from
    //    `y` under the public exponent and compare. Any single bit-flip
    //    inside step 4 (or elsewhere in the CRT machinery) produces
    //    an output that only satisfies one of the two half
    //    congruences and fails this check. Applies identically to
    //    sign (y = signature, x = EM) and decrypt (y = message
    //    representative, x = ciphertext).
    let x_check = ctx_n.pow_public_u64(&y, e);
    if x_check.ct_eq(&x) != 1 {
        return None;
    }

    Some(y.to_be_bytes())
}

/// RSASSA-PKCS1-v1_5 sign for RSA-2048 / SHA-256 via the CRT path
/// with Bellcore verify-after-sign. Skips the operational and profile
/// gates; the service is [`RsaPrivateKey2048::sign_pkcs1_v15_sha256`].
///
/// Returns [`Error::InvalidInput`] if a key component is refused, the
/// signature does not verify under `(n, e)`, or the message is longer than
/// SHA-256 accepts.
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub fn rsa_pkcs1_v15_sign_2048_sha256_crt_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    msg: &[u8],
) -> Result<[u8; RSA_2048_SIGNATURE_BYTES], Error> {
    require_self_test_started()?;
    rsa_pkcs1_v15_sign_2048_sha256_crt_internal_unguarded(
        n_bytes, e, p_bytes, q_bytes, dp_bytes, dq_bytes, qinv_bytes, msg,
    )?
    .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_pkcs1_v15_sign_2048_sha256_crt_internal`], run once its guard has passed.
#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn rsa_pkcs1_v15_sign_2048_sha256_crt_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    msg: &[u8],
) -> Result<Option<[u8; RSA_2048_SIGNATURE_BYTES]>, Error> {
    let digest = pkcs1_v15::sha256_digest(msg)?;
    let mut em = [0u8; RSA_2048_MODULUS_BYTES];
    if pkcs1_v15::encode_sha256(&digest, &mut em).is_none() {
        return Ok(None);
    }
    let crt = CrtComponentsRaw {
        p: p_bytes,
        q: q_bytes,
        dp: dp_bytes,
        dq: dq_bytes,
        qinv: qinv_bytes,
    };
    Ok(rsa_crt_2048_private_exp_internal(n_bytes, e, crt, &em))
}

/// RSASSA-PSS sign for RSA-2048 / SHA-256 via the CRT path with
/// Bellcore verify-after-sign. Skips the operational and profile gates.
///
/// Returns [`Error::InvalidInput`] if a key component is refused, the
/// signature does not verify under `(n, e)`, or the message is longer than
/// SHA-256 accepts.
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub fn rsa_pss_sign_2048_sha256_crt_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    msg: &[u8],
    salt: &[u8; pss::SLEN],
) -> Result<[u8; RSA_2048_SIGNATURE_BYTES], Error> {
    require_self_test_started()?;
    rsa_pss_sign_2048_sha256_crt_internal_unguarded(
        n_bytes, e, p_bytes, q_bytes, dp_bytes, dq_bytes, qinv_bytes, msg, salt,
    )?
    .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_pss_sign_2048_sha256_crt_internal`], run once its guard has passed.
#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn rsa_pss_sign_2048_sha256_crt_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    msg: &[u8],
    salt: &[u8; pss::SLEN],
) -> Result<Option<[u8; RSA_2048_SIGNATURE_BYTES]>, Error> {
    let digest = pkcs1_v15::sha256_digest(msg)?;
    let mut em = [0u8; pss::EM_LEN];
    if pss::emsa_pss_encode(&digest, salt, &mut em)?.is_none() {
        return Ok(None);
    }
    let crt = CrtComponentsRaw {
        p: p_bytes,
        q: q_bytes,
        dp: dp_bytes,
        dq: dq_bytes,
        qinv: qinv_bytes,
    };
    Ok(rsa_crt_2048_private_exp_internal(n_bytes, e, crt, &em))
}

// ------------------------------------------------------------------
// OAEP primitives (no operational gate)
// ------------------------------------------------------------------

/// RSAES-OAEP encrypt for RSA-2048 / SHA-256 with a caller-supplied
/// OAEP seed, skipping the operational and profile gates.
///
/// The caller owns the randomness contract: the seed of a production call
/// must be a fresh `hLen`-byte draw from an approved DRBG. A test pins it,
/// so that the output is reproducible. The encode→integer conversion always
/// yields `m < n` because `EM[0] = 0x00`, so `m < 2^2040 < n`.
///
/// Returns [`Error::InvalidInput`] if the modulus is not a strict 2048-bit odd integer,
/// if `msg.len() > oaep::MAX_MSG_LEN`, or (for completeness) if the
/// OAEP encode step fails internally.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn rsa_oaep_encrypt_2048_sha256_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    label: &[u8],
    msg: &[u8],
    seed: &[u8; oaep::HLEN],
) -> Result<[u8; RSA_2048_MODULUS_BYTES], Error> {
    require_self_test_started()?;
    rsa_oaep_encrypt_2048_sha256_internal_unguarded(n_bytes, e, label, msg, seed)?
        .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_oaep_encrypt_2048_sha256_internal`], run once its guard has passed.
fn rsa_oaep_encrypt_2048_sha256_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    label: &[u8],
    msg: &[u8],
    seed: &[u8; oaep::HLEN],
) -> Result<Option<[u8; RSA_2048_MODULUS_BYTES]>, Error> {
    let n = U2048::from_be_bytes(n_bytes);
    let Some(ctx_n) = MontCtx2048::new(n) else {
        return Ok(None);
    };

    let mut em = [0u8; oaep::K];
    if oaep::emsa_oaep_encode(label, msg, seed, &mut em)?.is_none() {
        return Ok(None);
    }

    // RSAEP: c = m^e mod n via the public-exponent ladder. `pow_public_u64`
    // is explicitly non-constant-time in `e`, which is fine because `e`
    // is part of the public key. `m` encodes the secret message.
    let m = U2048::from_be_bytes(&em);
    let c = ctx_n.pow_public_u64(&m, e);
    Ok(Some(c.to_be_bytes()))
}

// ------------------------------------------------------------------
// Private-key operations, OAEP decryption, PSS verification
// ------------------------------------------------------------------

/// Raw RSA Decryption Primitive (RSADP) for 2048-bit keys via the
/// **non-CRT** secret-exponent path, skipping the operational and profile
/// gates. Computes `pt = ct^d mod n` — no padding decode.
///
/// Enforces the SP 800-56Br2 §7.1.2.1 range check:
/// **`1 < ct < (n − 1)`**. Returns [`Error::InvalidInput`] if `ct ∈ {0, 1}`,
/// `ct ≥ n − 1`, or the modulus / private exponent fails structural
/// checks.
///
/// # ACVP / CAVP
///
/// This is the primitive tested by the `RSA / decryptionPrimitive /
/// Sp800-56Br2` ACVP vector set (`keyMode = "standard"`).
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn rsa_decryption_primitive_2048_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
) -> Result<[u8; RSA_2048_MODULUS_BYTES], Error> {
    require_self_test_started()?;
    rsa_decryption_primitive_2048_internal_unguarded(n_bytes, d_bytes, ct)
        .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_decryption_primitive_2048_internal`], run once its guard has passed.
fn rsa_decryption_primitive_2048_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
) -> Option<[u8; RSA_2048_MODULUS_BYTES]> {
    let n = U2048::from_be_bytes(n_bytes);
    let ctx = MontCtx2048::new(n)?;

    let d = U2048::from_be_bytes(d_bytes);
    if d.ct_lt(&ctx.n) != 1 {
        return None;
    }

    let c = U2048::from_be_bytes(ct);
    // SP 800-56Br2 §7.1.2.1: reject c outside (1, n − 1).
    if !sp800_56br2_range_check(&c, &ctx.n) {
        return None;
    }

    let m = ctx.pow_secret(&c, &d);
    Some(m.to_be_bytes())
}

/// Raw RSA Decryption Primitive (RSADP) for 2048-bit keys via the
/// **CRT** path with a verify-after-decrypt (Bellcore) fault check,
/// skipping the operational and profile gates.
///
/// Enforces the SP 800-56Br2 §7.1.2.3 range check:
/// **`1 < ct < (n − 1)`**. Dispatches through
/// [`rsa_crt_2048_private_exp_internal`] — the same primitive that
/// sign and OAEP-decrypt use. Returns [`Error::InvalidInput`] on bad key material,
/// out-of-range `ct`, or a failed Bellcore check.
///
/// # ACVP / CAVP
///
/// This is the primitive tested by the `RSA / decryptionPrimitive /
/// Sp800-56Br2` ACVP vector set (`keyMode = "crt"`).
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub fn rsa_decryption_primitive_2048_crt_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
) -> Result<[u8; RSA_2048_MODULUS_BYTES], Error> {
    require_self_test_started()?;
    rsa_decryption_primitive_2048_crt_internal_unguarded(
        n_bytes, e, p_bytes, q_bytes, dp_bytes, dq_bytes, qinv_bytes, ct,
    )
    .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_decryption_primitive_2048_crt_internal`], run once its guard has passed.
#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn rsa_decryption_primitive_2048_crt_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
) -> Option<[u8; RSA_2048_MODULUS_BYTES]> {
    // SP 800-56Br2 §7.1.2.3 range check before CRT dispatch.
    let n = U2048::from_be_bytes(n_bytes);
    let c = U2048::from_be_bytes(ct);
    if !sp800_56br2_range_check(&c, &n) {
        return None;
    }
    let crt = CrtComponentsRaw {
        p: p_bytes,
        q: q_bytes,
        dp: dp_bytes,
        dq: dq_bytes,
        qinv: qinv_bytes,
    };
    rsa_crt_2048_private_exp_internal(n_bytes, e, crt, ct)
}

/// Raw RSA Signature Primitive (RSASP1) for 2048-bit keys via the
/// **non-CRT** private-exponent path, skipping the operational and
/// profile gates.
///
/// Enforces the RFC 8017 §5.2.1 range check: **`0 ≤ msg < n`**.
/// Returns [`Error::InvalidInput`] on bad key material or out-of-range `msg`.
///
/// # ACVP / CAVP
///
/// This is the primitive tested by the `RSA / signaturePrimitive /
/// 2.0` ACVP vector set when the per-test CRT components are absent.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn rsa_signature_primitive_2048_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    msg: &[u8; RSA_2048_MODULUS_BYTES],
) -> Result<[u8; RSA_2048_MODULUS_BYTES], Error> {
    require_self_test_started()?;
    rsa_signature_primitive_2048_internal_unguarded(n_bytes, d_bytes, msg)
        .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_signature_primitive_2048_internal`], run once its guard has passed.
fn rsa_signature_primitive_2048_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    msg: &[u8; RSA_2048_MODULUS_BYTES],
) -> Option<[u8; RSA_2048_MODULUS_BYTES]> {
    let n = U2048::from_be_bytes(n_bytes);
    let ctx = MontCtx2048::new(n)?;

    let d = U2048::from_be_bytes(d_bytes);
    if d.ct_lt(&ctx.n) != 1 {
        return None;
    }

    let m = U2048::from_be_bytes(msg);
    // RFC 8017 §5.2.1: 0 ≤ m < n.
    if m.ct_lt(&ctx.n) != 1 {
        return None;
    }

    let s = ctx.pow_secret(&m, &d);
    Some(s.to_be_bytes())
}

/// Raw RSA Signature Primitive (RSASP1) for 2048-bit keys via the
/// **CRT** path with a verify-after-sign (Bellcore) fault check,
/// skipping the operational and profile gates.
///
/// Enforces the RFC 8017 §5.2.1 range check: **`0 ≤ msg < n`**.
/// Returns [`Error::InvalidInput`] on bad key material, out-of-range `msg`, or a
/// failed Bellcore check.
///
/// # ACVP / CAVP
///
/// This is the primitive tested by the `RSA / signaturePrimitive /
/// 2.0` ACVP vector set.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub fn rsa_signature_primitive_2048_crt_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    msg: &[u8; RSA_2048_MODULUS_BYTES],
) -> Result<[u8; RSA_2048_MODULUS_BYTES], Error> {
    require_self_test_started()?;
    rsa_signature_primitive_2048_crt_internal_unguarded(
        n_bytes, e, p_bytes, q_bytes, dp_bytes, dq_bytes, qinv_bytes, msg,
    )
    .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_signature_primitive_2048_crt_internal`], run once its guard has passed.
#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn rsa_signature_primitive_2048_crt_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    msg: &[u8; RSA_2048_MODULUS_BYTES],
) -> Option<[u8; RSA_2048_MODULUS_BYTES]> {
    // RFC 8017 §5.2.1: 0 ≤ msg < n. `rsa_crt_2048_private_exp_internal`
    // checks `x < n` itself.
    let crt = CrtComponentsRaw {
        p: p_bytes,
        q: q_bytes,
        dp: dp_bytes,
        dq: dq_bytes,
        qinv: qinv_bytes,
    };
    rsa_crt_2048_private_exp_internal(n_bytes, e, crt, msg)
}

/// SP 800-56Br2 §7.1.2.1 ciphertext range check:
/// returns `true` iff `1 < c < (n − 1)`.
fn sp800_56br2_range_check(c: &U2048, n: &U2048) -> bool {
    let one = {
        let mut limbs = [0u64; bigint2048::LIMBS];
        limbs[0] = 1;
        U2048 { limbs }
    };
    if c.ct_lt(&one) == 1 || c.ct_eq(&one) == 1 {
        return false;
    }
    let (n_minus_1, _) = n.subtracting(&one);
    // If n ≤ 2 the key is structurally invalid; also reject.
    if n_minus_1.ct_eq(&U2048::ZERO) == 1 || n_minus_1.ct_eq(&one) == 1 {
        return false;
    }
    c.ct_lt(&n_minus_1) == 1
}

/// RSAES-OAEP decrypt for RSA-2048 / SHA-256 via the **non-CRT**
/// private-exponent path, skipping the operational and profile gates.
///
/// The service is [`RsaPrivateKey2048::decrypt_oaep_sha256`], which runs
/// the same body for a handle with no CRT components. Writes the
/// recovered plaintext into `out` and returns `Ok(mLen)` on success and
/// [`Error::InvalidInput`] on any failure of the input.
///
/// Every failure mode collapses to `InvalidInput`, whichever check
/// failed — this is the crate-side half of the Manger-resistance
/// contract; the OAEP decoder handles the per-byte half, whose timing is
/// unproven (see [`oaep`]).
///
/// No fault check runs on this path. The Bellcore check guards the CRT
/// recombination, which this path does not use.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn rsa_oaep_decrypt_2048_sha256_nocrt_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    label: &[u8],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
    out: &mut [u8; oaep::MAX_MSG_LEN],
) -> Result<usize, Error> {
    require_self_test_started()?;
    rsa_oaep_decrypt_2048_sha256_nocrt_internal_unguarded(n_bytes, d_bytes, label, ct, out)?
        .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_oaep_decrypt_2048_sha256_nocrt_internal`], run once its guard has passed.
fn rsa_oaep_decrypt_2048_sha256_nocrt_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    label: &[u8],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
    out: &mut [u8; oaep::MAX_MSG_LEN],
) -> Result<Option<usize>, Error> {
    let n = U2048::from_be_bytes(n_bytes);
    let Some(ctx_n) = MontCtx2048::new(n) else {
        return Ok(None);
    };

    let d = U2048::from_be_bytes(d_bytes);
    if d.ct_lt(&ctx_n.n) != 1 {
        return Ok(None);
    }

    // RFC 8017 §7.1.2 step 1: the array size fixes the length.
    // RFC 8017 §5.1.2 step 1: c ∈ [0, n − 1].
    let c = U2048::from_be_bytes(ct);
    if c.ct_lt(&ctx_n.n) != 1 {
        return Ok(None);
    }

    // RSADP: m = c^d mod n via the constant-time secret-exponent ladder.
    let m = ctx_n.pow_secret(&c, &d);
    let em = m.to_be_bytes();

    oaep::emsa_oaep_decode(label, &em, out)
}

/// RSAES-OAEP decrypt for RSA-2048 / SHA-256 via the **CRT** path with
/// a verify-after-decrypt (Bellcore) fault check, skipping the
/// operational and profile gates.
///
/// Dispatches through the same
/// [`rsa_crt_2048_private_exp_internal`] that the CRT sign path uses —
/// the math is identical. The Bellcore check here reads as
/// `m^e mod n == c`: a single fault on either `dP` or `dQ` half will
/// fail the check and the routine returns [`Error::InvalidInput`] rather than handing
/// back a message that leaks `p` or `q`.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub fn rsa_oaep_decrypt_2048_sha256_crt_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    label: &[u8],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
    out: &mut [u8; oaep::MAX_MSG_LEN],
) -> Result<usize, Error> {
    require_self_test_started()?;
    rsa_oaep_decrypt_2048_sha256_crt_internal_unguarded(
        n_bytes, e, p_bytes, q_bytes, dp_bytes, dq_bytes, qinv_bytes, label, ct, out,
    )?
    .ok_or(Error::InvalidInput)
}

/// Body of [`rsa_oaep_decrypt_2048_sha256_crt_internal`], run once its guard has passed.
#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn rsa_oaep_decrypt_2048_sha256_crt_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    p_bytes: &[u8; U1024_BYTES],
    q_bytes: &[u8; U1024_BYTES],
    dp_bytes: &[u8; U1024_BYTES],
    dq_bytes: &[u8; U1024_BYTES],
    qinv_bytes: &[u8; U1024_BYTES],
    label: &[u8],
    ct: &[u8; RSA_2048_MODULUS_BYTES],
    out: &mut [u8; oaep::MAX_MSG_LEN],
) -> Result<Option<usize>, Error> {
    let crt = CrtComponentsRaw {
        p: p_bytes,
        q: q_bytes,
        dp: dp_bytes,
        dq: dq_bytes,
        qinv: qinv_bytes,
    };
    let Some(em) = rsa_crt_2048_private_exp_internal(n_bytes, e, crt, ct) else {
        return Ok(None);
    };
    oaep::emsa_oaep_decode(label, &em, out)
}

/// RSASSA-PSS verify for RSA-2048 / SHA-256, skipping the operational and
/// profile gates and the check on `e`. For the power-up self-test and test
/// tools; a service call is [`pss_verify_2048`].
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
#[doc(hidden)]
pub fn rsa_pss_verify_2048_sha256_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    msg: &[u8],
    sig_bytes: &[u8; RSA_2048_SIGNATURE_BYTES],
) -> Result<bool, Error> {
    require_self_test_started()?;
    rsa_pss_verify_2048_sha256_internal_unguarded(n_bytes, e, msg, sig_bytes)
}

/// Body of [`rsa_pss_verify_2048_sha256_internal`], run once its guard has passed.
fn rsa_pss_verify_2048_sha256_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    msg: &[u8],
    sig_bytes: &[u8; RSA_2048_SIGNATURE_BYTES],
) -> Result<bool, Error> {
    let n = U2048::from_be_bytes(n_bytes);
    let Some(ctx) = MontCtx2048::new(n) else {
        return Ok(false);
    };

    // RFC 8017 §8.1.2 step 1: length check is implicit; step 2a: OS2IP.
    let s = U2048::from_be_bytes(sig_bytes);
    if s.ct_lt(&ctx.n) != 1 {
        return Ok(false);
    }

    // §5.2.2 RSAVP1: m = s^e mod n.
    let m = ctx.pow_public_u64(&s, e);
    let em = m.to_be_bytes();

    let digest = pkcs1_v15::sha256_digest(msg)?;
    pss::emsa_pss_verify(&digest, &em)
}

// ------------------------------------------------------------------
// Public encrypt API (gated)
// ------------------------------------------------------------------

/// Encrypt `msg` under the 2048-bit public key `(n_bytes, e)` using
/// RSAES-OAEP with SHA-256 for both the label hash and the MGF1 hash.
/// The caller supplies a random bit generator implementing [`Rbg`],
/// from which a fresh `hLen = 32`-byte OAEP seed is drawn per call.
///
/// `msg.len()` must be at most [`oaep::MAX_MSG_LEN`] = 190 bytes;
/// longer messages are rejected with [`Error::InvalidInput`]. The
/// `label` parameter is bound into the ciphertext via `lHash` per RFC
/// 8017 §7.1.1 — decryption with a different label will fail.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] if the FIPS module has not
/// completed power-up self-tests. Returns [`Error::AlgorithmRestricted`]
/// when the active profile does not admit the service. Returns
/// [`Error::RbgTooWeak`] before any draw if the random bit generator
/// reports less than [`RSA_2048_RBG_STRENGTH_BITS`], [`Error::Rbg`] if it
/// produces no output, and [`Error::InvalidInput`] on modulus rejection
/// or oversize message.
pub fn rsa_oaep_encrypt_2048_sha256<R: Rbg>(
    drbg: &mut R,
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    label: &[u8],
    msg: &[u8],
) -> Result<[u8; RSA_2048_MODULUS_BYTES], Error> {
    require_operational()?;
    require_allowed(Service::RsaOaep2048)?;
    if drbg.strength_bits() < RSA_2048_RBG_STRENGTH_BITS {
        return Err(Error::RbgTooWeak);
    }
    let mut seed = [0u8; oaep::HLEN];
    drbg.fill(&mut seed).map_err(Error::Rbg)?;
    rsa_oaep_encrypt_2048_sha256_internal_unguarded(n_bytes, e, label, msg, &seed)?
        .ok_or(Error::InvalidInput)
}

// ------------------------------------------------------------------
// Private-key handle + pairwise consistency test
// ------------------------------------------------------------------

/// Run a pairwise consistency test for an RSA-2048 keypair
/// `(n, e, d)`, skipping the operational and profile gates. Returns `true` iff
/// signing a fixed probe message with `(n, d)` produces a signature
/// that verifies under `(n, e)`.
///
/// Run by the power-up KAT on the pinned KAT tuple.
/// [`RsaPrivateKey2048::from_components`] runs its body,
/// `pairwise_consistency_test_2048_internal_unguarded`, after the
/// operational and profile gates.
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
#[doc(hidden)]
pub fn pairwise_consistency_test_2048_internal(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
) -> Result<bool, Error> {
    require_self_test_started()?;
    pairwise_consistency_test_2048_internal_unguarded(n_bytes, e, d_bytes)
}

/// Body of [`pairwise_consistency_test_2048_internal`], run once its guard has passed.
fn pairwise_consistency_test_2048_internal_unguarded(
    n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
) -> Result<bool, Error> {
    // IG 10.3.A requires the test to cover the sign and verify round
    // trip, so any fixed message serves.
    const PROBE: &[u8] = b"fips-rsa PCT probe / RSA-2048 / PKCS#1 v1.5 / SHA-256";
    let Some(sig) = rsa_pkcs1_v15_sign_2048_sha256_internal_unguarded(n_bytes, d_bytes, PROBE)?
    else {
        return Ok(false);
    };
    rsa_pkcs1_v15_verify_2048_sha256_internal_unguarded(n_bytes, e, PROBE, &sig)
}

/// Private CRT components held inside an [`RsaPrivateKey2048`]. All
/// five fields are 1024-bit CSPs. When present, signing routes
/// through the Garner-recombine path with Bellcore verify-after-sign.
/// When they are absent, signing uses the direct `m^d mod n` ladder
/// on the 2048-bit context.
#[derive(Clone)]
#[allow(clippy::struct_field_names)]
struct CrtComponents {
    p_bytes: [u8; U1024_BYTES],
    q_bytes: [u8; U1024_BYTES],
    dp_bytes: [u8; U1024_BYTES],
    dq_bytes: [u8; U1024_BYTES],
    qinv_bytes: [u8; U1024_BYTES],
}

impl Drop for CrtComponents {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.p_bytes);
        oxicrypt_zeroize::zeroize(&mut self.q_bytes);
        oxicrypt_zeroize::zeroize(&mut self.dp_bytes);
        oxicrypt_zeroize::zeroize(&mut self.dq_bytes);
        oxicrypt_zeroize::zeroize(&mut self.qinv_bytes);
    }
}

/// A validated RSA-2048 private key suitable for signing.
///
/// Construction runs the FIPS 140-3 IG 10.3.A pairwise consistency
/// test against the public components `(n, e)` and fails if the
/// key does not sign-and-verify a probe message. Once constructed,
/// the handle can produce signatures without re-running the PCT on
/// each call.
///
/// # CRT sign path
///
/// When the handle carries CRT components (either from
/// [`Self::from_components_crt`] or from a fresh [`Self::generate`]
/// call), signing uses the Chinese-Remainder decomposition with a
/// Bellcore / Shamir verify-after-sign fault check. When the handle
/// was constructed through the non-CRT [`Self::from_components`]
/// path, signing uses the direct `m^d mod n` ladder and does not
/// run the Bellcore check — it is structurally impossible to fault
/// into a half-congruence when there are no halves.
#[derive(Clone)]
pub struct RsaPrivateKey2048 {
    n_bytes: [u8; RSA_2048_MODULUS_BYTES],
    d_bytes: [u8; RSA_2048_MODULUS_BYTES],
    e: u64,
    crt: Option<CrtComponents>,
}

impl Drop for RsaPrivateKey2048 {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.d_bytes);
    }
}

impl RsaPrivateKey2048 {
    /// Build a validated private-key handle from the raw `(n, e, d)`
    /// components.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the FIPS module has not
    /// completed power-up self-tests. Returns
    /// [`Error::AlgorithmRestricted`] when the active profile does not
    /// admit the service. Returns [`Error::InvalidInput`]
    /// if the pairwise consistency test fails — which covers any of
    /// the following:
    ///
    ///   * `n` is not a strict 2048-bit odd integer;
    ///   * `d` is outside the range `[1, n − 1]`;
    ///   * `(n, e, d)` are structurally inconsistent (for example, a
    ///     `d` from a different keypair);
    ///   * any of the primitive subroutines encountered an internal
    ///     corruption.
    pub fn from_components(
        n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
        e: u64,
        d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
    ) -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::RsaKeygen2048)?;
        if !pairwise_consistency_test_2048_internal_unguarded(n_bytes, e, d_bytes)? {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            n_bytes: *n_bytes,
            d_bytes: *d_bytes,
            e,
            crt: None,
        })
    }

    /// Build a validated CRT-form private-key handle from the raw
    /// `(n, e, d, p, q, dP, dQ, qInv)` components.
    ///
    /// The pairwise consistency test signs on the CRT path, with the Bellcore
    /// check, and verifies under `(n, e)`. It does not use `d`, so a `d` that
    /// does not match the other components is accepted. Signing and
    /// decryption with the key use the CRT components and not `d`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the FIPS module has not
    /// completed power-up self-tests. Returns
    /// [`Error::AlgorithmRestricted`] when the active profile does not
    /// admit the service. Returns [`Error::InvalidInput`]
    /// if the CRT PCT fails for any reason; an imported key that fails
    /// it is rejected and the module stays operational.
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    pub fn from_components_crt(
        n_bytes: &[u8; RSA_2048_MODULUS_BYTES],
        e: u64,
        d_bytes: &[u8; RSA_2048_MODULUS_BYTES],
        p_bytes: &[u8; U1024_BYTES],
        q_bytes: &[u8; U1024_BYTES],
        dp_bytes: &[u8; U1024_BYTES],
        dq_bytes: &[u8; U1024_BYTES],
        qinv_bytes: &[u8; U1024_BYTES],
    ) -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::RsaKeygen2048)?;
        let key = Self {
            n_bytes: *n_bytes,
            d_bytes: *d_bytes,
            e,
            crt: Some(CrtComponents {
                p_bytes: *p_bytes,
                q_bytes: *q_bytes,
                dp_bytes: *dp_bytes,
                dq_bytes: *dq_bytes,
                qinv_bytes: *qinv_bytes,
            }),
        };
        if !key.crt_pairwise_consistency()? {
            return Err(Error::InvalidInput);
        }
        Ok(key)
    }

    /// The pairwise consistency test of a CRT-form key (ISO/IEC 19790
    /// §7.10.3.3, FIPS 140-3 IG 10.3.A): signs a fixed probe on the CRT
    /// path, whose Bellcore check also refuses CRT components that do not
    /// match `n`, and verifies the signature under `(n, e)`. `false` when
    /// either step fails, or when the key holds no CRT components.
    fn crt_pairwise_consistency(&self) -> Result<bool, Error> {
        const PROBE: &[u8] = b"fips-rsa CRT PCT probe / RSA-2048 / PKCS#1 v1.5 / SHA-256";
        let Some(crt) = self.crt.as_ref() else {
            return Ok(false);
        };
        let Some(sig) = rsa_pkcs1_v15_sign_2048_sha256_crt_internal_unguarded(
            &self.n_bytes,
            self.e,
            &crt.p_bytes,
            &crt.q_bytes,
            &crt.dp_bytes,
            &crt.dq_bytes,
            &crt.qinv_bytes,
            PROBE,
        )?
        else {
            return Ok(false);
        };
        rsa_pkcs1_v15_verify_2048_sha256_internal_unguarded(&self.n_bytes, self.e, PROBE, &sig)
    }

    /// Wipes a generated key that failed the pairwise consistency test
    /// (unproven: no test observes the cleared memory), then puts the
    /// module in its error state (ISO/IEC 19790 §7.10.1, FIPS 140-3
    /// IG 10.3.A), and returns the error to report.
    fn pairwise_consistency_failed(mut self) -> Error {
        oxicrypt_zeroize::zeroize(&mut self.n_bytes);
        drop(self);
        oxicrypt_module::enter_error_state(RSA_PCT_REASON);
        Error::ConditionalTestFailed {
            reason: RSA_PCT_REASON,
        }
    }

    /// Public modulus, big-endian, 256 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests), so a key built before a failure outputs nothing after it.
    pub fn modulus_bytes(&self) -> Result<&[u8; RSA_2048_MODULUS_BYTES], Error> {
        require_self_test_started()?;
        Ok(&self.n_bytes)
    }

    /// Public exponent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests), so a key built before a failure outputs nothing after it.
    pub fn public_exponent(&self) -> Result<u64, Error> {
        require_self_test_started()?;
        Ok(self.e)
    }

    /// Sign `msg` with RSASSA-PKCS1-v1_5 using SHA-256 as the message
    /// digest. Returns a 256-byte signature on success.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the FIPS module is no
    /// longer operational at call time,
    /// [`Error::AlgorithmRestricted`] when the active profile does not
    /// admit the service, or [`Error::InvalidInput`] if the message is
    /// longer than SHA-256 accepts, if the handle's key is refused, or if,
    /// for a handle with CRT components, the signature does not verify under
    /// the public key.
    pub fn sign_pkcs1_v15_sha256(
        &self,
        msg: &[u8],
    ) -> Result<[u8; RSA_2048_SIGNATURE_BYTES], Error> {
        require_operational()?;
        require_allowed(Service::RsaPkcs1v15Sign2048)?;
        if let Some(crt) = self.crt.as_ref() {
            rsa_pkcs1_v15_sign_2048_sha256_crt_internal_unguarded(
                &self.n_bytes,
                self.e,
                &crt.p_bytes,
                &crt.q_bytes,
                &crt.dp_bytes,
                &crt.dq_bytes,
                &crt.qinv_bytes,
                msg,
            )?
            .ok_or(Error::InvalidInput)
        } else {
            rsa_pkcs1_v15_sign_2048_sha256_internal_unguarded(&self.n_bytes, &self.d_bytes, msg)?
                .ok_or(Error::InvalidInput)
        }
    }

    /// Sign `msg` with RSASSA-PSS using SHA-256 as both the message
    /// hash and the MGF1 hash, with the caller-supplied salt. Returns
    /// a 256-byte signature on success.
    ///
    /// # Salt sourcing
    ///
    /// The caller supplies the salt, so a test can pin the signature.
    /// [`Self::sign_pss_sha256`] is the DRBG-backed variant that
    /// samples a fresh `hLen`-byte salt. FIPS 186-5 §5.4 permits any
    /// `sLen ∈ [0, hLen]`; it is fixed at `hLen`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the FIPS module is no
    /// longer operational at call time,
    /// [`Error::AlgorithmRestricted`] when the active profile does not
    /// admit the service, or [`Error::InvalidInput`] if the message is
    /// longer than SHA-256 accepts, if the handle's key is refused, or if,
    /// for a handle with CRT components, the signature does not verify under
    /// the public key.
    pub fn sign_pss_sha256_with_salt(
        &self,
        msg: &[u8],
        salt: &[u8; pss::SLEN],
    ) -> Result<[u8; RSA_2048_SIGNATURE_BYTES], Error> {
        require_operational()?;
        require_allowed(Service::RsaPssSign2048)?;
        if let Some(crt) = self.crt.as_ref() {
            rsa_pss_sign_2048_sha256_crt_internal_unguarded(
                &self.n_bytes,
                self.e,
                &crt.p_bytes,
                &crt.q_bytes,
                &crt.dp_bytes,
                &crt.dq_bytes,
                &crt.qinv_bytes,
                msg,
                salt,
            )?
            .ok_or(Error::InvalidInput)
        } else {
            rsa_pss_sign_2048_sha256_internal_unguarded(&self.n_bytes, &self.d_bytes, msg, salt)?
                .ok_or(Error::InvalidInput)
        }
    }

    /// Sign `msg` with RSASSA-PSS SHA-256, sampling a fresh `hLen`-byte
    /// salt from the caller-supplied random bit generator implementing
    /// [`Rbg`]. Two signatures of one message are the same when the
    /// generator gives the same salt twice.
    ///
    /// The generator is advanced by exactly one `fill` call of
    /// [`pss::SLEN`] = 32 bytes per invocation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the FIPS module is no
    /// longer operational, [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit the service,
    /// [`Error::RbgTooWeak`] before any draw if the
    /// random bit generator reports less than
    /// [`RSA_2048_RBG_STRENGTH_BITS`], [`Error::Rbg`] if the random bit
    /// generator produces no output, or [`Error::InvalidInput`] if the
    /// message is longer than SHA-256 accepts, if the handle's key is
    /// refused, or if, for a handle with CRT components, the signature does
    /// not verify under the public key.
    pub fn sign_pss_sha256<R: Rbg>(
        &self,
        drbg: &mut R,
        msg: &[u8],
    ) -> Result<[u8; RSA_2048_SIGNATURE_BYTES], Error> {
        require_operational()?;
        require_allowed(Service::RsaPssSign2048)?;
        if drbg.strength_bits() < RSA_2048_RBG_STRENGTH_BITS {
            return Err(Error::RbgTooWeak);
        }
        let mut salt = [0u8; pss::SLEN];
        drbg.fill(&mut salt).map_err(Error::Rbg)?;
        self.sign_pss_sha256_with_salt(msg, &salt)
    }

    /// Decrypt an RSAES-OAEP ciphertext using SHA-256 for both the
    /// label hash and the MGF1 hash. Writes the recovered plaintext
    /// into `out` and returns the plaintext length on success.
    ///
    /// The `label` must match the one used at encryption time — an
    /// empty label is the conventional default for KEM-style use.
    /// The `out` buffer is sized to [`oaep::MAX_MSG_LEN`] = 190 bytes,
    /// the largest plaintext an RSA-2048 SHA-256 OAEP ciphertext can
    /// carry; the returned length may be anywhere in `[0, 190]`.
    ///
    /// # Bellcore protection
    ///
    /// If this handle was built through [`Self::from_components_crt`]
    /// or [`Self::generate`] (both of which retain the CRT components),
    /// decryption runs through the same Garner recombine + Bellcore
    /// verify-after-decrypt primitive as the sign path. A single fault on
    /// either CRT half is caught and
    /// collapsed into a generic `InvalidInput`, so a corrupted
    /// decryption never leaks `p` or `q` to the caller.
    ///
    /// # Manger resistance
    ///
    /// All OAEP decode failures — bad `Y` byte, `lHash'` mismatch,
    /// malformed `PS`, missing `0x01` delimiter, wrong label — return
    /// the same [`Error::InvalidInput`], whichever check
    /// failed, and the decode routine runs MGF1 unmask to completion
    /// regardless of where the first failure occurred. That the timing
    /// does not distinguish the checks is unproven. See
    /// [`oaep::emsa_oaep_decode`] for the contract.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the FIPS module is no
    /// longer operational at call time,
    /// [`Error::AlgorithmRestricted`] when the active profile does not
    /// admit the service, or [`Error::InvalidInput`] on
    /// any decode failure or internal rejection by the private-key
    /// primitive.
    pub fn decrypt_oaep_sha256(
        &self,
        label: &[u8],
        ct: &[u8; RSA_2048_MODULUS_BYTES],
        out: &mut [u8; oaep::MAX_MSG_LEN],
    ) -> Result<usize, Error> {
        require_operational()?;
        require_allowed(Service::RsaOaep2048)?;
        if let Some(crt) = self.crt.as_ref() {
            rsa_oaep_decrypt_2048_sha256_crt_internal_unguarded(
                &self.n_bytes,
                self.e,
                &crt.p_bytes,
                &crt.q_bytes,
                &crt.dp_bytes,
                &crt.dq_bytes,
                &crt.qinv_bytes,
                label,
                ct,
                out,
            )?
            .ok_or(Error::InvalidInput)
        } else {
            rsa_oaep_decrypt_2048_sha256_nocrt_internal_unguarded(
                &self.n_bytes,
                &self.d_bytes,
                label,
                ct,
                out,
            )?
            .ok_or(Error::InvalidInput)
        }
    }

    /// Generate a fresh RSA-2048 keypair using the caller-supplied
    /// random bit generator implementing [`Rbg`] for all randomness,
    /// per FIPS 186-5 §A.1.3 /
    /// §B.3.1. `e` must be an odd prime in `[65537, 2^64)` (in
    /// practice, pass `65537`).
    ///
    /// The generated keypair is run through the pairwise consistency
    /// test (ISO/IEC 19790 §7.10.3.3, FIPS 140-3 IG 10.3.A) on the CRT
    /// sign path before the handle is returned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the FIPS module is not
    /// yet operational, [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit the service,
    /// [`Error::RbgTooWeak`] before any draw if the
    /// random bit generator reports less than
    /// [`RSA_2048_RBG_STRENGTH_BITS`], and [`Error::Rbg`] if the random
    /// bit generator produces no output. Returns [`Error::InvalidInput`]
    /// on either of:
    ///
    ///   * `e` fails the structural check (`e < 65537` or `e` even);
    ///   * the prime-candidate retry budget is exceeded.
    ///
    /// Returns [`Error::ConditionalTestFailed`] with the reason
    /// `RSA pairwise consistency` if the generated key fails the pairwise
    /// consistency test. On that failure the key is zeroized (unproven:
    /// no test observes the cleared memory) and the module enters its
    /// error state, after which every service returns
    /// [`Error::NotOperational`]. The module state is checked again after
    /// a passing test, so a key is not returned once another thread has
    /// put the module in its error state.
    #[allow(clippy::similar_names)]
    pub fn generate<R: Rbg>(drbg: &mut R, e: u64) -> Result<Self, Error> {
        #[cfg_attr(not(any(test, feature = "fault-injection")), allow(unused_variables))]
        let corrupt = take_corrupt_next_pk();
        require_operational()?;
        require_allowed(Service::RsaKeygen2048)?;
        if drbg.strength_bits() < RSA_2048_RBG_STRENGTH_BITS {
            return Err(Error::RbgTooWeak);
        }
        let km = keygen::generate_2048_internal(drbg, e).map_err(|e| match e {
            keygen::KeygenError::Rbg(e) => Error::Rbg(e),
            keygen::KeygenError::Module(e) => e,
            _ => Error::InvalidInput,
        })?;
        #[cfg_attr(not(any(test, feature = "fault-injection")), allow(unused_mut))]
        let mut key = Self {
            n_bytes: km.n.to_be_bytes(),
            d_bytes: km.d.to_be_bytes(),
            e,
            crt: Some(CrtComponents {
                p_bytes: km.p.to_be_bytes(),
                q_bytes: km.q.to_be_bytes(),
                dp_bytes: km.dp.to_be_bytes(),
                dq_bytes: km.dq.to_be_bytes(),
                qinv_bytes: km.qinv.to_be_bytes(),
            }),
        };
        drop(km);
        #[cfg(any(test, feature = "fault-injection"))]
        if corrupt {
            key.n_bytes[0] ^= 0x01;
        }
        if !key.crt_pairwise_consistency()? {
            return Err(key.pairwise_consistency_failed());
        }
        require_operational()?;
        Ok(key)
    }
}

// ------------------------------------------------------------------
// Pinned KAT material
// ------------------------------------------------------------------

/// Pinned RSA-2048 public modulus used by the power-up KAT.
const KAT_N_BYTES: [u8; 256] = [
    0xb1, 0xb2, 0x5f, 0x95, 0x6b, 0xa0, 0x4b, 0x22, 0xdf, 0x1c, 0x8b, 0x1f, 0xee, 0x4a, 0x47, 0x28,
    0x48, 0x92, 0xac, 0x1a, 0xe1, 0x6b, 0x62, 0x05, 0xba, 0x30, 0x2c, 0xdf, 0x03, 0x32, 0x43, 0xf3,
    0xcb, 0x96, 0x8c, 0x6d, 0x6f, 0x3b, 0xe4, 0xda, 0xb6, 0xf8, 0x61, 0x98, 0x36, 0x66, 0xfa, 0x06,
    0x9b, 0x37, 0xd0, 0x15, 0x6d, 0x61, 0x6f, 0xd8, 0x37, 0xae, 0x8a, 0x52, 0x4c, 0xf5, 0xee, 0x66,
    0x20, 0x27, 0xa0, 0xde, 0x1a, 0xf6, 0x7b, 0xb3, 0x7d, 0x5d, 0x18, 0xe3, 0x10, 0xcd, 0x37, 0xa8,
    0x67, 0x9b, 0xe3, 0x1d, 0x66, 0x19, 0xe1, 0xfa, 0x8a, 0x9b, 0xd4, 0x46, 0x8a, 0x16, 0x65, 0x72,
    0xf5, 0xa2, 0x75, 0xca, 0x23, 0x8e, 0x99, 0x98, 0xce, 0xf3, 0x1f, 0x24, 0xb3, 0x37, 0x61, 0x77,
    0xae, 0xad, 0x1f, 0x41, 0xa7, 0x0b, 0xe3, 0xd5, 0x2b, 0xb3, 0x77, 0x32, 0x51, 0x24, 0x5c, 0x2f,
    0xd0, 0x1b, 0xb6, 0x89, 0x52, 0x49, 0xa8, 0x60, 0x39, 0xf4, 0xdb, 0x74, 0xdd, 0x84, 0x24, 0x62,
    0xb7, 0xba, 0x2d, 0x8a, 0x77, 0x63, 0x41, 0x3b, 0x26, 0x18, 0x7a, 0x16, 0x18, 0x32, 0x62, 0x91,
    0x44, 0xf6, 0x1f, 0x59, 0x33, 0x39, 0x62, 0xe3, 0x3e, 0x75, 0x6c, 0xb7, 0xa2, 0xf4, 0x61, 0xf1,
    0xba, 0xd9, 0x54, 0xc2, 0x92, 0xda, 0x40, 0x5f, 0x0a, 0x07, 0x19, 0xbc, 0x73, 0xa6, 0xda, 0x88,
    0x7d, 0x13, 0x31, 0xd0, 0x91, 0x73, 0xa0, 0x19, 0x12, 0xfb, 0x3a, 0x4d, 0x27, 0xe8, 0x3d, 0xb4,
    0xd0, 0xf4, 0x8c, 0x7b, 0x0f, 0x5d, 0x13, 0xce, 0x35, 0xd4, 0x23, 0xd4, 0x2e, 0x78, 0x1a, 0xda,
    0x29, 0x95, 0x50, 0x2a, 0xb5, 0x09, 0xd7, 0x95, 0x39, 0xda, 0x50, 0x7a, 0xe2, 0xa2, 0x08, 0xbb,
    0x1c, 0xcc, 0xf0, 0x43, 0xe2, 0xfc, 0x0f, 0xcc, 0x4a, 0x05, 0xd8, 0xd4, 0xda, 0x45, 0x6c, 0x6d,
];

/// Pinned public exponent for the KAT.
const KAT_E: u64 = 65537;

/// Pinned RSA-2048 private exponent matching `(KAT_N_BYTES, KAT_E)`.
///
/// Kept inside the module so the KAT can exercise the sign path
/// alongside the verify path. The primes `p` and `q` that generated
/// this `d` are not retained: the non-CRT sign path only needs
/// `(n, d)`, so the KAT tuple stays minimal.
const KAT_D_BYTES: [u8; 256] = [
    0x22, 0xc2, 0x95, 0xd8, 0x10, 0xd9, 0xa6, 0x59, 0x07, 0xf3, 0xf9, 0x73, 0x21, 0x95, 0xfe, 0x1d,
    0x6f, 0x34, 0xe1, 0xdd, 0xd0, 0x42, 0xc5, 0x46, 0x01, 0x89, 0xf2, 0xfd, 0x1d, 0x0e, 0xf4, 0x23,
    0xf8, 0xab, 0x56, 0x85, 0x01, 0xc1, 0x61, 0x9f, 0x37, 0x33, 0x97, 0x43, 0xc3, 0x40, 0x99, 0xa0,
    0x39, 0x34, 0xcd, 0xcb, 0xa3, 0x3d, 0xf0, 0x37, 0x07, 0x8d, 0x69, 0x19, 0x78, 0x5c, 0x93, 0x69,
    0xfe, 0xd8, 0x41, 0xab, 0xb0, 0xf2, 0x8e, 0x78, 0x2a, 0x09, 0xd0, 0x18, 0x7a, 0xec, 0xe9, 0xfa,
    0x53, 0x6a, 0x37, 0x1f, 0x45, 0x1d, 0xc3, 0x0a, 0xd3, 0x9a, 0x70, 0x07, 0xec, 0x73, 0x3d, 0x1d,
    0x23, 0xd7, 0xc7, 0xda, 0xe6, 0xe1, 0xba, 0x42, 0x1e, 0x19, 0x88, 0xfa, 0x10, 0xe4, 0xc0, 0x78,
    0x3c, 0xff, 0x38, 0xa2, 0x0b, 0x1f, 0x54, 0x4e, 0x1a, 0xe2, 0x5c, 0x6a, 0xc7, 0x5c, 0xa9, 0x7b,
    0x8d, 0x31, 0x7a, 0x17, 0x14, 0x91, 0xeb, 0x54, 0xdf, 0xf3, 0x2b, 0x0e, 0x5c, 0x44, 0xf2, 0xe7,
    0xed, 0x99, 0x7e, 0x27, 0x08, 0x2b, 0xb1, 0x4f, 0x90, 0x00, 0xc4, 0xc4, 0xf3, 0xc2, 0x01, 0x18,
    0xbc, 0x63, 0x16, 0x9e, 0x64, 0xdb, 0xb3, 0x1f, 0xe1, 0x84, 0x70, 0x60, 0x1d, 0xc4, 0xb7, 0x7c,
    0x1e, 0x3f, 0x3f, 0x22, 0xc3, 0xb5, 0x35, 0xfb, 0x27, 0x27, 0xcd, 0x57, 0xf0, 0x34, 0xc3, 0x32,
    0xb0, 0x71, 0xfd, 0x87, 0x59, 0x76, 0x47, 0xb2, 0x26, 0xe5, 0x06, 0xe2, 0xec, 0x5a, 0x86, 0xfa,
    0xcc, 0x51, 0xce, 0xb0, 0x0b, 0xb7, 0xc5, 0xaa, 0xb7, 0xc4, 0x0e, 0xcf, 0xf8, 0x63, 0xad, 0x40,
    0x5d, 0x27, 0x54, 0x36, 0xbf, 0xb4, 0x6d, 0x8b, 0x03, 0x6d, 0x7b, 0x1f, 0x70, 0x91, 0x17, 0x2b,
    0xe1, 0x88, 0x16, 0x4c, 0xaf, 0x14, 0xf0, 0xc2, 0x3e, 0x64, 0x4c, 0x4a, 0x1e, 0xfd, 0xc3, 0xb1,
];

/// Message covered by the KAT signature.
const KAT_MSG: &[u8] = b"oxicrypt FIPS RSA-2048 PKCS1v15 SHA-256 power-up KAT";

/// Pinned RSASSA-PKCS1-v1_5 signature of `KAT_MSG` under
/// `(KAT_N_BYTES, KAT_E)`.
const KAT_SIG_BYTES: [u8; 256] = [
    0x0c, 0x36, 0x21, 0xa1, 0xe3, 0x34, 0x68, 0x22, 0xad, 0x74, 0x82, 0x25, 0x5d, 0xf3, 0x48, 0x92,
    0x95, 0x3d, 0x4b, 0x49, 0x55, 0xf4, 0x23, 0x6f, 0x58, 0x63, 0xbe, 0x65, 0xea, 0x63, 0xa2, 0xe8,
    0x9c, 0x3f, 0x60, 0xb2, 0x57, 0x7a, 0x30, 0x14, 0x84, 0xb7, 0x26, 0x89, 0x72, 0x2c, 0xd6, 0xc0,
    0x04, 0x67, 0x06, 0x87, 0xac, 0xae, 0xd8, 0x08, 0xeb, 0x0f, 0xa0, 0xb4, 0x54, 0x5d, 0x93, 0x44,
    0xd1, 0x3b, 0x85, 0xeb, 0xf5, 0xea, 0xf2, 0xc3, 0xdf, 0x54, 0x45, 0x0d, 0x7b, 0xcb, 0x71, 0x70,
    0x57, 0x89, 0xf8, 0xd7, 0x6e, 0x06, 0xe3, 0x8d, 0xd0, 0x7d, 0x7d, 0x58, 0xf1, 0x90, 0xf1, 0xb6,
    0x2d, 0x9f, 0xa9, 0x24, 0xf1, 0x3c, 0x08, 0x31, 0x5d, 0x53, 0x11, 0x64, 0x44, 0x40, 0x07, 0x0b,
    0x0b, 0x18, 0xb5, 0x8d, 0xcd, 0x51, 0xb4, 0x11, 0x30, 0x53, 0x3c, 0x92, 0x9a, 0x4f, 0x86, 0x38,
    0xcb, 0x40, 0x87, 0xa6, 0x40, 0x6f, 0x67, 0x70, 0xbf, 0x5f, 0xab, 0x20, 0x31, 0x67, 0xca, 0xe3,
    0x8f, 0x4a, 0x8a, 0xae, 0x04, 0x5c, 0x95, 0xfb, 0x74, 0x2d, 0xcb, 0x3b, 0x29, 0x13, 0x64, 0x73,
    0xe6, 0x70, 0xc5, 0xa0, 0x5e, 0xaa, 0x9d, 0xd9, 0x38, 0x24, 0x12, 0x77, 0xfe, 0x2b, 0xdf, 0x44,
    0xd3, 0x39, 0x8b, 0x15, 0x5f, 0x89, 0x16, 0xb3, 0x39, 0xe2, 0x17, 0xe9, 0x82, 0x6e, 0x32, 0xee,
    0x01, 0xdd, 0x9a, 0x3d, 0x8f, 0x68, 0x0a, 0x96, 0x9f, 0xae, 0xfd, 0x17, 0x82, 0xaf, 0x7d, 0x64,
    0x9b, 0x45, 0x81, 0xe6, 0x64, 0x52, 0x79, 0xa4, 0xe1, 0xd0, 0x2f, 0xef, 0x67, 0x18, 0x47, 0x5f,
    0x3a, 0x5f, 0xc8, 0xe1, 0xbf, 0xcb, 0x2b, 0x33, 0x02, 0x52, 0x1c, 0xa0, 0xd6, 0x61, 0x10, 0xd5,
    0x2c, 0xff, 0x08, 0x7b, 0x87, 0x5c, 0x66, 0x12, 0xd7, 0x41, 0x44, 0xc8, 0x81, 0xb8, 0x7f, 0xf3,
];

/// Pinned PSS salt used by the power-up KAT, 32 bytes (`sLen = hLen`).
const KAT_PSS_SALT: [u8; 32] = [
    0x2f, 0x2f, 0x43, 0x3a, 0xbc, 0x18, 0x81, 0x24, 0x32, 0xdd, 0x17, 0xa9, 0x40, 0xb3, 0x88, 0xb6,
    0x39, 0x3b, 0x39, 0x98, 0x63, 0x5e, 0xce, 0x23, 0x89, 0xca, 0xf0, 0x7d, 0x34, 0x78, 0xb7, 0x27,
];

/// Message covered by the PSS KAT signature.
const KAT_PSS_MSG: &[u8] = b"oxicrypt FIPS RSA-2048 PSS SHA-256 power-up KAT";

/// Pinned RSASSA-PSS signature of `KAT_PSS_MSG` under
/// `(KAT_N_BYTES, KAT_D_BYTES)` with salt `KAT_PSS_SALT`.
const KAT_PSS_SIG_BYTES: [u8; 256] = [
    0x16, 0x34, 0x9a, 0x8e, 0x49, 0xe8, 0x31, 0x66, 0x86, 0xf1, 0xf1, 0xa0, 0x92, 0x2f, 0xa0, 0x8f,
    0xb8, 0x52, 0x73, 0x08, 0xa1, 0x4b, 0x99, 0xa5, 0xb5, 0xb7, 0xcb, 0x7f, 0xc1, 0xce, 0x65, 0x7d,
    0xf1, 0x7c, 0xf0, 0x7c, 0x1c, 0xcb, 0x94, 0xe6, 0xe7, 0xfc, 0xee, 0x2d, 0xa2, 0xab, 0x94, 0x05,
    0x9b, 0x52, 0xc1, 0xca, 0x83, 0x47, 0xb1, 0x18, 0xc8, 0xc9, 0x54, 0xbe, 0x59, 0x0f, 0x18, 0xfc,
    0x37, 0x95, 0xaa, 0x98, 0x26, 0x4a, 0xa5, 0x87, 0x5e, 0xd5, 0x12, 0x21, 0xb8, 0x78, 0x9f, 0xab,
    0x54, 0xd6, 0xa8, 0x10, 0xc2, 0x41, 0x1f, 0x54, 0x68, 0x52, 0xe2, 0xad, 0xf6, 0x30, 0xef, 0xe4,
    0x97, 0x20, 0xa3, 0x49, 0x7a, 0x4a, 0x95, 0x37, 0x15, 0xd2, 0xc0, 0xc2, 0x27, 0xe9, 0xcc, 0x17,
    0x3c, 0x1d, 0x85, 0x75, 0x84, 0xd7, 0x9d, 0xdc, 0x09, 0x10, 0xe9, 0x5f, 0x4b, 0x26, 0x91, 0x1f,
    0x74, 0x81, 0x14, 0x51, 0x88, 0xf0, 0x5f, 0x39, 0x1d, 0xde, 0x6f, 0x45, 0x5f, 0x75, 0x5c, 0xf1,
    0x46, 0x78, 0xea, 0x97, 0x0c, 0x1e, 0xa7, 0xfe, 0xd4, 0x09, 0xb1, 0x76, 0xab, 0x05, 0xa6, 0xbb,
    0xe1, 0xa0, 0x3e, 0x35, 0x0b, 0x1e, 0x79, 0x19, 0x47, 0x6a, 0x45, 0x3c, 0x68, 0x22, 0x04, 0xb8,
    0x80, 0xf8, 0x51, 0x8d, 0x9d, 0x91, 0xbf, 0xdb, 0xaa, 0x0a, 0x5b, 0xc6, 0xc9, 0xd1, 0x32, 0x85,
    0xc5, 0x32, 0xd1, 0x0f, 0x2b, 0xba, 0x80, 0xdd, 0xb9, 0x31, 0x82, 0x3f, 0x5b, 0x2a, 0x0e, 0x12,
    0xfd, 0x22, 0xf8, 0x0f, 0xad, 0x60, 0xf0, 0x05, 0x20, 0x34, 0xf7, 0xe4, 0xec, 0xaa, 0x3f, 0x3f,
    0x97, 0x74, 0x4c, 0x9a, 0xe2, 0xdd, 0x4c, 0x31, 0x36, 0x42, 0xb8, 0x3b, 0x9c, 0x22, 0x9b, 0x7f,
    0xa0, 0xcc, 0xff, 0x65, 0x77, 0x26, 0x2b, 0x14, 0x2d, 0x09, 0x02, 0x08, 0xdd, 0x3e, 0xcb, 0x9d,
];

// ------------------------------------------------------------------
// Power-up known-answer test
// ------------------------------------------------------------------

/// Power-up KAT for the RSA-2048 PKCS#1 v1.5 / PSS SHA-256 services.
///
/// Runs, against the pinned `(n, e, d)` keypair:
///
/// 1. PKCS#1 v1.5 verify of the pinned signature.
/// 2. PKCS#1 v1.5 tamper-rejection (flip the trailing byte).
/// 3. PKCS#1 v1.5 sign reproduces the pinned signature byte-for-byte,
///    exercising the constant-time windowed ladder and EMSA encoder.
/// 4. Pairwise consistency on `(n, e, d)` for PKCS#1 v1.5.
/// 5. PSS sign with the pinned salt reproduces the pinned PSS
///    signature byte-for-byte, exercising MGF1, EMSA-PSS-ENCODE and
///    the same ladder path.
/// 6. PSS verify of the pinned PSS signature succeeds, exercising
///    EMSA-PSS-VERIFY and the public-exponent ladder.
/// 7. PSS tamper-rejection: the signature with one byte flipped is
///    rejected.
///
/// # Errors
///
/// Returns [`SelfTestFailure`] at the first step that fails.
pub fn self_test() -> Result<(), SelfTestFailure> {
    if !rsa_pkcs1_v15_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_MSG, &KAT_SIG_BYTES)
        .map_err(|_| SelfTestFailure)?
    {
        return Err(SelfTestFailure);
    }
    let mut tampered = KAT_SIG_BYTES;
    tampered[255] ^= 0x01;
    if rsa_pkcs1_v15_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_MSG, &tampered)
        .map_err(|_| SelfTestFailure)?
    {
        return Err(SelfTestFailure);
    }
    let Ok(produced) = rsa_pkcs1_v15_sign_2048_sha256_internal(&KAT_N_BYTES, &KAT_D_BYTES, KAT_MSG)
    else {
        return Err(SelfTestFailure);
    };
    if produced != KAT_SIG_BYTES {
        return Err(SelfTestFailure);
    }
    if !pairwise_consistency_test_2048_internal(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES)
        .map_err(|_| SelfTestFailure)?
    {
        return Err(SelfTestFailure);
    }
    let Ok(pss_produced) =
        rsa_pss_sign_2048_sha256_internal(&KAT_N_BYTES, &KAT_D_BYTES, KAT_PSS_MSG, &KAT_PSS_SALT)
    else {
        return Err(SelfTestFailure);
    };
    if pss_produced != KAT_PSS_SIG_BYTES {
        return Err(SelfTestFailure);
    }
    if !rsa_pss_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_PSS_MSG, &KAT_PSS_SIG_BYTES)
        .map_err(|_| SelfTestFailure)?
    {
        return Err(SelfTestFailure);
    }
    let mut pss_tampered = KAT_PSS_SIG_BYTES;
    pss_tampered[10] ^= 0x01;
    if rsa_pss_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_PSS_MSG, &pss_tampered)
        .map_err(|_| SelfTestFailure)?
    {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// Power-up KATs exported by this crate: [`self_test`], then a verification
/// at each modulus size.
pub const KATS: &[KatEntry] = &[
    KatEntry {
        name: "RSA KAT (PKCS#1v1.5+PSS sign+verify+tamper+PCT, FIPS 186-5)",
        run: self_test,
    },
    KatEntry {
        name: "RSA-2048 verify KAT (PKCS#1 v1.5, SHA-256; NIST ACVP RSA SigVer FIPS186-5, case 1)",
        run: verify::known_answers::verify_2048,
    },
    KatEntry {
        name: "RSA-3072 verify KAT (PKCS#1 v1.5, SHA-256; NIST ACVP RSA SigVer FIPS186-5, case 42)",
        run: verify::known_answers::verify_3072,
    },
    KatEntry {
        name: "RSA-4096 verify KAT (PKCS#1 v1.5, SHA-256; NIST ACVP RSA SigVer FIPS186-5, case 76)",
        run: verify::known_answers::verify_4096,
    },
];

// Re-exports the SHA-256 digest length, so a downstream user need not
// depend on `oxicrypt-sha` directly for it.
#[doc(hidden)]
pub const __SHA256_DIGEST_SIZE: usize = SHA256_DIGEST_SIZE;

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use oxicrypt_module::KatEntry;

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

    fn init_with_tests(tests: &[KatEntry]) -> Result<(), oxicrypt_module::Error> {
        oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, tests)
    }

    /// Brings the module out of `PowerOff` so that a test can call the
    /// `*_internal` functions, which refuse until the self-tests have
    /// started. A second call in the same process is a no-op.
    fn start_module() {
        let _ = init_with_tests(&[]);
        assert_eq!(oxicrypt_module::require_self_test_started(), Ok(()));
    }

    #[test]
    fn kat_positive_verifies() {
        start_module();
        assert!(
            rsa_pkcs1_v15_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_MSG, &KAT_SIG_BYTES)
                .unwrap()
        );
    }

    #[test]
    fn kat_rejects_flipped_signature() {
        start_module();
        let mut bad = KAT_SIG_BYTES;
        bad[128] ^= 0x80;
        assert!(
            !rsa_pkcs1_v15_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_MSG, &bad).unwrap()
        );
    }

    #[test]
    fn kat_rejects_wrong_message() {
        start_module();
        let bad_msg = b"oxicrypt FIPS RSA-2048 PKCS1v15 SHA-256 power-up KAT (tampered)";
        assert!(
            !rsa_pkcs1_v15_verify_2048_sha256_internal(
                &KAT_N_BYTES,
                KAT_E,
                bad_msg,
                &KAT_SIG_BYTES
            )
            .unwrap()
        );
    }

    #[test]
    fn kat_rejects_even_modulus() {
        start_module();
        let mut bad_n = KAT_N_BYTES;
        bad_n[255] &= 0xfe;
        assert!(
            !rsa_pkcs1_v15_verify_2048_sha256_internal(&bad_n, KAT_E, KAT_MSG, &KAT_SIG_BYTES)
                .unwrap()
        );
    }

    #[test]
    fn kat_rejects_signature_ge_modulus() {
        start_module();
        assert!(
            !rsa_pkcs1_v15_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_MSG, &KAT_N_BYTES)
                .unwrap()
        );
    }

    #[test]
    fn sign_reproduces_pinned_signature() {
        start_module();
        let produced =
            rsa_pkcs1_v15_sign_2048_sha256_internal(&KAT_N_BYTES, &KAT_D_BYTES, KAT_MSG).unwrap();
        assert_eq!(produced, KAT_SIG_BYTES);
    }

    #[test]
    fn sign_then_verify_roundtrips_for_multiple_messages() {
        start_module();
        let messages: [&[u8]; 4] = [
            b"",
            b"a",
            b"The quick brown fox jumps over the lazy dog",
            &[0xa5u8; 256],
        ];
        for msg in messages {
            let sig =
                rsa_pkcs1_v15_sign_2048_sha256_internal(&KAT_N_BYTES, &KAT_D_BYTES, msg).unwrap();
            assert!(
                rsa_pkcs1_v15_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, msg, &sig).unwrap()
            );
        }
    }

    #[test]
    fn sign_rejects_d_equal_to_n() {
        start_module();
        assert_eq!(
            rsa_pkcs1_v15_sign_2048_sha256_internal(&KAT_N_BYTES, &KAT_N_BYTES, KAT_MSG),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn pct_passes_on_pinned_keypair() {
        start_module();
        assert!(
            pairwise_consistency_test_2048_internal(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES).unwrap()
        );
    }

    #[test]
    fn pct_fails_when_d_is_tampered() {
        start_module();
        let mut bad_d = KAT_D_BYTES;
        bad_d[0] ^= 0x01;
        assert!(!pairwise_consistency_test_2048_internal(&KAT_N_BYTES, KAT_E, &bad_d).unwrap());
    }

    #[test]
    fn pct_fails_when_e_is_wrong() {
        start_module();
        assert!(!pairwise_consistency_test_2048_internal(&KAT_N_BYTES, 3, &KAT_D_BYTES).unwrap());
    }

    #[test]
    fn self_test_passes() {
        start_module();
        self_test().unwrap();
    }

    #[test]
    fn private_key_construction_runs_pct_and_signs() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-pkcs1v15-sha256",
            run: self_test,
        }]);
        let sk = RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES)
            .expect("pinned keypair passes PCT");
        let sig = sk
            .sign_pkcs1_v15_sha256(KAT_MSG)
            .expect("module operational, sign succeeds");
        assert_eq!(sig, KAT_SIG_BYTES);
        pkcs1_v15_verify_2048(RsaHash::Sha256, &KAT_N_BYTES, KAT_E, KAT_MSG, &sig)
            .expect("freshly produced signature verifies");
    }

    #[test]
    fn pss_kat_sign_reproduces_pinned_signature() {
        start_module();
        let produced = rsa_pss_sign_2048_sha256_internal(
            &KAT_N_BYTES,
            &KAT_D_BYTES,
            KAT_PSS_MSG,
            &KAT_PSS_SALT,
        )
        .unwrap();
        assert_eq!(produced, KAT_PSS_SIG_BYTES);
    }

    #[test]
    fn pss_kat_positive_verifies() {
        start_module();
        assert!(
            rsa_pss_verify_2048_sha256_internal(
                &KAT_N_BYTES,
                KAT_E,
                KAT_PSS_MSG,
                &KAT_PSS_SIG_BYTES
            )
            .unwrap()
        );
    }

    #[test]
    fn pss_rejects_flipped_trailer() {
        start_module();
        let mut bad = KAT_PSS_SIG_BYTES;
        bad[255] ^= 0x01;
        assert!(
            !rsa_pss_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_PSS_MSG, &bad).unwrap()
        );
    }

    #[test]
    fn pss_rejects_tamper_in_masked_db() {
        start_module();
        let mut bad = KAT_PSS_SIG_BYTES;
        bad[0] ^= 0x40;
        assert!(
            !rsa_pss_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_PSS_MSG, &bad).unwrap()
        );
    }

    #[test]
    fn pss_rejects_wrong_message() {
        start_module();
        let bad_msg = b"oxicrypt FIPS RSA-2048 PSS SHA-256 power-up KAT (tampered)";
        assert!(
            !rsa_pss_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, bad_msg, &KAT_PSS_SIG_BYTES)
                .unwrap()
        );
    }

    #[test]
    fn pss_sign_verify_roundtrips_across_salts_and_messages() {
        start_module();
        let messages: [&[u8]; 4] = [
            b"",
            b"a",
            b"The quick brown fox jumps over the lazy dog",
            &[0x5au8; 512],
        ];
        let salts: [[u8; 32]; 2] = [[0u8; 32], [0xa5u8; 32]];
        for msg in messages {
            for salt in &salts {
                let sig = rsa_pss_sign_2048_sha256_internal(&KAT_N_BYTES, &KAT_D_BYTES, msg, salt)
                    .unwrap();
                assert!(
                    rsa_pss_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, msg, &sig).unwrap()
                );
            }
        }
    }

    #[test]
    fn pss_cross_scheme_signature_does_not_verify_as_pkcs1() {
        start_module();
        assert!(
            !rsa_pkcs1_v15_verify_2048_sha256_internal(
                &KAT_N_BYTES,
                KAT_E,
                KAT_PSS_MSG,
                &KAT_PSS_SIG_BYTES
            )
            .unwrap()
        );
        assert!(
            !rsa_pss_verify_2048_sha256_internal(&KAT_N_BYTES, KAT_E, KAT_MSG, &KAT_SIG_BYTES)
                .unwrap()
        );
    }

    #[test]
    fn private_key_sign_pss_then_public_verify() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-pkcs1v15-sha256",
            run: self_test,
        }]);
        let sk = RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES)
            .expect("pinned keypair passes PCT");
        let sig = sk
            .sign_pss_sha256_with_salt(KAT_PSS_MSG, &KAT_PSS_SALT)
            .expect("module operational, PSS sign succeeds");
        assert_eq!(sig, KAT_PSS_SIG_BYTES);
        pss_verify_2048(RsaHash::Sha256, &KAT_N_BYTES, KAT_E, KAT_PSS_MSG, &sig)
            .expect("pinned PSS signature verifies via gated API");
    }

    #[test]
    fn private_key_construction_rejects_bad_d() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-pkcs1v15-sha256",
            run: self_test,
        }]);
        let mut bad_d = KAT_D_BYTES;
        bad_d[255] ^= 0x01;
        match RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &bad_d) {
            Err(Error::InvalidInput) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("PCT must reject a tampered d"),
        }
        assert!(oxicrypt_module::is_operational());
    }

    #[test]
    fn crt_pairwise_consistency_rejects_a_foreign_modulus() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-pkcs1v15-sha256",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"rsa2048-crt-pct").unwrap();
        let key = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
        assert_eq!(key.crt_pairwise_consistency(), Ok(true));

        // Full-width and odd, so only the arithmetic of the test refuses it.
        let mut foreign = key.clone();
        foreign.n_bytes[0] ^= 0x01;
        assert_eq!(foreign.crt_pairwise_consistency(), Ok(false));

        let crt = key.crt.as_ref().unwrap();
        let imported = RsaPrivateKey2048::from_components_crt(
            &foreign.n_bytes,
            key.e,
            &key.d_bytes,
            &crt.p_bytes,
            &crt.q_bytes,
            &crt.dp_bytes,
            &crt.dq_bytes,
            &crt.qinv_bytes,
        );
        assert_eq!(imported.err(), Some(Error::InvalidInput));
        assert!(oxicrypt_module::is_operational());
    }

    /// End-to-end smoke: generate a fresh keypair from a DRBG,
    /// sign via the DRBG-backed PSS wrapper, verify with the gated
    /// public API. Two signatures over one message must differ, because
    /// the salt is fresh per call, and both must verify.
    #[test]
    fn generate_then_pss_sign_and_verify() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-gen-pss",
            run: self_test,
        }]);

        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"")
            .expect("drbg instantiates");

        let sk = RsaPrivateKey2048::generate(&mut drbg, 65537).expect("keygen + PCT succeeds");

        let msg = b"oxicrypt: generate + PSS sign e2e";
        let sig1 = sk
            .sign_pss_sha256(&mut drbg, msg)
            .expect("drbg-backed PSS sign #1");
        let sig2 = sk
            .sign_pss_sha256(&mut drbg, msg)
            .expect("drbg-backed PSS sign #2");
        assert_ne!(sig1, sig2, "PSS signatures must differ (fresh salt)");

        let n = sk.modulus_bytes().unwrap();
        pss_verify_2048(RsaHash::Sha256, n, 65537, msg, &sig1).expect("sig1 verifies");
        pss_verify_2048(RsaHash::Sha256, n, 65537, msg, &sig2).expect("sig2 verifies");
    }

    /// `sign_pss_sha256` signs with the CRT parts when the key holds them:
    /// a `d` that belongs to no part of the key does not reach the
    /// signature.
    #[test]
    fn pss_sign_with_a_drbg_salt_uses_the_crt_parts() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-pss-crt-path",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"rsa2048-pss-crt-path")
            .unwrap();
        let mut key = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
        key.d_bytes[255] ^= 0x02;

        let msg = b"rsa2048 pss crt path";
        let sig = key.sign_pss_sha256(&mut drbg, msg).unwrap();
        pss_verify_2048(RsaHash::Sha256, &key.n_bytes, 65537, msg, &sig).unwrap();
    }

    /// `sign_pss_sha256` returns no signature when `dP`, `dQ` or `qInv` is
    /// wrong: the result is checked under the public key before it is
    /// released.
    #[test]
    fn pss_sign_with_a_drbg_salt_refuses_a_faulty_crt_part() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-pss-crt-fault",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"rsa2048-pss-crt-fault")
            .unwrap();
        let mut key = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
        let parts: [fn(&mut CrtComponents) -> &mut [u8; U1024_BYTES]; 3] = [
            |crt| &mut crt.dp_bytes,
            |crt| &mut crt.dq_bytes,
            |crt| &mut crt.qinv_bytes,
        ];
        for (index, part) in parts.into_iter().enumerate() {
            part(key.crt.as_mut().unwrap())[127] ^= 0x02;
            assert_eq!(
                key.sign_pss_sha256(&mut drbg, b"rsa2048 pss crt fault"),
                Err(Error::InvalidInput),
                "part {index}"
            );
            part(key.crt.as_mut().unwrap())[127] ^= 0x02;
            assert!(
                key.sign_pss_sha256(&mut drbg, b"rsa2048 pss crt fault")
                    .is_ok(),
                "part {index} restored"
            );
        }
        assert!(oxicrypt_module::is_operational());
    }

    /// The salt of a PSS signature, recovered from its encoded message
    /// (RFC 8017 §9.1.2 steps 5 to 11).
    fn salt_of(n: &[u8; RSA_2048_MODULUS_BYTES], e: u64, sig: &[u8; 256]) -> [u8; pss::SLEN] {
        let ctx = MontCtx2048::new(U2048::from_be_bytes(n)).unwrap();
        let em = ctx
            .pow_public_u64(&U2048::from_be_bytes(sig), e)
            .to_be_bytes();
        let (masked_db, rest) = em.split_at(pss::EM_LEN - pss::HLEN - 1);
        let mut mask = [0u8; pss::EM_LEN];
        let mask = &mut mask[..masked_db.len()];
        pss::mgf1_sha256(&rest[..pss::HLEN], mask).unwrap();
        let (_, masked_salt) = masked_db.split_last_chunk::<{ pss::SLEN }>().unwrap();
        let (_, salt_mask) = mask.split_last_chunk::<{ pss::SLEN }>().unwrap();
        core::array::from_fn(|i| masked_salt[i] ^ salt_mask[i])
    }

    /// `sign_pss_sha256` makes one draw of the salt's length and the
    /// signature holds the whole of it, for a key with CRT parts and for one
    /// without.
    #[test]
    fn pss_sign_draws_one_salt_and_the_signature_holds_it() {
        use crate::test_support::RecordsDraws;
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-pss-salt-draw",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"rsa2048-pss-salt-draw")
            .unwrap();
        let with_crt = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
        let without_crt =
            RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES).unwrap();
        let msg = b"rsa2048 pss salt draw";
        for (key, e) in [(&with_crt, 65537), (&without_crt, KAT_E)] {
            let mut recorder = RecordsDraws::new(&mut drbg);
            let sig = key.sign_pss_sha256(&mut recorder, msg).unwrap();
            let [draw] = recorder.draws.as_slice() else {
                panic!("{} draws", recorder.draws.len());
            };
            assert_eq!(salt_of(&key.n_bytes, e, &sig).as_slice(), draw.as_slice());
            pss_verify_2048(RsaHash::Sha256, &key.n_bytes, e, msg, &sig).unwrap();
        }
    }

    /// A freshly-generated key exposes the CRT path and the CRT
    /// sign primitive produces a signature that matches what the
    /// non-CRT `d`-based primitive would produce over the same
    /// keypair.
    #[test]
    #[allow(clippy::similar_names)]
    fn crt_sign_equals_non_crt_sign_for_fresh_keypair() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-crt-equiv",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();

        // Raw keygen material, so both paths run on the same (n, e, d)
        // with and without CRT plumbing.
        let km = keygen::generate_2048_internal(&mut drbg, 65537).unwrap();
        let n_bytes = km.n.to_be_bytes();
        let d_bytes = km.d.to_be_bytes();
        let p_bytes = km.p.to_be_bytes();
        let q_bytes = km.q.to_be_bytes();
        let dp_bytes = km.dp.to_be_bytes();
        let dq_bytes = km.dq.to_be_bytes();
        let qinv_bytes = km.qinv.to_be_bytes();

        let msg = b"oxicrypt CRT equivalence probe";
        let sig_non_crt = rsa_pkcs1_v15_sign_2048_sha256_internal(&n_bytes, &d_bytes, msg).unwrap();
        let sig_crt = rsa_pkcs1_v15_sign_2048_sha256_crt_internal(
            &n_bytes,
            65537,
            &p_bytes,
            &q_bytes,
            &dp_bytes,
            &dq_bytes,
            &qinv_bytes,
            msg,
        )
        .unwrap();
        assert_eq!(
            sig_non_crt, sig_crt,
            "CRT and non-CRT sign must agree byte-for-byte"
        );

        assert!(rsa_pkcs1_v15_verify_2048_sha256_internal(&n_bytes, 65537, msg, &sig_crt).unwrap());
    }

    /// Bellcore fault injection: a single-byte tamper on `dP` (or
    /// `dQ`) that preserves the modulus length must be caught by the
    /// verify-after-sign check inside the CRT primitive — a
    /// faulted CRT signature satisfies `s ≡ m^d (mod q)` but not
    /// `s ≡ m^d (mod p)`, and `s^e mod n ≠ m`.
    #[test]
    #[allow(clippy::similar_names)]
    fn bellcore_rejects_tampered_dp() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-bellcore",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let km = keygen::generate_2048_internal(&mut drbg, 65537).unwrap();
        let n_bytes = km.n.to_be_bytes();
        let p_bytes = km.p.to_be_bytes();
        let q_bytes = km.q.to_be_bytes();
        let mut dp_bad = km.dp.to_be_bytes();
        dp_bad[100] ^= 0x01;
        let dq_bytes = km.dq.to_be_bytes();
        let qinv_bytes = km.qinv.to_be_bytes();

        let result = rsa_pkcs1_v15_sign_2048_sha256_crt_internal(
            &n_bytes,
            65537,
            &p_bytes,
            &q_bytes,
            &dp_bad,
            &dq_bytes,
            &qinv_bytes,
            b"oxicrypt Bellcore probe",
        );
        assert_eq!(
            result,
            Err(Error::InvalidInput),
            "Bellcore verify must catch a faulted dP"
        );
    }

    /// PSS sign via a CRT-form handle must produce a signature
    /// that verifies under the public key. Smoke that the CRT wire
    /// through `sign_pss_sha256_with_salt` works end-to-end.
    #[test]
    fn crt_handle_pss_sign_verifies() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-crt-pss",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let sk = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
        let salt = [0x42u8; pss::SLEN];
        let sig = sk
            .sign_pss_sha256_with_salt(b"CRT PSS probe", &salt)
            .unwrap();
        let n = sk.modulus_bytes().unwrap();
        pss_verify_2048(RsaHash::Sha256, n, 65537, b"CRT PSS probe", &sig).unwrap();
    }

    #[test]
    fn generate_rejects_even_exponent() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-reject-e",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        match RsaPrivateKey2048::generate(&mut drbg, 4) {
            Err(Error::InvalidInput) => {}
            Err(e) => panic!("unexpected error: {e:?}"),
            Ok(_) => panic!("even e must be rejected"),
        }
    }

    // --------------------------------------------------------------
    // RSAES-OAEP encrypt/decrypt (SHA-256, MGF1-SHA-256)
    // --------------------------------------------------------------

    /// Non-CRT round-trip with a pinned seed. Encrypts under the
    /// power-up KAT public key and decrypts through the non-CRT handle
    /// to reach the `pow_secret` ladder path.
    #[test]
    fn oaep_roundtrip_nocrt_handle() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-nocrt",
            run: self_test,
        }]);
        let sk = RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES).unwrap();
        let seed = [0x5au8; oaep::HLEN];
        let label: &[u8] = b"";
        let msg: &[u8] = b"OAEP non-CRT roundtrip payload";
        let ct = rsa_oaep_encrypt_2048_sha256_internal(
            sk.modulus_bytes().unwrap(),
            sk.public_exponent().unwrap(),
            label,
            msg,
            &seed,
        )
        .unwrap();
        let mut out = [0u8; oaep::MAX_MSG_LEN];
        let mlen = sk.decrypt_oaep_sha256(label, &ct, &mut out).unwrap();
        assert_eq!(mlen, msg.len());
        assert_eq!(&out[..mlen], msg);
    }

    /// CRT round-trip via a freshly generated keypair. Exercises
    /// the `rsa_oaep_decrypt_2048_sha256_crt_internal` path and its
    /// Bellcore verify-after-decrypt.
    #[test]
    fn oaep_roundtrip_crt_handle() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-crt",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let sk = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();

        let seed = [0xc3u8; oaep::HLEN];
        let label: &[u8] = b"context";
        let msg: &[u8] = b"OAEP CRT path payload, variable length.";
        let ct = rsa_oaep_encrypt_2048_sha256_internal(
            sk.modulus_bytes().unwrap(),
            sk.public_exponent().unwrap(),
            label,
            msg,
            &seed,
        )
        .unwrap();

        let mut out = [0u8; oaep::MAX_MSG_LEN];
        let mlen = sk.decrypt_oaep_sha256(label, &ct, &mut out).unwrap();
        assert_eq!(mlen, msg.len());
        assert_eq!(&out[..mlen], msg);
    }

    /// CRT and non-CRT decrypt paths recover the same plaintext from one
    /// ciphertext.
    #[test]
    fn oaep_crt_and_nocrt_agree_on_decryption() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-agree",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let sk_crt = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
        let sk_nocrt = RsaPrivateKey2048::from_components(
            sk_crt.modulus_bytes().unwrap(),
            sk_crt.public_exponent().unwrap(),
            &sk_crt.d_bytes,
        )
        .unwrap();

        let seed = [0x77u8; oaep::HLEN];
        let label: &[u8] = b"equivalence";
        let msg: &[u8] = b"same ct, two paths, one plaintext";
        let ct = rsa_oaep_encrypt_2048_sha256_internal(
            sk_crt.modulus_bytes().unwrap(),
            sk_crt.public_exponent().unwrap(),
            label,
            msg,
            &seed,
        )
        .unwrap();

        let mut out_crt = [0u8; oaep::MAX_MSG_LEN];
        let mlen_crt = sk_crt
            .decrypt_oaep_sha256(label, &ct, &mut out_crt)
            .unwrap();

        let mut out_nocrt = [0u8; oaep::MAX_MSG_LEN];
        let mlen_nocrt = sk_nocrt
            .decrypt_oaep_sha256(label, &ct, &mut out_nocrt)
            .unwrap();

        assert_eq!(mlen_crt, mlen_nocrt);
        assert_eq!(&out_crt[..mlen_crt], &out_nocrt[..mlen_nocrt]);
        assert_eq!(&out_crt[..mlen_crt], msg);
    }

    /// Flipping a bit in `dP` makes the Bellcore verify-after-decrypt fail.
    #[test]
    fn oaep_bellcore_rejects_tampered_dp() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-bellcore",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let sk = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();

        let seed = [0x11u8; oaep::HLEN];
        let label: &[u8] = b"";
        let msg: &[u8] = b"bellcore-on-decrypt probe";
        let ct = rsa_oaep_encrypt_2048_sha256_internal(
            sk.modulus_bytes().unwrap(),
            sk.public_exponent().unwrap(),
            label,
            msg,
            &seed,
        )
        .unwrap();

        // The changed `dP` goes to the internal function, because the
        // constructor's pairwise consistency test would refuse it.
        let crt = sk.crt.as_ref().unwrap();
        let mut bad_dp = crt.dp_bytes;
        bad_dp[0] ^= 0x01;

        let mut out = [0u8; oaep::MAX_MSG_LEN];
        let result = rsa_oaep_decrypt_2048_sha256_crt_internal(
            sk.modulus_bytes().unwrap(),
            sk.public_exponent().unwrap(),
            &crt.p_bytes,
            &crt.q_bytes,
            &bad_dp,
            &crt.dq_bytes,
            &crt.qinv_bytes,
            label,
            &ct,
            &mut out,
        );
        assert_eq!(
            result,
            Err(Error::InvalidInput),
            "Bellcore verify-after-decrypt must reject a tampered dP"
        );
    }

    /// Decryption with a different label than the one bound into
    /// the ciphertext must fail — this tests the `lHash'` compare
    /// rather than the structural `PS`/`0x01` checks.
    #[test]
    fn oaep_decrypt_rejects_wrong_label() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-label",
            run: self_test,
        }]);
        let sk = RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES).unwrap();
        let seed = [0u8; oaep::HLEN];
        let ct = rsa_oaep_encrypt_2048_sha256_internal(
            sk.modulus_bytes().unwrap(),
            sk.public_exponent().unwrap(),
            b"alpha",
            b"test",
            &seed,
        )
        .unwrap();

        let mut out = [0u8; oaep::MAX_MSG_LEN];
        match sk.decrypt_oaep_sha256(b"beta", &ct, &mut out) {
            Err(Error::InvalidInput) => {}
            Err(e) => panic!("unexpected error: {e:?}"),
            Ok(n) => panic!("label mismatch must reject, got mLen={n}"),
        }
    }

    /// Decryption of a ciphertext that has been modified on the
    /// wire must fail. A single bit-flip in the ciphertext propagates
    /// through the ladder into a completely randomised EM; the OAEP
    /// decoder rejects it via one or more of its structural checks.
    #[test]
    fn oaep_decrypt_rejects_tampered_ciphertext() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-ct-tamper",
            run: self_test,
        }]);
        let sk = RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES).unwrap();
        let seed = [0u8; oaep::HLEN];
        let mut ct = rsa_oaep_encrypt_2048_sha256_internal(
            sk.modulus_bytes().unwrap(),
            sk.public_exponent().unwrap(),
            b"",
            b"tamper-me",
            &seed,
        )
        .unwrap();
        ct[128] ^= 0x01;
        let mut out = [0u8; oaep::MAX_MSG_LEN];
        assert!(sk.decrypt_oaep_sha256(b"", &ct, &mut out).is_err());
    }

    /// The public DRBG-backed encrypt entry point advances the
    /// DRBG and produces a different ciphertext from the same
    /// plaintext on two consecutive calls — i.e. OAEP is genuinely
    /// randomised through the caller-supplied DRBG.
    #[test]
    fn oaep_encrypt_drbg_produces_distinct_ciphertexts() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-drbg",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let msg: &[u8] = b"randomised OAEP";
        let ct1 = rsa_oaep_encrypt_2048_sha256(&mut drbg, &KAT_N_BYTES, KAT_E, b"", msg).unwrap();
        let ct2 = rsa_oaep_encrypt_2048_sha256(&mut drbg, &KAT_N_BYTES, KAT_E, b"", msg).unwrap();
        assert_ne!(ct1, ct2);

        let sk = RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES).unwrap();
        let mut out1 = [0u8; oaep::MAX_MSG_LEN];
        let mut out2 = [0u8; oaep::MAX_MSG_LEN];
        let l1 = sk.decrypt_oaep_sha256(b"", &ct1, &mut out1).unwrap();
        let l2 = sk.decrypt_oaep_sha256(b"", &ct2, &mut out2).unwrap();
        assert_eq!(l1, msg.len());
        assert_eq!(l2, msg.len());
        assert_eq!(&out1[..l1], msg);
        assert_eq!(&out2[..l2], msg);
    }

    /// Encrypting an oversize message must be rejected by the
    /// public entry point.
    #[test]
    fn oaep_encrypt_rejects_oversize_message() {
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-oaep-oversize",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let too_big = [0u8; oaep::MAX_MSG_LEN + 1];
        match rsa_oaep_encrypt_2048_sha256(&mut drbg, &KAT_N_BYTES, KAT_E, b"", &too_big) {
            Err(Error::InvalidInput) => {}
            Err(e) => panic!("unexpected error: {e:?}"),
            Ok(_) => panic!("oversize OAEP plaintext must be rejected"),
        }
    }

    #[test]
    fn rbg_below_112_bits_is_refused_by_every_drawing_entry_before_drawing() {
        use crate::test_support::ReportsStrength;
        let _ = init_with_tests(&[KatEntry {
            name: "rsa-2048-rbg-strength",
            run: self_test,
        }]);
        let sk = RsaPrivateKey2048::from_components(&KAT_N_BYTES, KAT_E, &KAT_D_BYTES)
            .expect("pinned keypair passes PCT");
        let drew = Error::Rbg(oxicrypt_module::RbgError::Uninstantiated);
        for (bits, expected) in [(111, Error::RbgTooWeak), (112, drew)] {
            assert_eq!(
                RsaPrivateKey2048::generate(&mut ReportsStrength(bits), 65537).err(),
                Some(expected)
            );
            assert_eq!(
                sk.sign_pss_sha256(&mut ReportsStrength(bits), b"rsa2048 refusal"),
                Err(expected)
            );
            assert_eq!(
                rsa_oaep_encrypt_2048_sha256(
                    &mut ReportsStrength(bits),
                    &KAT_N_BYTES,
                    KAT_E,
                    b"",
                    b"rsa2048 refusal",
                ),
                Err(expected)
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use oxicrypt_module::{
        KatEntry, Rbg, RbgError, initialize_with_tests, require_self_test_started,
    };

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// Brings the module out of `PowerOff` so that a test can call the
    /// `*_internal` functions, which refuse until the self-tests have
    /// started. A second call in the same process is a no-op.
    pub(crate) fn start_module() {
        let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
        assert_eq!(require_self_test_started(), Ok(()));
    }

    /// An [`Rbg`] reporting a strength the caller chooses; `fill`
    /// refuses, so a call that draws from it fails with
    /// [`Error::Rbg`](crate::Error::Rbg).
    pub(crate) struct ReportsStrength(pub(crate) u32);

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for ReportsStrength {}

    impl Rbg for ReportsStrength {
        fn fill(&mut self, _out: &mut [u8]) -> Result<(), RbgError> {
            Err(RbgError::Uninstantiated)
        }

        fn strength_bits(&self) -> u32 {
            self.0
        }
    }

    /// An [`Rbg`] that passes each request to `source` and keeps a copy of
    /// what it returned.
    pub(crate) struct RecordsDraws<'a, R: Rbg> {
        source: &'a mut R,
        pub(crate) draws: std::vec::Vec<std::vec::Vec<u8>>,
    }

    impl<'a, R: Rbg> RecordsDraws<'a, R> {
        pub(crate) fn new(source: &'a mut R) -> Self {
            Self {
                source,
                draws: std::vec::Vec::new(),
            }
        }
    }

    impl<R: Rbg> oxicrypt_module::NotApprovedOutsideWorkspaceSealed for RecordsDraws<'_, R> {}

    impl<R: Rbg> Rbg for RecordsDraws<'_, R> {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            self.source.fill(out)?;
            self.draws.push(out.to_vec());
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            self.source.strength_bits()
        }
    }
}
