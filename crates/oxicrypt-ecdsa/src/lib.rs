//! ECDSA per FIPS 186-5, and ECDH per SP 800-56A Rev. 3 on the same
//! arithmetic.
//!
//! # Approved services
//!
//! | Service | Standard | Entry point |
//! |---------|----------|-------------|
//! | P-256 public-key derivation | FIPS 186-5 §6.2.1 | [`p256_ecdsa::derive_public_key`] |
//! | P-256 ECDSA sign (caller-supplied `k`) | FIPS 186-5 §6.4.1 | [`p256_ecdsa::sign_with_k`] |
//! | P-256 ECDSA sign (DRBG-sampled `k`) | FIPS 186-5 §6.4.1, §A.3.2 | [`p256_ecdsa::EcdsaP256PrivateKey::sign_sha256`] |
//! | P-256 ECDSA keygen (DRBG-sampled `d`) | FIPS 186-5 §A.2.2 | [`p256_ecdsa::EcdsaP256PrivateKey::generate`] |
//! | P-256 ECDSA verify | FIPS 186-5 §6.4.2 | [`p256_ecdsa::verify`] |
//! | P-384 public-key derivation | FIPS 186-5 §6.2.1 | [`p384_ecdsa::derive_public_key`] |
//! | P-384 ECDSA sign (caller-supplied `k`) | FIPS 186-5 §6.4.1 | [`p384_ecdsa::sign_with_k`] |
//! | P-384 ECDSA sign (DRBG-sampled `k`) | FIPS 186-5 §6.4.1, §A.3.2 | [`p384_ecdsa::EcdsaP384PrivateKey::sign_sha384`] |
//! | P-384 ECDSA keygen (DRBG-sampled `d`) | FIPS 186-5 §A.2.2 | [`p384_ecdsa::EcdsaP384PrivateKey::generate`] |
//! | P-384 ECDSA verify | FIPS 186-5 §6.4.2 | [`p384_ecdsa::verify`] |
//! | P-256 ECDH keygen | SP 800-56A Rev. 3 §5.6.1.2.2 | [`ecdh::generate_keypair_p256`] |
//! | P-256 ECDH shared secret | SP 800-56A Rev. 3 §5.7.1.2 | [`ecdh::compute_shared_secret_p256`] |
//! | P-384 ECDH keygen | SP 800-56A Rev. 3 §5.6.1.2.2 | [`ecdh::generate_keypair_p384`] |
//! | P-384 ECDH shared secret | SP 800-56A Rev. 3 §5.7.1.2 | [`ecdh::compute_shared_secret_p384`] |
//!
//! P-521 is not implemented.
//!
//! # Layering
//!
//! Each curve is built bottom-up. P-256 uses four 64-bit limbs;
//! P-384 uses six:
//!
//!   * [`p256_field`] / [`p384_field`] — arithmetic in `GF(p)`,
//!     in Montgomery form.
//!   * [`p256_scalar`] / [`p384_scalar`] — arithmetic mod the
//!     group order `n`.
//!   * [`p256_point`] / [`p384_point`] — Jacobian point
//!     representation, scalar multiplication, and SEC1 decoding
//!     with full public-key validation.
//!   * [`p256_ecdsa`] / [`p384_ecdsa`] — FIPS 186-5 sign and
//!     verify on top of the above layers.
//!   * [`ecdh`] — key agreement on both curves, on top of the same
//!     layers.
//!
//! # Sign API shape
//!
//! Each curve exposes two sign entry points:
//!
//!   * `sign_with_k` — raw primitive taking the per-signature nonce
//!     `k` as an explicit argument. This is the shape used by
//!     FIPS 186-5 / CAVP KATs that pin `k`, and by internal test
//!     code; it must never be called with a reused `k`.
//!   * `EcdsaP{256,384}PrivateKey::sign_sha{256,384}` — DRBG-backed
//!     wrappers that sample a fresh `k` from an approved HMAC_DRBG
//!     on every call via the FIPS 186-5 §A.3.2 rejection sampler.
//!     This is the path production code should use.
//!
//! Deterministic ECDSA (FIPS 186-5 §6.3.2, Appendix A.3.3) is not
//! offered here: the DRBG-backed wrappers draw every `k` from an
//! approved RBG by the FIPS 186-5 §A.3.2 rejection sampler.
//!
//! # Power-up self-tests
//!
//! [`p256_ecdsa::self_test`] and [`p384_ecdsa::self_test`] each run
//! a KAT of public-key derivation, signing with a fixed `k`,
//! verification, and rejection of a tampered signature. The
//! workspace test inventory wires them into
//! `oxicrypt_module::initialize_with_tests` alongside the other
//! crates' KATs. [`KATS`] holds these two; the two of ECDH are in
//! [`ecdh::KATS`].
//!
//! # Conditional self-tests
//!
//! - **Public-key validation** (SP 800-56A Rev. 3 §5.6.2.3.3):
//!   `verify` first runs the four steps of full validation on the
//!   public key, in [`p256_point`] / [`p384_point`]: not the identity,
//!   coordinates below `p`, on the curve, and `n·Q`, computed, equal to
//!   the identity. A key that fails one makes `verify` return
//!   `SignatureError::Module(Error::InvalidInput)`.
//! - **Pairwise consistency test** (ISO/IEC 19790 §7.10.3.3,
//!   FIPS 140-3 IG 10.3.A): every `EcdsaP{256,384}PrivateKey`
//!   constructor (keygen or import) signs a fixed probe message
//!   with a freshly DRBG-sampled `k` and verifies it under the
//!   derived public key. When `generate` fails the test it zeroizes
//!   the pair (unproven: no test observes the cleared memory), puts
//!   the module in its error state and returns
//!   `Error::ConditionalTestFailed` with the reason
//!   `ECDSA P-256 pairwise consistency` or
//!   `ECDSA P-384 pairwise consistency`; every service then returns
//!   `Error::NotOperational` until the process restarts.
//! - **ECDH**: [`ecdh`] states the validation of the peer's public key and
//!   the two tests of a new pair.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! Compiles the `seam` module, the `ecdh::seam` module and the per-thread
//! counters by which tests observe the zeroization of the arithmetic types
//! and of the ECDH types. In `seam`, `corrupt_next_pk` makes the next key
//! generation's pairwise consistency test fail, and
//! `fail_after_verification` puts the module in its error state between the
//! work of the next verification and its final state check, and
//! `fail_self_test` makes a verification of the next power-up self-test
//! answer wrongly, for the tests of those three paths. `ecdh::seam` does the
//! same for ECDH, with its own switches, and makes the validation of a new
//! public key, a power-up self-test or every draw of a key generation fail.
//! It links `std`. No shipped build enables it.
//!
//! # The `testing-interfaces` feature (default OFF)
//!
//! Compiles `ecdh::compute_shared_secret_p256_internal` and
//! `ecdh::compute_shared_secret_p384_internal`, which take the private key
//! as bytes, for ACVP and the constant-time harness, and
//! `ecdh::self_test_vectors`, the vectors of the ECDH self-tests. No shipped
//! build enables it.
//!
//! # Sensitive security parameters
//!
//! - **ECDSA private key `d`** (`[u8; 32]` for P-256, `[u8; 48]` for
//!   P-384) — CSP. Consumed by `derive_public_key` / `sign_with_k`
//!   and not retained beyond the call; held by
//!   `EcdsaP{256,384}PrivateKey` for the handle's lifetime.
//! - **ECDH private key** — CSP. Held by `EcdhP{256,384}PrivateKey`, which
//!   one shared-secret call consumes, and wiped on drop.
//! - **Shared secret `Z`** — CSP. Held by `SharedSecretP{256,384}`, which
//!   the caller owns, and wiped on drop.
//! - **Per-signature nonce `k`** — CSP. In the DRBG-backed sign
//!   wrapper, `k` is sampled fresh on every call by the FIPS 186-5
//!   §A.3.2 rejection sampler; in `sign_with_k` the caller supplies
//!   `k` and is responsible for unpredictability and single-use
//!   discipline. Reuse under the same key reveals `d`.
//! - **Public key `Q`** — public. `verify` and the ECDH services run full
//!   validation on it.
//! - **Signature `(r, s)`** — public output.
//!
//! The field, scalar and point types and the arrays their routines work in
//! are zeroized on drop; `arithmetic_types_wipe_on_drop` and
//! `working_arrays_are_wiped` observe it. A secret value computed from `d`
//! or `k` in these types is written where it stays, since a move would
//! leave a copy (unproven: no test here reads the stack). What the compiler
//! keeps in a register, or spills from one to the stack, is not zeroized.
//!
//! # Side-channel posture
//!
//! The source of the arithmetic on secret scalars has no branch or index
//! on a secret after the range check of the scalar's encoding. Every mask
//! goes through `black_box`, which keeps the compiler from making a branch
//! or an index of it as a best effort, so the compiled code is unproven.
//! `tools/ct-validation`
//! times the scalar multiplication and the scalar inverse of both curves;
//! each module says what it does not reach. Verification uses the same
//! scalar multiplication on public inputs, and its public-key validation
//! and its final addition branch on them. ECDH validates the peer's key in
//! the same way, and its pairwise consistency test compares two secrets with
//! [`oxicrypt_module::ct_eq`].
//!
//! # FIPS module gating
//!
//! Every public ECDSA and ECDH entry point calls
//! [`oxicrypt_module::require_operational`]; the `*_internal` helpers
//! skip the gate so that self-tests can run during `SelfTest`. They call
//! [`oxicrypt_module::require_self_test_started`] instead, so they return
//! `NotOperational` unless the module is `Operational`, or is in `SelfTest`
//! on the thread running the power-up self-tests.
//!
//! A verification holds its result and reads the module state again before
//! it returns any answer, so one that the module fails during returns
//! `NotOperational` whatever the key and the signature are. The ECDH
//! shared-secret services and their two testing interfaces do the same.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(test, feature = "fault-injection"))]
extern crate std;

use oxicrypt_module::{Error, KatEntry};

pub mod ecdh;
mod in_place;
pub mod p256_ecdsa;
pub mod p256_field;
pub mod p256_keygen;
#[doc(hidden)]
pub mod p256_point;
#[doc(hidden)]
pub mod p256_scalar;
pub mod p384_ecdsa;
pub mod p384_field;
pub mod p384_keygen;
#[doc(hidden)]
pub mod p384_point;
#[doc(hidden)]
pub mod p384_scalar;
pub mod p384_stub;
/// The test seams for key generation, verification and the power-up
/// self-tests; available with the `fault-injection` feature or in the
/// crate's own tests.
#[cfg(any(test, feature = "fault-injection"))]
pub mod seam;
mod signed_digits;
mod wipe;

/// The error of [`p256_ecdsa::verify`] and [`p384_ecdsa::verify`].
///
/// The enum is non-exhaustive: a caller outside this crate matches it with
/// a wildcard arm, which a variant added in a later release reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// The signature is not one of the message under the public key.
    Mismatch,
    /// The module refused the operation. It gives no answer about the
    /// signature, except with [`Error::InvalidInput`]: the public key
    /// failed validation, `r` or `s` is outside `[1, n-1]`, or the hash
    /// does not accept a message of that length (unproven: no test hashes
    /// one of 2^61 bytes here).
    Module(Error),
}

impl From<Error> for SignatureError {
    fn from(e: Error) -> Self {
        Self::Module(e)
    }
}

impl core::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mismatch => write!(
                f,
                "the signature did not verify; the message or the signature \
                 was modified, or the public key is another signer's"
            ),
            Self::Module(e) => write!(f, "the module refused the operation: {e}"),
        }
    }
}

/// The result of a pairwise consistency test, from what its verification
/// answered. `false` for a signature that does not verify and for a public
/// key or signature that verification refuses as invalid, since the module
/// made both; any other refusal of the module is an error.
pub(crate) fn pair_agrees(verified: Result<(), SignatureError>) -> Result<bool, Error> {
    match verified {
        Ok(()) => Ok(true),
        Err(SignatureError::Mismatch | SignatureError::Module(Error::InvalidInput)) => Ok(false),
        Err(SignatureError::Module(e)) => Err(e),
    }
}

/// Marks the point of a verification at which its result is held and its
/// final state check has not run. Nothing in a build without the seam.
pub(crate) fn verification_held() {
    #[cfg(any(test, feature = "fault-injection"))]
    seam::verification_held();
}

/// The mask of a selection on a secret `bit`: all ones for 1, zero for 0.
///
/// `black_box` hides from the compiler that the mask has only two values.
/// Without it the compiler can turn the selection into a branch or into a
/// choice between two addresses. The standard library documents it as best
/// effort, not as a guarantee.
#[inline]
pub(crate) fn select_mask(bit: u64) -> u64 {
    core::hint::black_box(0u64.wrapping_sub(bit))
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

// ── Crate-root re-exports ────────────────────────────────────────

pub use p256_ecdsa::{
    EcdsaP256PrivateKey, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN, derive_public_key,
    sign_with_k, verify,
};

/// Power-up KATs exported by this crate.
pub const KATS: &[KatEntry] = &[
    KatEntry {
        name: "ECDSA-P256 KAT (sign+verify round-trip, FIPS 186-5)",
        run: p256_ecdsa::self_test,
    },
    KatEntry {
        name: "ECDSA-P384 KAT (sign+verify round-trip, FIPS 186-5)",
        run: p384_ecdsa::self_test,
    },
];
