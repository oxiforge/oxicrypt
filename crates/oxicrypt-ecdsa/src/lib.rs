//! ECDSA per FIPS 186-5, and ECDH per SP 800-56A Rev. 3 on the same
//! arithmetic.
//!
//! # Approved services
//!
//! | Service | Standard | Entry point |
//! |---------|----------|-------------|
//! | P-256 public-key derivation | FIPS 186-5 §A.2.2 step 5 | [`p256_ecdsa::derive_public_key`] |
//! | P-256 ECDSA sign (DRBG-sampled `k`) | FIPS 186-5 §6.4.1, §A.3.2 | [`p256_ecdsa::EcdsaP256PrivateKey::sign_sha256`] |
//! | P-256 ECDSA keygen (DRBG-sampled `d`) | FIPS 186-5 §A.2.2 | [`p256_ecdsa::EcdsaP256PrivateKey::generate`] |
//! | P-256 ECDSA verify | FIPS 186-5 §6.4.2 | [`p256_ecdsa::verify`] |
//! | P-384 public-key derivation | FIPS 186-5 §A.2.2 step 5 | [`p384_ecdsa::derive_public_key`] |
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
//!   * `p256_field` / `p384_field` — arithmetic in `GF(p)`,
//!     in Montgomery form.
//!   * `p256_scalar` / `p384_scalar` — arithmetic mod the
//!     group order `n`.
//!   * `p256_point` / `p384_point` — Jacobian point
//!     representation, scalar multiplication, and SEC1 decoding
//!     with full public-key validation.
//!   * [`p256_ecdsa`] / [`p384_ecdsa`] — FIPS 186-5 sign and
//!     verify on top of the above layers.
//!   * [`ecdh`] — key agreement on both curves, on top of the same
//!     layers.
//!
//! The field, scalar and point modules, the decoder and the sampler are
//! private to this crate: another crate can build no point and no scalar,
//! and reads no limb. `ecdsa_outside_surface_is_listed` of `tools/doc-guard`
//! compares with a list every item that the source declares `pub`, every
//! trait that an `impl` block implements for a public type or in terms of
//! one, and every trait that a public type derives.
//!
//! # Signing
//!
//! `EcdsaP{256,384}PrivateKey::sign_sha{256,384}` draws a fresh `k` for each
//! signature from the caller's random bit generator, by the FIPS 186-5
//! §A.3.2 rejection sampler. No service takes `k`. Deterministic ECDSA
//! (FIPS 186-5 §6.3.2, Appendix A.3.3) is not offered.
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
//!   public key, in `p256_point` / `p384_point`: not the identity,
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
//! Compiles, for ACVP and the constant-time harness, what is no service. On
//! each curve that is `sign_with_k`, `verify_internal`,
//! `validate_public_key`, `scalar_mul`, `scalar_invert` and the method
//! `private_scalar` of the ECDSA key, which [`p256_ecdsa`] and
//! [`p384_ecdsa`] describe, and in [`ecdh`] the two functions that take the
//! private key as bytes and `self_test_vectors`, the vectors of the ECDH
//! self-tests. The crate root offers the P-256 `sign_with_k` too. No shipped
//! build enables it:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::sign_with_k(&[1; 32], b"message", &[2; 32]);
//! ```
//!
//! # Sensitive security parameters
//!
//! - **ECDSA private key `d`** (`[u8; 32]` for P-256, `[u8; 48]` for
//!   P-384) — CSP. Read by `derive_public_key`, which keeps no copy past
//!   the call. Held by `EcdsaP{256,384}PrivateKey` until it is dropped;
//!   the type is not `Clone` and, without `testing-interfaces`, gives no
//!   access to `d`.
//! - **ECDH private key** — CSP. Held by `EcdhP{256,384}PrivateKey`, which
//!   one shared-secret call consumes, and wiped on drop.
//! - **Shared secret `Z`** — CSP. Held by `SharedSecretP{256,384}`, which
//!   the caller owns, and wiped on drop.
//! - **Per-signature nonce `k`** — CSP. Drawn fresh for every signature by
//!   the FIPS 186-5 §A.3.2 rejection sampler. Reuse under the same key
//!   reveals `d`.
//! - **Public key `Q`** — public security parameter (PSP). `verify` and the
//!   ECDH services run full validation on it.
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
//! on a secret after the check that the scalar is in `[1, n − 1]`, but in two
//! places: the conversion to affine form tests the product for the identity,
//! which no scalar in `[1, n − 1]` gives, and signing tests `r` and `s` for
//! zero (FIPS 186-5 §6.4.1). Every mask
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
//! Every ECDSA and ECDH service calls
//! [`oxicrypt_module::require_operational`]. The self-tests, the testing
//! interfaces and `public_key` of the ECDSA keys call
//! [`oxicrypt_module::require_self_test_started`] instead, so they return
//! `NotOperational` unless the module is `Operational`, or is in `SelfTest`
//! on the thread running the power-up self-tests.
//!
//! A verification holds its result and reads the module state again before
//! it returns any answer, so one that the module fails during returns
//! `NotOperational` whatever the key and the signature are. The ECDH
//! shared-secret services, their two testing interfaces and
//! `validate_public_key` do the same.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(test, feature = "fault-injection"))]
extern crate std;

use oxicrypt_module::{Error, KatEntry};

pub mod ecdh;
mod in_place;
pub mod p256_ecdsa;
mod p256_field;
pub mod p256_keygen;
mod p256_point;
mod p256_scalar;
pub mod p384_ecdsa;
mod p384_field;
pub mod p384_keygen;
mod p384_point;
mod p384_scalar;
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

/// Marks the point of a verification, or of `validate_public_key`, at which
/// its result is held and its final state check has not run. Nothing in a
/// build without the seam.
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
    EcdsaP256PrivateKey, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN, derive_public_key, verify,
};
pub use p384_ecdsa::EcdsaP384PrivateKey;

#[cfg(feature = "testing-interfaces")]
#[doc(hidden)]
pub use p256_ecdsa::sign_with_k;

/// One doctest per key type and per trait that the type does not implement,
/// and per type one for `Debug`, which it does, so that a doctest that fails
/// for another reason than the trait is seen.
#[cfg(doctest)]
macro_rules! implements_none_of {
    ($($listed:literal lacks $($refused:literal)+;)+) => {
        $(
            #[doc = concat!(
                "```\nfn needs<T: core::fmt::Debug>() {}\nneeds::<oxicrypt_ecdsa::", $listed,
                ">();\n```"
            )]
            const _: () = ();
            implements_none_of!(@each $listed $($refused)+);
        )+
    };
    (@each $listed:literal $($refused:literal)+) => {
        $(
            #[doc = concat!(
                "```compile_fail,E0277\nfn needs<T: ", $refused,
                ">() {}\nneeds::<oxicrypt_ecdsa::", $listed, ">();\n```"
            )]
            const _: () = ();
        )+
    };
}

#[cfg(doctest)]
implements_none_of! {
    "EcdsaP256PrivateKey" lacks "Clone" "Copy" "PartialEq" "Eq" "std::hash::Hash"
        "std::fmt::Display" "std::ops::Deref" "AsRef<[u8]>" "Into<[u8; 32]>";
    "EcdsaP384PrivateKey" lacks "Clone" "Copy" "PartialEq" "Eq" "std::hash::Hash"
        "std::fmt::Display" "std::ops::Deref" "AsRef<[u8]>" "Into<[u8; 48]>";
}

/// The power-up KATs of ECDSA. Those of ECDH are [`ecdh::KATS`].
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
