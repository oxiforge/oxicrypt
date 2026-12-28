//! ECDH per SP 800-56A Rev. 3.
//!
//! # Approved services
//!
//! | Service | Standard | Entry point |
//! |---------|----------|-------------|
//! | P-256 key-pair generation | SP 800-56A Rev. 3 §5.6.1.2.2 | [`generate_keypair_p256`] |
//! | P-256 shared secret `Z` | SP 800-56A Rev. 3 §5.7.1.2 | [`compute_shared_secret_p256`] |
//! | P-384 key-pair generation | SP 800-56A Rev. 3 §5.6.1.2.2 | [`generate_keypair_p384`] |
//! | P-384 shared secret `Z` | SP 800-56A Rev. 3 §5.7.1.2 | [`compute_shared_secret_p384`] |
//!
//! They are the shared-secret computation of the Ephemeral Unified Model,
//! C(2e, 0s, ECC CDH), of SP 800-56A Rev. 3 §6.1.2.2:
//!
//! ```text
//!   Z = x( d_A * Q_B )
//! ```
//!
//! where `d_A` is the caller's ephemeral private key, `Q_B` is the peer's
//! ephemeral public key, and `Z` is the big-endian x-coordinate of the
//! resulting point, 32 bytes for P-256 and 48 bytes for P-384.
//!
//! The implementation is [`oxicrypt_ecdsa::ecdh`], beside the arithmetic of
//! the two curves. This crate offers its items under the same names and
//! holds no arithmetic and no secret.
//!
//! # Use
//!
//! Each party generates a key pair, sends the public key, and gives its
//! private key and the peer's public key to the shared-secret call. The call
//! takes the key by value, so a key serves one computation:
//!
//! ```
//! # use oxicrypt_drbg::HmacDrbgSha256;
//! # use oxicrypt_module::{KatEntry, initialize_with_tests};
//! use oxicrypt_ecdh::{compute_shared_secret_p256, generate_keypair_p256};
//!
//! # fn main() -> Result<(), oxicrypt_module::Error> {
//! # let integrity = [KatEntry { name: "unsigned doctest", run: || Ok(()) }];
//! # initialize_with_tests(&integrity, &[])?;
//! # let mut drbg = HmacDrbgSha256::new();
//! # drbg.instantiate_from_module(b"")?;
//! let (alice_key, alice_public) = generate_keypair_p256(&mut drbg)?;
//! let (bob_key, bob_public) = generate_keypair_p256(&mut drbg)?;
//! let alice_z = compute_shared_secret_p256(alice_key, &bob_public)?;
//! let bob_z = compute_shared_secret_p256(bob_key, &alice_public)?;
//! assert_eq!(alice_z.as_bytes(), bob_z.as_bytes());
//! # Ok(())
//! # }
//! ```
//!
//! A second use of the same key does not compile:
//!
//! ```compile_fail,E0382
//! # use oxicrypt_drbg::HmacDrbgSha256;
//! # use oxicrypt_module::{KatEntry, initialize_with_tests};
//! use oxicrypt_ecdh::{compute_shared_secret_p256, generate_keypair_p256};
//!
//! # fn main() -> Result<(), oxicrypt_module::Error> {
//! # let integrity = [KatEntry { name: "unsigned doctest", run: || Ok(()) }];
//! # initialize_with_tests(&integrity, &[])?;
//! # let mut drbg = HmacDrbgSha256::new();
//! # drbg.instantiate_from_module(b"")?;
//! let (key, _) = generate_keypair_p256(&mut drbg)?;
//! let (_, peer) = generate_keypair_p256(&mut drbg)?;
//! let first = compute_shared_secret_p256(key, &peer)?;
//! let second = compute_shared_secret_p256(key, &peer)?;
//! # Ok(())
//! # }
//! ```
//!
//! Before any other use of `Z`, the caller MUST derive keys from it with a
//! key-derivation method SP 800-56C Rev. 2 approves, and then zeroize it,
//! which dropping its type does. The module offers two such methods. Its
//! one-call HKDF is the §5 two-step KDF, with HMAC as the extraction MAC. Its
//! TLS 1.2 KDF, an SP 800-135 Rev. 1 method that SP 800-56C Rev. 2 §6
//! approves, takes `Z` as the pre-master secret. The SP 800-108 KBKDF does
//! not extract from `Z`: it expands from a key-derivation key, which SP
//! 800-108 Rev. 1 §4 requires to be a cryptographic key.
//!
//! # Public-key validation
//!
//! Every shared-secret call runs full validation of the peer's public key
//! per SP 800-56A Rev. 3 §5.6.2.3.3, and key generation runs it on the
//! public key it made. The key is the uncompressed SEC1 encoding
//! `0x04 || X || Y`, and the four steps run in this order: non-identity,
//! coordinate canonicality (`0 ≤ X, Y < p`), the on-curve equation
//! `y² ≡ x³ − 3x + b (mod p)`, and `n·Q`, computed, equal to the identity. A
//! peer key that fails a step is not multiplied by `d`.
//!
//! # Self-tests
//!
//! [`self_test`] and [`self_test_p384`], which [`KATS`] holds, run the
//! vectors of RFC 5903 §8.1 and §8.2 in both directions at power-up, and
//! refuse an altered public key. [`oxicrypt_ecdsa::ecdh`] states the two
//! conditional tests of a new pair and what a failure does.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! Compiles the `seam` module, whose switches make the pairwise consistency
//! test, the validation of a new public key, a power-up self-test or every
//! draw of a key generation fail, or the module fail before a shared secret
//! is released. No shipped build enables it.
//!
//! # The `testing-interfaces` feature (default OFF)
//!
//! Compiles `compute_shared_secret_p256_internal` and
//! `compute_shared_secret_p384_internal`, which take the private key as
//! bytes, for ACVP and the constant-time harness. No shipped build enables
//! it. Without the feature neither compiles, and each block below is a
//! `compile_fail` test; with the feature on, as a workspace build that
//! includes the ACVP harness has it, each block is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdh::compute_shared_secret_p256_internal(&[1; 32], &[4; 65]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdh::compute_shared_secret_p384_internal(&[1; 48], &[4; 97]);
//! ```
//!
//! # Sensitive security parameters
//!
//! - **Private key** — CSP. Held by [`EcdhP256PrivateKey`] or
//!   [`EcdhP384PrivateKey`], which has no constructor from bytes and no
//!   accessor, and wiped on drop. The shared-secret call drops it on every
//!   return.
//! - **Shared secret `Z`** — CSP. Held by [`SharedSecretP256`] or
//!   [`SharedSecretP384`], which the caller owns, and wiped on drop.
//! - **Public key `Q`** — public security parameter (PSP).
//!
//! # Side-channel posture
//!
//! The scalar multiplication is that of `oxicrypt-ecdsa`, whose source has
//! no branch or index on `d` after the check that it is in `[1, n − 1]`, but
//! for the test of the product for the identity, which no such `d` gives.
//! That crate says what is unproven of the compiled code. The
//! `ecdh_p256_cdh` and `ecdh_p384_cdh` targets of `tools/ct-validation` time
//! the whole call, the validation of the peer's key included. Public-key
//! validation branches only on public data.
//!
//! # FIPS module gating
//!
//! Every service calls `oxicrypt_module::require_operational`. The
//! self-tests and the testing interfaces call
//! `oxicrypt_module::require_self_test_started` instead, so they run while
//! the module is `Operational`, or is in `SelfTest` on the thread running
//! the power-up self-tests.
#![no_std]
#![forbid(unsafe_code)]

#[doc(inline)]
pub use oxicrypt_ecdsa::ecdh::{
    EcdhP256PrivateKey, EcdhP384PrivateKey, KATS, P384_PRIVATE_KEY_LEN, P384_PUBLIC_KEY_LEN,
    P384_RBG_STRENGTH_BITS, P384_SHARED_SECRET_LEN, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN,
    RBG_STRENGTH_BITS, SHARED_SECRET_LEN, SharedSecretP256, SharedSecretP384,
    compute_shared_secret_p256, compute_shared_secret_p384, generate_keypair_p256,
    generate_keypair_p384, self_test, self_test_p384,
};

#[cfg(feature = "testing-interfaces")]
#[doc(hidden)]
pub use oxicrypt_ecdsa::ecdh::{
    compute_shared_secret_p256_internal, compute_shared_secret_p384_internal,
};

/// The test seam for the services and the self-tests; available with the
/// `fault-injection` feature or in the crate's own tests.
#[cfg(any(test, feature = "fault-injection"))]
pub use oxicrypt_ecdsa::ecdh::seam;

/// One doctest per type and per trait that the type does not implement, and
/// per type one for `Debug`, which it does, so that a doctest that fails for
/// another reason than the trait is seen.
#[cfg(doctest)]
macro_rules! implements_none_of {
    ($($listed:literal lacks $($refused:literal)+;)+) => {
        $(
            #[doc = concat!(
                "```\nfn needs<T: core::fmt::Debug>() {}\nneeds::<oxicrypt_ecdh::", $listed,
                ">();\n```"
            )]
            const _: () = ();
            implements_none_of!(@each $listed $($refused)+);
        )+
    };
    (@each $listed:literal $($refused:literal)+) => {
        $(
            #[doc = concat!(
                "```compile_fail,E0277\nfn needs<T: ", $refused, ">() {}\nneeds::<oxicrypt_ecdh::",
                $listed, ">();\n```"
            )]
            const _: () = ();
        )+
    };
}

#[cfg(doctest)]
implements_none_of! {
    "EcdhP256PrivateKey" lacks "Clone" "Copy" "PartialEq" "Eq" "std::hash::Hash"
        "std::fmt::Display" "std::ops::Deref" "AsRef<[u8]>";
    "EcdhP384PrivateKey" lacks "Clone" "Copy" "PartialEq" "Eq" "std::hash::Hash"
        "std::fmt::Display" "std::ops::Deref" "AsRef<[u8]>";
    "SharedSecretP256" lacks "Clone" "Copy" "PartialEq" "Eq" "std::hash::Hash"
        "std::fmt::Display" "std::ops::Deref" "AsRef<[u8]>";
    "SharedSecretP384" lacks "Clone" "Copy" "PartialEq" "Eq" "std::hash::Hash"
        "std::fmt::Display" "std::ops::Deref" "AsRef<[u8]>";
}

#[cfg(test)]
mod tests;
