//! Approved hash functions: the SHA-2 family and the SHA-3 family, and
//! SHA-1 for HMAC.
//!
//! # Approved algorithms
//!
//! | Algorithm | Standard | Module |
//! |-----------|----------|--------|
//! | SHA-1, within HMAC only | FIPS 180-4 §6.1 | [`sha1`](mod@sha1) |
//! | SHA-224     | FIPS 180-4 §6.3 | [`sha224`](mod@sha224) |
//! | SHA-256     | FIPS 180-4 §6.2 | [`sha256`](mod@sha256) |
//! | SHA-384     | FIPS 180-4 §6.5 | [`sha384`](mod@sha384) |
//! | SHA-512     | FIPS 180-4 §6.4 | [`sha512`](mod@sha512) |
//! | SHA-512/224 | FIPS 180-4 §6.6 | [`sha512_t`] |
//! | SHA-512/256 | FIPS 180-4 §6.7 | [`sha512_t`] |
//! | SHA3-224    | FIPS 202 §6.1  | [`sha3`]    |
//! | SHA3-256    | FIPS 202 §6.1  | [`sha3`]    |
//! | SHA3-384    | FIPS 202 §6.1  | [`sha3`]    |
//! | SHA3-512    | FIPS 202 §6.1  | [`sha3`]    |
//!
//! SHA-1 is not offered as a digest: [`Sha1::new`] and [`sha1()`] are
//! refused in every profile. HMAC-SHA-1 and the key derivation functions
//! over it use it through the hidden forms of [`Sha1`].
//!
//! # Message length
//!
//! SHA-1, SHA-224 and SHA-256 accept at most 2^61 − 1 bytes and the
//! SHA-512 family 2^64 − 1. A longer message yields
//! [`Error::InvalidInput`](oxicrypt_module::Error::InvalidInput) and no
//! digest. SHA-3 has no bound.
//!
//! # Power-up self-tests
//!
//! [`KATS`] holds one known-answer test per algorithm, over NIST CAVP
//! (SHA-1, SHA-2) and ACVP-Server (SHA-3) vectors. Each message is longer
//! than one block, or than the rate, and goes in as two updates that part
//! inside a block; the whole digest is compared. After these stands one
//! test per entry of [`IMPLEMENTATIONS`].
//!
//! # Implementations and the acceleration setting
//!
//! Two operations have an accelerated and a portable implementation, which
//! compute the same function: the SHA-256 compression, which SHA-224 and
//! SHA-256 run, and the four-way Keccak permutation, which no service of
//! this crate runs. [`IMPLEMENTATIONS`] lists them. All are compiled into
//! every build.
//!
//! The acceleration setting of `oxicrypt-module` selects among them and is
//! off by default: each operation then runs its portable implementation.
//! After [`oxicrypt_module::initialize_with`] with
//! [`Acceleration::On`](oxicrypt_module::Acceleration::On), an operation
//! runs its first accelerated implementation in list order whose own
//! self-test passed at power-up, and the portable one where the processor
//! supports none. A mismatch in the self-test of any implementation fails
//! the initialization.
//!
//! # Sensitive security parameters
//!
//! A hash function has no key, but its input and digest can be secret, and
//! as the inner state of an HMAC its state is a CSP. Every hash type and
//! the Keccak sponge zeroize their state and buffer on drop; each
//! compression function and the permutation zeroize their named
//! intermediates; a block compressed from a buffer is zeroized there. Copies
//! the compiler makes in registers or on the stack are outside what the
//! code can zeroize. The `_into` functions write a digest straight into the
//! caller's storage; the functions that return an array are for public
//! input.
//!
//! # FIPS module gating
//!
//! Constructors and one-shot functions gate on
//! [`oxicrypt_module::require_operational`] and
//! [`oxicrypt_module::require_allowed`]. An update reads the module state
//! before it compresses, and an output function checks it before and after
//! the computation. Other algorithm crates and the self-tests use hidden
//! forms that also run during the power-up self-tests.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! It compiles the `seam` module and `preset_message_len`, the entry points
//! of tests that fail the module inside a call or start at the length
//! bound.
//!
//! # Usage
//!
//! ```ignore
//! use oxicrypt_module::initialize_with_tests;
//!
//! initialize_with_tests(oxicrypt_integrity::KATS, oxicrypt_sha::KATS)?;
//! let digest = oxicrypt_sha::sha256(b"abc")?;
//!
//! let mut hasher = oxicrypt_sha::Sha256::new()?;
//! hasher.update(b"abc");
//! let mut out = [0; 32];
//! hasher.finalize_into(&mut out)?;
//! ```

#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(test, feature = "fault-injection"))]
extern crate std;

// The shared test files name the crate as an integration test does.
#[cfg(test)]
extern crate self as oxicrypt_sha;

use oxicrypt_module::{Implementation, KatEntry};

#[cfg(doctest)]
mod doctests;
mod implementations;
#[doc(hidden)]
pub mod keccak;
#[cfg(kani)]
mod proofs;
mod refusal;
#[cfg(any(test, feature = "fault-injection"))]
#[doc(hidden)]
pub mod seam;
pub mod sha1;
pub mod sha224;
pub mod sha256;
pub mod sha3;
pub mod sha384;
pub mod sha512;
pub mod sha512_t;

#[cfg(test)]
#[path = "../tests/digests/mod.rs"]
#[allow(clippy::unwrap_used, clippy::panic)]
mod common;
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects,
    clippy::unnecessary_wraps
)]
mod tests;

// One-shot functions. `sha1`, `sha224`, `sha256`, `sha384` and `sha512` share
// their names with their modules, and a path such as `oxicrypt_sha::sha256`
// resolves to either as the call needs.
pub use sha1::sha1;
pub use sha3::{
    sha3_224, sha3_224_into, sha3_256, sha3_256_into, sha3_384, sha3_384_into, sha3_512,
    sha3_512_into,
};
pub use sha224::{sha224, sha224_into};
pub use sha256::{sha256, sha256_into};
pub use sha384::{sha384, sha384_into};
pub use sha512::{sha512, sha512_into};
pub use sha512_t::{sha512_224, sha512_224_into, sha512_256, sha512_256_into};

pub use sha1::Sha1;
pub use sha224::Sha224;
pub use sha256::Sha256;
pub use sha384::Sha384;
pub use sha512::Sha512;
pub use sha512_t::{Sha512_224, Sha512_256};

// Digest and block sizes, prefixed because each module's own `DIGEST_SIZE`
// has another value.
pub use sha1::{BLOCK_SIZE as SHA1_BLOCK_SIZE, DIGEST_SIZE as SHA1_DIGEST_SIZE};
pub use sha224::{BLOCK_SIZE as SHA224_BLOCK_SIZE, DIGEST_SIZE as SHA224_DIGEST_SIZE};
pub use sha256::{BLOCK_SIZE as SHA256_BLOCK_SIZE, DIGEST_SIZE as SHA256_DIGEST_SIZE};
pub use sha384::{BLOCK_SIZE as SHA384_BLOCK_SIZE, DIGEST_SIZE as SHA384_DIGEST_SIZE};
pub use sha512::{BLOCK_SIZE as SHA512_BLOCK_SIZE, DIGEST_SIZE as SHA512_DIGEST_SIZE};
pub use sha512_t::{
    BLOCK_SIZE_224 as SHA512_224_BLOCK_SIZE, BLOCK_SIZE_256 as SHA512_256_BLOCK_SIZE,
    DIGEST_SIZE_224 as SHA512_224_DIGEST_SIZE, DIGEST_SIZE_256 as SHA512_256_DIGEST_SIZE,
};

/// The bytes each algorithm self-test of [`KATS`] feeds in its first update.
/// The split lies inside a block, or inside the rate, of every algorithm, so
/// both updates pass bytes through the buffered path.
const CAST_SPLIT: usize = 100;

/// The implementations of each operation of this crate that has more than
/// one, in the order the acceleration setting tries them, the portable one
/// last.
pub const IMPLEMENTATIONS: &[Implementation] = &[
    Implementation {
        algorithm: c"SHA-256 compression",
        name: c"sha-ni",
        accelerated: true,
        tested: oxicrypt_sha_accel::sha_ni::tested,
        self_test: "SHA-256 compression KAT (NIST CAVP SHA256LongMsg Len=1304) (sha-ni)",
    },
    Implementation {
        algorithm: c"SHA-256 compression",
        name: c"portable",
        accelerated: false,
        tested: implementations::compression_portable_tested,
        self_test: "SHA-256 compression KAT (NIST CAVP SHA256LongMsg Len=1304) (portable)",
    },
    Implementation {
        algorithm: c"Four-way Keccak-p[1600,24]",
        name: c"keccak-avx2",
        accelerated: true,
        tested: oxicrypt_keccak_accel::avx2::tested,
        self_test: "Four-way Keccak-p[1600,24] KAT (four SHAKE128 cases) (keccak-avx2)",
    },
    Implementation {
        algorithm: c"Four-way Keccak-p[1600,24]",
        name: c"portable",
        accelerated: false,
        tested: implementations::permutation_portable_tested,
        self_test: "Four-way Keccak-p[1600,24] KAT (four SHAKE128 cases) (portable)",
    },
];

/// The entries of [`KATS`] that test an algorithm. The others test one
/// implementation of [`IMPLEMENTATIONS`] each.
#[cfg(test)]
const ALGORITHM_SELF_TESTS: usize = 11;

/// The power-up self-tests of this crate, for the module's full test
/// inventory: a known-answer test of every algorithm it implements, then one
/// of every entry of [`IMPLEMENTATIONS`].
pub const KATS: &[KatEntry] = &[
    KatEntry {
        name: "SHA-1 KAT (NIST CAVP SHA1LongMsg Len=1304)",
        run: sha1::self_test,
    },
    KatEntry {
        name: "SHA-224 KAT (NIST CAVP SHA224LongMsg Len=1304)",
        run: sha224::self_test,
    },
    KatEntry {
        name: "SHA-256 KAT (NIST CAVP SHA256LongMsg Len=1304)",
        run: sha256::self_test,
    },
    KatEntry {
        name: "SHA-384 KAT (NIST CAVP SHA384LongMsg Len=2608)",
        run: sha384::self_test,
    },
    KatEntry {
        name: "SHA-512 KAT (NIST CAVP SHA512LongMsg Len=2608)",
        run: sha512::self_test,
    },
    KatEntry {
        name: "SHA-512/224 KAT (NIST CAVP SHA512_224LongMsg Len=2608)",
        run: sha512_t::self_test_224,
    },
    KatEntry {
        name: "SHA-512/256 KAT (NIST CAVP SHA512_256LongMsg Len=2608)",
        run: sha512_t::self_test_256,
    },
    KatEntry {
        name: "SHA3-224 KAT (NIST ACVP-Server SHA3-224-2.0 tcId 107)",
        run: sha3::self_test_224,
    },
    KatEntry {
        name: "SHA3-256 KAT (NIST ACVP-Server SHA3-256-2.0 tcId 434)",
        run: sha3::self_test_256,
    },
    KatEntry {
        name: "SHA3-384 KAT (NIST ACVP-Server SHA3-384-2.0 tcId 160)",
        run: sha3::self_test_384,
    },
    KatEntry {
        name: "SHA3-512 KAT (NIST ACVP-Server SHA3-512-2.0 tcId 210)",
        run: sha3::self_test_512,
    },
    KatEntry {
        name: "SHA-256 compression KAT (NIST CAVP SHA256LongMsg Len=1304) (sha-ni)",
        run: implementations::self_test_compression_sha_ni,
    },
    KatEntry {
        name: "SHA-256 compression KAT (NIST CAVP SHA256LongMsg Len=1304) (portable)",
        run: implementations::self_test_compression_portable,
    },
    KatEntry {
        name: "Four-way Keccak-p[1600,24] KAT (four SHAKE128 cases) (keccak-avx2)",
        run: implementations::self_test_permutation_avx2,
    },
    KatEntry {
        name: "Four-way Keccak-p[1600,24] KAT (four SHAKE128 cases) (portable)",
        run: implementations::self_test_permutation_portable,
    },
];
