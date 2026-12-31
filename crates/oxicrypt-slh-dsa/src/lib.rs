//! SLH-DSA (FIPS 205) — stateless hash-based digital signature.
//!
//! # Parameter sets implemented
//!
//! All twelve FIPS 205 §11 parameter sets: the
//! SHA-2 family (`SHA2-128s`, `SHA2-128f`, `SHA2-192s`, `SHA2-192f`,
//! `SHA2-256s`, `SHA2-256f`) and the full SHAKE family (`SHAKE-128s`,
//! `SHAKE-128f`, `SHAKE-192s`, `SHAKE-192f`, `SHAKE-256s`,
//! `SHAKE-256f`). Every parameter set is emitted from a single
//! declarative macro (`slh_dsa_impl!`) with a hash-family dispatch
//! layer (`__hash_family_setup!` + seven per-construct sub-macros)
//! and an `n`-keyed SHA-2 sub-macro (`__sha2_long_setup!`) — all
//! evaluated at macro-expansion time, so no variant selects its hash
//! family or its SHA-2 function at run time. `oxicrypt-sha` selects
//! the implementation of the SHA-256 compression at run time, by the
//! module's acceleration setting.
//!
//! Each parameter set lives in its own
//! `pub mod slh_dsa_<family>_<level><s|f>` module. The shared layers
//! (ADRS, tweakable hashes, WOTS+, FORS, XMSS, hyper-tree, external
//! API) are emitted **per-variant** by the macro so
//! every byte of parameter-set divergence has a single site
//! inside the macro body. The power-up self-tests are in `cast.rs`.
//!
//! # Approved services (per FIPS 205)
//!
//! The `Service` enum carries 36 variant-specific entries (12 paramSets
//! × Keygen/Sign/Verify). CNSSP 15 lists no SLH-DSA parameter
//! set, so all 12 variants — including `SHA2-256s` — are permitted
//! under
//! [`AlgorithmProfile::Unrestricted`](oxicrypt_module::AlgorithmProfile)
//! only and are denied under both CNSA profiles.
//!
//! # Parameter sets (FIPS 205 §11 Table 2)
//!
//! | Variant | n  | h  | d  | h' | a  | k  | w  | PK | SK  | SIG    |
//! |---------|----|----|----|----|----|----|----|----|-----|--------|
//! | SLH-DSA-SHA2-128s  | 16 | 63 | 7  | 9  | 12 | 14 | 16 | 32 | 64  | 7 856  |
//! | SLH-DSA-SHA2-128f  | 16 | 66 | 22 | 3  | 6  | 33 | 16 | 32 | 64  | 17 088 |
//! | SLH-DSA-SHA2-192s  | 24 | 63 | 7  | 9  | 14 | 17 | 16 | 48 | 96  | 16 224 |
//! | SLH-DSA-SHA2-192f  | 24 | 66 | 22 | 3  | 8  | 33 | 16 | 48 | 96  | 35 664 |
//! | SLH-DSA-SHA2-256s  | 32 | 64 | 8  | 8  | 14 | 22 | 16 | 64 | 128 | 29 792 |
//! | SLH-DSA-SHA2-256f  | 32 | 68 | 17 | 4  | 9  | 35 | 16 | 64 | 128 | 49 856 |
//! | SLH-DSA-SHAKE-128s | 16 | 63 | 7  | 9  | 12 | 14 | 16 | 32 | 64  | 7 856  |
//! | SLH-DSA-SHAKE-128f | 16 | 66 | 22 | 3  | 6  | 33 | 16 | 32 | 64  | 17 088 |
//! | SLH-DSA-SHAKE-192s | 24 | 63 | 7  | 9  | 14 | 17 | 16 | 48 | 96  | 16 224 |
//! | SLH-DSA-SHAKE-192f | 24 | 66 | 22 | 3  | 8  | 33 | 16 | 48 | 96  | 35 664 |
//! | SLH-DSA-SHAKE-256s | 32 | 64 | 8  | 8  | 14 | 22 | 16 | 64 | 128 | 29 792 |
//! | SLH-DSA-SHAKE-256f | 32 | 68 | 17 | 4  | 9  | 35 | 16 | 64 | 128 | 49 856 |
//!
//! # External vs internal API
//!
//! The public [`sign`] / [`verify`] functions implement the **external**
//! `slh_sign` / `slh_verify` API defined in FIPS 205 §10.2 / §10.3
//! (Algorithms 22 and 24): they accept a `ctx` byte string and frame
//! the message as `M' = 0x00 || |ctx| || ctx || M` before invoking the
//! internal primitive. This is the interface applications call
//! (FIPS 205 §10); the internal functions are for testing (§9). An
//! application with no context passes `ctx = b""`.
//!
//! The `*_internal` surface exposes Algorithms 18, 19 and 20 directly
//! (`slh_keygen_internal`, `slh_sign_internal`, `slh_verify_internal`):
//! the raw-message primitives with no framing. These are
//! `#[doc(hidden)]`.
//!
//! # The `testing-interfaces` feature (default OFF)
//!
//! FIPS 205 §9 restricts the internal key generation and signing
//! interfaces to testing, so `keygen_internal` and `sign_internal` of
//! every parameter set are compiled only with the `testing-interfaces`
//! feature, which no shipped build enables. [`verify_internal`] is not
//! restricted and is always present. Without the feature, naming any
//! restricted function does not compile:
//!
//! ```compile_fail,E0425
//! let _ = oxicrypt_slh_dsa::slh_dsa_sha2_128s::keygen_internal;
//! ```
//! ```compile_fail,E0425
//! let _ = oxicrypt_slh_dsa::slh_dsa_sha2_128s::sign_internal;
//! ```
//! ```compile_fail,E0425
//! let _ = oxicrypt_slh_dsa::keygen_internal;
//! ```
//! ```compile_fail,E0425
//! let _ = oxicrypt_slh_dsa::sign_internal;
//! ```
//!
//! [`verify_internal`] needs no feature:
//!
//! ```
//! let _ = oxicrypt_slh_dsa::slh_dsa_sha2_128s::verify_internal;
//! let _ = oxicrypt_slh_dsa::verify_internal;
//! ```
//!
//! # Key generation
//!
//! Each set's [`keygen`] is `slh_keygen` (FIPS 205 §10.1 Algorithm 21):
//! it takes a module RBG of at least `8n` bits of security strength and
//! draws `SK.seed`, `SK.prf` and `PK.seed` from it. The deprecated
//! [`keygen_from_seed`] takes the three seeds from the caller and runs
//! `slh_keygen_internal` (§9.1 Algorithm 18).
//!
//! # Zeroization (FIPS 205 §3.1)
//!
//! FIPS 205 §3.1 requires that local copies of the inputs and potentially
//! sensitive intermediate data are destroyed as soon as they are no longer
//! needed, in key generation, signing and verification. In `slh_dsa_impl.rs`,
//! which implements those three paths, every array bound by `let` is
//! [`Zeroizing`](oxicrypt_zeroize::Zeroizing) storage, wiped with volatile
//! stores when its binding drops: the drawn seeds; every `PRF` output keyed
//! by `SK.seed` (the WOTS+ chain starting values and the FORS secret
//! values) and, for the SHA2 sets, the full digest each is truncated from;
//! the HMAC pad blocks, inner digest and full outer digest of `PRF_msg` and
//! the randomizer `R`; every WOTS+ chain value and `F` output; the WOTS+
//! digits and checksum; the FORS, XMSS and hyper-tree nodes, roots and
//! public-key buffers; and the `H_msg` output. Verification follows the
//! same rule. Each buffer is bound in the block that uses it, so it is
//! wiped when its use ends: this crate's copies of the HMAC pad blocks once
//! the hash has been given them, the inner digest once the outer hash has
//! read it, the `3n`-byte seed once the pair is assembled, the seed and
//! both halves in place before a pairwise consistency failure enters the
//! error state, the context prefix once `H_msg` has run, and the FORS
//! digest once the FORS step has consumed it. A WOTS+ chain takes its start
//! value by value and advances it in place. The helpers that return values
//! derived from `SK.seed` or `SK.prf` (`prf`, `prf_msg`, `chain`, `f`,
//! `fors_sk_gen`, `wots_secret`) return `Zeroizing` types. The crate's
//! three aggregates on these paths wipe on
//! drop: the address, which carries the hyper-tree and leaf indices and is
//! cloned rather than copied, so each clone is wiped too; the `H_msg`
//! output, whose digest is `Zeroizing` and whose two indices its `Drop`
//! wipes; and the `0x00 ‖ |ctx| ‖ ctx` prefix of [`sign`] and [`verify`],
//! whose buffer is `Zeroizing`.
//!
//! The key pair and the signature are assembled in `Zeroizing` staging
//! buffers, and each part of the signature is written in place as it is
//! computed. On success the result is copied into the array the function
//! returns and the staging buffer is wiped; on an error the staging buffer
//! is wiped and nothing is returned. The returned arrays, and buffers the
//! caller passes by reference, are the caller's to wipe. The hash objects
//! wipe their own state on drop.
//!
//! `tools/doc-guard`'s `slh_dsa_has_no_plain_intermediate_buffers` checks
//! the source of `slh_dsa_impl.rs`: every `let` binding of an array and
//! every field of the three aggregates is zeroizing or on a reviewed list,
//! which is empty, and the six helpers return zeroizing types. Unproven,
//! because no test observes freed stack memory: that each buffer is bound
//! in the narrowest block that uses it, and that no copy outlives it.
//!
//! Known copies that are not wiped:
//!
//! - Rust moves are bitwise copies that leave their source unwiped, so a
//!   `Zeroizing` value or one of the three aggregates (the address, the
//!   `H_msg` output, the context prefix) returned or passed by value can
//!   leave a copy in a stack slot the compiler did not elide.
//! - The SHA2 digests arrive by value from `oxicrypt-sha` before they are
//!   wrapped.
//! - The SHA2 hash objects are finalized by value, so the move can leave a
//!   copy of the object: its chaining state, which in `PRF_msg` is derived
//!   from the HMAC key `SK.prf`, and the input bytes still in its buffer,
//!   which in `PRF` include `SK.seed`. `oxicrypt-sha` wipes its block
//!   buffer once it is compressed, and its message schedule and working
//!   variables.
//! - Unbound temporaries that carry index bytes: the `to_be_bytes()` and
//!   `from_be_bytes([..])` values the address setters and getters build.
//! - Scalar copies of secret-dependent values: the tree and leaf indices
//!   passed by value into the hyper-tree, XMSS and FORS functions, the FORS
//!   leaf indices, the WOTS+ digits and step counts, and the message bytes
//!   read in `base_w`. The layer loops of the hyper-tree wipe their own
//!   tree and leaf index copies, and the checksum accumulator is wiped.
//! - The power-up self-tests in `cast.rs` hold their known-answer vectors,
//!   which are public constants, and the pairs and signatures computed
//!   from them in plain arrays.
//!
//! # Self-tests
//!
//! [`KATS`] holds the power-up self-tests: separate key generation,
//! signature generation and verification CASTs on SLH-DSA-SHA2-128f and
//! SLH-DSA-SHAKE-128f, six in all, each checked against a NIST ACVP
//! vector (FIPS 140-3 IG 10.3.A item 16; Note 29 requires one SHA2 and
//! one SHAKE parameter set, Note 30 allows the lowest-height trees).
//!
//! The conditional self-test is the pairwise consistency test of
//! FIPS 140-3 IG 10.3.A Additional Comment 1. For FIPS 205 that comment
//! allows a test limited to confirming that both halves hold the same
//! `PK.seed`. This one compares `PK.root` as well: the last `2n` bytes of
//! the private key, `PK.seed ‖ PK.root`, are compared with the `2n`-byte
//! public key. It runs on every pair [`keygen`] or [`keygen_from_seed`]
//! generates, before either half is returned. On a mismatch the seeds and
//! both halves are wiped, the module enters its error state, and the call
//! returns
//! [`Error::ConditionalTestFailed`](oxicrypt_module::Error::ConditionalTestFailed)
//! with the parameter set's name followed by ` pairwise consistency`.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! Compiles the `seam` module, whose `corrupt_next_pk_seed` and
//! `corrupt_next_pk_root` make the next key generation's pairwise
//! consistency test fail, for the tests of that failure path. No shipped
//! build enables it.
//!
//! # Data-parallel evaluation (`parallel` feature, default OFF)
//!
//! The optional `parallel` feature swaps three embarrassingly-parallel
//! inner loops — the WOTS+ chain sweep in `wots_pkgen` / `wots_sign`
//! and the per-FORS-tree sweep in `fors_sign` — for indexed
//! disjoint-slice `rayon` `par_chunks_mut().enumerate()` loops. Each
//! closure computes one output chunk as a pure function of its index
//! plus the immutable seeds/address and writes only the chunk it
//! exclusively owns, so the parallel output is byte-identical to the
//! sequential build. The feature pulls in
//! `rayon` (hence `std`), so the crate is `#![no_std]` only when the
//! feature is OFF; the default build graph contains no `rayon` and is
//! the CMVP validation-target single-threaded configuration. `parallel` is a
//! throughput option for tall-tree (`*s`) keygen and signing, not part
//! of that configuration.

#![cfg_attr(not(feature = "parallel"), no_std)]
#![forbid(unsafe_code)]
// Cryptographic code requires pervasive index arithmetic, bitwise
// operations, and controlled truncation. Indices are bounded by
// compile-time constants. Two of those bounds are not in the types: the
// context length is checked against 255 before it is used as an index, and
// the callers of the helpers that index a signature slice cut it to the
// constant length the helper expects. Large stack arrays are unavoidable
// for signature buffers in `no_std`.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::integer_division,
    clippy::large_stack_arrays,
    clippy::manual_div_ceil,
    clippy::needless_range_loop,
    clippy::unnecessary_cast,
    clippy::unwrap_used
)]

pub(crate) mod slh_dsa_impl;

mod cast;
mod cast_vectors;
/// Test seams for the key-generation services; available with the
/// `fault-injection` feature or in the crate's own tests.
#[cfg(any(test, feature = "fault-injection"))]
pub mod seam;
#[cfg(feature = "parallel")]
mod sweep;
pub use cast::KATS;

/// SLH-DSA-SHA2-128f instantiation (n=16, h=66, d=22, a=6, k=33, w=16).
pub mod slh_dsa_sha2_128f;
/// SLH-DSA-SHA2-128s instantiation (n=16, h=63, d=7, a=12, k=14, w=16).
pub mod slh_dsa_sha2_128s;
/// SLH-DSA-SHA2-192f instantiation (n=24, h=66, d=22, a=8, k=33, w=16).
pub mod slh_dsa_sha2_192f;
/// SLH-DSA-SHA2-192s instantiation (n=24, h=63, d=7, a=14, k=17, w=16).
pub mod slh_dsa_sha2_192s;
/// SLH-DSA-SHA2-256f instantiation (n=32, h=68, d=17, a=9, k=35, w=16).
pub mod slh_dsa_sha2_256f;
/// SLH-DSA-SHA2-256s instantiation (n=32, h=64, d=8, a=14, k=22, w=16).
pub mod slh_dsa_sha2_256s;
/// SLH-DSA-SHAKE-128f instantiation (n=16, h=66, d=22, a=6, k=33, w=16).
pub mod slh_dsa_shake_128f;
/// SLH-DSA-SHAKE-128s instantiation (n=16, h=63, d=7, a=12, k=14, w=16).
pub mod slh_dsa_shake_128s;
/// SLH-DSA-SHAKE-192f instantiation (n=24, h=66, d=22, a=8, k=33, w=16).
pub mod slh_dsa_shake_192f;
/// SLH-DSA-SHAKE-192s instantiation (n=24, h=63, d=7, a=14, k=17, w=16).
pub mod slh_dsa_shake_192s;
/// SLH-DSA-SHAKE-256f instantiation (n=32, h=68, d=17, a=9, k=35, w=16).
pub mod slh_dsa_shake_256f;
/// SLH-DSA-SHAKE-256s instantiation (n=32, h=64, d=8, a=14, k=22, w=16).
pub mod slh_dsa_shake_256s;

// The crate root re-exports the SLH-DSA-SHA2-256s set's items. Callers
// name the set module they need (`slh_dsa_sha2_128s`, `slh_dsa_shake_256f`,
// and so on).
#[allow(deprecated)]
pub use slh_dsa_sha2_256s::keygen_from_seed;
pub use slh_dsa_sha2_256s::{PK_LEN, SIG_LEN, SK_LEN, keygen, sign, verify, verify_internal};
#[cfg(feature = "testing-interfaces")]
pub use slh_dsa_sha2_256s::{keygen_internal, sign_internal};

#[cfg(test)]
mod keygen_tests;

#[cfg(test)]
pub(crate) mod test_support {
    use oxicrypt_module::{
        KatEntry, Rbg, RbgError, initialize_with_tests, require_self_test_started,
    };

    /// An RBG that reports a chosen strength, records the length of each
    /// request, fills request `i` with [`ScriptedRbg::byte`]`(i, j)` at
    /// offset `j`, and fails the request `fail_on` names with its error.
    pub(crate) struct ScriptedRbg {
        strength: u32,
        fail_on: Option<(usize, RbgError)>,
        /// The length of each of the first eight requests.
        pub(crate) lens: [usize; 8],
        /// The number of requests made.
        pub(crate) calls: usize,
    }

    impl ScriptedRbg {
        /// An RBG of `strength` bits whose every request succeeds.
        pub(crate) fn new(strength: u32) -> Self {
            Self {
                strength,
                fail_on: None,
                lens: [0; 8],
                calls: 0,
            }
        }

        /// An RBG of `strength` bits whose request numbered `request`,
        /// counted from 0, fails with `error`.
        pub(crate) fn failing(strength: u32, request: usize, error: RbgError) -> Self {
            Self {
                fail_on: Some((request, error)),
                ..Self::new(strength)
            }
        }

        /// Byte `j` of request `i`. Requests 0, 1 and 2 differ at every
        /// offset.
        pub(crate) fn byte(i: usize, j: usize) -> u8 {
            (0x11 * (i as u8 + 1)) ^ (j as u8)
        }
    }

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for ScriptedRbg {}

    impl Rbg for ScriptedRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            let i = self.calls;
            if let Some(len) = self.lens.get_mut(i) {
                *len = out.len();
            }
            self.calls += 1;
            if let Some((request, error)) = self.fail_on
                && request == i
            {
                oxicrypt_zeroize::zeroize(out);
                return Err(error);
            }
            for (j, b) in out.iter_mut().enumerate() {
                *b = Self::byte(i, j);
            }
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            self.strength
        }
    }

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// Brings the module out of `PowerOff` so that a test can call the
    /// `*_internal` functions, which refuse unless the module is
    /// operational or the caller is the thread running the self-tests. A
    /// second call in the same process changes nothing.
    pub(crate) fn start_module() {
        let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
        assert_eq!(require_self_test_started(), Ok(()));
    }
}
