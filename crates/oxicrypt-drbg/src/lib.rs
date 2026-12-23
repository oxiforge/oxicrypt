//! Deterministic Random Bit Generators — NIST SP 800-90A Rev. 1.
//!
//! # Approved services
//!
//! | Service | Standard | Module |
//! |---------|----------|--------|
//! | CTR_DRBG AES-128/192/256 (`use df`) | SP 800-90A §10.2 | [`ctr`] |
//! | Hash_DRBG SHA-256/384/512 | SP 800-90A §10.1.1 | [`hash`] |
//! | HMAC_DRBG SHA-256/384/512 | SP 800-90A §10.1.2 | [`hmac`] |
//! | Continuous / health tests | SP 800-90A §11.3 | [`health`] |
//!
//! Each DRBG exposes the standard `instantiate → reseed → generate`
//! life cycle. Every DRBG type can be instantiated and reseeded by the
//! module itself from the seed path, which on an assessed operational
//! environment draws from the in-boundary SP 800-90B jitter source and
//! elsewhere from the operating system's generator, decided once per
//! process. The forms that take caller-supplied entropy input, and
//! CTR_DRBG's generate without the derivation function, exist for the
//! CAVP tests, behind the `testing-interfaces` feature.
//!
//! # Seeding
//!
//! The seed path has two branches:
//!
//! - **Environment row** (path `environment-row`): the running target's
//!   architecture and operating system match a row of the Security
//!   Policy's §9.3.0 table. The seed comes from the jitter source, read
//!   through the row's timer, at that row's claimed min-entropy (IG 9.3.A
//!   scenario 1(b)), labelled `jitter source, environment row OE-1;
//!   assurance only on the tested machine`. A row names a class of
//!   machines, and the module cannot tell the tested machine from another
//!   of that class.
//! - **Operating system** (path `operating-system`): every other target,
//!   labelled `operating-system generator (untested operational
//!   environment, IG 9.3.A AC2)`.
//!
//! The branch is decided once per process, on the first draw, and never
//! changes. An entropy failure on either branch (a health-test,
//! conditioning or timer failure, a timer that fails its adequacy check on
//! a matching target, or a failed operating-system call) is a module
//! failure: the module enters its error state and the draw returns
//! [`oxicrypt_module::RbgError::EntropyUnavailable`]. A matching target is
//! never seeded from the operating system's generator. A forked child
//! overwrites its copy of the parent's seed state with zeros at its first
//! use of the seed path, then builds its own.
//! [`oxicrypt_module::RbgError::Busy`] means the seed path's lock spin
//! bound was exhausted while another thread held it; nothing failed, and
//! the caller retries after a pause. [`entropy_on_demand_test`] runs the
//! source's on-demand test and reports the branch.
//!
//! # Power-up self-tests
//!
//! [`KATS`] exposes 39 entries: 9 instantiate-then-generate KATs (one
//! per DRBG), 9 prediction-resistance KATs, 9 that instantiate with a
//! personalization string and generate with additional input, 9 that
//! also reseed with additional input, and 3 error-path health tests.
//! Every vector comes from NIST CAVP DRBGVS. CTR_DRBG without the
//! derivation function has no power-up test, because the module never
//! runs it.
//!
//! # Conditional self-tests
//!
//! - **Error-path health checks** ([`health`]): generate-before-
//!   instantiate, reseed-counter ceiling and post-uninstantiate access,
//!   run as part of the power-up KAT set; failure returns
//!   `SelfTestFailure` to `oxicrypt_module`.
//! - **Instantiate / reseed input checks**: the `no df` path requires
//!   seed material of exactly `seedlen` bytes (SP 800-90A Table 3
//!   `min_length = max_length = seedlen`), and the `use df`, Hash_DRBG
//!   and HMAC_DRBG paths reject concatenated input longer than their
//!   buffers. Those three paths also refuse, on instantiate and
//!   reseed, an entropy input shorter than the instantiated security
//!   strength (Tables 2 and 3 `min_length`), and on instantiate a
//!   nonce shorter than half of it, with `Error::EntropyInputTooShort`,
//!   `Error::NonceTooShort` and [`DrbgError::EntropyInputTooShort`].
//!   Personalization and additional input never count toward either
//!   minimum, an over-long input keeps its over-long error, and an
//!   instantiate refused by a length check leaves the DRBG
//!   uninstantiated. The nonce floor is the module's own check, which
//!   §9.1 step 8 permits: a nonce of that length can meet §8.6.7(a), at least
//!   `security_strength / 2` bits of entropy, and a shorter value that
//!   would meet only §8.6.7(b), repeating no more often than a random
//!   string of that length, is refused. The instantiated security
//!   strength is the highest SP 800-57 Part 1 assigns the primitive:
//!   256 bits for every Hash_DRBG and HMAC_DRBG variant (32-byte
//!   entropy input, 16-byte nonce) and the AES key size for CTR_DRBG
//!   (16/8, 24/12 and 32/16 bytes). The checks bound length only; that
//!   the input carries that much entropy remains the caller's
//!   obligation.
//!
//! # Sensitive security parameters
//!
//! - **Entropy input and nonce** (drawn by the module from the seed
//!   path) — CSP. Held in buffers that wipe on drop, consumed by
//!   `instantiate_from_module` / `reseed_from_module`, and not retained
//!   beyond the call. The seed-material buffers built from them
//!   (`entropy || nonce || personalization` on instantiate,
//!   `entropy || additional_input` on reseed, and CTR_DRBG's derived
//!   seed) wipe on drop as well.
//! - **Internal state** (`V`, `Key`, `reseed_counter` for CTR_DRBG;
//!   `V`, `C`, `reseed_counter` for Hash_DRBG; `K`, `V`,
//!   `reseed_counter` for HMAC_DRBG) — CSP. Lives for the lifetime
//!   of the DRBG instance. The keying material (`Key`, `V`, `C`) and the
//!   count of bits generated since the last instantiate or reseed are
//!   zeroized on drop, at uninstantiate, before the draw of
//!   `instantiate_from_module` and again if it fails, and when a
//!   module-seeded instance is used in a process other than the one that
//!   seeded it, via volatile writes (see `oxicrypt-zeroize`);
//!   `reseed_counter` and the instantiation flag
//!   are not, and carry no secret material.
//! - **Generated output** — public once returned, but must be
//!   treated as CSP-material by the caller if used to key other
//!   services.
//!
//! # FIPS module gating
//!
//! The instantiate entry points call [`oxicrypt_module::require_operational`]
//! and [`oxicrypt_module::require_allowed`] to enforce algorithm-profile
//! restrictions, and so do the module-seeded reseeds. Every `generate`
//! calls [`oxicrypt_module::require_operational`] before its own checks
//! and [`oxicrypt_module::require_operational_for_output`] after its last
//! computation, before it returns success, and zeroizes `out` if the
//! module has failed, so a module that entered its error state during the
//! call returns no output (ISO/IEC 19790 §7.3.3 b)). Between the two, a
//! generate checks that the instance is instantiated, the request length,
//! and the additional input against `MAX_MODULE_ADDITIONAL_INPUT`. An
//! instance the module seeded is due an automatic reseed once it has
//! generated 2^17 bits or more since it was last seeded (SP 800-90C §5.3),
//! or once its reseed counter reaches 2^48. The check is made once, before
//! generation, so a request that crosses the limit completes (§5.2.3).
//! When an automatic reseed is due, the reseed takes the request's
//! additional input and the algorithm runs with none (SP 800-90A §9.3.2).
//! If its draw returns `Busy`, so does the generate, and the instance is
//! unchanged. An empty additional input is the Null input. Instantiate methods
//! gate on the active profile via [`oxicrypt_module::Service::CtrDrbgAes128`],
//! `Service::CtrDrbgAes192`, `Service::CtrDrbgAes256`, `Service::HashDrbgSha256`,
//! `Service::HashDrbgSha384`, `Service::HashDrbgSha512`, `Service::HmacDrbgSha256`,
//! `Service::HmacDrbgSha384`, and `Service::HmacDrbgSha512` respectively.
//! KAT runners use the crate-private `*_internal` functions, which run during `SelfTest`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

#[cfg(test)]
#[path = "../../oxicrypt-sha/tests/common/mod.rs"]
#[allow(clippy::unwrap_used, clippy::panic)]
mod common;
pub mod ctr;
#[cfg(test)]
mod generate_tests;
pub mod hash;
pub mod health;
pub mod hmac;
pub mod kat;
#[cfg(any(test, feature = "fault-injection"))]
pub mod seam;
mod seed;
mod seed_table;
#[cfg(any(test, feature = "fault-injection"))]
pub mod testing;
mod wipe;

pub use ctr::{
    Aes128Factory, Aes192Factory, Aes256Factory, CipherFactory, CtrDrbg, CtrDrbgAes128,
    CtrDrbgAes192, CtrDrbgAes256, DrbgError, MAX_DF_INPUT, rbg_error,
};
pub use hash::{
    HASH_DRBG_MAX_DF_INPUT, HashAlg, HashDrbg, HashDrbgSha256, HashDrbgSha384, HashDrbgSha512,
    Sha256Alg, Sha384Alg, Sha512Alg,
};
pub use hmac::{
    HMAC_DRBG_MAX_PROVIDED, HmacAlg, HmacDrbg, HmacDrbgSha256, HmacDrbgSha384, HmacDrbgSha512,
    HmacSha256Alg, HmacSha384Alg, HmacSha512Alg,
};
pub use kat::KATS;
pub use seed::{SeedPathReport, entropy_on_demand_test, seed_path_label};

mod sealed {
    /// Supertrait of [`crate::HmacAlg`], [`crate::HashAlg`] and
    /// [`crate::CipherFactory`]. It is not nameable outside the crate, so
    /// no type outside it can implement them:
    ///
    /// ```compile_fail,E0603
    /// struct Outside;
    /// impl oxicrypt_drbg::sealed::Sealed for Outside {}
    /// ```
    pub trait Sealed {}
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::common::{accel, isolated, start};
    use oxicrypt_aes_accel::aes_ni;
    use oxicrypt_module::{Acceleration, acceleration, require_self_test_started};
    use oxicrypt_sha_accel::sha_ni;

    /// Brings the module out of `PowerOff` so that a test can call the
    /// `*_internal` functions, which refuse until the self-tests have
    /// started, with the self-tests of the hash functions, of AES and of
    /// their implementations. The acceleration setting is on when
    /// `OXI_REQUIRE_ACCEL` is set, as in the tests of the hash crates. A
    /// second call in the same process is a no-op.
    pub(crate) fn start_module() {
        start::start(
            start::setting(),
            &[
                (oxicrypt_sha::KATS, oxicrypt_sha::IMPLEMENTATIONS),
                (oxicrypt_aes::KATS, oxicrypt_aes::IMPLEMENTATIONS),
            ],
        );
        assert_eq!(acceleration() == Acceleration::On, accel::is_set());
        assert_eq!(require_self_test_started(), Ok(()));
    }

    /// An accelerated implementation that a DRBG runs: its name, its probe
    /// and its count of served calls.
    pub(crate) type Served = (&'static str, fn() -> bool, fn() -> u64);
    pub(crate) const SHA_NI: Served = ("sha-ni", sha_ni::available, sha_ni::served);
    pub(crate) const AES_NI: Served = ("aes-ni", aes_ni::available, aes_ni::served);

    /// Runs `case`, a case of a DRBG on the operation of `implementation`, in
    /// a process of its own for the test `name` of `module`. The accelerated
    /// implementation serves it when `OXI_REQUIRE_ACCEL` is set and the
    /// processor has the instructions, and does not otherwise.
    pub(crate) fn served_as_selected(module: &str, name: &str, implementation: Served, case: fn()) {
        let (implementation, available, served) = implementation;
        isolated(module, name, || {
            start_module();
            let selected = accel::is_set() && accel::runs(implementation, available);
            assert_eq!(served(), 0);
            case();
            assert_eq!(served() > 0, selected);
        });
    }

    /// The seed cell and the seams are process-global, so tests that use
    /// them run one at a time.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Holds the lock that serializes tests using the seams.
    pub(crate) fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
