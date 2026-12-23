//! Shared helpers for oxicrypt benchmarks.
//!
//! Each `[[bench]]` target of this crate links it and imports what it
//! needs.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    missing_docs
)]

/// Stands in for the pre-operational integrity test.
///
/// A `cargo bench` binary is never signed, so the real integrity test
/// cannot pass inside one. The module requires an integrity group to
/// initialise at all, so this stub is declared here, visibly, rather
/// than the module offering any way to skip the requirement.
const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
    name: "integrity not verifiable in an unsigned benchmark binary",
    run: || Ok(()),
}];

/// Initialise the FIPS module with the SHA, HMAC, AES, DRBG, ECDSA,
/// EdDSA, ECDH and KDF KATs. The PQ, LMS, XMSS and RSA crates export
/// `KATS` too and are deliberately not loaded here.
///
/// Call once before any benchmark function that touches gated API or
/// runs a KAT: the `*_internal` functions the KATs use refuse until the
/// module's self-tests have started.
///
/// The acceleration setting is on when `OXI_BENCH_ACCEL` is `1` and off when
/// it is `0` or unset. Both settings run in one binary.
///
/// # Panics
///
/// On any other value, when a self-test fails, and when the module already
/// runs with the other setting.
pub fn init_module() {
    let acceleration = match std::env::var("OXI_BENCH_ACCEL").as_deref() {
        Ok("1") => oxicrypt_module::Acceleration::On,
        Ok("0") | Err(std::env::VarError::NotPresent) => oxicrypt_module::Acceleration::Off,
        other => panic!("OXI_BENCH_ACCEL is {other:?}, not 0, 1 or unset"),
    };
    let all_kats: Vec<oxicrypt_module::KatEntry> = [
        oxicrypt_sha::KATS,
        oxicrypt_hmac::KATS,
        oxicrypt_aes::KATS,
        oxicrypt_drbg::KATS,
        oxicrypt_ecdsa::KATS,
        oxicrypt_eddsa::KATS,
        oxicrypt_ecdh::KATS,
        oxicrypt_kdf::KATS,
    ]
    .iter()
    .flat_map(|s| s.iter().copied())
    .collect();

    let outcome = oxicrypt_module::initialize_with(
        UNSIGNED_TEST_BINARY,
        &all_kats,
        oxicrypt_module::AlgorithmProfile::Unrestricted,
        acceleration,
    );
    // Multiple benchmark groups share the same process.
    assert!(
        matches!(
            outcome,
            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized)
        ),
        "the module did not initialize: {outcome:?}"
    );
    assert_eq!(oxicrypt_module::acceleration(), acceleration);
}
