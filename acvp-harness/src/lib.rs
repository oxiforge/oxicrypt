//! oxicrypt ACVP harness library.
//!
//! This crate is the library half of the `acvp-harness` package: the
//! `src/main.rs` binary is a thin CLI wrapper, while everything of
//! substance — the hand-rolled JSON parser, the typed envelope over
//! ACVP vector sets, the algorithm-handler registry, and the per-
//! algorithm dispatchers — lives here so that integration tests
//! in `tests/` can exercise it directly without shelling out.
//!
//! # Dispatch scope
//!
//! The harness carries
//! **two** envelope shapes:
//!
//! - ACVP `internalProjection.json` — the shape `usnistgov/ACVP-Server`
//!   publishes, used by every handler in the registry. The dispatcher
//!   lives in [`dispatch`] and the
//!   per-algorithm handlers under [`handlers`].
//! - CAVP SHS `.rsp` byte vectors — the *second envelope shape*, for
//!   SHA-1 and SHA-2 alongside their ACVP handlers in
//!   [`handlers::sha2`]. The parser lives in [`rsp`], the
//!   dispatcher in [`shs`], and the seven handlers
//!   (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224,
//!   SHA-512/256) in [`handlers::shs`], which are not in
//!   [`dispatch::Registry`].
//!
//! The registry holds 83 handlers (pinned by `dispatch::tests`), covering
//! AES (8 modes), CMAC, SHA-1, SHA-2, SHA-3, SHAKE, HMAC, ML-KEM,
//! DRBG (3 families), KDFs (HKDF, KBKDF, TLS 1.2, TLS 1.3,
//! PBKDF), SP 800-185 derived functions (cSHAKE, KMAC, TupleHash,
//! ParallelHash), ECDSA, EdDSA, RSA, KAS-ECC-SSC,
//! KAS-FFC-SSC, KTS-IFC, and post-quantum and stateful hash-based
//! signatures (ML-DSA, SLH-DSA, LMS, XMSS). Registered handlers
//! declare ACVP registration capabilities via [`handlers::caps`].
//!
//! # Module gating
//!
//! [`dispatch::process`] calls `oxicrypt_module::require_operational()`
//! before it looks up a handler and returns
//! [`dispatch::DispatchError::Module`] when that call fails. Unproven: no
//! test runs [`dispatch::process`] on a module that is not operational.
//!
//! # ACVP transport client
//!
//! The [`transport`] module implements the ACVP REST protocol flow for
//! end-to-end sessions against the NIST demo server
//! (`demo.acvts.nist.gov`):
//!
//! 1. Authenticate via TOTP-signed JWT (RFC 6238 / RFC 7519, using
//!    the module's own HMAC-SHA-256)
//! 2. Register algorithm capabilities derived from the handler
//!    registry via [`dispatch::AlgorithmHandler::acvp_capabilities`]
//! 3. Fetch, process, submit, and poll each vector set
//!
//! HTTPS with mutual TLS is handled by shelling out to `curl(1)` or
//! `openssl s_client`.
//! The `demo-run` CLI subcommand in `main.rs` is the user-facing
//! entry point.
//!
//! Computed responses are persisted to a per-session directory (see
//! [`session`]) before the first submit attempt, so a transport
//! failure after a long compute costs a `resubmit` (pure replay of
//! the cached bytes) instead of a recompute.
//!
//! # Zero-third-party-dependencies
//!
//! The JSON parser in [`json`] and the hex codec in [`hex`] are in-tree
//! rather than taken from crates.io.

#![allow(
    // The harness library is validation tooling, not module code, so
    // the module's crypto-hardened lints are relaxed here.
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    // `Sha3_256Handler` / `HmacSha2_256Handler` mirror NIST's
    // algorithm names, as `oxicrypt-hmac`'s `HmacSha512_224` does.
    non_camel_case_types
)]

pub mod acceleration;
pub mod dispatch;
pub mod envelope;
pub mod handlers;
pub mod hex;
pub mod json;
pub mod mct_helpers;
pub mod rsp;
pub mod session;
pub mod shs;
pub mod transport;

/// Stands in for the pre-operational integrity test.
///
/// [`ensure_initialized`] is intended for this crate's tests, which run
/// from `cargo test` binaries the build does not sign, so the
/// real integrity test cannot pass inside one. The module requires an
/// integrity group to initialise at all, so this stub is declared here,
/// visibly, rather than the module offering any way to skip the
/// requirement. `acvp-harness`'s own `main.rs` binary is the production
/// caller and passes the real `oxicrypt_integrity::KATS` — see
/// `initialize_with` there.
const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Convenience wrapper: run `oxicrypt_module::initialize_with_tests` with
/// the unsigned-test-binary integrity stub and no additional tests, and
/// treat `AlreadyInitialized` as success.
///
/// Integration tests share a single `oxicrypt_module` state machine
/// across test cases within the same test binary, so the first call
/// initializes and subsequent calls are no-ops.
pub fn ensure_initialized() -> Result<(), oxicrypt_module::Error> {
    match oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
        Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => Ok(()),
        Err(e) => Err(e),
    }
}
