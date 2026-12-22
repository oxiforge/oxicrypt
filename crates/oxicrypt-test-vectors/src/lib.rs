// SPDX-License-Identifier: Apache-2.0 OR MIT

//! # oxicrypt-test-vectors
//!
//! Known-answer-test (KAT) constants used by oxicrypt
//! power-up self-tests. The constants in [`generated`] are produced
//! by `tools/acvp-gen/generate.py` from vendored NIST sources and
//! are committed verbatim for reproducibility. Those in [`hmac_casts`]
//! and [`shake_casts`] are not issued by NIST:
//! `scripts/gen-hash-cast-vectors.py` computes them with Python's
//! `hashlib`, after it has reproduced a NIST case of each function. NIST
//! publishes no HMAC case with a 14-byte key and a full-length MAC, and
//! only one SHAKE128 case whose message and output both pass the rate.
//!
//! ## Sources
//!
//!   * NIST CAVP Secure Hash Standard (SHS) byte-oriented LongMsg
//!     test vectors for SHA-1 and the SHA-2 family. Vendored under
//!     `vendor/nist/cavp-shs/shabytetestvectors/`.
//!   * NIST example values for FIPS 202, for SHAKE128 and SHAKE256.
//!     Vendored under `vendor/nist/fips202-examples/`.
//!   * NIST ACVP-Server `gen-val/json-files/<algorithm>/internalProjection.json`
//!     for SHA-3, SP 800-108 Rev. 1 KBKDF (Counter,
//!     Feedback and Double-Pipeline Iteration modes) and SP 800-56C
//!     Rev. 2 Two-Step KDA-HKDF. Slim
//!     `kat-slice.json` files are vendored under
//!     `vendor/nist/acvp-server/gen-val/json-files/<algorithm>/`
//!     so the selected `tgId`/`tcId` remain pinned even if upstream
//!     regenerates its projections.
//!
//! The canonical ACVP-Server commit hash is recorded in
//! `vendor/nist/MANIFEST.toml`, together with the SHA-256 of each
//! upstream `internalProjection.json` the slices were cut from. The
//! vendored slice files are not themselves digest-pinned; the CAVP
//! `.rsp` files are, being vendored byte-for-byte.
//!
//! ## Truncated KBKDF outputs
//!
//! The SP 800-108 KBKDF ACVP test groups — Counter,
//! Feedback and Double-Pipeline Iteration — may produce truncated
//! `keyOut` values; consumers run the full derivation using the
//! bundled `fixedData` blob and compare the
//! leading `KEY_OUT.len()` bytes against the expected output.

#![no_std]
#![forbid(unsafe_code)]

/// NIST-derived KAT constants. This module is machine-generated;
/// regenerate it via `tools/acvp-gen/generate.py` rather than editing
/// by hand.
pub mod generated;

/// The HMAC self-test vectors. This module is machine-generated;
/// regenerate it via `scripts/gen-hash-cast-vectors.py`.
#[rustfmt::skip]
pub mod hmac_casts;

/// Three of the four SHAKE128 cases of the four-way permutation self-tests.
/// This module is machine-generated; regenerate it via
/// `scripts/gen-hash-cast-vectors.py`.
#[rustfmt::skip]
pub mod shake_casts;

pub use generated::*;
