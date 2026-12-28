//! # `ct-validation` — dudect-style constant-time validation harness for oxicrypt
//!
//! This crate is **not** part of the oxicrypt FIPS 140-3 cryptographic
//! module boundary. It is a developer tool that lives under `tools/`
//! and exists solely to produce empirical evidence backing the
//! statements on timing in §12 of the Security Policy, which is withheld
//! from this tree (see `docs/security-policy/README.md`).
//!
//! ## Why this tool exists
//!
//! FIPS 140-3 does not yet impose non-invasive (side-channel)
//! requirements: the Implementation Guidance (the revision `ISA.md`
//! names) holds ISO/IEC 19790:2012 §7.8 non-applicable until SP 800-140F
//! defines them, places such mechanisms under §7.12 Mitigation of other
//! attacks meanwhile, and mandates no constant-time validation methodology.
//! oxicrypt's security policy claims one mitigation under §7.12, for the
//! comparison of secret values, and discloses the timing posture of the
//! other secret-dependent operations without a claim. This harness measures
//! both, and can be run again after every change.
//!
//! ## Methodology (dudect, Reparaz/Balasch/Verbauwhede 2017)
//!
//! For each target primitive we define two input classes:
//!
//! 1. **Fixed class:** the same secret input is used for every
//!    measurement. This is the baseline "known operand" distribution.
//! 2. **Random class:** a fresh random secret input is used for every
//!    measurement. Because the input differs each call, any timing
//!    correlation with secret bits will show up as a spread around a
//!    different mean than the fixed class. A target whose secret is not
//!    uniform bytes draws it from a distribution of its own, which its
//!    module documentation states; that may hold a single value.
//!
//! We interleave the two classes inside one measurement loop — coin-
//! flipping class per sample so any slow global drift (CPU frequency
//! scaling, GC, neighbour processes) affects both classes
//! symmetrically and doesn't show up as a false positive.
//!
//! After collecting `N` samples for the target, split between the two
//! classes by those coin flips, we compute Welch's two-sample t-statistic
//!
//! ```text
//!     t = (mean_fixed − mean_random)
//!         / sqrt( var_fixed / n_fixed + var_random / n_random )
//! ```
//!
//! and compare `|t|` against the harness's two thresholds:
//!
//! - `|t| ≥ 5.0` → [`Verdict::Leak`] (definite leak, stop)
//! - `|t| ≥ 3.0` → [`Verdict::Warn`] (suspicious, collect more samples
//!   before accepting)
//! - otherwise → [`Verdict::Clean`] at the current sample budget
//!
//! A `Clean` verdict never *proves* constant-time behaviour — it only
//! proves that no timing leak large enough to be detected at this
//! sample count was observed. That framing is carried all the way
//! through to the security policy.
//!
//! ## Outlier handling
//!
//! Raw wall-clock / `rdtsc` measurements are heavy-tailed on a
//! general-purpose CPU: the kernel steals an arbitrary number of
//! cycles whenever it wants to, and a single 10× outlier can swamp
//! an entire run. We drop the lowest samples of each class, the same
//! number from each, 1% of the fixed class and at least one. Then we crop:
//! for each `p` of 1.0, 0.999, 0.995, 0.99, 0.975, 0.95 and 0.9 we take
//! the `p`-quantile of the two classes pooled, discard the samples of
//! either class above that one value, and recompute the t-statistic. The final
//! verdict is the *worst* verdict across all crops — an adversary would
//! use whichever threshold maximises the leak, so we do too.
//!
//! Both classes are cut at the same value because the slow samples are
//! few: a cut taken from each class by itself falls at different places
//! among them, and the difference of the two means then holds the
//! difference of the two cuts ([`stats::cropped_report`]).
//!
//! ## Not in scope
//!
//! This tool is **not** a formal side-channel proof. It cannot detect:
//!
//! - Cache-line-granularity leaks that are hidden inside a single
//!   cycle budget bucket.
//! - Power-analysis and electromagnetic side channels.
//! - Leaks that only appear on hardware we're not running on.
//! - Branch-predictor state leaks across process boundaries.
//!
//! The security policy §12.1 continues to disclose all non-mitigated
//! side channels explicitly; this harness only raises confidence in
//! the claims we *do* make.
//!
//! ## Targets
//!
//! The twenty primitives wired into [`targets`] are the targets listed
//! below, on the RSA, P-256, P-384 and Ed25519 private-key sides, the
//! portable GHASH and AES round arithmetic, the CMAC subkey derivation
//! and tag comparison, the KWP integrity check, the refusal of a
//! malformed CCM input, the XTS tweak multiplication, the module's
//! comparison of secret values, the verification of an HMAC, and the open
//! of a padded TLS 1.3 record. The set is `targets::all_target_names`:
//!
//! | Target                      | Primitive                                               |
//! |-----------------------------|---------------------------------------------------------|
//! | `rsa_mont2048_pow_secret`   | `oxicrypt_rsa::mont2048::MontCtx2048::pow_secret`       |
//! | `rsa_mont1024_pow_secret`   | `oxicrypt_rsa::mont1024::MontCtx1024::pow_secret` (CRT) |
//! | `rsa_oaep_decode`           | `oxicrypt_rsa::oaep::emsa_oaep_decode` (Manger-framing) |
//! | `ecdsa_p256_scalar_mul`     | `oxicrypt_ecdsa::p256_ecdsa::scalar_mul`                |
//! | `ecdsa_p256_scalar_invert`  | `oxicrypt_ecdsa::p256_ecdsa::scalar_invert` (Fermat)    |
//! | `ecdh_p256_cdh`             | `oxicrypt_ecdh::compute_shared_secret_p256_internal`    |
//! | `ecdsa_p384_scalar_mul`     | `oxicrypt_ecdsa::p384_ecdsa::scalar_mul`                |
//! | `ecdsa_p384_scalar_invert`  | `oxicrypt_ecdsa::p384_ecdsa::scalar_invert` (Fermat)    |
//! | `ecdh_p384_cdh`             | `oxicrypt_ecdh::compute_shared_secret_p384_internal`    |
//! | `eddsa_ed25519_scalar_mul`  | `oxicrypt_eddsa::edwards::EdwardsPoint::mul` (clamped)  |
//! | `ghash`                     | `oxicrypt_aes::modes::ghash_mul_portable_internal`      |
//! | `aes_gmul`                  | `oxicrypt_aes::block::{inv_,}mix_columns_internal`      |
//! | `cmac_subkey`               | `oxicrypt_cmac::cmac::subkeys_from_l_internal`          |
//! | `kwp_unwrap`                | `oxicrypt_aes::kw::kwp_check_internal`                  |
//! | `cmac_verify`               | `oxicrypt_cmac::cmac_verify`                            |
//! | `ccm_open_invalid`          | `oxicrypt_aes::ccm_decrypt`, malformed against wrong tag |
//! | `xts_tweak`                 | `mul_alpha` of `crates/oxicrypt-aes/src/xts_alpha.rs`   |
//! | `secret_eq`                 | `oxicrypt_module::secret_eq`                            |
//! | `hmac_verify`               | `oxicrypt_hmac::HmacSha256::verify`                     |
//! | `tls13_open_padding`        | `oxicrypt_aes::Tls13RecordKey::open`                    |
//!
//! `xts_tweak` compiles that source file into this crate by its path,
//! because the function is private to `oxicrypt-aes`. It measures the
//! module's source as this crate's build compiles it, and not the copy
//! inlined into `xts_encrypt` and `xts_decrypt`.
//!
//! `ccm_open_invalid` measures two shapes of malformed input, a nonce
//! length outside 7 to 13 and a ciphertext too long for its nonce, at the
//! full sample budget each, and reports the larger worst |t|. Its wrong
//! tag comes under the nonce a malformed input is processed with, so it
//! compares the two paths and not the effect of the nonce's bytes.
//!
//! `secret_eq` has three verdicts, one for each pair of classes, each at
//! the full sample budget: equal strings against strings that differ in the
//! first byte, against strings that differ in the last byte, and against
//! random strings. `scripts/check-ct-eq-codegen.sh` checks the branches of
//! the compiled `oxicrypt_module::ct_eq`, which `secret_eq` calls.
//!
//! `hmac_verify` compares the right MAC, which is accepted, with one that
//! differs in its first byte, which is refused. The keyed object is made
//! outside the timed region, in the same way for both classes.
//!
//! `tls13_open_padding` compares a record without padding with one of the
//! same length that is padding but for its content type. Both open, each on
//! a key set anew outside the timed region.
//!
//! With the `fixture` feature the harness also builds seven controls, run
//! by name only. `cmac_verify_leaky` is `cmac_verify`'s classes and call
//! with a comparison that stops at the first differing byte, and must
//! report a leak. `ccm_open_invalid_leaky` is `ccm_open_invalid`'s shapes
//! and call with a malformed input refused before any block-cipher call;
//! it reports the smaller worst |t| of the two shapes, and must report a
//! leak. `xts_tweak_leaky` is `xts_tweak`'s classes and chain with a
//! branch on the carry, and must report a leak. `secret_eq_leaky` is
//! `secret_eq`'s pairs and state checks with a comparison that stops at the
//! first differing byte, and must report a leak in the pairs of the first
//! byte and of random strings. `hmac_verify_leaky` is `hmac_verify`'s
//! classes and call with that same comparison, and must report a leak.
//! `tls13_open_padding_leaky` is `tls13_open_padding`'s classes and call with
//! an open that looks for the content type back from the end of the plaintext
//! and stops at it, and must report a leak. `aa` verifies the same correct tag in both classes, so
//! a `Leak` it reports is the harness's or the host's, the baseline for
//! reading a `--strict` `Leak` on another target.
//!
//! ## Exit codes and `--strict`
//!
//! The binary exits 0 when every target is `Clean`, 1 when any is `Leak`,
//! and 2 on a usage error or a module that did not start. A `Warn` exits
//! 0; under `--strict` it is measured once more under
//! [`measure::strict_rerun_config`], at [`measure::STRICT_RERUN_SAMPLES`]
//! or `--samples` samples, whichever is larger, and with a seed derived
//! from the first run's, and a second `Warn` exits 1 as a `Leak` does
//! ([`measure::run_with_policy`], [`Verdict::exit_code`]). A class
//! left with fewer than two samples, by a crop or by the samples dropped
//! before it, stops the run with a panic, which the release profile turns
//! into an abort ([`stats::cropped_report`]).
//!
//! Verdicts are not pinned here: they are whatever the harness reports
//! on the run in front of you, at the sample budget you gave it.
//!
//! ## Invariants this harness exists to defend
//!
//! Two properties of the P-256 and P-384 code are load-bearing for its
//! timing and are the kind this harness detects the loss of. The Montgomery
//! tail-carry loops of the field and scalar multiplications
//! (`p256_field.rs`, `p256_scalar.rs`, `p384_field.rs` and `p384_scalar.rs`
//! in `crates/oxicrypt-ecdsa/src`) iterate to a fixed bound with no
//! carry-dependent early exit, so the iteration count does not depend on the
//! operands. `add_mixed_ct` of the two point types runs the full EFD
//! `madd-2007-bl` formula unconditionally and selects the identity case by
//! mask, so the scalar-mul ladder's per-iteration cost does not depend on
//! the leading zero bits of the secret scalar. Both are disclosed in §12.1.
//!
//! The fixed scalar of the six ECDSA and ECDH targets has 64 bits, and so
//! 192 leading zero bits on P-256 and 320 on P-384, where a random one has
//! one on average, or nine in the two ECDH targets, which clear its first
//! byte. A path that depends on their number is then a difference
//! between the classes. The masks of the selections go through
//! `core::hint::black_box` in `select_mask` of `oxicrypt-ecdsa`, which is
//! best effort. A compiler that turns a selection into a choice between two
//! addresses may leave no difference in time that these targets find, so a
//! clean verdict does not show that the compiled code has no branch or index
//! on the scalar.

#![allow(
    // Test-only statistical crate. Clippy's crypto-hardened lints
    // (indexing_slicing, integer_division, arithmetic_side_effects)
    // are off in this crate only: t-test math is naturally written
    // with array indexing and floating-point division, and the
    // "no arithmetic that silently wraps on secret data" rule doesn't
    // apply because there are no secrets inside this crate — the
    // secrets live inside the oxicrypt crates that we call.
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_lossless,
    // Fixture-construction panics are acceptable — they run once
    // per binary invocation, outside any timed region, and only
    // fire if a hardcoded test vector is wrong.
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
)]

pub mod measure;
pub mod stats;
pub mod targets;

pub use measure::{Measurement, RunConfig, TargetFn, run_target};
pub use stats::{Verdict, VerdictReport, welch_t};
