//! Wire-up of oxicrypt primitives into the paired-measurement harness.
//!
//! Every target module has a `run`, which builds a closure over a
//! pre-allocated piece of public context (e.g. a Montgomery `ctx`, a
//! P-256 base point) and measures it with a `run_target*` function of
//! [`crate::measure`].
//!
//! The "public context" is deliberately set up once before the loop
//! so its construction cost doesn't show up inside any measurement.

#[cfg(feature = "fixture")]
pub mod aa;
pub mod aes_gmul;
pub mod ccm_open_invalid;
#[cfg(feature = "fixture")]
pub mod ccm_open_invalid_leaky;
pub mod cmac_subkey;
pub mod cmac_verify;
#[cfg(feature = "fixture")]
pub mod cmac_verify_leaky;
pub mod ecdh_cdh;
pub mod ecdh_p384_cdh;
pub mod ecdsa_p384_scalar_invert;
pub mod ecdsa_p384_scalar_mul;
pub mod ecdsa_scalar_invert;
pub mod ecdsa_scalar_mul;
pub mod eddsa_scalar_mul;
pub mod ghash;
pub mod hmac_verify;
#[cfg(feature = "fixture")]
pub mod hmac_verify_leaky;
pub mod kwp_unwrap;
pub mod oaep_decode;
pub mod rsa_mont1024_pow_secret;
pub mod rsa_mont2048_pow_secret;
pub mod secret_eq;
#[cfg(feature = "fixture")]
pub mod secret_eq_leaky;
pub mod tls13_open_padding;
#[cfg(feature = "fixture")]
pub mod tls13_open_padding_leaky;
pub mod xts_tweak;
#[cfg(feature = "fixture")]
pub mod xts_tweak_leaky;

use crate::measure::RunConfig;
use crate::stats::VerdictReport;

/// The fixed scalar of the ECDSA and ECDH targets: 64 bits, big-endian in
/// `N` bytes, with every bit above them 0.
///
/// A random scalar has one leading zero bit on average, or nine in the ECDH
/// targets, which clear its first byte, so this one shows work that differs
/// with their number.
pub(crate) const fn short_scalar<const N: usize>() -> [u8; N] {
    let low = 0x9d3c_71e8_a5f2_460b_u64.to_be_bytes();
    let mut scalar = [0; N];
    let mut i = 0;
    while i < low.len() {
        scalar[N - low.len() + i] = low[i];
        i += 1;
    }
    scalar
}

/// Canonically-ordered list of every target this harness knows
/// how to measure. Useful for `--help` output and for iterating
/// over all targets in the default binary run.
#[must_use]
pub fn all_target_names() -> &'static [&'static str] {
    &[
        "rsa_mont2048_pow_secret",
        "rsa_mont1024_pow_secret",
        "rsa_oaep_decode",
        "ecdsa_p256_scalar_mul",
        "ecdsa_p256_scalar_invert",
        "ecdh_p256_cdh",
        "ecdsa_p384_scalar_mul",
        "ecdsa_p384_scalar_invert",
        "ecdh_p384_cdh",
        "eddsa_ed25519_scalar_mul",
        "ghash",
        "aes_gmul",
        "cmac_subkey",
        "kwp_unwrap",
        "cmac_verify",
        "ccm_open_invalid",
        "xts_tweak",
        "secret_eq",
        "hmac_verify",
        "tls13_open_padding",
    ]
}

/// The names [`run_by_name`] takes for the target `name`, one for each
/// verdict: the three pairs of classes of `secret_eq` and of its control,
/// and the target's own name for every other.
#[must_use]
pub fn measurements(name: &str) -> Vec<&str> {
    match name {
        "secret_eq" => vec![
            "secret_eq_first_byte",
            "secret_eq_last_byte",
            "secret_eq_random",
        ],
        "secret_eq_leaky" => vec![
            "secret_eq_leaky_first_byte",
            "secret_eq_leaky_last_byte",
            "secret_eq_leaky_random",
        ],
        _ => vec![name],
    }
}

/// Whether `name` is a target of this build.
#[must_use]
pub fn is_known_target(name: &str) -> bool {
    all_target_names().contains(&name)
        || (cfg!(feature = "fixture") && FIXTURE_TARGET_NAMES.contains(&name))
}

/// The control targets built with the `fixture` feature, run by name
/// only: `cmac_verify_leaky`, `ccm_open_invalid_leaky`, `xts_tweak_leaky`,
/// `secret_eq_leaky`, `hmac_verify_leaky` and `tls13_open_padding_leaky` must
/// report a leak, and `aa` gives both classes the same work and data, the
/// baseline for reading a `LEAK`.
pub const FIXTURE_TARGET_NAMES: &[&str] = &[
    "cmac_verify_leaky",
    "ccm_open_invalid_leaky",
    "xts_tweak_leaky",
    "secret_eq_leaky",
    "hmac_verify_leaky",
    "tls13_open_padding_leaky",
    "aa",
];

/// Brings the module to `Operational` for a test that calls a target's
/// preflight; a second call in the same process is a no-op.
#[cfg(test)]
pub(crate) fn start_module() {
    const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];
    let _ = oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
}

#[cfg(test)]
#[test]
fn fixture_targets_are_known_only_with_the_feature() {
    for name in FIXTURE_TARGET_NAMES {
        assert_eq!(is_known_target(name), cfg!(feature = "fixture"));
        assert!(!all_target_names().contains(name));
    }
}

#[cfg(test)]
#[test]
fn the_short_scalar_has_64_bits() {
    fn check<const N: usize>() {
        let scalar = short_scalar::<N>();
        let (high, low) = scalar.split_at(N - 8);
        assert!(high.iter().all(|&byte| byte == 0));
        assert_eq!(low[0] >> 7, 1);
    }
    check::<32>();
    check::<48>();
}

#[cfg(test)]
#[test]
fn a_comparison_has_three_verdicts_and_any_other_target_one() {
    let cfg = RunConfig {
        samples: 400,
        warmup: 10,
        seed: 7,
    };
    start_module();
    for &name in all_target_names().iter().chain(FIXTURE_TARGET_NAMES) {
        let names = measurements(name);
        if !name.starts_with("secret_eq") {
            assert_eq!(names, [name]);
            continue;
        }
        assert_eq!(names.len(), 3);
        for pair in names {
            let report = run_by_name(pair, &cfg);
            assert_eq!(report.is_some(), is_known_target(name), "{pair}");
            assert!(report.is_none_or(|r| r.target == pair));
        }
    }
}

/// Run one measurement, a name [`measurements`] gives, or return `None` if
/// the name isn't known. With the `fixture` feature this also knows those of
/// the [`FIXTURE_TARGET_NAMES`], which [`all_target_names`] does not list.
#[must_use]
pub fn run_by_name(name: &str, cfg: &RunConfig) -> Option<VerdictReport> {
    use secret_eq::Pair;
    match name {
        "rsa_mont2048_pow_secret" => Some(rsa_mont2048_pow_secret::run(cfg)),
        "rsa_mont1024_pow_secret" => Some(rsa_mont1024_pow_secret::run(cfg)),
        "rsa_oaep_decode" => Some(oaep_decode::run(cfg)),
        "ecdsa_p256_scalar_mul" => Some(ecdsa_scalar_mul::run(cfg)),
        "ecdsa_p256_scalar_invert" => Some(ecdsa_scalar_invert::run(cfg)),
        "ecdh_p256_cdh" => Some(ecdh_cdh::run(cfg)),
        "ecdsa_p384_scalar_mul" => Some(ecdsa_p384_scalar_mul::run(cfg)),
        "ecdsa_p384_scalar_invert" => Some(ecdsa_p384_scalar_invert::run(cfg)),
        "ecdh_p384_cdh" => Some(ecdh_p384_cdh::run(cfg)),
        "eddsa_ed25519_scalar_mul" => Some(eddsa_scalar_mul::run(cfg)),
        "ghash" => Some(ghash::run(cfg)),
        "aes_gmul" => Some(aes_gmul::run(cfg)),
        "cmac_subkey" => Some(cmac_subkey::run(cfg)),
        "kwp_unwrap" => Some(kwp_unwrap::run(cfg)),
        "cmac_verify" => Some(cmac_verify::run(cfg)),
        "ccm_open_invalid" => Some(ccm_open_invalid::run(cfg)),
        "xts_tweak" => Some(xts_tweak::run(cfg)),
        "secret_eq_first_byte" => {
            Some(secret_eq::run("secret_eq_first_byte", Pair::FirstByte, cfg))
        }
        "secret_eq_last_byte" => Some(secret_eq::run("secret_eq_last_byte", Pair::LastByte, cfg)),
        "secret_eq_random" => Some(secret_eq::run("secret_eq_random", Pair::Random, cfg)),
        #[cfg(feature = "fixture")]
        "secret_eq_leaky_first_byte" => Some(secret_eq_leaky::run(
            "secret_eq_leaky_first_byte",
            Pair::FirstByte,
            cfg,
        )),
        #[cfg(feature = "fixture")]
        "secret_eq_leaky_last_byte" => Some(secret_eq_leaky::run(
            "secret_eq_leaky_last_byte",
            Pair::LastByte,
            cfg,
        )),
        #[cfg(feature = "fixture")]
        "secret_eq_leaky_random" => Some(secret_eq_leaky::run(
            "secret_eq_leaky_random",
            Pair::Random,
            cfg,
        )),
        "hmac_verify" => Some(hmac_verify::run(cfg)),
        #[cfg(feature = "fixture")]
        "hmac_verify_leaky" => Some(hmac_verify_leaky::run(cfg)),
        "tls13_open_padding" => Some(tls13_open_padding::run(cfg)),
        #[cfg(feature = "fixture")]
        "tls13_open_padding_leaky" => Some(tls13_open_padding_leaky::run(cfg)),
        #[cfg(feature = "fixture")]
        "xts_tweak_leaky" => Some(xts_tweak_leaky::run(cfg)),
        #[cfg(feature = "fixture")]
        "ccm_open_invalid_leaky" => Some(ccm_open_invalid_leaky::run(cfg)),
        #[cfg(feature = "fixture")]
        "cmac_verify_leaky" => Some(cmac_verify_leaky::run(cfg)),
        #[cfg(feature = "fixture")]
        "aa" => Some(aa::run(cfg)),
        _ => None,
    }
}
