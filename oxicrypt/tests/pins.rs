//! The crate's size constants against the algorithm crates' own constants,
//! where those crates export one. The TLS output bounds against the lengths the `oxicrypt-tls-kdf`
//! functions accept and refuse. Also the
//! DRBG functions the C header declares: the module-seeded
//! ones present and no caller-seeded one; the AES functions: the per-mode
//! key handle ones present and none of the `oxi_aes256_` family; the functions
//! of the TLS record keys, each one named by the safe layer and in the
//! crate's list of wrapped functions; the digest, HMAC and SHAKE functions,
//! each one declared and named by the safe layer; the ECDH, ECDSA and RSA
//! functions, each one wrapped or on a list of those that are not; the ML-DSA
//! and ML-KEM functions, each one named by the safe layer; and the ABI number
//! the crate is built against.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use oxicrypt as b;
use oxicrypt_hmac::{HmacSha256, HmacSha384, HmacSha512};
use oxicrypt_kdf::KdfError;
use oxicrypt_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use oxicrypt_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
use oxicrypt_module::{KatEntry, State, initialize_with_tests, state};
use oxicrypt_tls_kdf::{tls12_key_expansion, tls13_hkdf_expand_label};

#[test]
fn sizes_match_the_algorithm_crates() {
    assert_eq!(b::SHA256_LEN, oxicrypt_sha::SHA256_DIGEST_SIZE);
    assert_eq!(b::SHA384_LEN, oxicrypt_sha::SHA384_DIGEST_SIZE);
    assert_eq!(b::HKDF_SHA256_PRK_LEN, oxicrypt_sha::SHA256_DIGEST_SIZE);
    assert_eq!(b::HKDF_SHA384_PRK_LEN, oxicrypt_sha::SHA384_DIGEST_SIZE);
    assert_eq!(
        b::HKDF_SHA256_MAX_OKM_LEN,
        255 * oxicrypt_sha::SHA256_DIGEST_SIZE
    );
    assert_eq!(
        b::HKDF_SHA384_MAX_OKM_LEN,
        255 * oxicrypt_sha::SHA384_DIGEST_SIZE
    );
    assert_eq!(
        b::HKDF_SHA512_MAX_OKM_LEN,
        255 * oxicrypt_sha::SHA512_DIGEST_SIZE
    );
    assert_eq!(b::KDF_MAX_OUT_LEN, b::HKDF_SHA512_MAX_OKM_LEN);
    assert_eq!(
        b::HMAC_DRBG_MAX_PROVIDED_LEN,
        oxicrypt_drbg::hmac::HMAC_DRBG_MAX_PROVIDED
    );

    for seed in [
        b::ML_DSA_44_SEED_LEN,
        b::ML_DSA_65_SEED_LEN,
        b::ML_DSA_87_SEED_LEN,
    ] {
        assert_eq!(seed, oxicrypt_ml_dsa::params::SEED_LEN);
    }
    assert_eq!(b::ML_DSA_44_PUBLIC_KEY_LEN, ml_dsa_44::PK_LEN);
    assert_eq!(b::ML_DSA_44_SECRET_KEY_LEN, ml_dsa_44::SK_LEN);
    assert_eq!(b::ML_DSA_44_SIGNATURE_LEN, ml_dsa_44::SIG_LEN);
    assert_eq!(b::ML_DSA_65_PUBLIC_KEY_LEN, ml_dsa_65::PK_LEN);
    assert_eq!(b::ML_DSA_65_SECRET_KEY_LEN, ml_dsa_65::SK_LEN);
    assert_eq!(b::ML_DSA_65_SIGNATURE_LEN, ml_dsa_65::SIG_LEN);
    assert_eq!(b::ML_DSA_87_PUBLIC_KEY_LEN, ml_dsa_87::PK_LEN);
    assert_eq!(b::ML_DSA_87_SECRET_KEY_LEN, ml_dsa_87::SK_LEN);
    assert_eq!(b::ML_DSA_87_SIGNATURE_LEN, ml_dsa_87::SIG_LEN);

    // d ‖ z, FIPS 203 Algorithm 16.
    for seed in [
        b::ML_KEM_512_SEED_LEN,
        b::ML_KEM_768_SEED_LEN,
        b::ML_KEM_1024_SEED_LEN,
    ] {
        assert_eq!(seed, 2 * oxicrypt_ml_kem::SEED_LEN);
    }
    assert_eq!(b::ML_KEM_512_ENCAPSULATION_KEY_LEN, ml_kem_512::EK_LEN);
    assert_eq!(b::ML_KEM_512_DECAPSULATION_KEY_LEN, ml_kem_512::DK_LEN);
    assert_eq!(b::ML_KEM_512_CIPHERTEXT_LEN, ml_kem_512::CT_LEN);
    assert_eq!(b::ML_KEM_768_ENCAPSULATION_KEY_LEN, ml_kem_768::EK_LEN);
    assert_eq!(b::ML_KEM_768_DECAPSULATION_KEY_LEN, ml_kem_768::DK_LEN);
    assert_eq!(b::ML_KEM_768_CIPHERTEXT_LEN, ml_kem_768::CT_LEN);
    assert_eq!(b::ML_KEM_1024_ENCAPSULATION_KEY_LEN, ml_kem_1024::EK_LEN);
    assert_eq!(b::ML_KEM_1024_DECAPSULATION_KEY_LEN, ml_kem_1024::DK_LEN);
    assert_eq!(b::ML_KEM_1024_CIPHERTEXT_LEN, ml_kem_1024::CT_LEN);
    assert_eq!(
        b::ML_KEM_SHARED_SECRET_LEN,
        oxicrypt_ml_kem::SHARED_SECRET_LEN
    );
}

#[test]
fn tls_lengths_match_oxicrypt_tls_kdf_and_rfc_5869() {
    assert_eq!(
        b::TLS12_MASTER_SECRET_LEN,
        oxicrypt_tls_kdf::MASTER_SECRET_LEN
    );
    // RFC 5869 §2.3: L <= 255 * HashLen.
    assert_eq!(
        b::TLS13_SHA256_MAX_OKM_LEN,
        255 * oxicrypt_sha::SHA256_DIGEST_SIZE
    );
    assert_eq!(
        b::TLS13_SHA384_MAX_OKM_LEN,
        255 * oxicrypt_sha::SHA384_DIGEST_SIZE
    );
}

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Fill<'a> = &'a dyn Fn(&mut [u8]) -> Result<(), KdfError>;

/// Asserts that `derive` accepts an output of `bound` bytes and refuses one
/// byte more as too long.
fn accepts_up_to(bound: usize, derive: Fill<'_>) {
    assert_eq!(derive(&mut vec![0; bound]), Ok(()), "{bound} bytes");
    assert_eq!(
        derive(&mut vec![0; bound + 1]),
        Err(KdfError::OutputTooLong),
        "{} bytes",
        bound + 1
    );
}

/// The crate's TLS output bounds against those `oxicrypt-tls-kdf` enforces,
/// through its public functions in this process's own module instance.
#[test]
fn tls_bounds_match_oxicrypt_tls_kdf() {
    initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
    assert_eq!(state(), State::Operational);

    let ms = [0x0B; oxicrypt_tls_kdf::MASTER_SECRET_LEN];
    let (server, client) = ([0x01; 32], [0x02; 32]);
    let tls12: [Fill<'_>; 3] = [
        &|out| tls12_key_expansion::<HmacSha256, 32>(&ms, &server, &client, out),
        &|out| tls12_key_expansion::<HmacSha384, 48>(&ms, &server, &client, out),
        &|out| tls12_key_expansion::<HmacSha512, 64>(&ms, &server, &client, out),
    ];
    for derive in tls12 {
        accepts_up_to(b::TLS12_KEY_BLOCK_MAX_LEN, derive);
    }

    let secret = [0x0C; 48];
    let tls13: [(usize, Fill<'_>); 2] = [
        (b::TLS13_SHA256_MAX_OKM_LEN, &|out| {
            tls13_hkdf_expand_label::<HmacSha256, 32>(&secret[..32], b"key", b"", out)
        }),
        (b::TLS13_SHA384_MAX_OKM_LEN, &|out| {
            tls13_hkdf_expand_label::<HmacSha384, 48>(&secret, b"key", b"", out)
        }),
    ];
    for (bound, derive) in tls13 {
        accepts_up_to(bound, derive);
    }
}

/// The DRBG functions of the C interface: the nine constructors and five
/// calls of the module-seeded handle, the entropy source's on-demand test,
/// and each typed handle's module-seeded instantiate and reseed.
const DRBG_SYMBOLS: [&str; 33] = [
    "oxi_hmac_drbg_sha256_new_rbg",
    "oxi_hmac_drbg_sha384_new_rbg",
    "oxi_hmac_drbg_sha512_new_rbg",
    "oxi_hash_drbg_sha256_new_rbg",
    "oxi_hash_drbg_sha384_new_rbg",
    "oxi_hash_drbg_sha512_new_rbg",
    "oxi_ctr_drbg_aes128_new_rbg",
    "oxi_ctr_drbg_aes192_new_rbg",
    "oxi_ctr_drbg_aes256_new_rbg",
    "oxi_drbg_instantiate",
    "oxi_drbg_reseed",
    "oxi_drbg_generate",
    "oxi_drbg_strength_bits",
    "oxi_drbg_free",
    "oxi_entropy_on_demand_test",
    "oxi_hmac_drbg_sha256_instantiate_from_module",
    "oxi_hmac_drbg_sha256_reseed_from_module",
    "oxi_hmac_drbg_sha384_instantiate_from_module",
    "oxi_hmac_drbg_sha384_reseed_from_module",
    "oxi_hmac_drbg_sha512_instantiate_from_module",
    "oxi_hmac_drbg_sha512_reseed_from_module",
    "oxi_hash_drbg_sha256_instantiate_from_module",
    "oxi_hash_drbg_sha256_reseed_from_module",
    "oxi_hash_drbg_sha384_instantiate_from_module",
    "oxi_hash_drbg_sha384_reseed_from_module",
    "oxi_hash_drbg_sha512_instantiate_from_module",
    "oxi_hash_drbg_sha512_reseed_from_module",
    "oxi_ctr_drbg_aes128_instantiate_from_module",
    "oxi_ctr_drbg_aes128_reseed_from_module",
    "oxi_ctr_drbg_aes192_instantiate_from_module",
    "oxi_ctr_drbg_aes192_reseed_from_module",
    "oxi_ctr_drbg_aes256_instantiate_from_module",
    "oxi_ctr_drbg_aes256_reseed_from_module",
];

/// The AES functions of the C interface: the constructor, free and
/// operations of each mode's key handle.
const AES_SYMBOLS: [&str; 50] = [
    "oxi_aes_gcm_key_new",
    "oxi_aes_gcm_key_new_with_count",
    "oxi_aes_gcm_key_new_with_limit",
    "oxi_aes_gcm_key_invocations",
    "oxi_aes_gcm_key_free",
    "oxi_aes_gcm_seal",
    "oxi_aes_gcm_open",
    "oxi_aes_ccm_key_new",
    "oxi_aes_ccm_key_new_with_count",
    "oxi_aes_ccm_key_invocations",
    "oxi_aes_ccm_key_free",
    "oxi_aes_ccm_seal",
    "oxi_aes_ccm_open",
    "oxi_aes_cbc_key_new",
    "oxi_aes_cbc_key_free",
    "oxi_aes_cbc_encrypt",
    "oxi_aes_cbc_decrypt",
    "oxi_aes_ctr_key_new",
    "oxi_aes_ctr_key_free",
    "oxi_aes_ctr",
    "oxi_aes_kw_key_new",
    "oxi_aes_kw_key_free",
    "oxi_aes_kw_wrap",
    "oxi_aes_kw_unwrap",
    "oxi_aes_kwp_wrap",
    "oxi_aes_kwp_unwrap",
    "oxi_aes_kw_wrap_inverse",
    "oxi_aes_kw_unwrap_inverse",
    "oxi_aes_kwp_wrap_inverse",
    "oxi_aes_kwp_unwrap_inverse",
    "oxi_aes_cmac_key_new",
    "oxi_aes_cmac_key_free",
    "oxi_aes_cmac",
    "oxi_aes_cmac_verify",
    "oxi_aes_xts_key_new",
    "oxi_aes_xts_key_free",
    "oxi_aes_xts_encrypt",
    "oxi_aes_xts_decrypt",
    "oxi_aes_tls13_seal_key_new",
    "oxi_aes_tls13_open_key_new",
    "oxi_aes_tls13_seal",
    "oxi_aes_tls13_open",
    "oxi_aes_tls13_key_records_left",
    "oxi_aes_tls13_key_free",
    "oxi_aes_tls12_seal_key_new",
    "oxi_aes_tls12_open_key_new",
    "oxi_aes_tls12_seal",
    "oxi_aes_tls12_open",
    "oxi_aes_tls12_key_records_left",
    "oxi_aes_tls12_key_free",
];

fn header_text() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/oxicrypt-ffi/include/oxicrypt.h"
    );
    std::fs::read_to_string(path).unwrap()
}

/// The digest, HMAC and SHAKE functions of the C interface.
const HASH_SYMBOLS: [&str; 55] = [
    "oxi_sha224",
    "oxi_sha256",
    "oxi_sha384",
    "oxi_sha512",
    "oxi_sha512_224",
    "oxi_sha512_256",
    "oxi_sha3_224",
    "oxi_sha3_256",
    "oxi_sha3_384",
    "oxi_sha3_512",
    "oxi_hmac_sha256",
    "oxi_hmac_sha384",
    "oxi_hmac_sha512",
    "oxi_hmac_sha3_224",
    "oxi_hmac_sha3_256",
    "oxi_hmac_sha3_384",
    "oxi_hmac_sha3_512",
    "oxi_shake128",
    "oxi_shake256",
    "oxi_sha224_new",
    "oxi_sha256_new",
    "oxi_sha384_new",
    "oxi_sha512_new",
    "oxi_sha512_224_new",
    "oxi_sha512_256_new",
    "oxi_sha3_224_new",
    "oxi_sha3_256_new",
    "oxi_sha3_384_new",
    "oxi_sha3_512_new",
    "oxi_hash_update",
    "oxi_hash_finalize",
    "oxi_hash_free",
    "oxi_hmac_sha256_new",
    "oxi_hmac_sha384_new",
    "oxi_hmac_sha512_new",
    "oxi_hmac_sha3_224_new",
    "oxi_hmac_sha3_256_new",
    "oxi_hmac_sha3_384_new",
    "oxi_hmac_sha3_512_new",
    "oxi_hmac_update",
    "oxi_hmac_finalize",
    "oxi_hmac_free",
    "oxi_shake128_new",
    "oxi_shake256_new",
    "oxi_shake_update",
    "oxi_shake_squeeze",
    "oxi_shake_free",
    "oxi_hmac_sha256_verify",
    "oxi_hmac_sha384_verify",
    "oxi_hmac_sha512_verify",
    "oxi_hmac_sha3_224_verify",
    "oxi_hmac_sha3_256_verify",
    "oxi_hmac_sha3_384_verify",
    "oxi_hmac_sha3_512_verify",
    "oxi_hmac_verify",
];

const HEADER_OXI_FUNCTIONS: usize = 434;

const PQ_SYMBOLS: [&str; 24] = [
    "oxi_ml_dsa_44_keygen_rbg",
    "oxi_ml_dsa_44_expand_key",
    "oxi_ml_dsa_44_sign",
    "oxi_ml_dsa_44_verify",
    "oxi_ml_dsa_65_keygen_rbg",
    "oxi_ml_dsa_65_expand_key",
    "oxi_ml_dsa_65_sign",
    "oxi_ml_dsa_65_verify",
    "oxi_ml_dsa_87_keygen_rbg",
    "oxi_ml_dsa_87_expand_key",
    "oxi_ml_dsa_87_sign",
    "oxi_ml_dsa_87_verify",
    "oxi_ml_kem_512_keygen_rbg",
    "oxi_ml_kem_512_expand_key",
    "oxi_ml_kem_512_encapsulate_rbg",
    "oxi_ml_kem_512_decapsulate",
    "oxi_ml_kem_768_keygen_rbg",
    "oxi_ml_kem_768_expand_key",
    "oxi_ml_kem_768_encapsulate_rbg",
    "oxi_ml_kem_768_decapsulate",
    "oxi_ml_kem_1024_keygen_rbg",
    "oxi_ml_kem_1024_expand_key",
    "oxi_ml_kem_1024_encapsulate_rbg",
    "oxi_ml_kem_1024_decapsulate",
];

fn is_pq(name: &str) -> bool {
    name.starts_with("oxi_ml_dsa_") || name.starts_with("oxi_ml_kem_")
}

fn crate_source(file: &str) -> String {
    let path = format!("{}/src/{file}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

fn ops_source() -> String {
    crate_source("ops.rs")
}

/// The functions that `keep` selects of the list of wrapped functions in the
/// crate's documentation, which names none of them twice.
fn documented_wrapped(keep: impl Fn(&String) -> bool) -> BTreeSet<String> {
    let lib = crate_source("lib.rs");
    let begin = lib.find("<!-- wrapped:begin -->").unwrap();
    let end = lib.find("<!-- wrapped:end -->").unwrap();
    let mut names = BTreeSet::new();
    let repeated: Vec<String> = lib[begin..end]
        .lines()
        .filter_map(|l| l.strip_prefix("//! - `")?.strip_suffix('`'))
        .map(str::to_owned)
        .filter(keep)
        .filter(|name| !names.insert(name.clone()))
        .collect();
    assert!(
        repeated.is_empty(),
        "more than once in the list of wrapped functions: {repeated:?}"
    );
    names
}

/// `src` with every line comment and every block comment, nested or not,
/// removed.
fn without_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut depth = 0usize;
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        let next = chars.peek().copied();
        if c == '/' && next == Some('*') {
            chars.next();
            depth = depth.saturating_add(1);
        } else if depth > 0 && c == '*' && next == Some('/') {
            chars.next();
            depth = depth.saturating_sub(1);
        } else if depth == 0 && c == '/' && next == Some('/') {
            for skipped in chars.by_ref() {
                if skipped == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if depth == 0 {
            out.push(c);
        }
    }
    out
}

/// Every `sys::oxi_…` path in `src` outside a comment.
fn named_functions(src: &str) -> BTreeSet<String> {
    let code = without_comments(src);
    code.match_indices("sys::oxi_")
        .map(|(at, _)| {
            code[at..]
                .trim_start_matches("sys::")
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect()
        })
        .collect()
}

fn header_function_names() -> Vec<String> {
    header_text()
        .lines()
        .filter(|l| !l.starts_with(' ') && !l.starts_with('#') && l.contains('('))
        .filter_map(|l| {
            let name = l[..l.find('(').unwrap()].rsplit([' ', '*']).next()?;
            name.starts_with("oxi_").then(|| name.to_owned())
        })
        .collect()
}

#[test]
fn the_header_declares_the_drbg_symbols() {
    let names = header_function_names();
    assert!(
        names.iter().any(|n| n == "oxi_sha384"),
        "the scan's positive control"
    );
    for symbol in DRBG_SYMBOLS {
        assert_eq!(
            names.iter().filter(|n| *n == symbol).count(),
            1,
            "{symbol} is not declared exactly once in the header"
        );
    }
}

#[test]
fn the_header_declares_no_caller_seeded_drbg_function() {
    let names = header_function_names();
    assert_eq!(names.len(), HEADER_OXI_FUNCTIONS, "parsed {names:?}");
    let caller_seeded: Vec<_> = names
        .iter()
        // A typed handle's function, `oxi_<mechanism>_drbg_<primitive>_…`.
        .filter(|n| n.find("_drbg_").is_some_and(|at| at > "oxi".len()))
        .filter(|n| {
            ["_instantiate", "_reseed", "_instantiate_df", "_reseed_df"]
                .iter()
                .chain(&["_instantiate_no_df", "_reseed_no_df", "_generate_no_df"])
                .any(|suffix| n.ends_with(suffix))
        })
        .collect();
    assert!(
        caller_seeded.is_empty(),
        "caller-seeded DRBG functions in the header: {caller_seeded:?}"
    );
}

#[test]
fn the_header_declares_the_aes_symbols() {
    let names = header_function_names();
    assert!(
        names.iter().any(|n| n == "oxi_sha384"),
        "the scan's positive control"
    );
    for symbol in AES_SYMBOLS {
        assert_eq!(
            names.iter().filter(|n| *n == symbol).count(),
            1,
            "{symbol} is not declared exactly once in the header"
        );
    }
    let aes: Vec<_> = names.iter().filter(|n| n.starts_with("oxi_aes_")).collect();
    assert_eq!(
        aes.len(),
        AES_SYMBOLS.len(),
        "AES functions in the header: {aes:?}"
    );
}

/// The twelve functions of the TLS record keys that the header declares are
/// the ones `tls_record.rs` names outside a comment, and each is in the list
/// of wrapped functions in the crate's documentation.
#[test]
fn the_tls_record_functions_are_wrapped() {
    let is_record = |n: &String| n.starts_with("oxi_aes_tls1");
    let declared: BTreeSet<String> = header_function_names()
        .into_iter()
        .filter(is_record)
        .collect();
    assert_eq!(declared.len(), 12, "declared {declared:?}");

    assert_eq!(
        named_functions(&crate_source("tls_record.rs")),
        declared,
        "the functions `oxicrypt::tls_record` names differ"
    );
    assert_eq!(
        documented_wrapped(is_record),
        declared,
        "the wrapped list differs"
    );
}

/// The functions of ECDH and ECDSA on P-256 and P-384 that have no wrapper,
/// per curve, with `NNN` for the curve: those that refuse every call or are
/// deprecated, then those of the ECDSA private key but its signing function,
/// whose name also has the hash.
const EC_NOT_WRAPPED: [&str; 7] = [
    "oxi_ecdh_NNN_compute_shared_secret",
    "oxi_ecdh_NNN_generate_keypair",
    "oxi_ecdsa_NNN_sign_with_k",
    "oxi_ecdsa_NNN_derive_public_key",
    "oxi_ecdsa_NNN_private_key_new_generate",
    "oxi_ecdsa_NNN_private_key_public_key",
    "oxi_ecdsa_NNN_private_key_free",
];

/// Of the ECDH and ECDSA functions the header declares, `ops.rs` names the
/// key agreement and the verification of each curve outside a comment, and
/// the list of wrapped functions has the same. Every other one is in
/// [`EC_NOT_WRAPPED`] or signs, so a function the header gains is noticed.
#[test]
fn the_ecc_functions_are_wrapped() {
    let is_ecc = |n: &String| n.starts_with("oxi_ecdh_") || n.starts_with("oxi_ecdsa_");
    let per_curve = |names: &[&str]| -> BTreeSet<String> {
        ["p256", "p384"]
            .iter()
            .flat_map(|curve| names.iter().map(|n| n.replace("NNN", curve)))
            .collect()
    };
    let wrapped = per_curve(&[
        "oxi_ecdh_NNN_private_key_new_generate_rbg",
        "oxi_ecdh_NNN_private_key_shared_secret",
        "oxi_ecdh_NNN_private_key_free",
        "oxi_ecdsa_NNN_verify",
    ]);
    let mut not_wrapped = per_curve(&EC_NOT_WRAPPED);
    not_wrapped.extend([
        "oxi_ecdsa_p256_private_key_sign_sha256".to_owned(),
        "oxi_ecdsa_p384_private_key_sign_sha384".to_owned(),
    ]);
    assert_eq!((wrapped.len(), not_wrapped.len()), (8, 16));

    let declared: BTreeSet<String> = header_function_names().into_iter().filter(is_ecc).collect();
    let known: BTreeSet<String> = wrapped.union(&not_wrapped).cloned().collect();
    assert_eq!(declared, known, "the header's functions differ");

    let named: BTreeSet<String> = named_functions(&ops_source())
        .into_iter()
        .filter(is_ecc)
        .collect();
    assert_eq!(named, wrapped, "the functions `oxicrypt::ops` names differ");
    assert_eq!(
        documented_wrapped(is_ecc),
        wrapped,
        "the wrapped list differs"
    );
}

/// The RSA functions that have no wrapper, per size, with `NNN` for the size
/// of the modulus: those of the private key and encryption.
const RSA_NOT_WRAPPED: [&str; 8] = [
    "oxi_rsa_NNN_private_key_new_generate",
    "oxi_rsa_NNN_private_key_free",
    "oxi_rsa_NNN_modulus",
    "oxi_rsa_NNN_public_exponent",
    "oxi_rsa_NNN_sign_pkcs1_v15_sha256",
    "oxi_rsa_NNN_sign_pss_sha256",
    "oxi_rsa_NNN_oaep_encrypt_sha256",
    "oxi_rsa_NNN_oaep_decrypt_sha256",
];

/// Of the RSA functions the header declares, `ops.rs` names the verification
/// of each scheme, size and hash outside a comment, and the list of wrapped
/// functions has the same. Every other one is in [`RSA_NOT_WRAPPED`], so a
/// function the header gains is noticed.
#[test]
fn the_rsa_functions_are_wrapped() {
    let is_rsa = |n: &String| n.starts_with("oxi_rsa_");
    let per_size = |names: &[&str]| -> BTreeSet<String> {
        ["2048", "3072", "4096"]
            .iter()
            .flat_map(|size| names.iter().map(|n| n.replace("NNN", size)))
            .collect()
    };
    let wrapped = per_size(&[
        "oxi_rsa_pkcs1_v15_verify_NNN_sha256",
        "oxi_rsa_pkcs1_v15_verify_NNN_sha384",
        "oxi_rsa_pkcs1_v15_verify_NNN_sha512",
        "oxi_rsa_pss_verify_NNN_sha256",
        "oxi_rsa_pss_verify_NNN_sha384",
        "oxi_rsa_pss_verify_NNN_sha512",
    ]);
    let not_wrapped = per_size(&RSA_NOT_WRAPPED);
    assert_eq!((wrapped.len(), not_wrapped.len()), (18, 24));

    let declared: BTreeSet<String> = header_function_names().into_iter().filter(is_rsa).collect();
    let known: BTreeSet<String> = wrapped.union(&not_wrapped).cloned().collect();
    assert_eq!(declared, known, "the header's functions differ");

    let named: BTreeSet<String> = named_functions(&ops_source())
        .into_iter()
        .filter(is_rsa)
        .collect();
    assert_eq!(named, wrapped, "the functions `oxicrypt::ops` names differ");
    assert_eq!(
        documented_wrapped(is_rsa),
        wrapped,
        "the wrapped list differs"
    );
}

/// Whether `name` is a function of the digest, HMAC and SHAKE family, whose
/// names differ from those of the hash-based DRBGs by the missing `_drbg_`.
fn is_hash(name: &str) -> bool {
    !name.contains("_drbg_")
        && ["oxi_sha", "oxi_hash_", "oxi_hmac_"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// The header declares the 55 functions of the family once each and no other,
/// so no function reaches a standalone SHA-1, and `oxicrypt::hash` names every
/// one of them outside a comment.
#[test]
fn the_header_declares_the_hash_symbols() {
    let listed: BTreeSet<String> = HASH_SYMBOLS.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(listed.len(), HASH_SYMBOLS.len(), "a symbol listed twice");
    let names = header_function_names();
    assert_eq!(names.len(), HEADER_OXI_FUNCTIONS, "parsed {names:?}");
    let declared: Vec<String> = names.into_iter().filter(|n| is_hash(n)).collect();
    assert_eq!(declared.len(), HASH_SYMBOLS.len(), "declared {declared:?}");
    let declared: BTreeSet<String> = declared.into_iter().collect();
    assert_eq!(
        declared, listed,
        "the header's functions differ from the list"
    );

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/hash.rs");
    let called = named_functions(&std::fs::read_to_string(path).unwrap());
    assert_eq!(
        called, listed,
        "the functions `oxicrypt::hash` names differ"
    );
}

#[test]
fn the_header_declares_no_aes256_function() {
    let names = header_function_names();
    assert_eq!(names.len(), HEADER_OXI_FUNCTIONS, "parsed {names:?}");
    let aes256: Vec<_> = names
        .iter()
        .filter(|n| n.starts_with("oxi_aes256_"))
        .collect();
    assert!(
        aes256.is_empty(),
        "oxi_aes256_ functions in the header: {aes256:?}"
    );
    let header = header_text();
    assert!(
        header.contains("OxiAesGcmKey"),
        "the scan's positive control"
    );
    assert!(
        !header.contains("OxiAes256"),
        "an OxiAes256 type in the header"
    );
}

/// Every ML-DSA and ML-KEM function the header declares is named by the safe
/// layer outside a comment, and no other function of those families is. A
/// name is not a call: that each wrapper calls its function with the right
/// buffers is shown by the linked round trips and known answers in
/// `operational.rs` and `unrestricted.rs`.
///
/// Positive controls: the ML-KEM-768 invocation in `oxicrypt::ops`, put inside
/// a block comment and then behind line comments, leaves its four functions
/// unnamed.
#[test]
fn pq_symbols() {
    let listed: BTreeSet<String> = PQ_SYMBOLS.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(listed.len(), PQ_SYMBOLS.len(), "a symbol listed twice");

    let names = header_function_names();
    assert_eq!(names.len(), HEADER_OXI_FUNCTIONS, "parsed {names:?}");
    let declared: BTreeSet<String> = names.into_iter().filter(|n| is_pq(n)).collect();
    assert_eq!(
        declared, listed,
        "the header's ML-DSA and ML-KEM functions differ from the list"
    );

    let src = ops_source();
    let in_ops = named_functions(&src);
    assert!(
        in_ops.contains("oxi_aes_gcm_seal"),
        "the scan's positive control"
    );
    let wrapped: BTreeSet<String> = in_ops.into_iter().filter(|n| is_pq(n)).collect();
    let unwrapped: Vec<_> = listed.difference(&wrapped).collect();
    let extra: Vec<_> = wrapped.difference(&listed).collect();
    assert!(unwrapped.is_empty(), "not wrapped: {unwrapped:?}");
    assert!(extra.is_empty(), "wrapped, not in the list: {extra:?}");

    let anchor = "ml_kem_wrappers! {\n    set: \"768\",";
    assert_eq!(src.matches(anchor).count(), 1, "the control's anchor");
    let start = src.find(anchor).unwrap();
    let end = start + src[start..].find("\n}\n").unwrap() + "\n}".len();
    let invocation = &src[start..end];
    let block = src.replacen(invocation, &format!("/* {invocation} */"), 1);
    let lines = src.replacen(
        invocation,
        &invocation
            .lines()
            .map(|l| format!("// {l}"))
            .collect::<Vec<_>>()
            .join("\n"),
        1,
    );
    let missing = BTreeSet::from(
        [
            "oxi_ml_kem_768_keygen_rbg",
            "oxi_ml_kem_768_expand_key",
            "oxi_ml_kem_768_encapsulate_rbg",
            "oxi_ml_kem_768_decapsulate",
        ]
        .map(str::to_owned),
    );
    for (how, commented) in [("block", block), ("line", lines)] {
        let still: BTreeSet<String> = named_functions(&commented)
            .into_iter()
            .filter(|n| is_pq(n))
            .collect();
        assert_eq!(
            listed.difference(&still).cloned().collect::<BTreeSet<_>>(),
            missing,
            "a {how}-commented invocation"
        );
    }
}

#[test]
fn the_crate_is_built_against_abi_4() {
    assert_eq!(b::OXI_ABI_VERSION, 4);
}
