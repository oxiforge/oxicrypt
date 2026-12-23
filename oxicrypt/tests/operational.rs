//! Every wrapped service against the signed library under the CNSA 2.0
//! profile, with known answers from published vectors. Every test in this
//! binary that initialises the module does so with `Profile::Cnsa2`; tests
//! needing another profile are in `unrestricted.rs`, except those of the
//! digest, HMAC and SHAKE methods as a family, of the TLS services and of the
//! key-derivation methods CNSA 2.0 does not admit: their
//! tests here run them in a child process of this binary initialised with
//! `Profile::Unrestricted`. The acceleration setting's tests also run in
//! child processes, each initialised as its arm needs.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use core::ffi::{CStr, c_char, c_int};

use common::hash_family::{
    DIGESTS, MACS, MacVector, XOFS, digest_vector, mac_vectors, xof_vectors,
};
use common::{acvp, array, init, init_with, unhex};
use oxicrypt::{
    Acceleration, Drbg, DrbgKind, Error, HKDF_SHA384_MAX_OKM_LEN, HkdfSha256Prk, HkdfSha384Prk,
    ImplementationStatus, IntegrityStatus, ML_DSA_MAX_CONTEXT_LEN, MlDsa44SecretKey, MlDsa44Seed,
    MlDsa65SecretKey, MlDsa65Seed, MlDsa87SecretKey, MlDsa87Seed, MlKem512DecapsulationKey,
    MlKem512Seed, MlKem768DecapsulationKey, MlKem768Seed, MlKem1024DecapsulationKey, MlKem1024Seed,
    Module, Okm, Profile, Tls12MasterSecret,
};

fn module() -> Module {
    init(Profile::Cnsa2).expect("the signed fixture library initialises under CNSA 2.0")
}

// ----- initialisation -----

#[test]
fn the_signed_library_initialises_and_reports_itself() {
    let m = module();
    assert!(m.is_operational());
    assert_eq!(m.integrity_status(), IntegrityStatus::Passed);
    let found = m.key_fingerprint().unwrap().to_string();
    assert_eq!(found, common::fixture_fingerprint());
    let path = Module::library_path().expect("the loader names the library");
    assert_eq!(
        path.canonicalize().unwrap(),
        common::lib_dir()
            .join("liboxicrypt_ffi.so")
            .canonicalize()
            .unwrap()
    );
}

#[test]
fn init_is_idempotent_and_a_mismatch_poisons_nothing() {
    module();
    let refused = init(Profile::Unrestricted).unwrap_err();
    assert_eq!(
        refused.code,
        Error::ProfileMismatch {
            active: Profile::Cnsa2,
            requested: Profile::Unrestricted
        }
    );
    assert_eq!(refused.integrity, Some(IntegrityStatus::Passed));
    module();
}

// ----- the acceleration setting, each arm a child process -----

const INITIALISES: &str = "the signed fixture library initialises";

#[test]
fn acceleration_setting_on_first() {
    common::run_in_child("acceleration_setting_on_first_child");
}

/// The setting is read back, and an initialiser that requests off finds it
/// on, `Module::init` and its unpinned counterpart included.
#[test]
#[ignore = "run by acceleration_setting_on_first in a process initialised with acceleration on"]
fn acceleration_setting_on_first_child() {
    let m = init_with(Profile::Migration, Acceleration::On).expect(INITIALISES);
    assert_eq!(m.acceleration(), Acceleration::On);
    assert_eq!(m.profile(), Profile::Migration);
    let mismatch = Error::AccelerationMismatch {
        active: Acceleration::On,
        requested: Acceleration::Off,
    };
    let refused = init(Profile::Migration).unwrap_err();
    assert_eq!(refused.code, mismatch);
    assert_eq!(refused.integrity, Some(IntegrityStatus::Passed));
    let refused = init_with(Profile::Migration, Acceleration::Off).unwrap_err();
    assert_eq!(refused.code, mismatch);
    let m = init_with(Profile::Migration, Acceleration::On).unwrap();
    assert_eq!(m.acceleration(), Acceleration::On);
}

#[test]
fn acceleration_setting_off_first() {
    common::run_in_child("acceleration_setting_off_first_child");
}

#[test]
#[ignore = "run by acceleration_setting_off_first in a process of its own"]
fn acceleration_setting_off_first_child() {
    let m = init(Profile::Cnsa2).expect(INITIALISES);
    assert_eq!(m.acceleration(), Acceleration::Off);
    assert_eq!(m.profile(), Profile::Cnsa2);
    let refused = init_with(Profile::Cnsa2, Acceleration::On).unwrap_err();
    assert_eq!(
        refused.code,
        Error::AccelerationMismatch {
            active: Acceleration::Off,
            requested: Acceleration::On,
        }
    );
    init(Profile::Cnsa2).unwrap();
    init_with(Profile::Cnsa2, Acceleration::Off).unwrap();
}

#[test]
fn acceleration_setting_profile_is_compared_first() {
    common::run_in_child("acceleration_setting_profile_is_compared_first_child");
}

/// A request that differs in both is a profile mismatch, from each
/// initialiser.
#[test]
#[ignore = "run by acceleration_setting_profile_is_compared_first in a process of its own"]
fn acceleration_setting_profile_is_compared_first_child() {
    init_with(Profile::Cnsa2, Acceleration::On).expect(INITIALISES);
    let mismatch = Error::ProfileMismatch {
        active: Profile::Cnsa2,
        requested: Profile::Unrestricted,
    };
    let refused = init_with(Profile::Unrestricted, Acceleration::Off).unwrap_err();
    assert_eq!(refused.code, mismatch);
    assert_eq!(init(Profile::Unrestricted).unwrap_err().code, mismatch);
}

#[test]
fn acceleration_setting_implementations() {
    common::run_in_child("acceleration_setting_implementations_child");
}

/// `Module::implementations` against the library's own two list functions.
#[test]
#[ignore = "run by acceleration_setting_implementations in a process initialised with acceleration on"]
fn acceleration_setting_implementations_child() {
    unsafe extern "C" {
        fn oxi_implementation_count() -> usize;
        fn oxi_implementation_info(
            index: usize,
            algorithm: *mut *const c_char,
            name: *mut *const c_char,
            status: *mut c_int,
        ) -> c_int;
    }

    let m = init_with(Profile::Unrestricted, Acceleration::On).expect(INITIALISES);
    let list = m.implementations().unwrap();
    assert!(!list.is_empty());
    // SAFETY: the C ABI's declaration; no pointers.
    assert_eq!(list.len(), unsafe { oxi_implementation_count() });
    for (index, entry) in list.iter().enumerate() {
        let (mut algorithm, mut name) = (core::ptr::null(), core::ptr::null());
        let mut status = -1;
        // SAFETY: the C ABI's declaration; each pointer is to a live local.
        let code = unsafe {
            oxi_implementation_info(index, &raw mut algorithm, &raw mut name, &raw mut status)
        };
        assert_eq!(code, 0);
        // SAFETY: on code 0 both are NUL-terminated strings of the library.
        let (algorithm, name) = unsafe { (CStr::from_ptr(algorithm), CStr::from_ptr(name)) };
        assert_eq!(entry.algorithm, algorithm.to_str().unwrap());
        assert_eq!(entry.name, name.to_str().unwrap());
        let expected = match entry.status {
            ImplementationStatus::NotTested => 0,
            ImplementationStatus::Tested => 1,
            ImplementationStatus::Selected => 2,
        };
        assert_eq!(status, expected);
    }
}

/// The release key fingerprint the crate documentation prints is the SHA-256
/// of `keys/release-integrity-verify.pub`, the digest `--show` reports.
#[test]
fn the_documented_release_fingerprint_is_the_release_keys() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let key = std::fs::read(root.join("../keys/release-integrity-verify.pub")).unwrap();
    let expected = hex(&common::sha256(&key));
    let lib = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let anchor = "`keys/release-integrity-verify.pub` of the repository, whose fingerprint\n\
                  //! is `sha256:";
    assert_eq!(lib.matches(anchor).count(), 1, "the anchor in src/lib.rs");
    let at = lib.find(anchor).unwrap() + anchor.len();
    let documented = &lib[at..at + 64];
    assert_eq!(documented, expected);

    // `--show` reports the SHA-256 of the key file: the fixture's own key.
    let fixture_key =
        std::fs::read(common::fixture_dir().join("keys/integrity-verify.pub")).unwrap();
    assert_eq!(
        common::fixture_fingerprint(),
        format!("sha256:{}", hex(&common::sha256(&fixture_key)))
    );
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}

// ----- SHA-256 -----

#[test]
fn sha256_is_refused_under_cnsa2() {
    assert_eq!(module().sha256(b"abc"), Err(Error::AlgorithmRestricted));
}

// ----- SHA-384 -----

#[test]
fn sha384_known_answers() {
    let m = module();
    // NIST CAVP SHA384LongMsg.rsp, Len = 2608, via oxicrypt-test-vectors.
    assert_eq!(
        m.sha384(&oxicrypt_test_vectors::SHA_384_MSG).unwrap(),
        oxicrypt_test_vectors::SHA_384_MD
    );
    // The empty message, passed to the library as NULL with length 0, as
    // `printf '' | sha384sum` prints it.
    assert_eq!(
        m.sha384(b"").unwrap(),
        array::<48>(&common::unhex(
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be0743\
             4c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        ))
    );
    // FIPS 180-4 example "abc", as `printf abc | sha384sum` prints it.
    assert_eq!(
        m.sha384(b"abc").unwrap(),
        array::<48>(&common::unhex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163\
             1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        ))
    );
}

// ----- digests, HMAC and SHAKE -----

#[test]
fn hash_family() {
    common::run_in_child("hash_family_child");
}

/// `message` at the lengths a caller may split it at: whole, byte by byte,
/// and at the block lengths of the family and one byte either side, an empty
/// part included.
fn splits(message: &[u8]) -> Vec<Vec<&[u8]>> {
    let mut splits = vec![vec![message], message.chunks(1).collect()];
    for at in [
        0, 1, 63, 64, 65, 71, 72, 73, 103, 104, 105, 127, 128, 129, 135, 136, 137, 143, 144, 145,
        167, 168, 169,
    ] {
        if at <= message.len() {
            let (first, rest) = message.split_at(at);
            splits.push(vec![first, &[], rest]);
        }
    }
    splits
}

/// Each method of the family over the published vectors: the one-shot
/// methods against the vector and against the C function called directly, the
/// handles over the message split across updates, and the length a handle
/// reports against the bytes `finalize` writes.
#[test]
#[ignore = "run by hash_family in a process initialised unrestricted"]
fn hash_family_child() {
    let m = init(Profile::Unrestricted).unwrap();

    for row in &DIGESTS {
        let name = row.name;
        let (message, digest) = digest_vector(row);
        assert_eq!(digest.len(), row.len, "{name}");
        assert_eq!((row.value)(m, &message).unwrap(), digest, "{name}");
        let mut out = vec![0; row.len];
        (row.into)(m, &message, &mut out).unwrap();
        assert_eq!(out, digest, "{name}_into");
        let mut from_c = vec![0; row.len];
        // SAFETY: `message` is readable for its length and `from_c` is the
        // digest's length in writable bytes.
        let code = unsafe { (row.c)(message.as_ptr(), message.len(), from_c.as_mut_ptr()) };
        assert_eq!((code, &from_c), (0, &digest), "{name} from C");

        for parts in splits(&message) {
            let mut hash = m.hash(row.kind).unwrap();
            for part in &parts {
                hash.update(part).unwrap();
            }
            assert_eq!(hash.digest_len(), row.len, "{name}");
            let mut out = [0xAA; 80];
            hash.finalize(&mut out).unwrap();
            assert_eq!(out[..row.len], digest, "{name} in {} parts", parts.len());
            assert_eq!(out[row.len..], [0xAA; 80][row.len..], "{name}");
        }
    }

    for row in &MACS {
        let name = row.name;
        for MacVector { key, message, mac } in mac_vectors(row) {
            let mut out = vec![0; row.len];
            (row.into)(m, &key, &message, &mut out).unwrap();
            assert_eq!(out[..mac.len()], mac, "{name}, {}-byte key", key.len());
            let mut from_c = vec![0; row.len];
            // SAFETY: `key` and `message` are readable for their lengths and
            // `from_c` is the MAC's length in writable bytes.
            let code = unsafe {
                (row.c)(
                    key.as_ptr(),
                    key.len(),
                    message.as_ptr(),
                    message.len(),
                    from_c.as_mut_ptr(),
                )
            };
            assert_eq!((code, &from_c), (0, &out), "{name} from C");

            for parts in splits(&message) {
                let mut hmac = m.hmac(row.kind, &key).unwrap();
                for part in &parts {
                    hmac.update(part).unwrap();
                }
                assert_eq!(hmac.mac_len(), row.len, "{name}");
                let mut streamed = [0xAA; 80];
                hmac.finalize(&mut streamed).unwrap();
                assert_eq!(streamed[..row.len], out, "{name} in {} parts", parts.len());
                assert_eq!(streamed[row.len..], [0xAA; 80][row.len..], "{name}");
            }
        }
    }

    for row in &XOFS {
        let name = row.name;
        for (message, output) in xof_vectors(row) {
            let mut out = vec![0; output.len()];
            (row.into)(m, &message, &mut out).unwrap();
            assert_eq!(out, output, "{name}");
            let mut from_c = vec![0; output.len()];
            // SAFETY: `message` is readable and `from_c` writable, each for
            // its length.
            let code = unsafe {
                (row.c)(
                    message.as_ptr(),
                    message.len(),
                    from_c.as_mut_ptr(),
                    from_c.len(),
                )
            };
            assert_eq!((code, &from_c), (0, &output), "{name} from C");

            for parts in splits(&message) {
                for piece in [1, 7, output.len()] {
                    let mut shake = m.shake(row.kind).unwrap();
                    for part in &parts {
                        shake.update(part).unwrap();
                    }
                    let mut squeezed = vec![0; output.len()];
                    for piece in squeezed.chunks_mut(piece) {
                        shake.squeeze(piece).unwrap();
                        shake.squeeze(&mut []).unwrap();
                    }
                    assert_eq!(squeezed, output, "{name} by {piece} bytes");
                }
            }
        }
    }
}

// ----- key derivation -----

#[test]
fn hkdf_sha384_known_answer() {
    common::run_in_child("hkdf_sha384_known_answer_child");
}

/// HKDF-Extract and HKDF-Expand with HMAC-SHA-384, which CNSA 2.0 does not
/// admit, against NIST ACVP KDA-HKDF-Sp800-56Cr2, HMAC-SHA2-384,
/// L = 1024 bits, via oxicrypt-test-vectors
/// (vendor/nist/acvp-server/.../KDA-HKDF-Sp800-56Cr2).
#[test]
#[ignore = "run by hkdf_sha384_known_answer in a process initialised unrestricted"]
fn hkdf_sha384_known_answer_child() {
    use oxicrypt_test_vectors::{
        HKDF_SHA2_384_FIXED_INFO, HKDF_SHA2_384_IKM, HKDF_SHA2_384_KEY_OUT, HKDF_SHA2_384_SALT,
    };
    let m = init(Profile::Unrestricted).unwrap();
    let prk = m
        .hkdf_sha384_extract(Some(&HKDF_SHA2_384_SALT), &HKDF_SHA2_384_IKM)
        .unwrap();
    let okm = m
        .hkdf_sha384_expand(&prk, &HKDF_SHA2_384_FIXED_INFO, HKDF_SHA2_384_KEY_OUT.len())
        .unwrap();
    assert_eq!(okm.as_bytes(), HKDF_SHA2_384_KEY_OUT);
}

#[test]
fn hkdf_sha384_output_bound() {
    common::run_in_child("hkdf_sha384_output_bound_child");
}

#[test]
#[ignore = "run by hkdf_sha384_output_bound in a process initialised unrestricted"]
fn hkdf_sha384_output_bound_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let prk = m.hkdf_sha384_extract(None, b"ikm").unwrap();
    assert_eq!(
        m.hkdf_sha384_expand(&prk, b"", HKDF_SHA384_MAX_OKM_LEN)
            .unwrap()
            .as_bytes()
            .len(),
        HKDF_SHA384_MAX_OKM_LEN
    );
    assert_eq!(
        m.hkdf_sha384_expand(&prk, b"", HKDF_SHA384_MAX_OKM_LEN + 1)
            .unwrap_err(),
        Error::OutputTooLong
    );
    // The crate refuses before allocating: a request this large, allocated,
    // would abort the process rather than return.
    assert_eq!(
        m.hkdf_sha384_expand(&prk, b"", usize::MAX >> 2)
            .unwrap_err(),
        Error::OutputTooLong
    );
    assert_eq!(
        m.hkdf_sha384_expand(&prk, b"", usize::MAX).unwrap_err(),
        Error::OutputTooLong
    );
}

#[test]
fn hkdf_extract_empty_ikm() {
    common::run_in_child("hkdf_extract_empty_ikm_child");
}

/// HKDF-Extract over SHA-256 and SHA-384, which CNSA 2.0 does not admit,
/// refuses an empty `ikm` with `InvalidInput`. Control: a 1-byte `ikm`
/// succeeds, and extract then expand equal the one-call HKDF of the same
/// salt, input and info.
#[test]
#[ignore = "run by hkdf_extract_empty_ikm in a process initialised unrestricted"]
fn hkdf_extract_empty_ikm_child() {
    let m = init(Profile::Unrestricted).unwrap();
    assert_eq!(
        m.hkdf_sha256_extract(Some(b"salt"), b"").map(drop),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        m.hkdf_sha384_extract(Some(b"salt"), b"").map(drop),
        Err(Error::InvalidInput)
    );
    let prk = m.hkdf_sha256_extract(Some(b"salt"), b"i").unwrap();
    assert_eq!(
        m.hkdf_sha256_expand(&prk, b"info", 32).unwrap().as_bytes(),
        m.hkdf_sha256(Some(b"salt"), b"i", b"info", 32)
            .unwrap()
            .as_bytes()
    );
    let prk = m.hkdf_sha384_extract(Some(b"salt"), b"i").unwrap();
    assert_eq!(
        m.hkdf_sha384_expand(&prk, b"info", 48).unwrap().as_bytes(),
        m.hkdf_sha384(Some(b"salt"), b"i", b"info", 48)
            .unwrap()
            .as_bytes()
    );
}

#[test]
fn hkdf_expand_empty() {
    common::run_in_child("hkdf_expand_empty_child");
}

/// HKDF-Expand over SHA-256 and SHA-384, which CNSA 2.0 does not admit,
/// refuses a `len` of 0 with `InvalidInput`. Control: over the PRK of the
/// NIST ACVP KDA-HKDF-Sp800-56Cr2 case of each hash, via
/// oxicrypt-test-vectors, a `len` of 1 succeeds and equals the first byte
/// of the case's answer.
#[test]
#[ignore = "run by hkdf_expand_empty in a process initialised unrestricted"]
fn hkdf_expand_empty_child() {
    use oxicrypt_test_vectors as v;
    let m = init(Profile::Unrestricted).unwrap();

    let prk = m
        .hkdf_sha256_extract(Some(&v::HKDF_SHA2_256_SALT), &v::HKDF_SHA2_256_IKM)
        .unwrap();
    assert_eq!(
        m.hkdf_sha256_expand(&prk, &v::HKDF_SHA2_256_FIXED_INFO, 0)
            .map(drop),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        m.hkdf_sha256_expand(&prk, &v::HKDF_SHA2_256_FIXED_INFO, 1)
            .unwrap()
            .as_bytes(),
        &v::HKDF_SHA2_256_KEY_OUT[..1]
    );

    let prk = m
        .hkdf_sha384_extract(Some(&v::HKDF_SHA2_384_SALT), &v::HKDF_SHA2_384_IKM)
        .unwrap();
    assert_eq!(
        m.hkdf_sha384_expand(&prk, &v::HKDF_SHA2_384_FIXED_INFO, 0)
            .map(drop),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        m.hkdf_sha384_expand(&prk, &v::HKDF_SHA2_384_FIXED_INFO, 1)
            .unwrap()
            .as_bytes(),
        &v::HKDF_SHA2_384_KEY_OUT[..1]
    );
}

type HkdfMethod = fn(Module, Option<&[u8]>, &[u8], &[u8], usize) -> Result<Okm, Error>;
type Pbkdf2Method = fn(Module, &[u8], &[u8], u32, usize) -> Result<Okm, Error>;
type KbkdfMethod = fn(Module, &[u8], &[u8], &[u8], usize) -> Result<Okm, Error>;
type FeedbackMethod = fn(Module, &[u8], &[u8], &[u8], &[u8], usize) -> Result<Okm, Error>;

/// Five key-derivation methods of one hash, the hash's name in the
/// boundary vectors and its output length in bytes.
struct KdfMethods {
    hash: &'static str,
    len: usize,
    hkdf: HkdfMethod,
    pbkdf2: Pbkdf2Method,
    counter: KbkdfMethod,
    feedback: FeedbackMethod,
    double_pipeline: KbkdfMethod,
}

const SHA256_KDFS: KdfMethods = KdfMethods {
    hash: "SHA2-256",
    len: 32,
    hkdf: Module::hkdf_sha256,
    pbkdf2: Module::pbkdf2_hmac_sha256,
    counter: Module::kbkdf_counter_hmac_sha256,
    feedback: Module::kbkdf_feedback_hmac_sha256,
    double_pipeline: Module::kbkdf_double_pipeline_hmac_sha256,
};

const SHA384_KDFS: KdfMethods = KdfMethods {
    hash: "SHA2-384",
    len: 48,
    hkdf: Module::hkdf_sha384,
    pbkdf2: Module::pbkdf2_hmac_sha384,
    counter: Module::kbkdf_counter_hmac_sha384,
    feedback: Module::kbkdf_feedback_hmac_sha384,
    double_pipeline: Module::kbkdf_double_pipeline_hmac_sha384,
};

const SHA512_KDFS: KdfMethods = KdfMethods {
    hash: "SHA2-512",
    len: 64,
    hkdf: Module::hkdf_sha512,
    pbkdf2: Module::pbkdf2_hmac_sha512,
    counter: Module::kbkdf_counter_hmac_sha512,
    feedback: Module::kbkdf_feedback_hmac_sha512,
    double_pipeline: Module::kbkdf_double_pipeline_hmac_sha512,
};

/// Each boundary vector of `k`'s hash that `scripts/gen-kdf-vectors.py`
/// computed with the Python standard library, through `k`'s methods: the
/// one-call HKDF at 255 times the hash length and the three SP 800-108 modes at 1
/// and 16,320 bytes, and, with `pbkdf2`, PBKDF2 at 14 and 16,320 bytes.
/// Returns the number of answers compared.
fn kdf_boundary_answers(m: Module, k: &KdfMethods, pbkdf2: bool) -> usize {
    let mut compared = 0;
    let name = |rest: String| format!("{} {rest}", k.hash);

    let hkdf = name(format!("hkdf {}", 255 * k.len));
    let field = |f: &str| common::kdf_vector(&hkdf, f);
    let okm = (k.hkdf)(
        m,
        Some(&field("salt")),
        &field("ikm"),
        &field("info"),
        255 * k.len,
    )
    .unwrap();
    assert_eq!(okm.as_bytes(), field("out"), "{hkdf}");
    compared += 1;

    for out_len in [1, 16_320] {
        let counter = name(format!("kbkdf_counter {out_len}"));
        let field = |f: &str| common::kdf_vector(&counter, f);
        let out = (k.counter)(
            m,
            &field("key"),
            &field("label"),
            &field("context"),
            out_len,
        );
        assert_eq!(out.unwrap().as_bytes(), field("out"), "{counter}");

        let feedback = name(format!("kbkdf_feedback {out_len}"));
        let field = |f: &str| common::kdf_vector(&feedback, f);
        let iv = field("iv");
        assert_eq!(iv.len(), k.len, "{feedback}");
        let out = (k.feedback)(
            m,
            &field("key"),
            &iv,
            &field("label"),
            &field("context"),
            out_len,
        );
        assert_eq!(out.unwrap().as_bytes(), field("out"), "{feedback}");

        let double = name(format!("kbkdf_double_pipeline {out_len}"));
        let field = |f: &str| common::kdf_vector(&double, f);
        let out = (k.double_pipeline)(
            m,
            &field("key"),
            &field("label"),
            &field("context"),
            out_len,
        );
        assert_eq!(out.unwrap().as_bytes(), field("out"), "{double}");
        compared += 3;
    }

    if pbkdf2 {
        for out_len in [14, 16_320] {
            let case = name(format!("pbkdf2 {out_len}"));
            let field = |f: &str| common::kdf_vector(&case, f);
            let iterations = common::kdf_vector_number(&case, "iterations");
            assert_eq!(iterations, 1_000, "{case}");
            let out = (k.pbkdf2)(m, &field("password"), &field("salt"), iterations, out_len);
            assert_eq!(out.unwrap().as_bytes(), field("out"), "{case}");
            compared += 1;
        }
    }
    compared
}

/// The one-call HKDF of `k`'s hash against the NIST ACVP
/// KDA-HKDF-Sp800-56Cr2 case of that hash, via oxicrypt-test-vectors.
fn hkdf_nist_answer(m: Module, k: &KdfMethods, case: [&[u8]; 4]) {
    let [salt, ikm, info, expected] = case;
    let okm = (k.hkdf)(m, Some(salt), ikm, info, expected.len()).unwrap();
    assert_eq!(okm.as_bytes(), expected, "HKDF over {}", k.hash);
}

/// The key-derivation methods CNSA 2.0 admits: `hkdf_sha384`, `hkdf_sha512`
/// and the six SHA-384 and SHA-512 SP 800-108 methods, each against an
/// independently computed answer, and the two one-call HKDF methods against
/// NIST's.
#[test]
fn kdf_known_answers_under_cnsa2() {
    use oxicrypt_test_vectors as v;
    let m = module();
    hkdf_nist_answer(
        m,
        &SHA384_KDFS,
        [
            &v::HKDF_SHA2_384_SALT,
            &v::HKDF_SHA2_384_IKM,
            &v::HKDF_SHA2_384_FIXED_INFO,
            &v::HKDF_SHA2_384_KEY_OUT,
        ],
    );
    hkdf_nist_answer(
        m,
        &SHA512_KDFS,
        [
            &v::HKDF_SHA2_512_SALT,
            &v::HKDF_SHA2_512_IKM,
            &v::HKDF_SHA2_512_FIXED_INFO,
            &v::HKDF_SHA2_512_KEY_OUT,
        ],
    );
    assert_eq!(kdf_boundary_answers(m, &SHA384_KDFS, false), 7);
    assert_eq!(kdf_boundary_answers(m, &SHA512_KDFS, false), 7);
}

/// The HKDF extract and expand methods, which CNSA 2.0 does not admit,
/// return `AlgorithmRestricted` under it for an empty `ikm` and a `len` of
/// 0, not `InvalidInput`: the library checks the profile before those
/// inputs.
#[test]
fn hkdf_extract_expand_empty_input_restricted_under_cnsa2() {
    let m = module();
    let prk256 = HkdfSha256Prk::from_bytes(&[0x0A; 32]);
    let prk384 = HkdfSha384Prk::from_bytes(&[0x0A; 48]);
    let results: [(&str, Result<(), Error>); 4] = [
        (
            "hkdf_sha256_extract",
            m.hkdf_sha256_extract(None, b"").map(drop),
        ),
        (
            "hkdf_sha256_expand",
            m.hkdf_sha256_expand(&prk256, b"", 0).map(drop),
        ),
        (
            "hkdf_sha384_extract",
            m.hkdf_sha384_extract(None, b"").map(drop),
        ),
        (
            "hkdf_sha384_expand",
            m.hkdf_sha384_expand(&prk384, b"", 0).map(drop),
        ),
    ];
    for (name, result) in results {
        assert_eq!(result, Err(Error::AlgorithmRestricted), "{name}");
    }
}

/// Each key-derivation method CNSA 2.0 does not admit returns
/// `AlgorithmRestricted` under it.
#[test]
fn kdf_methods_cnsa2_does_not_admit_are_restricted() {
    let m = module();
    let prk256 = HkdfSha256Prk::from_bytes(&[0x0A; 32]);
    let prk384 = HkdfSha384Prk::from_bytes(&[0x0A; 48]);
    let (password, salt, key) = ([0x0B; 10], [0x0C; 16], [0x0D; 14]);
    // Positive controls: the same shapes through methods CNSA 2.0 admits.
    assert!(m.hkdf_sha384(None, b"ikm", b"", 48).is_ok());
    assert!(m.kbkdf_counter_hmac_sha384(&key, b"label", b"", 48).is_ok());
    let results: [(&str, Result<(), Error>); 11] = [
        (
            "hkdf_sha256_extract",
            m.hkdf_sha256_extract(None, b"ikm").map(drop),
        ),
        (
            "hkdf_sha256_expand",
            m.hkdf_sha256_expand(&prk256, b"", 32).map(drop),
        ),
        (
            "hkdf_sha384_extract",
            m.hkdf_sha384_extract(None, b"ikm").map(drop),
        ),
        (
            "hkdf_sha384_expand",
            m.hkdf_sha384_expand(&prk384, b"", 48).map(drop),
        ),
        (
            "hkdf_sha256",
            m.hkdf_sha256(None, b"ikm", b"", 32).map(drop),
        ),
        (
            "pbkdf2_hmac_sha256",
            m.pbkdf2_hmac_sha256(&password, &salt, 1_000, 14).map(drop),
        ),
        (
            "pbkdf2_hmac_sha384",
            m.pbkdf2_hmac_sha384(&password, &salt, 1_000, 14).map(drop),
        ),
        (
            "pbkdf2_hmac_sha512",
            m.pbkdf2_hmac_sha512(&password, &salt, 1_000, 14).map(drop),
        ),
        (
            "kbkdf_counter_hmac_sha256",
            m.kbkdf_counter_hmac_sha256(&key, b"label", b"", 32)
                .map(drop),
        ),
        (
            "kbkdf_feedback_hmac_sha256",
            m.kbkdf_feedback_hmac_sha256(&key, &[0; 32], b"label", b"", 32)
                .map(drop),
        ),
        (
            "kbkdf_double_pipeline_hmac_sha256",
            m.kbkdf_double_pipeline_hmac_sha256(&key, b"label", b"", 32)
                .map(drop),
        ),
    ];
    for (name, result) in results {
        assert_eq!(result, Err(Error::AlgorithmRestricted), "{name}");
    }
}

#[test]
fn kdf_known_answers() {
    common::run_in_child("kdf_known_answers_child");
}

/// Seventeen of the key-derivation methods by name (all but HKDF-SHA-384
/// extract and expand, tested above), under a profile that admits all of
/// them: the fifteen derivations against the
/// independently computed boundary vectors, the three PBKDF2 methods above
/// the minimum iteration count, the three one-call HKDF methods against
/// NIST and with no salt against an empty and a zero salt, and
/// HKDF-Extract followed by HKDF-Expand with HMAC-SHA-256 against NIST and
/// against `hkdf_sha256`.
#[test]
#[ignore = "run by kdf_known_answers in a process initialised unrestricted"]
fn kdf_known_answers_child() {
    use oxicrypt_test_vectors as v;
    let m = init(Profile::Unrestricted).unwrap();
    hkdf_nist_answer(
        m,
        &SHA256_KDFS,
        [
            &v::HKDF_SHA2_256_SALT,
            &v::HKDF_SHA2_256_IKM,
            &v::HKDF_SHA2_256_FIXED_INFO,
            &v::HKDF_SHA2_256_KEY_OUT,
        ],
    );
    hkdf_nist_answer(
        m,
        &SHA384_KDFS,
        [
            &v::HKDF_SHA2_384_SALT,
            &v::HKDF_SHA2_384_IKM,
            &v::HKDF_SHA2_384_FIXED_INFO,
            &v::HKDF_SHA2_384_KEY_OUT,
        ],
    );
    hkdf_nist_answer(
        m,
        &SHA512_KDFS,
        [
            &v::HKDF_SHA2_512_SALT,
            &v::HKDF_SHA2_512_IKM,
            &v::HKDF_SHA2_512_FIXED_INFO,
            &v::HKDF_SHA2_512_KEY_OUT,
        ],
    );
    for k in [&SHA256_KDFS, &SHA384_KDFS, &SHA512_KDFS] {
        assert_eq!(kdf_boundary_answers(m, k, true), 9, "{}", k.hash);
    }

    // 1,001 iterations, one above the minimum the boundary vectors use, so
    // a count not forwarded as given changes the answer. Answers from
    // Python's `hashlib.pbkdf2_hmac` over password 0x0B × 10 and salt
    // 0x0C × 16.
    for (k, expected) in [
        (
            &SHA256_KDFS,
            "bd0b0def444bef80e59b0b62a5d321c087cc1a75da3c9b4ecb44e1b08845922f",
        ),
        (
            &SHA384_KDFS,
            "0f37861a5061f3ef593fa531936fc9b9543efaca70c44ce4770608bfce849927",
        ),
        (
            &SHA512_KDFS,
            "53f9da879cf94cc7deaffc186703d5a83fbb8da6453440fb2cc6153e13839d26",
        ),
    ] {
        let out = (k.pbkdf2)(m, &[0x0B; 10], &[0x0C; 16], 1_001, 32).unwrap();
        assert_eq!(out.as_bytes(), unhex(expected), "{} pbkdf2 1001", k.hash);

        // `None`, an empty salt and HashLen zero bytes give the same
        // output: RFC 5869 §2.2 sets an absent salt to HashLen zeros, and
        // HMAC pads a short key with zeros (FIPS 198-1 §4).
        let none = (k.hkdf)(m, None, b"ikm", b"info", 100).unwrap();
        let empty = (k.hkdf)(m, Some(b""), b"ikm", b"info", 100).unwrap();
        let zeros = (k.hkdf)(m, Some(&vec![0; k.len]), b"ikm", b"info", 100).unwrap();
        assert_eq!(none.as_bytes(), empty.as_bytes(), "{} hkdf", k.hash);
        assert_eq!(none.as_bytes(), zeros.as_bytes(), "{} hkdf", k.hash);
    }

    let prk = m
        .hkdf_sha256_extract(Some(&v::HKDF_SHA2_256_SALT), &v::HKDF_SHA2_256_IKM)
        .unwrap();
    let okm = m
        .hkdf_sha256_expand(
            &prk,
            &v::HKDF_SHA2_256_FIXED_INFO,
            v::HKDF_SHA2_256_KEY_OUT.len(),
        )
        .unwrap();
    assert_eq!(okm.as_bytes(), v::HKDF_SHA2_256_KEY_OUT);
    // `None`, an empty salt and 32 zero bytes give the same PRK (RFC 5869
    // §2.2, FIPS 198-1 §4), and extract then expand equals the one-call
    // HKDF.
    let none = m.hkdf_sha256_extract(None, b"ikm").unwrap();
    let empty = m.hkdf_sha256_extract(Some(b""), b"ikm").unwrap();
    let zeros = m.hkdf_sha256_extract(Some(&[0; 32]), b"ikm").unwrap();
    assert_eq!(none.as_bytes(), empty.as_bytes());
    assert_eq!(none.as_bytes(), zeros.as_bytes());
    let split = m.hkdf_sha256_expand(&none, b"info", 100).unwrap();
    let one_call = m.hkdf_sha256(None, b"ikm", b"info", 100).unwrap();
    assert_eq!(split.as_bytes(), one_call.as_bytes());
}

#[test]
fn kdf_input_refusals() {
    common::run_in_child("kdf_input_refusals_child");
}

/// The library's input checks, reached through each of the fifteen
/// derivations and returned as `InvalidInput`: per hash, an empty HKDF
/// input and output; a PBKDF2 password of 9 bytes, salt of 15 bytes,
/// iteration count of 999 and output of 13 bytes; and an SP 800-108 key of
/// 13 bytes, a label containing 0x00, an output of 0 bytes and a feedback
/// IV one byte off the hash length. A control at each minimum succeeds.
#[test]
#[ignore = "run by kdf_input_refusals in a process initialised unrestricted"]
fn kdf_input_refusals_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let (password, salt, key) = ([0x0B; 10], [0x0C; 16], [0x0D; 14]);
    let mut refused = 0;
    for k in [&SHA256_KDFS, &SHA384_KDFS, &SHA512_KDFS] {
        let h = k.hash;
        let iv = vec![0x0E; k.len];
        let (short_iv, long_iv) = (vec![0x0E; k.len - 1], vec![0x0E; k.len + 1]);

        assert!((k.hkdf)(m, None, b"i", b"", 1).is_ok(), "{h} hkdf control");
        assert!(
            (k.pbkdf2)(m, &password, &salt, 1_000, 14).is_ok(),
            "{h} pbkdf2 control"
        );
        assert!(
            (k.counter)(m, &key, b"", b"", 1).is_ok(),
            "{h} counter control"
        );
        assert!(
            (k.feedback)(m, &key, &iv, b"", b"", 1).is_ok(),
            "{h} feedback control"
        );
        assert!(
            (k.double_pipeline)(m, &key, b"", b"", 1).is_ok(),
            "{h} double control"
        );

        let results: [(&str, Result<Okm, Error>); 17] = [
            ("hkdf empty ikm", (k.hkdf)(m, None, b"", b"", 16)),
            ("hkdf len 0", (k.hkdf)(m, None, b"ikm", b"", 0)),
            (
                "pbkdf2 password 9",
                (k.pbkdf2)(m, &password[..9], &salt, 1_000, 14),
            ),
            (
                "pbkdf2 salt 15",
                (k.pbkdf2)(m, &password, &salt[..15], 1_000, 14),
            ),
            (
                "pbkdf2 iterations 999",
                (k.pbkdf2)(m, &password, &salt, 999, 14),
            ),
            ("pbkdf2 len 13", (k.pbkdf2)(m, &password, &salt, 1_000, 13)),
            ("counter key 13", (k.counter)(m, &key[..13], b"", b"", 16)),
            ("counter label 0x00", (k.counter)(m, &key, b"a\0b", b"", 16)),
            ("counter len 0", (k.counter)(m, &key, b"", b"", 0)),
            (
                "feedback key 13",
                (k.feedback)(m, &key[..13], &iv, b"", b"", 16),
            ),
            (
                "feedback short iv",
                (k.feedback)(m, &key, &short_iv, b"", b"", 16),
            ),
            (
                "feedback long iv",
                (k.feedback)(m, &key, &long_iv, b"", b"", 16),
            ),
            (
                "feedback label 0x00",
                (k.feedback)(m, &key, &iv, b"\0", b"", 16),
            ),
            ("feedback len 0", (k.feedback)(m, &key, &iv, b"", b"", 0)),
            (
                "double key 13",
                (k.double_pipeline)(m, &key[..13], b"", b"", 16),
            ),
            (
                "double label 0x00",
                (k.double_pipeline)(m, &key, b"a\0", b"", 16),
            ),
            ("double len 0", (k.double_pipeline)(m, &key, b"", b"", 0)),
        ];
        for (name, result) in results {
            assert_eq!(result.unwrap_err(), Error::InvalidInput, "{h} {name}");
            refused += 1;
        }
    }
    assert_eq!(refused, 51);
}

#[test]
fn kbkdf_feedback_iv_length() {
    common::run_in_child("kbkdf_feedback_iv_length_child");
}

/// The module's feedback IV rule (SP 800-108 Rev. 1 §4 leaves the IV
/// length to the application) through the three
/// `kbkdf_feedback_hmac_*` methods: an IV of the hash length `L` is
/// accepted, and IVs of `L` − 1, `L` + 1 and 0 bytes are refused with
/// `InvalidInput`. Over HMAC-SHA-256, the 32-byte IV `B` ending 0x62 with
/// label 63 and the IV `B[..31]` with label 62 63 give the same first PRF
/// input without the rule, `IV || label || 0x00 || context || [L]_32`,
/// which the test computes for both; the first call is accepted and the
/// second refused.
#[test]
#[ignore = "run by kbkdf_feedback_iv_length in a process initialised unrestricted"]
fn kbkdf_feedback_iv_length_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let key = [0x0D; 14];
    let context = b"context";
    let mut refused = 0;
    for k in [&SHA256_KDFS, &SHA384_KDFS, &SHA512_KDFS] {
        let h = k.hash;
        let iv = vec![0x0E; k.len];
        assert!(
            (k.feedback)(m, &key, &iv, b"label", context, 16).is_ok(),
            "{h} iv {}",
            k.len
        );
        for iv_len in [k.len - 1, k.len + 1, 0] {
            let iv = vec![0x0E; iv_len];
            let result = (k.feedback)(m, &key, &iv, b"label", context, 16);
            assert_eq!(result.unwrap_err(), Error::InvalidInput, "{h} iv {iv_len}");
            refused += 1;
        }
    }
    assert_eq!(refused, 9);

    let first_prf_input = |iv: &[u8], label: &[u8]| {
        let l_bits = u32::try_from(16 * 8).unwrap().to_be_bytes();
        let parts: [&[u8]; 5] = [iv, label, &[0x00], context, &l_bits];
        parts.concat()
    };
    let b: Vec<u8> = (0x40..0x5f).chain([0x62]).collect();
    assert_eq!(b.len(), 32);
    assert_eq!(
        first_prf_input(&b, &[0x63]),
        first_prf_input(&b[..31], &[0x62, 0x63]),
        "IV B with label 63 and IV B[..31] with label 62 63 give one PRF input"
    );
    assert!(
        m.kbkdf_feedback_hmac_sha256(&key, &b, &[0x63], context, 16)
            .is_ok(),
        "control: IV B with label 63"
    );
    assert_eq!(
        m.kbkdf_feedback_hmac_sha256(&key, &b[..31], &[0x62, 0x63], context, 16)
            .unwrap_err(),
        Error::InvalidInput,
        "control: IV B[..31] with label 62 63"
    );
}

#[test]
fn kbkdf_label_zero_byte() {
    common::run_in_child("kbkdf_label_zero_byte_child");
}

/// The module's label rule, which keeps the encoding of the input data
/// unambiguous (SP 800-108 Rev. 1 §6.4), through the nine `kbkdf_*`
/// methods: the labels 00 61 62, 61 00 62 and 61 62 00 are refused with
/// `InvalidInput`, and the context 61 00 62, an empty label and an empty
/// context are accepted. Label 61 with context 62 00 63 and label 61 00 62
/// with context 63 give the same fixed data `label || 0x00 || context ||
/// [L]_32` without the rule, which the test computes for both; the first
/// call is accepted and the second refused.
#[test]
#[ignore = "run by kbkdf_label_zero_byte in a process initialised unrestricted"]
fn kbkdf_label_zero_byte_child() {
    type Derive<'a> = &'a dyn Fn(&[u8], &[u8]) -> Result<Okm, Error>;
    let m = init(Profile::Unrestricted).unwrap();
    let key = [0x0D; 14];
    let fixed = |label: &[u8], context: &[u8]| {
        let l_bits = u32::try_from(16 * 8).unwrap().to_be_bytes();
        let parts: [&[u8]; 4] = [label, &[0x00], context, &l_bits];
        parts.concat()
    };
    assert_eq!(
        fixed(&[0x61], &[0x62, 0x00, 0x63]),
        fixed(&[0x61, 0x00, 0x62], &[0x63]),
        "label 61 with context 62 00 63 and label 61 00 62 with context 63 give one fixed data"
    );
    let mut methods = 0;
    for k in [&SHA256_KDFS, &SHA384_KDFS, &SHA512_KDFS] {
        let h = k.hash;
        let iv = vec![0x0E; k.len];
        let modes: [(&str, Derive); 3] = [
            ("counter", &|label: &[u8], context: &[u8]| {
                (k.counter)(m, &key, label, context, 16)
            }),
            ("feedback", &|label: &[u8], context: &[u8]| {
                (k.feedback)(m, &key, &iv, label, context, 16)
            }),
            ("double pipeline", &|label: &[u8], context: &[u8]| {
                (k.double_pipeline)(m, &key, label, context, 16)
            }),
        ];
        for (mode, derive) in modes {
            for label in [
                &[0x00, 0x61, 0x62][..],
                &[0x61, 0x00, 0x62],
                &[0x61, 0x62, 0x00],
            ] {
                assert_eq!(
                    derive(label, b"context").unwrap_err(),
                    Error::InvalidInput,
                    "{h} {mode} label {label:02x?}"
                );
            }
            let accepted: [(&str, &[u8], &[u8]); 4] = [
                ("context 61 00 62", &[0x61], &[0x61, 0x00, 0x62]),
                ("empty label", b"", b"context"),
                ("empty context", b"label", b""),
                (
                    "control: label 61, context 62 00 63",
                    &[0x61],
                    &[0x62, 0x00, 0x63],
                ),
            ];
            for (name, label, context) in accepted {
                assert!(derive(label, context).is_ok(), "{h} {mode} {name}");
            }
            assert_eq!(
                derive(&[0x61, 0x00, 0x62], &[0x63]).unwrap_err(),
                Error::InvalidInput,
                "{h} {mode} control: label 61 00 62, context 63"
            );
            methods += 1;
        }
    }
    assert_eq!(methods, 9);
}

// ----- TLS key derivation -----

#[test]
fn tls_services_are_refused_under_cnsa2() {
    let m = module();
    let ms = Tls12MasterSecret::from_bytes(&[0x11; 48]);
    let (server, client) = ([0x22; 32], [0x33; 32]);
    let (secret, hash) = ([0x44; 48], [0x55; 64]);
    let results: [(&str, Result<(), Error>); 10] = [
        (
            "tls12_extended_master_secret_sha256",
            m.tls12_extended_master_secret_sha256(&secret, &[0x55; 32])
                .map(drop),
        ),
        (
            "tls12_extended_master_secret_sha384",
            m.tls12_extended_master_secret_sha384(&secret, &[0x55; 48])
                .map(drop),
        ),
        (
            "tls12_extended_master_secret_sha512",
            m.tls12_extended_master_secret_sha512(&secret, &hash)
                .map(drop),
        ),
        (
            "tls12_key_expansion_sha256",
            m.tls12_key_expansion_sha256(&ms, &server, &client, 64)
                .map(drop),
        ),
        (
            "tls12_key_expansion_sha384",
            m.tls12_key_expansion_sha384(&ms, &server, &client, 64)
                .map(drop),
        ),
        (
            "tls12_key_expansion_sha512",
            m.tls12_key_expansion_sha512(&ms, &server, &client, 64)
                .map(drop),
        ),
        (
            "tls13_hkdf_expand_label_sha256",
            m.tls13_hkdf_expand_label_sha256(&secret[..32], b"key", b"", 16)
                .map(drop),
        ),
        (
            "tls13_hkdf_expand_label_sha384",
            m.tls13_hkdf_expand_label_sha384(&secret, b"key", b"", 32)
                .map(drop),
        ),
        (
            "tls13_derive_secret_sha256",
            m.tls13_derive_secret_sha256(&secret[..32], b"c hs traffic", &hash[..32], 32)
                .map(drop),
        ),
        (
            "tls13_derive_secret_sha384",
            m.tls13_derive_secret_sha384(&secret, b"c hs traffic", &hash[..48], 48)
                .map(drop),
        ),
    ];
    for (name, result) in results {
        assert_eq!(result, Err(Error::AlgorithmRestricted), "{name}");
    }
}

/// Case `tc_id` of the vendored NIST ACVP sample vectors for
/// `TLS-v1.2 / KDF / RFC7627`: the pre-master secret, the session hash, the
/// server and client randoms, the master secret and the key block.
fn tls12_case(tc_id: u32) -> [Vec<u8>; 6] {
    let case = [
        "preMasterSecret",
        "sessionHash",
        "serverRandom",
        "clientRandom",
        "masterSecret",
        "keyBlock",
    ]
    .map(|field| acvp("TLS-v1.2-KDF-RFC7627", "kat-slice.json", tc_id, field));
    assert_eq!(case[0].len(), 48, "preMasterSecret of tcId {tc_id}");
    assert_eq!(case[4].len(), 48, "masterSecret of tcId {tc_id}");
    assert_eq!(case[5].len(), 64, "keyBlock of tcId {tc_id}");
    case
}

/// The vector of `crates/oxicrypt-tls-kdf/tests/data/tls12_kdf_vectors.json`
/// for `hash` with a pre-master secret of `pms_len` bytes, in the field order
/// of [`tls12_case`].
fn tls12_vector(hash: &str, pms_len: usize) -> [Vec<u8>; 6] {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/oxicrypt-tls-kdf/tests/data/tls12_kdf_vectors.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let key = format!("\"hash\": \"{hash}\",\n      \"pre_master_secret_len\": {pms_len},");
    assert_eq!(text.matches(&key).count(), 1, "{hash}, {pms_len}");
    let rest = &text[text.find(&key).unwrap()..];
    let rest = &rest[..rest.find('}').unwrap()];
    let vector = [
        "pre_master_secret",
        "session_hash",
        "server_random",
        "client_random",
        "master_secret",
        "key_block",
    ]
    .map(|field| {
        let key = format!("\"{field}\": \"");
        let at = rest.find(&key).unwrap() + key.len();
        unhex(&rest[at..at + rest[at..].find('"').unwrap()])
    });
    assert_eq!(vector[0].len(), pms_len, "{hash}, {pms_len}");
    assert_eq!(vector[4].len(), 48, "{hash}, {pms_len}");
    assert_eq!(vector[5].len(), 256, "{hash}, {pms_len}");
    vector
}

/// The `HkdfLabel` of RFC 8446 §7.1 for an output of `len` bytes.
fn hkdf_label(len: u16, label: &[u8], context: &[u8]) -> Vec<u8> {
    let mut info = len.to_be_bytes().to_vec();
    info.push(u8::try_from(b"tls13 ".len() + label.len()).unwrap());
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(u8::try_from(context.len()).unwrap());
    info.extend_from_slice(context);
    info
}

// RFC 8448 §3, the simple 1-RTT handshake.
const RFC8448_HANDSHAKE_SECRET: &str =
    "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac";
const RFC8448_HELLO_HASH: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";
const RFC8448_C_HS_TRAFFIC: &str =
    "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21";
const RFC8448_S_HS_TRAFFIC: &str =
    "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38";

#[test]
fn tls_known_answers() {
    common::run_in_child("tls_known_answers_child");
}

/// Each of the ten TLS methods by name. TLS 1.2: one case per hash from the
/// NIST ACVP sample vectors, whose session-hash length matches the hash.
/// TLS 1.3: the RFC 8448 §3 values for HMAC-SHA-256, and for each hash one
/// `PSK-DHE` case of the NIST ACVP sample for `TLS-v1.3 / KDF / RFC8446`,
/// whose client and server handshake traffic secrets both TLS 1.3 methods
/// reproduce from the case's inputs.
#[test]
#[ignore = "run by tls_known_answers in a process initialised unrestricted"]
fn tls_known_answers_child() {
    let m = init(Profile::Unrestricted).unwrap();

    let [pms, hash, server, client, expected_ms, expected_kb] = tls12_case(1);
    let ms = m
        .tls12_extended_master_secret_sha256(&pms, &array::<32>(&hash))
        .unwrap();
    assert_eq!(ms.as_bytes()[..], expected_ms[..]);
    let kb = m
        .tls12_key_expansion_sha256(&ms, &array(&server), &array(&client), 64)
        .unwrap();
    assert_eq!(kb.as_bytes(), &expected_kb[..]);

    let [pms, hash, server, client, expected_ms, expected_kb] = tls12_case(21);
    let ms = m
        .tls12_extended_master_secret_sha384(&pms, &array::<48>(&hash))
        .unwrap();
    assert_eq!(ms.as_bytes()[..], expected_ms[..]);
    let kb = m
        .tls12_key_expansion_sha384(&ms, &array(&server), &array(&client), 64)
        .unwrap();
    assert_eq!(kb.as_bytes(), &expected_kb[..]);

    let [pms, hash, server, client, expected_ms, expected_kb] = tls12_case(41);
    let ms = m
        .tls12_extended_master_secret_sha512(&pms, &array::<64>(&hash))
        .unwrap();
    assert_eq!(ms.as_bytes()[..], expected_ms[..]);
    let kb = m
        .tls12_key_expansion_sha512(&ms, &array(&server), &array(&client), 64)
        .unwrap();
    assert_eq!(kb.as_bytes(), &expected_kb[..]);

    // {server} derive secret "tls13 c hs traffic".
    let hello_hash = unhex(RFC8448_HELLO_HASH);
    let c_hs = m
        .tls13_derive_secret_sha256(
            &unhex(RFC8448_HANDSHAKE_SECRET),
            b"c hs traffic",
            &hello_hash,
            32,
        )
        .unwrap();
    assert_eq!(c_hs.as_bytes(), unhex(RFC8448_C_HS_TRAFFIC));
    // {server} derive write traffic keys for handshake data.
    let s_hs = unhex(RFC8448_S_HS_TRAFFIC);
    let key = m
        .tls13_hkdf_expand_label_sha256(&s_hs, b"key", b"", 16)
        .unwrap();
    assert_eq!(key.as_bytes(), unhex("3fce516009c21727d0f2e4e86ee403bc"));
    let iv = m
        .tls13_hkdf_expand_label_sha256(&s_hs, b"iv", b"", 12)
        .unwrap();
    assert_eq!(iv.as_bytes(), unhex("5d313eb2671276ee13000b30"));

    // The `info` RFC 8448 §3 prints for "tls13 c hs traffic".
    assert_eq!(
        hkdf_label(32, b"c hs traffic", &hello_hash),
        unhex(
            "002012746c73313320632068732074726166666963\
             20860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"
        )
    );
    // An output shorter than the hash, with an empty context, which no NIST
    // answer exercises: HKDF-Expand with HMAC-SHA-384 over the `HkdfLabel`
    // pinned above.
    let secret: [u8; 48] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let prk = HkdfSha384Prk::from_bytes(&secret);
    let key = m
        .tls13_hkdf_expand_label_sha384(&secret, b"key", b"", 32)
        .unwrap();
    let expected = m
        .hkdf_sha384_expand(&prk, &hkdf_label(32, b"key", b""), 32)
        .unwrap();
    assert_eq!(key.as_bytes(), expected.as_bytes());

    assert_eq!(tls13_nist_sha384(m, 126), 4);
    assert_eq!(tls13_nist_sha256(m, 51), 4);
}

/// Field `field` of case `tc_id` of the vendored NIST ACVP sample for
/// `TLS-v1.3 / KDF / RFC8446`.
fn tls13_nist(tc_id: u32, field: &str) -> Vec<u8> {
    acvp("TLS-v1.3-KDF-RFC8446", "kat-slice.json", tc_id, field)
}

/// HKDF-Extract of a hash with an `H`-byte output: `(salt, ikm)`.
type Extract<'a, const H: usize> = &'a dyn Fn(&[u8], &[u8]) -> [u8; H];

/// A TLS 1.3 method with the hash-length output: `(secret, label, context)`.
type Expand<'a> = &'a dyn Fn(&[u8], &[u8], &[u8]) -> Vec<u8>;

/// The `PSK-DHE` handshake secrets of RFC 8446 §7.1 for NIST case `tc_id`,
/// given the hash's `extract(salt, ikm)`, its Derive-Secret, and the hash of
/// ClientHello ‖ ServerHello and of the empty string. Compares
/// `clientHandshakeTrafficSecret` and `serverHandshakeTrafficSecret` with
/// NIST's, each through Derive-Secret and through HKDF-Expand-Label with
/// the hash length; returns the number of comparisons.
fn tls13_handshake_secrets<const H: usize>(
    tc_id: u32,
    extract: Extract<'_, H>,
    derive: Expand<'_>,
    expand_label: Expand<'_>,
    hello_hash: &[u8],
    empty_hash: &[u8],
) -> usize {
    let (psk, dhe) = (tls13_nist(tc_id, "psk"), tls13_nist(tc_id, "dhe"));
    let early_secret = extract(&[0; H], &psk);
    let salt = derive(&early_secret, b"derived", empty_hash);
    let handshake_secret = extract(&salt, &dhe);
    let mut compared = 0;
    for (label, field) in [
        (&b"c hs traffic"[..], "clientHandshakeTrafficSecret"),
        (&b"s hs traffic"[..], "serverHandshakeTrafficSecret"),
    ] {
        let expected = tls13_nist(tc_id, field);
        assert_eq!(expected.len(), H, "{field} of tcId {tc_id}");
        assert_eq!(
            derive(&handshake_secret, label, hello_hash),
            expected,
            "Derive-Secret, {field} of tcId {tc_id}"
        );
        assert_eq!(
            expand_label(&handshake_secret, label, hello_hash),
            expected,
            "HKDF-Expand-Label, {field} of tcId {tc_id}"
        );
        compared += 2;
    }
    compared
}

/// NIST case `tc_id` (HMAC-SHA-384, `PSK-DHE`) through the crate's
/// `sha384`, `hkdf_sha384_extract` and the two TLS 1.3 SHA-384 methods.
fn tls13_nist_sha384(m: Module, tc_id: u32) -> usize {
    let mut hello = tls13_nist(tc_id, "helloClientRandom");
    hello.extend_from_slice(&tls13_nist(tc_id, "helloServerRandom"));
    tls13_handshake_secrets::<48>(
        tc_id,
        &|salt, ikm| *m.hkdf_sha384_extract(Some(salt), ikm).unwrap().as_bytes(),
        &|secret, label, context| {
            m.tls13_derive_secret_sha384(secret, label, context, 48)
                .unwrap()
                .as_bytes()
                .to_vec()
        },
        &|secret, label, context| {
            m.tls13_hkdf_expand_label_sha384(secret, label, context, 48)
                .unwrap()
                .as_bytes()
                .to_vec()
        },
        &m.sha384(&hello).unwrap(),
        &m.sha384(&[]).unwrap(),
    )
}

/// NIST case `tc_id` (HMAC-SHA-256, `PSK-DHE`) through the crate's
/// `hkdf_sha256_extract` and the two TLS 1.3 SHA-256 methods. The
/// transcript hashes are computed with `oxicrypt-sha` in this process's own
/// module instance.
fn tls13_nist_sha256(m: Module, tc_id: u32) -> usize {
    use oxicrypt_module::{KatEntry, initialize_with_tests};
    let unsigned_test_binary = [KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];
    initialize_with_tests(&unsigned_test_binary, &[]).unwrap();
    let mut hello = tls13_nist(tc_id, "helloClientRandom");
    hello.extend_from_slice(&tls13_nist(tc_id, "helloServerRandom"));
    tls13_handshake_secrets::<32>(
        tc_id,
        &|salt, ikm| *m.hkdf_sha256_extract(Some(salt), ikm).unwrap().as_bytes(),
        &|secret, label, context| {
            m.tls13_derive_secret_sha256(secret, label, context, 32)
                .unwrap()
                .as_bytes()
                .to_vec()
        },
        &|secret, label, context| {
            m.tls13_hkdf_expand_label_sha256(secret, label, context, 32)
                .unwrap()
                .as_bytes()
                .to_vec()
        },
        &oxicrypt_sha::sha256(&hello).unwrap(),
        &oxicrypt_sha::sha256(&[]).unwrap(),
    )
}

#[test]
fn tls12_independent_vectors() {
    common::run_in_child("tls12_independent_vectors_child");
}

/// The six TLS 1.2 methods against the independent vectors with pre-master
/// secrets of 14, 129 and 512 bytes and a 256-byte key block. For each 1-byte
/// vector the extended master secret is refused with `InvalidInput`, and key
/// expansion from the vector's master secret returns its key block.
#[test]
#[ignore = "run by tls12_independent_vectors in a process initialised unrestricted"]
fn tls12_independent_vectors_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let mut vectors = 0;
    for hash in ["SHA2-256", "SHA2-384", "SHA2-512"] {
        let [pms, session_hash, server, client, ms, expected_kb] = tls12_vector(hash, 1);
        let (server, client) = (array(&server), array(&client));
        let ms = Tls12MasterSecret::from_bytes(&array(&ms));
        let (refused, kb) = match hash {
            "SHA2-256" => (
                m.tls12_extended_master_secret_sha256(&pms, &array(&session_hash))
                    .map(drop),
                m.tls12_key_expansion_sha256(&ms, &server, &client, 256),
            ),
            "SHA2-384" => (
                m.tls12_extended_master_secret_sha384(&pms, &array(&session_hash))
                    .map(drop),
                m.tls12_key_expansion_sha384(&ms, &server, &client, 256),
            ),
            _ => (
                m.tls12_extended_master_secret_sha512(&pms, &array(&session_hash))
                    .map(drop),
                m.tls12_key_expansion_sha512(&ms, &server, &client, 256),
            ),
        };
        assert_eq!(refused, Err(Error::InvalidInput), "{hash}, 1");
        assert_eq!(kb.unwrap().as_bytes(), &expected_kb[..], "{hash}, 1");
        vectors += 1;
    }
    for pms_len in [14, 129, 512] {
        vectors += 3;
        let [pms, hash, server, client, expected_ms, expected_kb] =
            tls12_vector("SHA2-256", pms_len);
        let ms = m
            .tls12_extended_master_secret_sha256(&pms, &array(&hash))
            .unwrap();
        assert_eq!(ms.as_bytes()[..], expected_ms[..], "SHA2-256, {pms_len}");
        let kb = m
            .tls12_key_expansion_sha256(&ms, &array(&server), &array(&client), 256)
            .unwrap();
        assert_eq!(kb.as_bytes(), &expected_kb[..], "SHA2-256, {pms_len}");

        let [pms, hash, server, client, expected_ms, expected_kb] =
            tls12_vector("SHA2-384", pms_len);
        let ms = m
            .tls12_extended_master_secret_sha384(&pms, &array(&hash))
            .unwrap();
        assert_eq!(ms.as_bytes()[..], expected_ms[..], "SHA2-384, {pms_len}");
        let kb = m
            .tls12_key_expansion_sha384(&ms, &array(&server), &array(&client), 256)
            .unwrap();
        assert_eq!(kb.as_bytes(), &expected_kb[..], "SHA2-384, {pms_len}");

        let [pms, hash, server, client, expected_ms, expected_kb] =
            tls12_vector("SHA2-512", pms_len);
        let ms = m
            .tls12_extended_master_secret_sha512(&pms, &array(&hash))
            .unwrap();
        assert_eq!(ms.as_bytes()[..], expected_ms[..], "SHA2-512, {pms_len}");
        let kb = m
            .tls12_key_expansion_sha512(&ms, &array(&server), &array(&client), 256)
            .unwrap();
        assert_eq!(kb.as_bytes(), &expected_kb[..], "SHA2-512, {pms_len}");
    }
    assert_eq!(vectors, 12);
}

#[test]
fn tls12_pre_master_minimum() {
    common::run_in_child("tls12_pre_master_minimum_child");
}

/// The three extended master secret methods refuse a 13-byte pre-master
/// secret with `InvalidInput` and accept 14 bytes (SP 800-131A Rev. 2,
/// Table 9).
#[test]
#[ignore = "run by tls12_pre_master_minimum in a process initialised unrestricted"]
fn tls12_pre_master_minimum_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let pms = [0x44; 14];
    let mut methods = 0;
    for len in [13, 14] {
        let expected = if len == 13 {
            Err(Error::InvalidInput)
        } else {
            Ok(())
        };
        let results: [(&str, Result<(), Error>); 3] = [
            (
                "tls12_extended_master_secret_sha256",
                m.tls12_extended_master_secret_sha256(&pms[..len], &[0x55; 32])
                    .map(drop),
            ),
            (
                "tls12_extended_master_secret_sha384",
                m.tls12_extended_master_secret_sha384(&pms[..len], &[0x55; 48])
                    .map(drop),
            ),
            (
                "tls12_extended_master_secret_sha512",
                m.tls12_extended_master_secret_sha512(&pms[..len], &[0x55; 64])
                    .map(drop),
            ),
        ];
        for (name, result) in results {
            assert_eq!(result, expected, "{name}, {len} bytes");
            methods += 1;
        }
    }
    assert_eq!(methods, 6);
}

#[test]
fn tls13_minimums() {
    common::run_in_child("tls13_minimums_child");
}

/// The four TLS 1.3 methods refuse a secret one byte shorter than the hash,
/// 31 or 47 bytes, and a `len` of 0, each with `InvalidInput`. With a secret
/// of the hash length, HKDF-Expand-Label gives one byte and Derive-Secret
/// the hash length, compared for SHA-256 with the RFC 8448 §3
/// `c hs traffic` inputs and the answers HMAC-SHA-256 gives under RFC 8446
/// §7.1 and RFC 5869 §2.3.
#[test]
#[ignore = "run by tls13_minimums in a process initialised unrestricted"]
fn tls13_minimums_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let secret = unhex(RFC8448_HANDSHAKE_SECRET);
    let hello_hash = unhex(RFC8448_HELLO_HASH);
    let (secret48, hash48) = ([0x44; 48], [0x55; 48]);
    let label = b"c hs traffic";

    let methods: [(&str, Tls13Derive<'_>); 4] = [
        ("tls13_hkdf_expand_label_sha256", &|secret_len, len| {
            m.tls13_hkdf_expand_label_sha256(&secret[..secret_len], label, &hello_hash, len)
        }),
        ("tls13_hkdf_expand_label_sha384", &|secret_len, len| {
            m.tls13_hkdf_expand_label_sha384(&secret48[..secret_len], label, &hash48, len)
        }),
        ("tls13_derive_secret_sha256", &|secret_len, len| {
            m.tls13_derive_secret_sha256(&secret[..secret_len], label, &hello_hash, len)
        }),
        ("tls13_derive_secret_sha384", &|secret_len, len| {
            m.tls13_derive_secret_sha384(&secret48[..secret_len], label, &hash48, len)
        }),
    ];
    let mut refused = 0;
    for (name, derive) in methods {
        let h = if name.ends_with("sha256") { 32 } else { 48 };
        let accepted_len = if name.contains("derive_secret") { h } else { 1 };
        assert_eq!(
            derive(h - 1, accepted_len).unwrap_err(),
            Error::InvalidInput,
            "{name}, secret {}",
            h - 1
        );
        assert_eq!(
            derive(h, 0).unwrap_err(),
            Error::InvalidInput,
            "{name}, len 0"
        );
        refused += 2;
        let out = derive(h, accepted_len).unwrap();
        assert_eq!(out.as_bytes().len(), accepted_len, "{name}");
    }
    assert_eq!(refused, 8);

    // Control: the accepted SHA-256 outputs against answers computed
    // independently for each length, which `HkdfLabel` encodes.
    let one = m
        .tls13_hkdf_expand_label_sha256(&secret, label, &hello_hash, 1)
        .unwrap();
    assert_eq!(one.as_bytes(), [0x15]);
    let full = m
        .tls13_derive_secret_sha256(&secret, label, &hello_hash, 32)
        .unwrap();
    assert_eq!(full.as_bytes(), unhex(RFC8448_C_HS_TRAFFIC));
}

#[test]
fn tls13_derive_secret_lengths() {
    common::run_in_child("tls13_derive_secret_lengths_child");
}

/// The two Derive-Secret methods refuse a `len` of 31 or 49, a transcript
/// hash of 31 bytes, and an output or transcript hash one byte either side
/// of the hash length, each with `InvalidInput` (RFC 8446 §7.1:
/// `Hash.length` over `Transcript-Hash(Messages)`).
#[test]
#[ignore = "run by tls13_derive_secret_lengths in a process initialised unrestricted"]
fn tls13_derive_secret_lengths_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let (secret, transcript) = ([0x44; 48], [0x55; 49]);
    let methods: [(&str, usize, Tls13Derive<'_>); 2] = [
        ("tls13_derive_secret_sha256", 32, &|hash_len, len| {
            m.tls13_derive_secret_sha256(&secret[..32], b"derived", &transcript[..hash_len], len)
        }),
        ("tls13_derive_secret_sha384", 48, &|hash_len, len| {
            m.tls13_derive_secret_sha384(&secret, b"derived", &transcript[..hash_len], len)
        }),
    ];
    let mut refused = 0;
    for (name, h, derive) in methods {
        let cases = [
            (h, 31),
            (h, 49),
            (31, h),
            (h, h - 1),
            (h, h + 1),
            (h - 1, h),
            (h + 1, h),
        ];
        for (hash_len, len) in cases {
            assert_eq!(
                derive(hash_len, len).unwrap_err(),
                Error::InvalidInput,
                "{name}, transcript hash {hash_len}, len {len}"
            );
            refused += 1;
        }
        // Control: both of exactly the hash length.
        assert_eq!(derive(h, h).unwrap().as_bytes().len(), h, "{name}");
    }
    assert_eq!(refused, 14);
}

/// One TLS 1.3 method called with the length of one input, the
/// secret or the transcript hash, and `len`.
type Tls13Derive<'a> = &'a dyn Fn(usize, usize) -> Result<Okm, Error>;

#[test]
fn tls_input_refusals() {
    common::run_in_child("tls_input_refusals_child");
}

/// The refusals the library makes of each method's variable-length input,
/// under a profile that admits the service: an empty pre-master secret; a
/// TLS 1.3 label that is empty or over 249 bytes, and an HKDF-Expand-Label
/// context over 255 bytes, each beside the longest accepted.
#[test]
#[ignore = "run by tls_input_refusals in a process initialised unrestricted"]
fn tls_input_refusals_child() {
    let m = init(Profile::Unrestricted).unwrap();
    let secret = [0x44; 48];
    let results: [(&str, Result<(), Error>); 7] = [
        (
            "tls12_extended_master_secret_sha256",
            m.tls12_extended_master_secret_sha256(&[], &[0x55; 32])
                .map(drop),
        ),
        (
            "tls12_extended_master_secret_sha384",
            m.tls12_extended_master_secret_sha384(&[], &[0x55; 48])
                .map(drop),
        ),
        (
            "tls12_extended_master_secret_sha512",
            m.tls12_extended_master_secret_sha512(&[], &[0x55; 64])
                .map(drop),
        ),
        (
            "tls13_hkdf_expand_label_sha256",
            m.tls13_hkdf_expand_label_sha256(&secret[..32], b"", b"", 16)
                .map(drop),
        ),
        (
            "tls13_hkdf_expand_label_sha384",
            m.tls13_hkdf_expand_label_sha384(&secret, b"", b"", 32)
                .map(drop),
        ),
        (
            "tls13_derive_secret_sha256",
            m.tls13_derive_secret_sha256(&secret[..32], b"", &[0x55; 32], 32)
                .map(drop),
        ),
        (
            "tls13_derive_secret_sha384",
            m.tls13_derive_secret_sha384(&secret, b"", &[0x55; 48], 48)
                .map(drop),
        ),
    ];
    for (name, result) in results {
        assert_eq!(result, Err(Error::InvalidInput), "{name}");
    }
    // Positive control: the same calls with a pre-master secret and a label.
    assert!(
        m.tls12_extended_master_secret_sha256(&secret, &[0x55; 32])
            .is_ok()
    );
    assert!(
        m.tls13_hkdf_expand_label_sha256(&secret[..32], b"key", b"", 16)
            .is_ok()
    );

    // The label at its RFC 8446 §7.1 bound and one byte past it, with a
    // transcript hash of the hash length for Derive-Secret; the
    // HKDF-Expand-Label context at its bound and one byte past it.
    let tls13: [(&str, Tls13Call<'_>); 4] = [
        ("tls13_hkdf_expand_label_sha256", &|label, context| {
            m.tls13_hkdf_expand_label_sha256(&secret[..32], label, context, 16)
                .map(drop)
        }),
        ("tls13_hkdf_expand_label_sha384", &|label, context| {
            m.tls13_hkdf_expand_label_sha384(&secret, label, context, 32)
                .map(drop)
        }),
        ("tls13_derive_secret_sha256", &|label, _| {
            m.tls13_derive_secret_sha256(&secret[..32], label, &[0x66; 32], 32)
                .map(drop)
        }),
        ("tls13_derive_secret_sha384", &|label, _| {
            m.tls13_derive_secret_sha384(&secret, label, &[0x66; 48], 48)
                .map(drop)
        }),
    ];
    for (name, call) in &tls13 {
        assert_eq!(call(&[b'a'; 249], b""), Ok(()), "{name}, label 249");
        assert_eq!(
            call(&[b'a'; 250], b""),
            Err(Error::InvalidInput),
            "{name}, label 250"
        );
    }
    for (name, call) in &tls13[..2] {
        assert_eq!(call(b"key", &[0x66; 255]), Ok(()), "{name}, context 255");
        assert_eq!(
            call(b"key", &[0x66; 256]),
            Err(Error::InvalidInput),
            "{name}, context 256"
        );
    }
}

/// Controls for `common::run_in_child`: it fails for a name that matches no
/// test of this binary and for a child test that fails.
#[test]
fn run_in_child_fails_for_a_missing_or_failing_child() {
    let missing = std::panic::catch_unwind(|| common::run_in_child("no_test_has_this_name"));
    assert!(missing.is_err(), "a name that matches no test");
    let failing = std::panic::catch_unwind(|| common::run_in_child("always_fails_child"));
    assert!(failing.is_err(), "a child test that fails");
}

#[test]
#[ignore = "run only by run_in_child_fails_for_a_missing_or_failing_child"]
fn always_fails_child() {
    panic!("this child fails by design");
}

/// One TLS 1.3 method called with a label and a context, which a
/// Derive-Secret call ignores.
type Tls13Call<'a> = &'a dyn Fn(&[u8], &[u8]) -> Result<(), Error>;

// ----- AES-GCM -----

// McGrew & Viega, "The Galois/Counter Mode of Operation", Appendix B, Test
// Case 15 (AES-256, 64-byte plaintext, no AAD).
const GCM256_KEY: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
const GCM_IV: &str = "cafebabefacedbaddecaf888";
const GCM_PT: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                      1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
const GCM256_CT: &str = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad";
const GCM256_TAG: &str = "b094dac5d93471bdec1a502270e3cc6c";

type GcmCase = ([u8; 32], [u8; 12], Vec<u8>, Vec<u8>, [u8; 16]);

type CcmFault<'a> = (&'a str, &'a [u8], &'a [u8], &'a [u8]);

fn gcm_inputs() -> GcmCase {
    (
        array(&common::unhex(GCM256_KEY)),
        array(&common::unhex(GCM_IV)),
        common::unhex(GCM_PT),
        common::unhex(GCM256_CT),
        array(&common::unhex(GCM256_TAG)),
    )
}

fn cnsa2_drbg(m: Module) -> Drbg {
    let mut drbg = m.drbg(DrbgKind::HmacSha512).unwrap();
    drbg.instantiate(b"gcm").unwrap();
    drbg
}

#[test]
fn aes_gcm_open_known_answer() {
    let m = module();
    let (key, iv, pt, ct, tag) = gcm_inputs();
    let key = m.aes_gcm_key(&key).unwrap();
    let mut back = vec![0u8; ct.len()];
    m.aes_gcm_open(&key, &iv, &[], &ct, &tag, &mut back)
        .unwrap();
    assert_eq!(back, pt);
    let opened = m.aes_gcm_open_vec(&key, &iv, &[], &ct, &tag).unwrap();
    assert_eq!(opened.as_bytes(), pt);
}

/// The module draws the IV, so encryption has no known answer: a sealed
/// message opens under the IV and tag returned, two seals of one plaintext
/// draw different IVs, and each seal counts once against the key.
#[test]
fn aes_gcm_seal_round_trips_under_a_drawn_iv() {
    let m = module();
    let (key, _, pt, _, _) = gcm_inputs();
    let key = m.aes_gcm_key(&key).unwrap();
    let mut drbg = cnsa2_drbg(m);
    assert_eq!(m.aes_gcm_invocations(&key), Ok(0));
    let mut ct = vec![0xAAu8; pt.len()];
    let sealed = m
        .aes_gcm_seal(&key, &mut drbg, b"aad", &pt, &mut ct)
        .unwrap();
    assert_ne!(ct, pt);
    assert_eq!(
        m.aes_gcm_open_vec(&key, &sealed.iv, b"aad", &ct, &sealed.tag)
            .unwrap()
            .as_bytes(),
        pt
    );
    let (ct2, sealed2) = m.aes_gcm_seal_vec(&key, &mut drbg, b"aad", &pt).unwrap();
    assert_ne!(sealed.iv, sealed2.iv);
    assert_ne!(ct, ct2);
    assert_eq!(m.aes_gcm_invocations(&key), Ok(2));
}

/// A key at its limit refuses the next encryption with `KeyExhausted` and
/// zeroes the output, as does a key preloaded to 2^32. Whether the refusal
/// draws from the DRBG is not observable through the crate; the
/// `oxicrypt-aes` test `gcm_key_exhausts_at_2_32` pins that no IV is drawn.
#[test]
fn aes_gcm_key_at_its_limit_is_exhausted_and_zeroes_its_output() {
    let m = module();
    let mut drbg = cnsa2_drbg(m);
    let key = m.aes_gcm_key_with_limit(&[5; 32], 1).unwrap();
    let mut ct = [0u8; 4];
    m.aes_gcm_seal(&key, &mut drbg, &[], &[1; 4], &mut ct)
        .unwrap();
    let mut ct = [0xAAu8; 4];
    assert_eq!(
        m.aes_gcm_seal(&key, &mut drbg, &[], &[1; 4], &mut ct),
        Err(Error::KeyExhausted)
    );
    assert_eq!(ct, [0; 4]);
    assert_eq!(m.aes_gcm_invocations(&key), Ok(1));

    let full = m.aes_gcm_key_with_count(&[5; 32], 1 << 32).unwrap();
    assert_eq!(m.aes_gcm_invocations(&full), Ok(1 << 32));
    let mut ct = [0xAAu8; 4];
    assert_eq!(
        m.aes_gcm_seal(&full, &mut drbg, &[], &[1; 4], &mut ct),
        Err(Error::KeyExhausted)
    );
    assert_eq!(ct, [0; 4]);
    assert_eq!(
        m.aes_gcm_key_with_count(&[5; 32], (1 << 32) + 1)
            .unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        m.aes_gcm_key_with_limit(&[5; 32], 0).unwrap_err(),
        Error::InvalidInput
    );
}

/// A key built with a share of 3 encryptions seals three times and refuses
/// the fourth with `KeyExhausted`.
#[test]
fn aes_gcm_key_with_a_share_of_3_refuses_the_fourth_seal() {
    let m = module();
    let mut drbg = cnsa2_drbg(m);
    let key = m.aes_gcm_key_with_limit(&[6; 32], 3).unwrap();
    for n in 1..=3 {
        let mut ct = [0u8; 4];
        m.aes_gcm_seal(&key, &mut drbg, &[], &[1; 4], &mut ct)
            .unwrap_or_else(|e| panic!("seal {n}: {e:?}"));
        assert_eq!(m.aes_gcm_invocations(&key), Ok(n));
    }
    let mut ct = [0xAAu8; 4];
    assert_eq!(
        m.aes_gcm_seal(&key, &mut drbg, &[], &[1; 4], &mut ct),
        Err(Error::KeyExhausted)
    );
    assert_eq!(ct, [0; 4]);
    assert_eq!(m.aes_gcm_invocations(&key), Ok(3));
}

#[test]
fn aes_key_lengths_are_16_24_or_32_and_cnsa2_refuses_aes_128_and_192() {
    let m = module();
    assert_eq!(m.aes_gcm_key(&[1; 31]).unwrap_err(), Error::InvalidInput);
    assert_eq!(m.aes_gcm_key(&[]).unwrap_err(), Error::InvalidInput);
    for k in [&[1u8; 16][..], &[1u8; 24][..]] {
        let n = k.len();
        let restricted = Err(Error::AlgorithmRestricted);
        assert_eq!(m.aes_gcm_key(k).map(drop), restricted, "{n}");
        assert_eq!(m.aes_gcm_key_with_count(k, 0).map(drop), restricted, "{n}");
        assert_eq!(m.aes_gcm_key_with_limit(k, 1).map(drop), restricted, "{n}");
        assert_eq!(m.aes_ccm_key(k, 16).map(drop), restricted, "{n}");
        assert_eq!(
            m.aes_ccm_key_with_count(k, 16, 0).map(drop),
            restricted,
            "{n}"
        );
        assert_eq!(m.aes_cbc_key(k).map(drop), restricted, "{n}");
        assert_eq!(m.aes_ctr_key(k).map(drop), restricted, "{n}");
        assert_eq!(m.aes_kw_key(k).map(drop), restricted, "{n}");
        assert_eq!(m.aes_cmac_key(k, 16).map(drop), restricted, "{n}");
    }
    // XTS-AES-128, whose key is two AES-128 keys.
    let xts_128 = [[1u8; 16], [2; 16]].concat();
    assert_eq!(
        m.aes_xts_key(&xts_128, 16).map(drop),
        Err(Error::AlgorithmRestricted)
    );
}

#[test]
fn aes_gcm_seal_refuses_an_uninstantiated_drbg() {
    let m = module();
    let key = m.aes_gcm_key(&[1; 32]).unwrap();
    let mut never = m.drbg(DrbgKind::HmacSha512).unwrap();
    let mut ct = [0xAAu8; 4];
    assert_eq!(
        m.aes_gcm_seal(&key, &mut never, &[], &[1; 4], &mut ct),
        Err(Error::Uninstantiated)
    );
    assert_eq!(ct, [0; 4]);
}

#[test]
fn aes_gcm_tag_mismatch_wipes_the_output() {
    let m = module();
    let (key, iv, _, ct, mut tag) = gcm_inputs();
    let key = m.aes_gcm_key(&key).unwrap();
    tag[15] ^= 0x01;
    let mut out = vec![0xAAu8; ct.len()];
    assert_eq!(
        m.aes_gcm_open(&key, &iv, &[], &ct, &tag, &mut out),
        Err(Error::TagMismatch)
    );
    assert!(out.iter().all(|b| *b == 0), "plaintext_out not zeroized");
}

#[test]
fn aes_gcm_length_mismatch_is_refused_before_the_call() {
    let m = module();
    let (key, iv, pt, ct, tag) = gcm_inputs();
    let key = m.aes_gcm_key(&key).unwrap();
    let mut drbg = cnsa2_drbg(m);
    let mut short = vec![0xAAu8; pt.len() - 1];
    assert_eq!(
        m.aes_gcm_seal(&key, &mut drbg, &[], &pt, &mut short),
        Err(Error::LengthMismatch)
    );
    assert!(short.iter().all(|b| *b == 0));
    assert_eq!(
        m.aes_gcm_invocations(&key),
        Ok(0),
        "refused before the call"
    );
    let mut long = vec![0xAAu8; ct.len() + 1];
    assert_eq!(
        m.aes_gcm_open(&key, &iv, &[], &ct, &tag, &mut long),
        Err(Error::LengthMismatch)
    );
    assert!(long.iter().all(|b| *b == 0));
}

/// The direction in which a missing check would let the library write past
/// the caller's slice: an output shorter than the input. A guard byte after
/// the sub-slice must be untouched.
#[test]
fn aes_gcm_short_output_is_refused_and_nothing_past_it_is_written() {
    let m = module();
    let (key, iv, pt, ct, tag) = gcm_inputs();
    let key = m.aes_gcm_key(&key).unwrap();
    let mut drbg = cnsa2_drbg(m);

    let mut buf = vec![0xAAu8; ct.len()];
    let (head, guard) = buf.split_at_mut(ct.len() - 1);
    assert_eq!(
        m.aes_gcm_open(&key, &iv, &[], &ct, &tag, head),
        Err(Error::LengthMismatch)
    );
    assert!(head.iter().all(|b| *b == 0));
    assert_eq!(guard, [0xAA]);

    let mut buf = vec![0xAAu8; pt.len()];
    let (head, guard) = buf.split_at_mut(pt.len() - 1);
    assert_eq!(
        m.aes_gcm_seal(&key, &mut drbg, &[], &pt, head),
        Err(Error::LengthMismatch)
    );
    assert_eq!(guard, [0xAA]);

    // The other direction: an output longer than the input.
    let mut long = vec![0xAAu8; pt.len() + 1];
    assert_eq!(
        m.aes_gcm_seal(&key, &mut drbg, &[], &pt, &mut long),
        Err(Error::LengthMismatch)
    );
}

/// A reserved, read-only mapping of `len` zero pages that is never touched,
/// so nothing is committed. Unmapped when dropped.
#[cfg(target_os = "linux")]
struct Reserved {
    base: *mut core::ffi::c_void,
    len: usize,
}

#[cfg(target_os = "linux")]
mod reserve {
    use core::ffi::{c_int, c_long, c_void};
    unsafe extern "C" {
        pub(crate) fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            off: c_long,
        ) -> *mut c_void;
        pub(crate) fn munmap(addr: *mut c_void, len: usize) -> c_int;
    }
}

#[cfg(target_os = "linux")]
impl Reserved {
    fn new(len: usize) -> Self {
        const PROT_READ: core::ffi::c_int = 1;
        const MAP_PRIVATE: core::ffi::c_int = 0x02;
        const MAP_ANONYMOUS: core::ffi::c_int = 0x20;
        const MAP_NORESERVE: core::ffi::c_int = 0x4000;
        // SAFETY: an anonymous private mapping; the result is checked below.
        let base = unsafe {
            reserve::mmap(
                core::ptr::null_mut(),
                len,
                PROT_READ,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                -1,
                0,
            )
        };
        assert_ne!(base as isize, -1, "mmap of a reserved region failed");
        Self { base, len }
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping is `len` readable bytes and lives as long as
        // `self`.
        unsafe { core::slice::from_raw_parts(self.base.cast::<u8>(), self.len) }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Reserved {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the region `new` mapped, no longer borrowed.
        unsafe { reserve::munmap(self.base, self.len) };
    }
}

/// One byte over the SP 800-38D payload limit, 2^36 − 32 bytes.
#[cfg(target_os = "linux")]
const OVER_THE_LIMIT: usize = (1 << 36) - 31;

/// An output of another length than the input is `LengthMismatch`, whether or
/// not the input is over the SP 800-38D payload limit, which the library
/// applies. The output is zeroed.
#[cfg(target_os = "linux")]
#[test]
fn aes_gcm_output_length_is_checked_before_the_payload_limit() {
    let huge = Reserved::new(OVER_THE_LIMIT);
    let m = module();
    let key = m.aes_gcm_key(&[3; 32]).unwrap();
    let mut drbg = cnsa2_drbg(m);
    let mut out = [0xAAu8; 1];
    let seal = m.aes_gcm_seal(&key, &mut drbg, &[], huge.bytes(), &mut out);
    assert_eq!(seal, Err(Error::LengthMismatch));
    assert_eq!(out, [0]);
    let mut out = [0xAAu8; 1];
    let open = m.aes_gcm_open(&key, &[1; 12], &[], huge.bytes(), &[0; 16], &mut out);
    assert_eq!(open, Err(Error::LengthMismatch));
    assert_eq!(out, [0]);
}

/// The `Vec` forms refuse an over-limit input before allocating its output,
/// which would otherwise be a 64 GiB allocation.
#[cfg(target_os = "linux")]
#[test]
fn aes_gcm_vec_forms_refuse_over_the_limit_before_allocating() {
    let huge = Reserved::new(OVER_THE_LIMIT);
    let m = module();
    let key = m.aes_gcm_key(&[3; 32]).unwrap();
    let mut drbg = cnsa2_drbg(m);
    assert_eq!(
        m.aes_gcm_seal_vec(&key, &mut drbg, &[], huge.bytes()),
        Err(Error::InvalidPayloadLength)
    );
    assert_eq!(
        m.aes_gcm_open_vec(&key, &[1; 12], &[], huge.bytes(), &[0; 16])
            .unwrap_err(),
        Error::InvalidPayloadLength
    );
}

#[test]
fn handle_debug_prints_only_the_type_name() {
    let m = module();
    let k = [1u8; 32];
    assert_eq!(format!("{:?}", m.aes_gcm_key(&k).unwrap()), "AesGcmKey");
    assert_eq!(format!("{:?}", m.aes_ccm_key(&k, 16).unwrap()), "AesCcmKey");
    assert_eq!(format!("{:?}", m.aes_cbc_key(&k).unwrap()), "AesCbcKey");
    assert_eq!(format!("{:?}", m.aes_ctr_key(&k).unwrap()), "AesCtrKey");
    let two_keys = [[1u8; 32], [2; 32]].concat();
    assert_eq!(
        format!("{:?}", m.aes_xts_key(&two_keys, 16).unwrap()),
        "AesXtsKey"
    );
    assert_eq!(format!("{:?}", m.aes_kw_key(&k).unwrap()), "AesKwKey");
    assert_eq!(
        format!("{:?}", m.aes_cmac_key(&k, 16).unwrap()),
        "AesCmacKey"
    );
    assert_eq!(
        format!("{:?}", m.drbg(DrbgKind::HmacSha512).unwrap()),
        "Drbg"
    );
}

/// One key on four threads, each with its own DRBG: every seal opens, and
/// the key's count is the number of seals.
#[test]
fn aes_gcm_key_is_shared_across_threads() {
    let m = module();
    let (key, _, pt, _, _) = gcm_inputs();
    let key = std::sync::Arc::new(m.aes_gcm_key(&key).unwrap());
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let (key, pt) = (key.clone(), pt.clone());
            std::thread::spawn(move || {
                let mut drbg = cnsa2_drbg(m);
                let (ct, sealed) = m.aes_gcm_seal_vec(&key, &mut drbg, &[], &pt).unwrap();
                m.aes_gcm_open_vec(&key, &sealed.iv, &[], &ct, &sealed.tag)
                    .unwrap()
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap().as_bytes(), pt);
    }
    assert_eq!(m.aes_gcm_invocations(&key), Ok(4));
}

// ----- the other AES modes, AES-256 -----

// SP 800-38A Appendix F: the plaintext of F.2.5 and F.5.5, the key of both,
// the CBC IV of F.2.5 and the initial counter block of F.5.5.
const SP38A_PT: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
                        30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const SP38A_KEY256: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
const CBC_IV: &str = "000102030405060708090a0b0c0d0e0f";
const CBC256_CT: &str = "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d\
                         39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b";
const CTR_ICB: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
const CTR256_CT: &str = "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5\
                         2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6";

#[test]
fn aes_cbc_known_answer_both_ways() {
    let m = module();
    let key = m.aes_cbc_key(&common::unhex(SP38A_KEY256)).unwrap();
    let (iv, pt, ct) = (
        array(&common::unhex(CBC_IV)),
        common::unhex(SP38A_PT),
        common::unhex(CBC256_CT),
    );
    let mut out = vec![0u8; pt.len()];
    m.aes_cbc_encrypt(&key, &iv, &pt, &mut out).unwrap();
    assert_eq!(out, ct);
    m.aes_cbc_decrypt(&key, &iv, &ct, &mut out).unwrap();
    assert_eq!(out, pt);

    let mut short = vec![0xAAu8; pt.len() - 16];
    assert_eq!(
        m.aes_cbc_encrypt(&key, &iv, &pt, &mut short),
        Err(Error::LengthMismatch)
    );
    assert!(short.iter().all(|b| *b == 0));
    let mut out = [0xAAu8; 15];
    assert_eq!(
        m.aes_cbc_encrypt(&key, &iv, &[1; 15], &mut out),
        Err(Error::NotBlockAligned)
    );
    assert_eq!(out, [0; 15]);
    assert_eq!(
        m.aes_cbc_encrypt(&key, &iv, &[], &mut []),
        Err(Error::InvalidPayloadLength)
    );
    assert_eq!(
        m.aes_cbc_decrypt(&key, &iv, &[], &mut []),
        Err(Error::InvalidPayloadLength)
    );
}

#[test]
fn aes_ctr_known_answer_both_ways() {
    let m = module();
    let key = m.aes_ctr_key(&common::unhex(SP38A_KEY256)).unwrap();
    let (icb, pt, ct) = (
        array(&common::unhex(CTR_ICB)),
        common::unhex(SP38A_PT),
        common::unhex(CTR256_CT),
    );
    let mut out = vec![0u8; pt.len()];
    m.aes_ctr(&key, &icb, &pt, &mut out).unwrap();
    assert_eq!(out, ct);
    m.aes_ctr(&key, &icb, &ct, &mut out).unwrap();
    assert_eq!(out, pt);
    let mut long = vec![0xAAu8; pt.len() + 1];
    assert_eq!(
        m.aes_ctr(&key, &icb, &pt, &mut long),
        Err(Error::LengthMismatch)
    );
    assert!(long.iter().all(|b| *b == 0));
    let mut buf = vec![0xAAu8; pt.len()];
    let (head, guard) = buf.split_at_mut(pt.len() - 1);
    assert_eq!(m.aes_ctr(&key, &icb, &pt, head), Err(Error::LengthMismatch));
    assert!(head.iter().all(|b| *b == 0));
    assert_eq!(guard, [0xAA]);
}

// NIST CAVP CCMVS VPT256.rsp, [Alen = 32, Nlen = 13, Tlen = 16, Plen = 16],
// Count = 160; CT is the ciphertext followed by the tag.
const CCM256_KEY: &str = "ee8ce187169779d13e443d6428e38b38b55dfb90f0228a8a4e62f8f535806e62";
const CCM256_NONCE: &str = "121642c4218b391c98e6269c8a";
const CCM256_AAD: &str = "718d13e47522ac4cdf3f828063980b6d452fcdcd6e1a1904bf87f548a5fd5a05";
const CCM256_PT: &str = "d15f98f2c6d670f55c78a06648332bc9";
const CCM256_CT: &str = "cc17bf8794c843457d899391898ed22a6f9d28fcb64234e1cd793c4144f1da50";

#[test]
fn aes_ccm_known_answer_both_ways() {
    let m = module();
    let key = m.aes_ccm_key(&common::unhex(CCM256_KEY), 16).unwrap();
    assert_eq!(key.tag_len(), 16);
    let (nonce, aad, pt) = (
        common::unhex(CCM256_NONCE),
        common::unhex(CCM256_AAD),
        common::unhex(CCM256_PT),
    );
    let expected = common::unhex(CCM256_CT);
    let (ct, tag) = expected.split_at(pt.len());
    let (mut ct_out, mut tag_out) = (vec![0u8; pt.len()], [0u8; 16]);
    m.aes_ccm_seal(&key, &nonce, &aad, &pt, &mut ct_out, &mut tag_out)
        .unwrap();
    assert_eq!(ct_out, ct);
    assert_eq!(tag_out, tag);
    let mut back = vec![0u8; ct.len()];
    m.aes_ccm_open(&key, &nonce, &aad, ct, tag, &mut back)
        .unwrap();
    assert_eq!(back, pt);
    assert!(m.aes_ccm_invocations(&key).unwrap() > 0);

    let mut flipped = tag.to_vec();
    flipped[0] ^= 1;
    let mut out = vec![0xAAu8; ct.len()];
    assert_eq!(
        m.aes_ccm_open(&key, &nonce, &aad, ct, &flipped, &mut out),
        Err(Error::TagMismatch)
    );
    assert!(out.iter().all(|b| *b == 0));
    let mut out = vec![0xAAu8; ct.len()];
    assert_eq!(
        m.aes_ccm_open(&key, &nonce, &aad, ct, &tag[..8], &mut out),
        Err(Error::InvalidTagLength)
    );
    assert!(out.iter().all(|b| *b == 0));
    assert_eq!(
        m.aes_ccm_open(&key, &nonce[..6], &aad, ct, tag, &mut out),
        Err(Error::TagMismatch)
    );
    let mut short_tag = [0xAAu8; 8];
    assert_eq!(
        m.aes_ccm_seal(&key, &nonce, &aad, &pt, &mut ct_out, &mut short_tag),
        Err(Error::LengthMismatch)
    );
    assert_eq!(short_tag, [0; 8]);
    assert_eq!(
        m.aes_ccm_seal(&key, &nonce[..6], &aad, &pt, &mut ct_out, &mut tag_out),
        Err(Error::InvalidNonceLength)
    );
    assert_eq!(tag_out, [0; 16]);
    assert_eq!(m.aes_ccm_key(&[1; 32], 9).unwrap_err(), Error::InvalidInput);
}

/// A CCM tag slice of another length than the key's is refused with
/// `InvalidTagLength`, shorter or longer, and the output is zeroed.
#[test]
fn aes_ccm_open_tag_of_another_length_is_invalid_tag_length() {
    let m = module();
    let key = m.aes_ccm_key(&common::unhex(CCM256_KEY), 16).unwrap();
    let (nonce, aad) = (common::unhex(CCM256_NONCE), common::unhex(CCM256_AAD));
    let expected = common::unhex(CCM256_CT);
    let (ct, tag) = expected.split_at(expected.len() - 16);
    for len in [0, 4, 15, 17] {
        let mut wrong = tag.to_vec();
        wrong.resize(len, 0);
        let mut out = vec![0xAAu8; ct.len()];
        assert_eq!(
            m.aes_ccm_open(&key, &nonce, &aad, ct, &wrong, &mut out),
            Err(Error::InvalidTagLength),
            "tag of {len} bytes"
        );
        assert!(out.iter().all(|b| *b == 0), "tag of {len} bytes");
    }
}

/// Each input the library refuses on a CCM decryption is reported as one
/// error, `TagMismatch`: a nonce length outside 7 to 13, a ciphertext one
/// byte short, and a tag with one bit flipped. The output is zeroed each
/// time, and the unaltered inputs open.
#[test]
fn aes_ccm_open_reports_each_refusal_as_tag_mismatch() {
    let m = module();
    let key = m.aes_ccm_key(&common::unhex(CCM256_KEY), 16).unwrap();
    let (nonce, aad, pt) = (
        common::unhex(CCM256_NONCE),
        common::unhex(CCM256_AAD),
        common::unhex(CCM256_PT),
    );
    let expected = common::unhex(CCM256_CT);
    let (ct, tag) = expected.split_at(pt.len());
    let mut flipped = tag.to_vec();
    flipped[15] ^= 0x80;
    let short = &ct[..ct.len() - 1];
    let cases: [CcmFault<'_>; 3] = [
        ("a 6-byte nonce", &nonce[..6], ct, tag),
        ("a short ciphertext", &nonce, short, tag),
        ("a flipped tag", &nonce, ct, &flipped),
    ];
    for (name, n, c, t) in cases {
        let mut out = vec![0xAAu8; c.len()];
        assert_eq!(
            m.aes_ccm_open(&key, n, &aad, c, t, &mut out),
            Err(Error::TagMismatch),
            "{name}"
        );
        assert!(out.iter().all(|b| *b == 0), "{name}");
    }
    let mut back = vec![0u8; ct.len()];
    m.aes_ccm_open(&key, &nonce, &aad, ct, tag, &mut back)
        .unwrap();
    assert_eq!(back, pt);
}

#[test]
fn aes_ccm_count_is_preloaded_and_bounded() {
    let m = module();
    let key = m.aes_ccm_key_with_count(&[2; 32], 8, 1 << 61).unwrap();
    assert_eq!(key.tag_len(), 8);
    assert_eq!(m.aes_ccm_invocations(&key), Ok(1 << 61));
    let (mut ct, mut tag) = ([0xAAu8; 4], [0xAAu8; 8]);
    assert_eq!(
        m.aes_ccm_seal(&key, &[0; 13], &[], &[1; 4], &mut ct, &mut tag),
        Err(Error::KeyExhausted)
    );
    assert_eq!((ct, tag), ([0; 4], [0; 8]));
    assert_eq!(
        m.aes_ccm_key_with_count(&[2; 32], 8, (1 << 61) + 1)
            .unwrap_err(),
        Error::InvalidInput
    );
}

// RFC 3394 §4.6: a 256-bit KEK wrapping 256 bits of key data.
const KW_KEK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const KW_PT: &str = "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f";
const KW_CT: &str =
    "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21";

#[test]
fn aes_kw_known_answer_both_ways() {
    let m = module();
    let key = m.aes_kw_key(&common::unhex(KW_KEK)).unwrap();
    let (pt, ct) = (common::unhex(KW_PT), common::unhex(KW_CT));
    let mut wrapped = vec![0u8; pt.len() + 8];
    m.aes_kw_wrap(&key, &pt, &mut wrapped).unwrap();
    assert_eq!(wrapped, ct);
    let mut unwrapped = vec![0u8; ct.len() - 8];
    m.aes_kw_unwrap(&key, &ct, &mut unwrapped).unwrap();
    assert_eq!(unwrapped, pt);

    let mut bad = ct.clone();
    bad[0] ^= 1;
    let mut out = vec![0xAAu8; ct.len() - 8];
    assert_eq!(
        m.aes_kw_unwrap(&key, &bad, &mut out),
        Err(Error::TagMismatch)
    );
    assert!(out.iter().all(|b| *b == 0));
    let mut out = vec![0xAAu8; pt.len()];
    assert_eq!(
        m.aes_kw_wrap(&key, &pt, &mut out),
        Err(Error::LengthMismatch)
    );
    assert!(out.iter().all(|b| *b == 0));
    assert_eq!(
        m.aes_kw_unwrap(&key, &[0; 4], &mut []),
        Err(Error::LengthMismatch)
    );
}

// NIST ACVP-Server ACVP-AES-KW-1.0, tgId 31, tcId 3001 (`kwCipher: inverse`,
// `keyLen: 256`, `payloadLen: 832`).
const KW_INV_KEY: &str = "e66fd4b07c5a06e1200862cc8fddd8b0ca28eba5cab639891c8ac47597a1aa36";
const KW_INV_PT: &str = "96427f1babafdddc46125c9474757dae6896339c36185619f42730cd9c3630a4\
                         fd61bf1ce8920158d24b91747679517be721601d397133555f68adac08af28d8\
                         86d20dc5f165cfc9b46c0e696eb581a1d4387cc40eb6770b27b082b85bb5c4e0\
                         b50029f71b25b464";
const KW_INV_CT: &str = "ef71f30ebf5694ec2bd4bbe215ff77a0002bbb0e63b675f4ff83f3f93bb8f766\
                         3e89288560496130129b16c434ecee69b0710dbbff37ba86421c59c9bb780d3e\
                         2d4183b6fc5a820c96c319fbc775147f0055fd887a61f1a78d026ce31143714b\
                         d78432232158dc58b73df36341d8d726";

// NIST ACVP-Server ACVP-AES-KWP-1.0, tgId 21, tcId 2001 (`kwCipher: inverse`,
// `keyLen: 256`, `payloadLen: 656`).
const KWP_INV_KEY: &str = "63a9a46618a7d6f198c772764010a6fe9e1270e2469c98a115ca8467ec8e80f0";
const KWP_INV_PT: &str = "b5ef66688fa02bccdfa25cf273355985617bce110771056da0b57016cf3320cf\
                          6111450652154bbe210d91a2ec53517538eefcafb2dd90fbf5b97dda5f4cda71\
                          454946c5ab92745d2b81ee986cfb261d90d0";
const KWP_INV_CT: &str = "f1a5d99082f974de12c09de3c83aa3534e357fb891f74ced88e5b91e49f8b0f1\
                          346d64044b95bb55fe2d70c0c93b33b954d7ffd049585d69abe4cbc79138d106\
                          c8fcc98591fb4efe87edc9e82bfd6424cef1ffab8fc115deaaeb08d8621166e8";

#[test]
fn aes_kw_inverse_known_answer_both_ways() {
    let m = module();
    let key = m.aes_kw_key(&common::unhex(KW_INV_KEY)).unwrap();
    let (pt, ct) = (common::unhex(KW_INV_PT), common::unhex(KW_INV_CT));
    let mut wrapped = vec![0u8; pt.len() + 8];
    m.aes_kw_wrap_inverse(&key, &pt, &mut wrapped).unwrap();
    assert_eq!(wrapped, ct);
    let mut unwrapped = vec![0u8; ct.len() - 8];
    m.aes_kw_unwrap_inverse(&key, &ct, &mut unwrapped).unwrap();
    assert_eq!(unwrapped, pt);
}

#[test]
fn aes_kwp_inverse_known_answer_both_ways() {
    let m = module();
    let key = m.aes_kw_key(&common::unhex(KWP_INV_KEY)).unwrap();
    let (pt, ct) = (common::unhex(KWP_INV_PT), common::unhex(KWP_INV_CT));
    let mut wrapped = vec![0u8; ct.len()];
    let n = m.aes_kwp_wrap_inverse(&key, &pt, &mut wrapped).unwrap();
    assert_eq!(&wrapped[..n], ct.as_slice());
    let mut unwrapped = vec![0u8; ct.len()];
    let k = m.aes_kwp_unwrap_inverse(&key, &ct, &mut unwrapped).unwrap();
    assert_eq!(&unwrapped[..k], pt.as_slice());
}

/// The inverse-cipher variants round-trip, and differ from the forward
/// variants under one key.
#[test]
fn aes_kw_and_kwp_inverse_round_trip() {
    let m = module();
    let key = m.aes_kw_key(&common::unhex(KW_KEK)).unwrap();
    let pt = common::unhex(KW_PT);
    let (mut fwd, mut inv) = (vec![0u8; pt.len() + 8], vec![0u8; pt.len() + 8]);
    m.aes_kw_wrap(&key, &pt, &mut fwd).unwrap();
    m.aes_kw_wrap_inverse(&key, &pt, &mut inv).unwrap();
    assert_ne!(fwd, inv);
    let mut back = vec![0u8; pt.len()];
    m.aes_kw_unwrap_inverse(&key, &inv, &mut back).unwrap();
    assert_eq!(back, pt);
    assert_eq!(
        m.aes_kw_unwrap_inverse(&key, &fwd, &mut back),
        Err(Error::TagMismatch)
    );

    let mut wrapped = [0u8; 48];
    let n = m
        .aes_kwp_wrap_inverse(&key, &pt[..20], &mut wrapped)
        .unwrap();
    assert_eq!(n, 32);
    let mut back = [0u8; 32];
    let k = m
        .aes_kwp_unwrap_inverse(&key, &wrapped[..n], &mut back)
        .unwrap();
    assert_eq!(&back[..k], &pt[..20]);
}

// AES-256 CMACs of the first 16 and the first 40 bytes of the SP 800-38A
// plaintext. The first is NIST's CMAC-AES256 Example #2. No published
// source is recorded for the second.
const CMAC256_TAG_128: &str = "28a7023f452e8f82bd4bf28d8c37c35c";
const CMAC256_TAG_320: &str = "aaf3d8f1de5640c232f5b169b9c911e6";

#[test]
fn aes_cmac_known_answers_and_verify() {
    let m = module();
    let key = m.aes_cmac_key(&common::unhex(SP38A_KEY256), 16).unwrap();
    assert_eq!(key.mac_len(), 16);
    let msg = common::unhex(SP38A_PT);
    for (len, tag) in [(16, CMAC256_TAG_128), (40, CMAC256_TAG_320)] {
        let mut mac = [0u8; 16];
        m.aes_cmac(&key, &msg[..len], &mut mac).unwrap();
        assert_eq!(mac.as_slice(), common::unhex(tag), "Mlen = {}", len * 8);
        assert_eq!(m.aes_cmac_verify(&key, &msg[..len], &mac), Ok(()));
        mac[15] ^= 1;
        assert_eq!(
            m.aes_cmac_verify(&key, &msg[..len], &mac),
            Err(Error::TagMismatch)
        );
    }
    let mut short = [0xAAu8; 8];
    assert_eq!(
        m.aes_cmac(&key, &msg, &mut short),
        Err(Error::LengthMismatch)
    );
    assert_eq!(short, [0; 8]);
    assert_eq!(
        m.aes_cmac_verify(&key, &msg[..16], &common::unhex(CMAC256_TAG_128)[..8]),
        Err(Error::InvalidTagLength)
    );
    // A truncated MAC is the leading bytes of the full one (SP 800-38B §6.2).
    let short_key = m.aes_cmac_key(&common::unhex(SP38A_KEY256), 8).unwrap();
    let mut mac = [0u8; 8];
    m.aes_cmac(&short_key, &msg[..16], &mut mac).unwrap();
    assert_eq!(mac.as_slice(), &common::unhex(CMAC256_TAG_128)[..8]);
}

// ----- the DRBGs under CNSA 2.0 -----

#[test]
fn drbgs_below_cnsa2_are_restricted() {
    let m = module();
    for kind in [
        DrbgKind::HmacSha256,
        DrbgKind::HashSha256,
        DrbgKind::CtrAes128,
        DrbgKind::CtrAes192,
    ] {
        let mut drbg = m.drbg(kind).unwrap();
        assert_eq!(
            drbg.instantiate(&[]),
            Err(Error::AlgorithmRestricted),
            "{kind:?}"
        );
        assert_eq!(
            drbg.strength_bits(),
            Err(Error::AlgorithmRestricted),
            "{kind:?}"
        );
    }
    for kind in [
        DrbgKind::HmacSha384,
        DrbgKind::HmacSha512,
        DrbgKind::HashSha384,
        DrbgKind::HashSha512,
        DrbgKind::CtrAes256,
    ] {
        let mut drbg = m.drbg(kind).unwrap();
        drbg.instantiate(b"cnsa2").unwrap();
        let mut out = [0u8; 48];
        drbg.generate(&[], &mut out).unwrap();
        assert_eq!(drbg.strength_bits(), Ok(256), "{kind:?}");
    }
}

// ----- ML-DSA-87 -----

const KEYGEN: (&str, &str) = ("ML-DSA-keyGen-FIPS204", "kat-slice.json");
const SIGGEN: (&str, &str) = ("ML-DSA-sigGen-FIPS204", "kat-slice.json");

/// ACVP ML-DSA-keyGen-FIPS204, ML-DSA-87, tgId 3, tcId 51.
fn dsa_keygen_vector() -> (MlDsa87Seed, Vec<u8>, Vec<u8>) {
    let seed = MlDsa87Seed::from_bytes(&array(&acvp(KEYGEN.0, KEYGEN.1, 51, "seed")));
    (
        seed,
        acvp(KEYGEN.0, KEYGEN.1, 51, "pk"),
        acvp(KEYGEN.0, KEYGEN.1, 51, "sk"),
    )
}

#[test]
fn ml_dsa_87_expand_key_known_answer() {
    let m = module();
    let (seed, expected_public, expected_secret) = dsa_keygen_vector();
    let (public, secret) = m.ml_dsa_87_expand_key(&seed).unwrap();
    assert_eq!(public.as_slice(), expected_public.as_slice());
    assert_eq!(secret.as_bytes().as_slice(), expected_secret.as_slice());
}

#[test]
fn ml_dsa_87_keygen_round_trips() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    let (pk, sk) = m.ml_dsa_87_keygen(&mut rbg).unwrap();
    let sig = m.ml_dsa_87_sign(&sk, b"message", b"ctx").unwrap();
    assert_eq!(m.ml_dsa_87_verify(&pk, b"message", b"ctx", &sig), Ok(()));

    let (other, _) = m.ml_dsa_87_keygen(&mut rbg).unwrap();
    assert_ne!(other, pk, "a second key generation draws a fresh seed");
    assert_eq!(
        m.ml_dsa_87_verify(&other, b"message", b"ctx", &sig),
        Err(Error::SignatureInvalid)
    );
}

#[test]
fn ml_dsa_87_keygen_with_seed_is_reproduced_by_expand_key() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    let (pk, sk, seed) = m.ml_dsa_87_keygen_with_seed(&mut rbg).unwrap();
    assert_ne!(seed.as_bytes(), &[0; 32]);
    let expanded = m.ml_dsa_87_expand_key(&seed).unwrap();
    assert_eq!(expanded.0, pk);
    assert_eq!(expanded.1.as_bytes(), sk.as_bytes());
}

#[test]
fn ml_dsa_87_keygen_refuses_an_uninstantiated_drbg() {
    let m = module();
    let mut rbg = m.drbg(DrbgKind::HmacSha384).unwrap();
    assert_eq!(
        m.ml_dsa_87_keygen(&mut rbg).unwrap_err(),
        Error::Uninstantiated
    );
}

#[test]
fn ml_kem_1024_keygen_and_encapsulate_refuse_an_uninstantiated_drbg() {
    let m = module();
    let mut rbg = m.drbg(DrbgKind::HmacSha384).unwrap();
    assert_eq!(
        m.ml_kem_1024_keygen(&mut rbg).unwrap_err(),
        Error::Uninstantiated
    );
    let ek: [u8; 1568] = array(&acvp(KEM_ENCAP.0, KEM_ENCAP.1, 51, "ek"));
    assert_eq!(
        m.ml_kem_1024_encapsulate(&ek, &mut rbg).unwrap_err(),
        Error::Uninstantiated
    );
}

#[test]
fn ml_dsa_87_sign_known_answer() {
    let m = module();
    // ACVP ML-DSA-sigGen-FIPS204, ML-DSA-87, tgId 5 (external interface,
    // pure, deterministic), tcId 73, empty context.
    let sk = MlDsa87SecretKey::from_bytes(&array(&acvp(SIGGEN.0, SIGGEN.1, 73, "sk")));
    let msg = acvp(SIGGEN.0, SIGGEN.1, 73, "message");
    let expected = acvp(SIGGEN.0, SIGGEN.1, 73, "signature");
    let sig = m.ml_dsa_87_sign(&sk, &msg, &[]).unwrap();
    assert_eq!(sig.as_slice(), expected.as_slice());
}

#[test]
fn ml_dsa_87_verify_accepts_and_refuses() {
    let m = module();
    let (seed, pk, _) = dsa_keygen_vector();
    let pk: [u8; 2592] = array(&pk);
    let (_, sk) = m.ml_dsa_87_expand_key(&seed).unwrap();
    let sig = m.ml_dsa_87_sign(&sk, b"message", b"ctx").unwrap();
    assert_eq!(m.ml_dsa_87_verify(&pk, b"message", b"ctx", &sig), Ok(()));

    assert_eq!(
        m.ml_dsa_87_verify(&pk, b"messagf", b"ctx", &sig),
        Err(Error::SignatureInvalid)
    );
    assert_eq!(
        m.ml_dsa_87_verify(&pk, b"message", b"", &sig),
        Err(Error::SignatureInvalid)
    );
    let mut flipped = sig;
    flipped[100] ^= 0x01;
    assert_eq!(
        m.ml_dsa_87_verify(&pk, b"message", b"ctx", &flipped),
        Err(Error::SignatureInvalid)
    );

    // A full-length signature that does not decode: the hint section (the
    // last ω + k = 75 + 8 bytes) holds counts above ω, which FIPS 204
    // Algorithm 21 (HintBitUnpack) rejects.
    let mut malformed = sig;
    malformed[4627 - 83..].fill(0xFF);
    assert_eq!(
        m.ml_dsa_87_verify(&pk, b"message", b"ctx", &malformed),
        Err(Error::SignatureInvalid)
    );
}

#[test]
fn ml_dsa_87_context_bound_is_the_librarys() {
    let m = module();
    let (seed, _, _) = dsa_keygen_vector();
    let (_, sk) = m.ml_dsa_87_expand_key(&seed).unwrap();
    assert_eq!(ML_DSA_MAX_CONTEXT_LEN, 255);
    assert!(
        m.ml_dsa_87_sign(&sk, b"m", &[0; ML_DSA_MAX_CONTEXT_LEN])
            .is_ok()
    );
    assert_eq!(
        m.ml_dsa_87_sign(&sk, b"m", &[0; ML_DSA_MAX_CONTEXT_LEN + 1])
            .unwrap_err(),
        Error::InvalidInput
    );
}

// ----- ML-KEM-1024 -----

const KEM_KEYGEN: (&str, &str) = ("ML-KEM-keyGen-FIPS203", "kat-slice.json");
const KEM_ENCAP: (&str, &str) = ("ML-KEM-encapDecap-FIPS203", "kat-slice.json");
const KEM_DECAP: (&str, &str) = ("ML-KEM-encapDecap-FIPS203", "cast-slice.json");

#[test]
fn ml_kem_1024_expand_key_known_answer() {
    let m = module();
    // ACVP ML-KEM-keyGen-FIPS203, ML-KEM-1024, tgId 3, tcId 51.
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&acvp(KEM_KEYGEN.0, KEM_KEYGEN.1, 51, "d"));
    seed[32..].copy_from_slice(&acvp(KEM_KEYGEN.0, KEM_KEYGEN.1, 51, "z"));
    let (ek, dk) = m
        .ml_kem_1024_expand_key(&MlKem1024Seed::from_bytes(&seed))
        .unwrap();
    assert_eq!(ek.as_slice(), acvp(KEM_KEYGEN.0, KEM_KEYGEN.1, 51, "ek"));
    assert_eq!(
        dk.as_bytes().as_slice(),
        acvp(KEM_KEYGEN.0, KEM_KEYGEN.1, 51, "dk")
    );
}

#[test]
fn ml_kem_1024_encapsulates_to_a_published_key_pair() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    // ACVP ML-KEM-encapDecap-FIPS203, ML-KEM-1024 encapsulation, tgId 3,
    // tcId 51; `m` is drawn by the module, so the vector gives the pair and
    // its decapsulation is the expected secret.
    let ek: [u8; 1568] = array(&acvp(KEM_ENCAP.0, KEM_ENCAP.1, 51, "ek"));
    let dk =
        MlKem1024DecapsulationKey::from_bytes(&array(&acvp(KEM_ENCAP.0, KEM_ENCAP.1, 51, "dk")));
    let (ss, ct) = m.ml_kem_1024_encapsulate(&ek, &mut rbg).unwrap();
    let received = m.ml_kem_1024_decapsulate(&dk, &ct).unwrap();
    assert_eq!(received.as_bytes(), ss.as_bytes());

    let (again, other) = m.ml_kem_1024_encapsulate(&ek, &mut rbg).unwrap();
    assert_ne!(ct, other, "each encapsulation draws a fresh m");
    assert_ne!(ss.as_bytes(), again.as_bytes());
}

#[test]
fn ml_kem_1024_decapsulate_refuses_a_key_failing_the_hash_check() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    let (ek, dk) = m.ml_kem_1024_keygen(&mut rbg).unwrap();
    let (_, ct) = m.ml_kem_1024_encapsulate(&ek, &mut rbg).unwrap();
    // FIPS 203 §7.3: dk = dk_PKE ‖ ek ‖ H(ek) ‖ z, so H(ek) starts 64 bytes
    // from the end.
    let mut bytes = *dk.as_bytes();
    bytes[3168 - 64] ^= 0x01;
    let broken = MlKem1024DecapsulationKey::from_bytes(&bytes);
    assert_eq!(
        m.ml_kem_1024_decapsulate(&broken, &ct).unwrap_err(),
        Error::InvalidInput
    );
    assert!(
        m.ml_kem_1024_decapsulate(&dk, &ct).is_ok(),
        "positive control"
    );
}

#[test]
fn ml_kem_1024_keygen_round_trips() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    let (ek, dk) = m.ml_kem_1024_keygen(&mut rbg).unwrap();
    let (sent, ct) = m.ml_kem_1024_encapsulate(&ek, &mut rbg).unwrap();
    let received = m.ml_kem_1024_decapsulate(&dk, &ct).unwrap();
    assert_eq!(received.as_bytes(), sent.as_bytes());

    let (_, other) = m.ml_kem_1024_keygen(&mut rbg).unwrap();
    let rejected = m.ml_kem_1024_decapsulate(&other, &ct).unwrap();
    assert_ne!(rejected.as_bytes(), sent.as_bytes());
}

#[test]
fn ml_kem_1024_keygen_with_seed_is_reproduced_by_expand_key() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    let (ek, dk, seed) = m.ml_kem_1024_keygen_with_seed(&mut rbg).unwrap();
    assert_ne!(seed.as_bytes(), &[0; 64]);
    let expanded = m.ml_kem_1024_expand_key(&seed).unwrap();
    assert_eq!(expanded.0, ek);
    assert_eq!(expanded.1.as_bytes(), dk.as_bytes());
}

#[test]
fn ml_kem_1024_encapsulate_refuses_a_key_failing_the_modulus_check() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    // FIPS 203 §7.2: every 12-bit coefficient of ek must be below q = 3329;
    // 0xFF bytes encode 4095.
    let mut ek: [u8; 1568] = array(&acvp(KEM_ENCAP.0, KEM_ENCAP.1, 51, "ek"));
    ek[..3].fill(0xFF);
    assert_eq!(
        m.ml_kem_1024_encapsulate(&ek, &mut rbg).unwrap_err(),
        Error::InvalidInput
    );
}

#[test]
fn ml_kem_1024_decapsulate_known_answers() {
    let m = module();
    // ACVP ML-KEM-encapDecap-FIPS203, ML-KEM-1024 decapsulation, tgId 6:
    // tcId 96 a valid ciphertext, tcId 97 a modified one, whose answer is
    // the implicit-rejection secret, not an error.
    for tc in [96, 97] {
        let dk = MlKem1024DecapsulationKey::from_bytes(&array(&acvp(
            KEM_DECAP.0,
            KEM_DECAP.1,
            tc,
            "dk",
        )));
        let ct: [u8; 1568] = array(&acvp(KEM_DECAP.0, KEM_DECAP.1, tc, "c"));
        let ss = m.ml_kem_1024_decapsulate(&dk, &ct).unwrap();
        assert_eq!(
            ss.as_bytes().as_slice(),
            acvp(KEM_DECAP.0, KEM_DECAP.1, tc, "k"),
            "tcId {tc}"
        );
    }
}

// ----- the parameter sets CNSA 2.0 does not admit -----

#[test]
fn ml_dsa_44_and_65_are_restricted_under_cnsa2() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    let restricted = Err(Error::AlgorithmRestricted);

    assert_eq!(m.ml_dsa_44_keygen(&mut rbg).map(drop), restricted);
    assert_eq!(m.ml_dsa_44_keygen_with_seed(&mut rbg).map(drop), restricted);
    let seed = MlDsa44Seed::from_bytes(&[1; 32]);
    assert_eq!(m.ml_dsa_44_expand_key(&seed).map(drop), restricted);
    let sk = MlDsa44SecretKey::from_bytes(&[0; 2560]);
    assert_eq!(m.ml_dsa_44_sign(&sk, b"m", b"").map(drop), restricted);
    assert_eq!(
        m.ml_dsa_44_verify(&[0; 1312], b"m", b"", &[0; 2420]),
        restricted
    );

    assert_eq!(m.ml_dsa_65_keygen(&mut rbg).map(drop), restricted);
    assert_eq!(m.ml_dsa_65_keygen_with_seed(&mut rbg).map(drop), restricted);
    let seed = MlDsa65Seed::from_bytes(&[1; 32]);
    assert_eq!(m.ml_dsa_65_expand_key(&seed).map(drop), restricted);
    let sk = MlDsa65SecretKey::from_bytes(&[0; 4032]);
    assert_eq!(m.ml_dsa_65_sign(&sk, b"m", b"").map(drop), restricted);
    assert_eq!(
        m.ml_dsa_65_verify(&[0; 1952], b"m", b"", &[0; 3309]),
        restricted
    );
}

#[test]
fn ml_kem_512_and_768_are_restricted_under_cnsa2() {
    let m = module();
    let mut rbg = cnsa2_drbg(m);
    let restricted = Err(Error::AlgorithmRestricted);

    assert_eq!(m.ml_kem_512_keygen(&mut rbg).map(drop), restricted);
    assert_eq!(
        m.ml_kem_512_keygen_with_seed(&mut rbg).map(drop),
        restricted
    );
    let seed = MlKem512Seed::from_bytes(&[1; 64]);
    assert_eq!(m.ml_kem_512_expand_key(&seed).map(drop), restricted);
    assert_eq!(
        m.ml_kem_512_encapsulate(&[0; 800], &mut rbg).map(drop),
        restricted
    );
    let dk = MlKem512DecapsulationKey::from_bytes(&[0; 1632]);
    assert_eq!(
        m.ml_kem_512_decapsulate(&dk, &[0; 768]).map(drop),
        restricted
    );

    assert_eq!(m.ml_kem_768_keygen(&mut rbg).map(drop), restricted);
    assert_eq!(
        m.ml_kem_768_keygen_with_seed(&mut rbg).map(drop),
        restricted
    );
    let seed = MlKem768Seed::from_bytes(&[1; 64]);
    assert_eq!(m.ml_kem_768_expand_key(&seed).map(drop), restricted);
    assert_eq!(
        m.ml_kem_768_encapsulate(&[0; 1184], &mut rbg).map(drop),
        restricted
    );
    let dk = MlKem768DecapsulationKey::from_bytes(&[0; 2400]);
    assert_eq!(
        m.ml_kem_768_decapsulate(&dk, &[0; 1088]).map(drop),
        restricted
    );
}
