//! The public and hidden functions of `oxicrypt-kdf` against the limits of
//! their inputs, and the one-call HKDF, PBKDF2 and the SP 800-108 modes
//! against published and independently computed answers.
//!
//! Every test here runs in `Operational` under `Unrestricted`.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines,
    clippy::type_complexity
)]

mod common;

use common::{INVALID, Json, hex, read_workspace_file, sentinel, start};
use oxicrypt_kdf::{
    HkdfSha3_224, HkdfSha3_256, HkdfSha3_384, HkdfSha3_512, HkdfSha224, HkdfSha256, HkdfSha384,
    HkdfSha512, HkdfSha512_224, HkdfSha512_256, KdfError, Pbkdf2, Sp800_108Counter,
    Sp800_108CounterHmacSha256, Sp800_108DoublePipeline, Sp800_108DoublePipelineHmacSha256,
    Sp800_108Feedback, Sp800_108FeedbackHmacSha256,
};

type HkdfFn = fn(Option<&[u8]>, &[u8], &[u8], &mut [u8]) -> Result<(), KdfError>;
type Pbkdf2Fn = fn(&[u8], &[u8], u32, &mut [u8]) -> Result<(), KdfError>;
/// `(key, iv, label, context, out)`; the counter and double-pipeline modes
/// ignore `iv`.
type KbkdfFn = fn(&[u8], &[u8], &[u8], &[u8], &mut [u8]) -> Result<(), KdfError>;

/// The one-call HKDF and output length `L` for an ACVP `hmacAlg` name.
fn hkdf_for(alg: &str) -> (HkdfFn, usize) {
    match alg {
        "SHA2-224" => (HkdfSha224::derive, 28),
        "SHA2-256" => (HkdfSha256::derive, 32),
        "SHA2-384" => (HkdfSha384::derive, 48),
        "SHA2-512" => (HkdfSha512::derive, 64),
        "SHA2-512/224" => (HkdfSha512_224::derive, 28),
        "SHA2-512/256" => (HkdfSha512_256::derive, 32),
        "SHA3-224" => (HkdfSha3_224::derive, 28),
        "SHA3-256" => (HkdfSha3_256::derive, 32),
        "SHA3-384" => (HkdfSha3_384::derive, 48),
        "SHA3-512" => (HkdfSha3_512::derive, 64),
        other => panic!("no HKDF over {other}"),
    }
}

/// The ten HKDF hashes, by ACVP name.
const HKDF_HASHES: [&str; 10] = [
    "SHA2-224",
    "SHA2-256",
    "SHA2-384",
    "SHA2-512",
    "SHA2-512/224",
    "SHA2-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
];

macro_rules! per_hmac {
    ($alg:expr, $f:ident) => {
        match $alg {
            "SHA-1" | "SHA1" => $f!(HmacSha1, 20),
            "SHA2-224" => $f!(HmacSha224, 28),
            "SHA2-256" => $f!(HmacSha256, 32),
            "SHA2-384" => $f!(HmacSha384, 48),
            "SHA2-512" => $f!(HmacSha512, 64),
            "SHA2-512/224" => $f!(HmacSha512_224, 28),
            "SHA2-512/256" => $f!(HmacSha512_256, 32),
            "SHA3-224" => $f!(HmacSha3_224, 28),
            "SHA3-256" => $f!(HmacSha3_256, 32),
            "SHA3-384" => $f!(HmacSha3_384, 48),
            "SHA3-512" => $f!(HmacSha3_512, 64),
            other => panic!("unknown hash {other}"),
        }
    };
}

/// PBKDF2 and `L` for an ACVP `hmacAlg` name.
fn pbkdf2_for(alg: &str) -> (Pbkdf2Fn, usize) {
    macro_rules! f {
        ($hmac:ident, $l:literal) => {
            (Pbkdf2::<oxicrypt_hmac::$hmac, $l>::derive as Pbkdf2Fn, $l)
        };
    }
    per_hmac!(alg, f)
}

/// The three SP 800-108 `derive` functions and `L` for an ACVP `hmacAlg` name.
fn kbkdf_for(alg: &str) -> ([(&'static str, KbkdfFn); 3], usize) {
    macro_rules! f {
        ($hmac:ident, $l:literal) => {
            (
                [
                    ("counter", |k, _iv, l, c, o| {
                        Sp800_108Counter::<oxicrypt_hmac::$hmac, $l>::derive(k, l, c, o)
                    }),
                    ("feedback", |k, iv, l, c, o| {
                        Sp800_108Feedback::<oxicrypt_hmac::$hmac, $l>::derive(k, iv, l, c, o)
                    }),
                    ("double pipeline", |k, _iv, l, c, o| {
                        Sp800_108DoublePipeline::<oxicrypt_hmac::$hmac, $l>::derive(k, l, c, o)
                    }),
                ],
                $l,
            )
        };
    }
    per_hmac!(alg, f)
}

/// The eleven KBKDF and PBKDF2 hashes, by ACVP name.
const ALL_HASHES: [&str; 11] = [
    "SHA-1",
    "SHA2-224",
    "SHA2-256",
    "SHA2-384",
    "SHA2-512",
    "SHA2-512/224",
    "SHA2-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
];

/// The result of every call to the two deprecated SHA-512 functions in
/// `Operational`.
const RESTRICTED_SHA512: Result<(), KdfError> = Err(KdfError::Module(
    oxicrypt_module::Error::AlgorithmRestricted {
        service: oxicrypt_module::Service::HkdfSha512,
    },
));

/// Calls `f` on a sentinel-filled buffer of `len` bytes and asserts it
/// returns `expected` and leaves the buffer as it was.
fn refused(
    what: &str,
    len: usize,
    expected: Result<(), KdfError>,
    f: impl FnOnce(&mut [u8]) -> Result<(), KdfError>,
) {
    let mut out = sentinel(len);
    assert_eq!(f(&mut out), expected, "{what}");
    assert_eq!(out, sentinel(len), "{what}: output changed on refusal");
}

/// Calls `f` on a sentinel-filled buffer of `len` bytes and asserts it
/// returns `expected` and leaves the buffer all zeros.
fn refused_zeroed(
    what: &str,
    len: usize,
    expected: Result<(), KdfError>,
    f: impl FnOnce(&mut [u8]) -> Result<(), KdfError>,
) {
    let mut out = sentinel(len);
    assert_eq!(f(&mut out), expected, "{what}");
    assert!(out.iter().all(|&b| b == 0), "{what}: output not zeroed");
}

#[test]
fn pbkdf2_thresholds() {
    start();
    let slice = Json::parse(&read_workspace_file(
        "vendor/nist/acvp-server/gen-val/json-files/PBKDF-1.0/kat-slice.json",
    ));
    let mut hashes = Vec::new();
    for group in slice.get("testGroups").arr() {
        let alg = group.get("hmacAlg").str();
        let (derive, _) = pbkdf2_for(alg);
        let case = &group.get("tests").arr()[0];
        let password = case.get("password").str().as_bytes();
        let salt = hex(case.get("salt").str());
        let iterations = u32::try_from(case.get("iterationCount").num()).unwrap();
        let expected = hex(case.get("derivedKey").str());
        assert_eq!(
            (password.len(), salt.len(), iterations, expected.len()),
            (10, 16, 1_000, 14),
            "{alg}: case 1 is not the all-minimum case"
        );

        let mut out = [0u8; 14];
        derive(password, &salt, iterations, &mut out).unwrap();
        assert_eq!(out[..], expected[..], "{alg}: accepted case");

        refused(&format!("{alg} password 9"), 14, INVALID, |o| {
            derive(&password[..9], &salt, iterations, o)
        });
        refused(&format!("{alg} salt 15"), 14, INVALID, |o| {
            derive(password, &salt[..15], iterations, o)
        });
        refused(&format!("{alg} iterations 999"), 14, INVALID, |o| {
            derive(password, &salt, 999, o)
        });
        refused(&format!("{alg} output 13"), 13, INVALID, |o| {
            derive(password, &salt, iterations, o)
        });
        refused(&format!("{alg} output empty"), 0, INVALID, |o| {
            derive(password, &salt, iterations, o)
        });
        hashes.push(alg.to_owned());
    }
    assert_eq!(hashes, ALL_HASHES, "one group per hash, in order");
}

#[test]
fn kbkdf_feedback_iv_length() {
    start();
    for alg in ALL_HASHES {
        let ([_, (_, feedback), _], l) = kbkdf_for(alg);
        let key = [7u8; 32];
        let mut out = [0u8; 32];
        feedback(&key, &vec![9; l], b"label", b"ctx", &mut out).unwrap();
        for len in [l - 1, l + 1, 0] {
            refused(&format!("{alg} IV {len}"), 32, INVALID, |o| {
                feedback(&key, &vec![9; len], b"label", b"ctx", o)
            });
        }
    }

    // Without the rule these two calls give the same first PRF input,
    // IV || Label || 0x00 || Context || [L]_32.
    let mut b = [0x55u8; 32];
    b[31] = 0x62;
    let first_input =
        |iv: &[u8], label: &[u8]| [iv, label, &[0x00], b"", &256u32.to_be_bytes()].concat();
    assert_eq!(
        first_input(&b, &[0x63]),
        first_input(&b[..31], &[0x62, 0x63])
    );
    let mut out = [0u8; 32];
    Sp800_108FeedbackHmacSha256::derive(&[7; 32], &b, &[0x63], b"", &mut out).unwrap();
    refused("SHA-256 IV of 31 bytes, label 62 63", 32, INVALID, |o| {
        Sp800_108FeedbackHmacSha256::derive(&[7; 32], &b[..31], &[0x62, 0x63], b"", o)
    });
}

#[test]
fn kbkdf_label_zero_byte() {
    start();
    for alg in ["SHA2-256", "SHA2-384", "SHA2-512"] {
        let (modes, l) = kbkdf_for(alg);
        let key = [7u8; 32];
        let iv = vec![9u8; l];
        for (mode, derive) in modes {
            for label in [
                &[0x00, 0x61, 0x62][..],
                &[0x61, 0x00, 0x62],
                &[0x61, 0x62, 0x00],
            ] {
                refused(
                    &format!("{alg} {mode} label {label:02x?}"),
                    32,
                    INVALID,
                    |o| derive(&key, &iv, label, b"ctx", o),
                );
            }
            let mut out = [0u8; 32];
            derive(&key, &iv, &[0x61], &[0x61, 0x00, 0x62], &mut out)
                .unwrap_or_else(|e| panic!("{alg} {mode} context with 0x00: {e:?}"));
            derive(&key, &iv, b"", b"ctx", &mut out)
                .unwrap_or_else(|e| panic!("{alg} {mode} empty label: {e:?}"));
            derive(&key, &iv, b"label", b"", &mut out)
                .unwrap_or_else(|e| panic!("{alg} {mode} empty context: {e:?}"));

            // Without the rule these give the same fixed data,
            // Label || 0x00 || Context || [L]_32.
            let fixed = |label: &[u8], context: &[u8]| {
                [label, &[0x00], context, &256u32.to_be_bytes()].concat()
            };
            assert_eq!(
                fixed(&[0x61], &[0x62, 0x00, 0x63]),
                fixed(&[0x61, 0x00, 0x62], &[0x63])
            );
            derive(&key, &iv, &[0x61], &[0x62, 0x00, 0x63], &mut out)
                .unwrap_or_else(|e| panic!("{alg} {mode} control: {e:?}"));
            refused(&format!("{alg} {mode} control label"), 32, INVALID, |o| {
                derive(&key, &iv, &[0x61, 0x00, 0x62], &[0x63], o)
            });
        }
    }
}

#[test]
fn hidden_kbkdf_refusals() {
    const L: usize = 32;
    start();
    let hidden: [(&str, fn(&mut [u8], u32) -> Result<(), KdfError>); 5] = [
        ("counter fixed data", |o, _| {
            Sp800_108CounterHmacSha256::derive_with_fixed_data_internal(&[7; 32], b"fixed data", o)
        }),
        ("feedback fixed data", |o, _| {
            Sp800_108FeedbackHmacSha256::derive_with_fixed_data_internal(
                &[7; 32],
                &[9; 32],
                b"fixed data",
                o,
            )
        }),
        ("double pipeline fixed data", |o, _| {
            Sp800_108DoublePipelineHmacSha256::derive_with_fixed_data_internal(
                &[7; 32],
                b"fixed data",
                o,
            )
        }),
        ("feedback counter", |o, bits| {
            Sp800_108FeedbackHmacSha256::derive_with_counter_internal(
                &[7; 32],
                &[9; 32],
                b"fixed data",
                bits,
                o,
            )
        }),
        ("double pipeline counter", |o, bits| {
            Sp800_108DoublePipelineHmacSha256::derive_with_counter_internal(
                &[7; 32],
                b"fixed data",
                bits,
                o,
            )
        }),
    ];
    for (what, f) in hidden {
        assert_eq!(f(&mut [], 32), Ok(()), "{what}: empty output");
        let mut out = [0u8; L];
        assert_eq!(f(&mut out, 32), Ok(()), "{what}: control");
        assert!(out.iter().any(|&b| b != 0), "{what}: control output");
    }
    for (what, f) in &hidden[3..] {
        refused_zeroed(&format!("{what}: 7 bits"), L, INVALID, |o| f(o, 7));
        refused_zeroed(
            &format!("{what}: 256 x L at 8 bits"),
            256 * L,
            Err(KdfError::OutputTooLong),
            |o| f(o, 8),
        );
        let mut out = vec![0u8; 255 * L];
        assert_eq!(f(&mut out, 8), Ok(()), "{what}: 255 x L at 8 bits");
    }
}

#[test]
fn hkdf_thresholds() {
    start();
    for alg in HKDF_HASHES {
        let (derive, l) = hkdf_for(alg);
        refused(&format!("{alg} empty ikm"), 32, INVALID, |o| {
            derive(None, b"", b"info", o)
        });
        refused(&format!("{alg} empty okm"), 0, INVALID, |o| {
            derive(None, b"ikm", b"info", o)
        });
        refused(
            &format!("{alg} 255 x L + 1"),
            255 * l + 1,
            Err(KdfError::OutputTooLong),
            |o| derive(None, b"ikm", b"info", o),
        );
        refused(
            &format!("{alg} empty ikm and 255 x L + 1"),
            255 * l + 1,
            INVALID,
            |o| derive(None, b"", b"info", o),
        );
        let mut one = [0u8; 1];
        derive(None, b"ikm", b"info", &mut one).unwrap();
        let mut max = vec![0u8; 255 * l];
        derive(None, b"ikm", b"info", &mut max).unwrap();
        assert_eq!(one[0], max[0], "{alg}: prefix of the longest output");
    }
}

#[test]
fn hkdf_salt_forms_agree() {
    start();
    let ikm = b"input keying material";
    for alg in HKDF_HASHES {
        let (derive, l) = hkdf_for(alg);
        let run = |salt: Option<&[u8]>| {
            let mut okm = vec![0u8; 42];
            derive(salt, ikm, b"info", &mut okm).unwrap();
            okm
        };
        let none = run(None);
        assert_eq!(run(Some(b"")), none, "{alg}: empty salt");
        assert_eq!(run(Some(&vec![0; l])), none, "{alg}: L zero bytes");
        let mut one = vec![0u8; l];
        one[l - 1] = 1;
        assert_ne!(run(Some(&one)), none, "{alg}: control salt");
    }

    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut c = [0u8; 32];
    let mut d = [0u8; 32];
    HkdfSha256::extract(None, ikm, &mut a).unwrap();
    HkdfSha256::extract(Some(b""), ikm, &mut b).unwrap();
    HkdfSha256::extract(Some(&[0; 32]), ikm, &mut c).unwrap();
    let mut one = [0u8; 32];
    one[31] = 1;
    HkdfSha256::extract(Some(&one), ikm, &mut d).unwrap();
    assert!(a == b && b == c && c != d, "SHA-256 extract salt forms");

    let mut a = [0u8; 48];
    let mut b = [0u8; 48];
    let mut c = [0u8; 48];
    let mut d = [0u8; 48];
    HkdfSha384::extract(None, ikm, &mut a).unwrap();
    HkdfSha384::extract(Some(b""), ikm, &mut b).unwrap();
    HkdfSha384::extract(Some(&[0; 48]), ikm, &mut c).unwrap();
    let mut one = [0u8; 48];
    one[47] = 1;
    HkdfSha384::extract(Some(&one), ikm, &mut d).unwrap();
    assert!(a == b && b == c && c != d, "SHA-384 extract salt forms");

    // A salt longer than one SHA-256 input block (64 bytes) is replaced by
    // its hash (SP 800-56C Rev. 2 §5.1, FIPS 198-1 §4).
    let long_salt: Vec<u8> = (0..200u8).collect();
    let hashed = oxicrypt_sha::sha256::sha256(&long_salt).unwrap();
    let mut long = [0u8; 42];
    let mut short = [0u8; 42];
    HkdfSha256::derive(Some(&long_salt), ikm, b"info", &mut long).unwrap();
    HkdfSha256::derive(Some(&hashed), ikm, b"info", &mut short).unwrap();
    assert_eq!(long, short, "salt of 200 bytes");
}

/// Each HKDF-Extract refuses an empty `ikm` with `InvalidInput` and leaves
/// `prk_out` as passed; the deprecated SHA-512 extract refuses it, as every
/// call, with `AlgorithmRestricted`. Control: a 1-byte `ikm` succeeds, and
/// extract then expand equal [`Hkdf::derive`](oxicrypt_kdf::Hkdf::derive)
/// of the same salt, input and info.
#[test]
fn hkdf_extract_empty_ikm() {
    start();
    let mut okm = [0u8; 64];
    let mut want = [0u8; 64];

    refused("HkdfSha256::extract", 32, INVALID, |o| {
        HkdfSha256::extract(Some(b"salt"), b"", o.try_into().unwrap())
    });
    let mut prk = [0u8; 32];
    HkdfSha256::extract(Some(b"salt"), b"i", &mut prk).unwrap();
    HkdfSha256::expand(&prk, b"info", &mut okm).unwrap();
    HkdfSha256::derive(Some(b"salt"), b"i", b"info", &mut want).unwrap();
    assert_eq!(okm, want, "SHA-256: extract then expand equal derive");

    refused("HkdfSha384::extract", 48, INVALID, |o| {
        HkdfSha384::extract(Some(b"salt"), b"", o.try_into().unwrap())
    });
    let mut prk = [0u8; 48];
    HkdfSha384::extract(Some(b"salt"), b"i", &mut prk).unwrap();
    HkdfSha384::expand(&prk, b"info", &mut okm).unwrap();
    HkdfSha384::derive(Some(b"salt"), b"i", b"info", &mut want).unwrap();
    assert_eq!(okm, want, "SHA-384: extract then expand equal derive");

    refused(
        "hkdf_sha512_extract_deprecated",
        64,
        RESTRICTED_SHA512,
        |o| {
            #[allow(deprecated)]
            oxicrypt_kdf::hkdf_sha512_extract_deprecated(Some(b"salt"), b"", o.try_into().unwrap())
        },
    );
}

/// Each HKDF-Expand refuses an empty `okm` with `InvalidInput`; the
/// deprecated SHA-512 expand refuses it, as every call, with
/// `AlgorithmRestricted`.
#[test]
fn hkdf_expand_empty_output() {
    start();
    refused("HkdfSha256::expand", 0, INVALID, |o| {
        HkdfSha256::expand(&[1; 32], b"info", o)
    });
    refused("HkdfSha384::expand", 0, INVALID, |o| {
        HkdfSha384::expand(&[1; 48], b"info", o)
    });
    refused("hkdf_sha512_expand_deprecated", 0, RESTRICTED_SHA512, |o| {
        #[allow(deprecated)]
        oxicrypt_kdf::hkdf_sha512_expand_deprecated(&[1; 64], b"info", o)
    });
}

/// `Hkdf::expand` over SHA-256 and SHA-384 and `hkdf_expand_internal` over
/// SHA-256 refuse an empty `okm` with `InvalidInput`. Control: over the PRK
/// of the NIST KDA-HKDF case of each hash, a 1-byte `okm` succeeds and
/// equals the first byte of the case's answer, through `Hkdf::expand` and,
/// for SHA-256, through `hkdf_expand_internal`.
#[test]
fn hkdf_expand_refuses_empty_output() {
    start();
    refused("HkdfSha256::expand", 0, INVALID, |o| {
        HkdfSha256::expand(&[1; 32], b"info", o)
    });
    refused("HkdfSha384::expand", 0, INVALID, |o| {
        HkdfSha384::expand(&[1; 48], b"info", o)
    });
    refused("hkdf_expand_internal SHA-256", 0, INVALID, |o| {
        oxicrypt_kdf::hkdf_expand_internal::<oxicrypt_hmac::HmacSha256, 32>(&[1; 32], b"info", o)
    });

    let cases = kda_cases();
    let first = |alg: &str| {
        cases
            .iter()
            .find(|c| c.alg == alg)
            .unwrap_or_else(|| panic!("no KDA case over {alg}"))
    };
    let mut controls = 0;
    let c = first("SHA2-256");
    let mut prk = [0u8; 32];
    HkdfSha256::extract(Some(&c.salt), &c.ikm, &mut prk).unwrap();
    let mut one = [0u8; 1];
    HkdfSha256::expand(&prk, &c.fixed_info, &mut one).unwrap();
    assert_eq!(one[0], c.dkm[0], "SHA-256: 1-byte output");
    controls += 1;
    let mut one = [0u8; 1];
    oxicrypt_kdf::hkdf_expand_internal::<oxicrypt_hmac::HmacSha256, 32>(
        &prk,
        &c.fixed_info,
        &mut one,
    )
    .unwrap();
    assert_eq!(
        one[0], c.dkm[0],
        "hkdf_expand_internal SHA-256: 1-byte output"
    );
    controls += 1;
    let c = first("SHA2-384");
    let mut prk = [0u8; 48];
    HkdfSha384::extract(Some(&c.salt), &c.ikm, &mut prk).unwrap();
    let mut one = [0u8; 1];
    HkdfSha384::expand(&prk, &c.fixed_info, &mut one).unwrap();
    assert_eq!(one[0], c.dkm[0], "SHA-384: 1-byte output");
    controls += 1;
    assert_eq!(controls, 3);
}

/// Each HKDF-Expand refuses an output of 255 × `L` + 1 bytes and leaves it
/// as passed; the deprecated SHA-512 expand refuses it, as every call, with
/// `AlgorithmRestricted`.
#[test]
fn hkdf_expand_over_length_leaves_output() {
    start();
    let over = |what: &str, l: usize, f: &dyn Fn(&mut [u8]) -> Result<(), KdfError>| {
        let mut okm = vec![0xA5; 255 * l + 1];
        assert_eq!(f(&mut okm), Err(KdfError::OutputTooLong), "{what}");
        assert!(okm.iter().all(|&b| b == 0xA5), "{what}: output changed");
    };
    over("Hkdf::expand SHA-256", 32, &|o| {
        HkdfSha256::expand(&[1; 32], b"info", o)
    });
    over("Hkdf::expand SHA-384", 48, &|o| {
        HkdfSha384::expand(&[1; 48], b"info", o)
    });
    over("hkdf_expand_internal SHA-256", 32, &|o| {
        oxicrypt_kdf::hkdf_expand_internal::<oxicrypt_hmac::HmacSha256, 32>(&[1; 32], b"info", o)
    });
    refused(
        "hkdf_sha512_expand_deprecated",
        255 * 64 + 1,
        RESTRICTED_SHA512,
        |o| {
            #[allow(deprecated)]
            oxicrypt_kdf::hkdf_sha512_expand_deprecated(&[1; 64], b"info", o)
        },
    );
}

/// One KDA-HKDF case: the ACVP `hmacAlg`, salt, input keying material
/// `Z || T`, fixed info and expected key.
struct KdaCase {
    alg: String,
    salt: Vec<u8>,
    ikm: Vec<u8>,
    fixed_info: Vec<u8>,
    dkm: Vec<u8>,
}

/// Reads the vendored KDA-HKDF slice. Every group uses the hybrid secret
/// `Z || T` (SP 800-56C Rev. 2 §2) and the FixedInfo pattern
/// `uPartyInfo||vPartyInfo||l` (§5.1), which is all this reader assembles.
fn kda_cases() -> Vec<KdaCase> {
    let slice = Json::parse(&read_workspace_file(
        "vendor/nist/acvp-server/gen-val/json-files/KDA-HKDF-Sp800-56Cr2/kat-slice.json",
    ));
    let party = |p: &Json| {
        let mut v = hex(p.get("partyId").str());
        if let Some(e) = p.opt("ephemeralData") {
            v.extend(hex(e.str()));
        }
        v
    };
    let mut cases = Vec::new();
    for group in slice.get("testGroups").arr() {
        assert!(group.get("usesHybridSharedSecret").boolean());
        let cfg = group.get("kdfConfiguration");
        assert_eq!(
            cfg.get("fixedInfoPattern").str(),
            "uPartyInfo||vPartyInfo||l"
        );
        assert_eq!(cfg.get("fixedInfoEncoding").str(), "concatenation");
        for case in group.get("tests").arr() {
            let p = case.get("kdfParameter");
            let l_bits = u32::try_from(p.get("l").num()).unwrap();
            let mut fixed_info = party(case.get("fixedInfoPartyU"));
            fixed_info.extend(party(case.get("fixedInfoPartyV")));
            fixed_info.extend(l_bits.to_be_bytes());
            let dkm = hex(case.get("dkm").str());
            assert_eq!(dkm.len() * 8, l_bits as usize);
            cases.push(KdaCase {
                alg: cfg.get("hmacAlg").str().to_owned(),
                salt: hex(p.get("salt").str()),
                ikm: [hex(p.get("z").str()), hex(p.get("t").str())].concat(),
                fixed_info,
                dkm,
            });
        }
    }
    cases
}

#[test]
fn hkdf_nist_vectors() {
    start();
    let cases = kda_cases();
    let mut seen = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let (derive, _) = hkdf_for(&case.alg);
        let mut okm = vec![0u8; case.dkm.len()];
        derive(Some(&case.salt), &case.ikm, &case.fixed_info, &mut okm).unwrap();
        assert_eq!(okm, case.dkm, "{}: derive", case.alg);
        if i == 0 {
            let mut flipped = case.dkm.clone();
            flipped[0] ^= 1;
            assert_ne!(okm, flipped, "control: one flipped bit is seen");
        }
        let mut split = vec![0u8; case.dkm.len()];
        match case.alg.as_str() {
            "SHA2-256" => {
                let mut prk = [0u8; 32];
                HkdfSha256::extract(Some(&case.salt), &case.ikm, &mut prk).unwrap();
                HkdfSha256::expand(&prk, &case.fixed_info, &mut split).unwrap();
                assert_eq!(split, case.dkm, "SHA2-256 extract then expand");
            }
            "SHA2-384" => {
                let mut prk = [0u8; 48];
                HkdfSha384::extract(Some(&case.salt), &case.ikm, &mut prk).unwrap();
                HkdfSha384::expand(&prk, &case.fixed_info, &mut split).unwrap();
                assert_eq!(split, case.dkm, "SHA2-384 extract then expand");
            }
            _ => {}
        }
        if !seen.contains(&case.alg) {
            seen.push(case.alg.clone());
        }
    }
    seen.sort();
    let mut want = HKDF_HASHES.map(str::to_owned).to_vec();
    want.sort();
    assert_eq!(seen, want, "at least one case per hash");
}

/// On the NIST KDA-HKDF SHA2-512 case the two deprecated SHA-512 functions
/// return `AlgorithmRestricted` carrying `HkdfSha512` and leave their
/// outputs as passed, while `HkdfSha512::derive` returns the case's answer:
/// the refusal is the pair's, not the service's.
#[test]
fn hkdf_sha512_deprecated_refuses() {
    start();
    let case = kda_cases()
        .into_iter()
        .find(|c| c.alg == "SHA2-512")
        .unwrap();
    refused(
        "hkdf_sha512_extract_deprecated",
        64,
        RESTRICTED_SHA512,
        |o| {
            #[allow(deprecated)]
            oxicrypt_kdf::hkdf_sha512_extract_deprecated(
                Some(&case.salt),
                &case.ikm,
                o.try_into().unwrap(),
            )
        },
    );
    refused(
        "hkdf_sha512_expand_deprecated",
        case.dkm.len(),
        RESTRICTED_SHA512,
        |o| {
            #[allow(deprecated)]
            oxicrypt_kdf::hkdf_sha512_expand_deprecated(&[1; 64], &case.fixed_info, o)
        },
    );
    let mut one_call = vec![0u8; case.dkm.len()];
    HkdfSha512::derive(Some(&case.salt), &case.ikm, &case.fixed_info, &mut one_call).unwrap();
    assert_eq!(one_call, case.dkm);
}

/// The independently computed answers of `scripts/gen-kdf-vectors.py`.
#[test]
fn kdf_boundary_vectors() {
    start();
    let file = Json::parse(&read_workspace_file(
        "crates/oxicrypt-kdf/tests/data/kdf_boundary_vectors.json",
    ));
    let vectors = file.get("vectors").arr();
    assert_eq!(vectors.len(), 27);
    for v in vectors {
        let name = v.get("name").str();
        let alg = v.get("hash").str();
        let expected = hex(v.get("out").str());
        let len = usize::try_from(v.get("out_len").num()).unwrap();
        assert_eq!(expected.len(), len, "{name}");
        let mut out = vec![0u8; len];
        let field = |k: &str| hex(v.get(k).str());
        match v.get("function").str() {
            "pbkdf2" => {
                let (derive, _) = pbkdf2_for(alg);
                let c = u32::try_from(v.get("iterations").num()).unwrap();
                derive(&field("password"), &field("salt"), c, &mut out).unwrap();
            }
            "hkdf" => {
                let (derive, _) = hkdf_for(alg);
                derive(
                    Some(&field("salt")),
                    &field("ikm"),
                    &field("info"),
                    &mut out,
                )
                .unwrap();
            }
            mode => {
                let (modes, _) = kbkdf_for(alg);
                let i = match mode {
                    "kbkdf_counter" => 0,
                    "kbkdf_feedback" => 1,
                    "kbkdf_double_pipeline" => 2,
                    other => panic!("unknown function {other}"),
                };
                let iv = v.opt("iv").map_or_else(Vec::new, |j| hex(j.str()));
                (modes[i].1)(
                    &field("key"),
                    &iv,
                    &field("label"),
                    &field("context"),
                    &mut out,
                )
                .unwrap();
            }
        }
        assert_eq!(out, expected, "{name}");
    }
}

/// Every public function for SHA-256, SHA-384 and SHA-512, and the hidden
/// SP 800-108 functions for SHA-256, with each length at 0, one below its
/// minimum, at its minimum and, where a derivation of that size runs in a
/// test, one above its maximum (HKDF and the public SP 800-108 functions
/// also at their maximum, which succeeds); PBKDF2 also at iterations 0, 1,
/// 999, 1,000 and 1,001. Each call returns; none panics.
#[test]
fn kdf_boundary_inputs_do_not_panic() {
    start();
    let mut calls = 0usize;
    for alg in ["SHA2-256", "SHA2-384", "SHA2-512"] {
        let (pbkdf2, _) = pbkdf2_for(alg);
        for pw in [0, 9, 10] {
            for salt in [0, 15, 16] {
                for c in [0, 1, 999, 1_000, 1_001] {
                    for out in [0, 13, 14] {
                        let _ = pbkdf2(&vec![0x70; pw], &vec![0x73; salt], c, &mut vec![0; out]);
                        calls += 1;
                    }
                }
            }
        }

        let (modes, l) = kbkdf_for(alg);
        for (mode, derive) in modes {
            for key in [0, 13, 14] {
                for iv in [0, l - 1, l, l + 1] {
                    for out in [0, 1] {
                        let _ = derive(&vec![7; key], &vec![9; iv], b"l", b"c", &mut vec![0; out]);
                        calls += 1;
                    }
                }
            }
            let mut max = vec![0; 536_870_911];
            assert_eq!(
                derive(&[7; 14], &vec![9; l], b"l", b"c", &mut max),
                Ok(()),
                "{alg} {mode} at 536,870,911 bytes"
            );
            let _ = derive(&[7; 14], &vec![9; l], b"l", b"c", &mut vec![0; 536_870_912]);
            calls += 2;
        }

        let (hkdf, l) = hkdf_for(alg);
        for ikm in [0, 1] {
            for okm in [0, 1, 255 * l, 255 * l + 1] {
                let _ = hkdf(None, &vec![1; ikm], b"", &mut vec![0; okm]);
                calls += 1;
            }
        }
    }
    for okm in [0, 1, 255 * 32, 255 * 32 + 1] {
        let _ = HkdfSha256::expand(&[1; 32], b"", &mut vec![0; okm]);
        let _ = HkdfSha256::extract(None, b"", &mut [0; 32]);
        calls += 2;
    }
    for okm in [0, 1, 255 * 48, 255 * 48 + 1] {
        let _ = HkdfSha384::expand(&[1; 48], b"", &mut vec![0; okm]);
        let _ = HkdfSha384::extract(None, b"", &mut [0; 48]);
        calls += 2;
    }
    #[allow(deprecated)]
    for okm in [0, 1, 255 * 64, 255 * 64 + 1] {
        let _ = oxicrypt_kdf::hkdf_sha512_expand_deprecated(&[1; 64], b"", &mut vec![0; okm]);
        let _ = oxicrypt_kdf::hkdf_sha512_extract_deprecated(None, b"", &mut [0; 64]);
        calls += 2;
    }
    for out in [0usize, 1, 32] {
        for bits in [0, 7, 8, 32] {
            let o = &mut vec![0; out];
            let _ = Sp800_108CounterHmacSha256::derive_with_fixed_data_internal(&[], b"", o);
            let _ = Sp800_108FeedbackHmacSha256::derive_with_fixed_data_internal(&[], &[], b"", o);
            let _ = Sp800_108DoublePipelineHmacSha256::derive_with_fixed_data_internal(&[], b"", o);
            let _ =
                Sp800_108FeedbackHmacSha256::derive_with_counter_internal(&[], &[], b"", bits, o);
            let _ =
                Sp800_108DoublePipelineHmacSha256::derive_with_counter_internal(&[], b"", bits, o);
            calls += 5;
        }
    }
    // Per hash: 135 PBKDF2, 3 × 26 SP 800-108 and 8 HKDF calls; then 24
    // HKDF-Extract and HKDF-Expand calls and 60 internal SP 800-108 calls.
    assert_eq!(
        calls,
        3 * (135 + 3 * 26 + 8) + 24 + 60,
        "a case did not run"
    );
}
