//! The texts of the errors with more than one cause, codes 23, 26 and 34,
//! read from the errors that calls on the signed library return. Codes 23
//! and 26 have one clause for each cause, with the action that fixes it.
//!
//! `mode_error_docs_list_the_causes` of `tools/doc-guard` reads the `cause`
//! phrases of the two tables from this file and requires them in the rustdoc
//! of the variants, which it holds to the words of the texts.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use common::init;
use oxicrypt::{AesKwKey, AesXtsKey, Error, Module, Profile};

/// One cause of a variant, and one clause of its text.
struct Row {
    /// A phrase of the cause, in the text and in the rustdoc.
    cause: &'static str,
    /// A phrase of each part of the action, which no other clause holds.
    actions: &'static [&'static str],
    cases: &'static [Case],
}

/// An input that has the cause.
struct Case {
    input: &'static str,
    /// What the clause says of this input.
    phrase: &'static str,
    made: Made,
}

enum Made {
    /// The call returns the variant, and the text is that of its error.
    Call(fn(Module) -> Error),
    /// No call here: the clause is read from the variant's own text.
    TextOnly,
}

use Made::{Call, TextOnly};

const INVALID_PAYLOAD_LENGTH: [Row; 3] = [
    Row {
        cause: "the AES input is longer than its mode permits",
        actions: &["split the data", "give CCM a shorter nonce"],
        cases: &[
            Case {
                input: "a CCM plaintext of 2^16 bytes under a 13-byte nonce",
                phrase: "a CCM plaintext of 2^(8 * (15 - n)) bytes or more under an n-byte nonce",
                made: Call(ccm_long_plaintext),
            },
            Case {
                input: "a GCM text over its limit",
                phrase: "a GCM text over 2^36 - 32 bytes",
                made: TextOnly,
            },
            Case {
                input: "a KW plaintext over its limit",
                phrase: "a KW plaintext of 2^54 semiblocks of 8 bytes or more",
                made: TextOnly,
            },
            Case {
                input: "a KW ciphertext over its limit",
                phrase: "a KW ciphertext over 2^54 semiblocks",
                made: TextOnly,
            },
            Case {
                input: "a KWP plaintext over its limit",
                phrase: "a KWP plaintext over 2^32 - 8 bytes",
                made: TextOnly,
            },
            Case {
                input: "a KWP ciphertext over its limit",
                phrase: "a KWP ciphertext over 2^32 bytes",
                made: TextOnly,
            },
        ],
    },
    Row {
        cause: "the CBC input is empty",
        actions: &["pass at least one 16-byte block"],
        cases: &[Case {
            input: "an empty CBC input",
            phrase: "the CBC input is empty",
            made: Call(cbc_empty),
        }],
    },
    Row {
        cause: "the content and padding of a TLS record are over 2^14 bytes together",
        actions: &[
            "seal the content in several records",
            "use less padding",
            "reject the record received",
        ],
        cases: &[
            Case {
                input: "TLS 1.3 content over 2^14 bytes",
                phrase: "the content and padding",
                made: Call(|m| tls13_seal(m, (1 << 14) + 1, 0)),
            },
            Case {
                input: "TLS 1.3 content and padding over 2^14 bytes together",
                phrase: "over 2^14 bytes together",
                made: Call(|m| tls13_seal(m, 1, 1 << 14)),
            },
            Case {
                input: "TLS 1.3 padding over 2^14 bytes with no content",
                phrase: "the content and padding",
                made: Call(|m| tls13_seal(m, 0, (1 << 14) + 1)),
            },
            Case {
                input: "TLS 1.2 content over 2^14 bytes",
                phrase: "the content and padding",
                made: Call(tls12_long_content),
            },
            Case {
                input: "a TLS 1.3 record with a length field of 2^14 + 18",
                phrase: "the length field of a record to open is over its limit (2^14 + 17 in TLS 1.3",
                made: Call(|m| tls13_open(m, &record((1 << 14) + 18, (1 << 14) + 18))),
            },
            Case {
                input: "a TLS 1.2 record with a length field of 2^14 + 25",
                phrase: "2^14 + 24 in TLS 1.2)",
                made: Call(|m| tls12_open(m, &record((1 << 14) + 25, (1 << 14) + 25))),
            },
        ],
    },
];

const LENGTH_MISMATCH: [Row; 4] = [
    Row {
        cause: "the output slice is not the length the operation writes",
        actions: &["pass an output slice of the length the method documents"],
        cases: &[
            Case {
                input: "a GCM output one byte short",
                phrase: "GCM,",
                made: Call(gcm_short_output),
            },
            Case {
                input: "a CCM output one byte short",
                phrase: "CCM and its tag",
                made: Call(|m| ccm_seal(m, 20, 19, 16)),
            },
            Case {
                input: "a CCM tag output one byte short",
                phrase: "CCM and its tag",
                made: Call(|m| ccm_seal(m, 20, 20, 15)),
            },
            Case {
                input: "a CBC output one byte short",
                phrase: "CBC,",
                made: Call(|m| cbc_encrypt(m, 16, 15)),
            },
            Case {
                input: "a CTR output one byte short",
                phrase: "CTR,",
                made: Call(ctr_short_output),
            },
            Case {
                input: "an XTS output one byte short",
                phrase: "XTS,",
                made: Call(|m| xts_encrypt(m, 32, 31)),
            },
            Case {
                input: "a KW output one byte short",
                phrase: "KW,",
                made: Call(|m| kw_wrap(m, 16, 23)),
            },
            Case {
                input: "a CMAC output one byte short",
                phrase: "a CMAC)",
                made: Call(cmac_short_output),
            },
        ],
    },
    Row {
        cause: "the KW input is under its minimum",
        actions: &[
            "pass an input of a permitted length",
            "wrap with KWP, which takes a plaintext of 1 byte or more",
        ],
        cases: &[
            Case {
                input: "an 8-byte KW input",
                phrase: "under its minimum (16 bytes to wrap",
                made: Call(|m| kw_wrap(m, 8, 16)),
            },
            Case {
                input: "a 16-byte KW ciphertext",
                phrase: "24 to unwrap)",
                made: Call(|m| {
                    m.aes_kw_unwrap(&kw_key(m), &[0; 16], &mut [0; 8])
                        .unwrap_err()
                }),
            },
            Case {
                input: "a 20-byte KW input",
                phrase: "or not a multiple of 8 bytes",
                made: Call(|m| kw_wrap(m, 20, 28)),
            },
            Case {
                input: "a 20-byte KWP ciphertext",
                phrase: "the KWP ciphertext is under 16 bytes or not a multiple of 8",
                made: Call(|m| {
                    m.aes_kwp_unwrap(&kw_key(m), &[0; 20], &mut [0; 12])
                        .unwrap_err()
                }),
            },
            Case {
                input: "an 8-byte KWP ciphertext",
                phrase: "the KWP ciphertext is under 16 bytes",
                made: Call(|m| m.aes_kwp_unwrap(&kw_key(m), &[0; 8], &mut []).unwrap_err()),
            },
            Case {
                input: "an empty KWP plaintext",
                phrase: "the KWP plaintext is empty",
                made: Call(|m| m.aes_kwp_wrap(&kw_key(m), &[], &mut [0; 16]).unwrap_err()),
            },
        ],
    },
    Row {
        cause: "the XTS input is not as long as the key's data unit",
        actions: &[
            "pass one whole data unit",
            "make a key for another data unit length",
        ],
        cases: &[Case {
            input: "an XTS input one byte short, with an output of the same length",
            phrase: "the XTS input is not as long",
            made: Call(|m| xts_encrypt(m, 31, 31)),
        }],
    },
    Row {
        cause: "a TLS record is shorter than its 5-byte header, or its length field disagrees",
        actions: &[
            "pass one whole record with its header",
            "reject the record received",
        ],
        cases: &[
            Case {
                input: "a TLS 1.3 record of 4 bytes",
                phrase: "shorter than its 5-byte header",
                made: Call(|m| tls13_open(m, &record(24, 24)[..4])),
            },
            Case {
                input: "a TLS 1.2 record of 4 bytes",
                phrase: "shorter than its 5-byte header",
                made: Call(|m| tls12_open(m, &record(30, 30)[..4])),
            },
            Case {
                input: "a TLS 1.3 record with a wrong length field",
                phrase: "disagrees with the record",
                made: Call(|m| tls13_open(m, &record(25, 24))),
            },
            Case {
                input: "a TLS 1.2 record with a wrong length field",
                phrase: "disagrees with the record",
                made: Call(|m| tls12_open(m, &record(31, 30))),
            },
            Case {
                input: "a TLS 1.3 record with a length field of 16",
                phrase: "under the minimum (17 in TLS 1.3",
                made: Call(|m| tls13_open(m, &record(16, 16))),
            },
            Case {
                input: "a TLS 1.2 record with a length field of 23",
                phrase: "24 in TLS 1.2)",
                made: Call(|m| tls12_open(m, &record(23, 23))),
            },
        ],
    },
];

const KEY: [u8; 32] = [0x71; 32];

fn kw_key(m: Module) -> AesKwKey {
    m.aes_kw_key(&KEY).unwrap()
}

/// An XTS-AES-256 key for data units of 32 bytes.
fn xts_key(m: Module) -> AesXtsKey {
    let mut bytes = [0x71; 64];
    bytes[32..].fill(0x2c);
    m.aes_xts_key(&bytes, 32).unwrap()
}

/// The error of a CCM encryption under a 13-byte nonce, for these lengths of
/// the plaintext and of the two outputs.
fn ccm_seal(m: Module, plaintext: usize, out: usize, tag: usize) -> Error {
    let key = m.aes_ccm_key(&KEY, 16).unwrap();
    m.aes_ccm_seal(
        &key,
        &[0; 13],
        &[],
        &vec![0; plaintext],
        &mut vec![0; out],
        &mut vec![0; tag],
    )
    .unwrap_err()
}

fn ccm_long_plaintext(m: Module) -> Error {
    ccm_seal(m, 1 << 16, 1 << 16, 16)
}

fn cbc_encrypt(m: Module, data: usize, out: usize) -> Error {
    let key = m.aes_cbc_key(&KEY).unwrap();
    m.aes_cbc_encrypt(&key, &[0; 16], &vec![0; data], &mut vec![0; out])
        .unwrap_err()
}

fn cbc_empty(m: Module) -> Error {
    cbc_encrypt(m, 0, 0)
}

fn ctr_short_output(m: Module) -> Error {
    let key = m.aes_ctr_key(&KEY).unwrap();
    m.aes_ctr(&key, &[0; 16], &[0; 20], &mut [0; 19])
        .unwrap_err()
}

fn gcm_short_output(m: Module) -> Error {
    let key = m.aes_gcm_key(&KEY).unwrap();
    m.aes_gcm_open(&key, &[0; 12], &[], &[0; 20], &[0; 16], &mut [0; 19])
        .unwrap_err()
}

fn kw_wrap(m: Module, plaintext: usize, out: usize) -> Error {
    m.aes_kw_wrap(&kw_key(m), &vec![0; plaintext], &mut vec![0; out])
        .unwrap_err()
}

fn xts_encrypt(m: Module, data: usize, out: usize) -> Error {
    m.aes_xts_encrypt(&xts_key(m), 0, &vec![0; data], &mut vec![0; out])
        .unwrap_err()
}

fn cmac_short_output(m: Module) -> Error {
    let key = m.aes_cmac_key(&KEY, 16).unwrap();
    m.aes_cmac(&key, b"message", &mut [0; 15]).unwrap_err()
}

fn tls13_seal(m: Module, content: usize, padding: usize) -> Error {
    let mut key = m.aes_tls13_seal_key(&KEY, &[0; 12]).unwrap();
    m.aes_tls13_seal(
        &mut key,
        23,
        &vec![0; content],
        padding,
        &mut vec![0; 1 << 15],
    )
    .unwrap_err()
}

fn tls12_long_content(m: Module) -> Error {
    let mut key = m.aes_tls12_seal_key(&KEY, &[0; 4]).unwrap();
    m.aes_tls12_seal(&mut key, 23, &vec![0; (1 << 14) + 1], &mut vec![0; 1 << 15])
        .unwrap_err()
}

/// A record with the length field `field` and `body` zero bytes after its
/// header.
fn record(field: u16, body: usize) -> Vec<u8> {
    let mut record = vec![23, 3, 3];
    record.extend(field.to_be_bytes());
    record.resize(5 + body, 0);
    record
}

fn tls13_open(m: Module, record: &[u8]) -> Error {
    let mut key = m.aes_tls13_open_key(&KEY, &[0; 12], 0).unwrap();
    m.aes_tls13_open(&mut key, record, &mut vec![0; 1 << 15])
        .unwrap_err()
}

fn tls12_open(m: Module, record: &[u8]) -> Error {
    let mut key = m.aes_tls12_open_key(&KEY, &[0; 4]).unwrap();
    m.aes_tls12_open(&mut key, record, &mut vec![0; 1 << 15])
        .unwrap_err()
}

/// What is wrong with the clause of `text` for `case` of `row`, one of
/// `rows`.
fn case_faults(text: &str, case: &Case, row: &Row, rows: &[Row]) -> Vec<String> {
    let input = case.input;
    let holding: Vec<&str> = text
        .split("; ")
        .filter(|clause| clause.contains(row.cause))
        .collect();
    let [clause] = holding[..] else {
        return vec![format!(
            "{input}: {} clauses hold {:?}",
            holding.len(),
            row.cause
        )];
    };
    let Some((reason, action)) = clause.split_once(": ") else {
        return vec![format!("{input}: no action in {clause:?}")];
    };
    let mut faults = Vec::new();
    if !reason.contains(row.cause) || !reason.contains(case.phrase) {
        faults.push(format!("{input}: {:?} is not in {reason:?}", case.phrase));
    }
    for part in row.actions.iter().filter(|part| !action.contains(**part)) {
        faults.push(format!("{input}: {part:?} is not in {action:?}"));
    }
    for other in rows.iter().filter(|other| other.cause != row.cause) {
        for part in other.actions.iter().filter(|part| clause.contains(**part)) {
            faults.push(format!("{input}: the clause holds {part:?}"));
        }
    }
    faults
}

/// The text of each variant has one clause for each row of its table. In the
/// text of the error each input returns, the clause of its cause names that
/// input and holds every part of its own row's action and of no other.
#[test]
fn length_error_texts() {
    let m = init(Profile::Unrestricted).unwrap();
    let mut faults = Vec::new();
    for (variant, rows) in [
        (Error::InvalidPayloadLength, &INVALID_PAYLOAD_LENGTH[..]),
        (Error::LengthMismatch, &LENGTH_MISMATCH[..]),
    ] {
        let clauses = variant.to_string().split("; ").count();
        if clauses != rows.len() {
            faults.push(format!(
                "{variant:?}: {clauses} clauses for {} causes",
                rows.len()
            ));
        }
        for row in rows {
            for case in row.cases {
                let error = match case.made {
                    Call(call) => call(m),
                    TextOnly => variant.clone(),
                };
                assert_eq!(error, variant, "{}", case.input);
                faults.extend(case_faults(&error.to_string(), case, row, rows));
            }
        }
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}

/// The error of a record key that a wrong tag closed names that cause, the
/// invocation limit and the action.
#[test]
fn key_exhausted_text() {
    let m = init(Profile::Unrestricted).unwrap();
    let mut tls13 = m.aes_tls13_open_key(&KEY, &[0; 12], 0).unwrap();
    let mut tls12 = m.aes_tls12_open_key(&KEY, &[0; 4]).unwrap();
    let mut open13 = || m.aes_tls13_open(&mut tls13, &record(24, 24), &mut [0; 32]);
    let mut open12 = || m.aes_tls12_open(&mut tls12, &record(30, 30), &mut [0; 32]);
    let calls: [&mut dyn FnMut() -> Result<(u8, usize), Error>; 2] = [&mut open13, &mut open12];
    for open in calls {
        assert_eq!(open(), Err(Error::TagMismatch));
        let error = open().unwrap_err();
        assert_eq!(error, Error::KeyExhausted);
        let text = error.to_string();
        let end = "cannot serve the call within its invocation limit, or is a TLS record key \
                   that an earlier failure closed; establish a new key";
        assert!(text.ends_with(end), "{end:?} does not end {text:?}");
    }
}
