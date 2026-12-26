//! The texts of the two [`ModeError`] variants that have more than one kind
//! of cause: one clause for each cause, with the action that fixes it.
//!
//! `mode_error_docs_list_the_causes` of `tools/doc-guard` reads the `cause`
//! phrases of the two tables from this file and requires them in the rustdoc
//! of the variants, which it holds to the words of the texts.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::string::{String, ToString};
use std::vec::Vec;
use std::{format, vec};

use crate::test_support::start_module;
use crate::{
    CbcKey, CcmKey, CtrKey, EcbKey, GcmKey, KwKey, ModeError, Tls12RecordKey, Tls13RecordKey,
    XtsKey, cbc_encrypt, ccm_encrypt, ctr, ecb_encrypt, gcm_decrypt, kw_unwrap, kw_wrap,
    kwp_unwrap, kwp_wrap, xts_encrypt,
};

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
    Call(fn() -> ModeError),
    /// No call here: the clause is read from the variant's own text.
    TextOnly,
}

use Made::{Call, TextOnly};

const INVALID_PAYLOAD_LENGTH: [Row; 3] = [
    Row {
        cause: "the input is longer than its mode permits",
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
                input: "a KWP plaintext whose wrapped length does not fit in a usize",
                phrase: "with a wrapped length the platform cannot hold",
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
        cause: "the ECB or CBC input is empty",
        actions: &["pass at least one 16-byte block"],
        cases: &[
            Case {
                input: "an empty CBC input",
                phrase: "CBC input is empty",
                made: Call(cbc_empty),
            },
            Case {
                input: "an empty ECB input",
                phrase: "the ECB or",
                made: Call(ecb_empty),
            },
        ],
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
                made: Call(tls13_long_content),
            },
            Case {
                input: "TLS 1.3 content and padding over 2^14 bytes together",
                phrase: "over 2^14 bytes together",
                made: Call(tls13_long_padding),
            },
            Case {
                input: "TLS 1.3 padding over 2^14 bytes with no content",
                phrase: "the content and padding",
                made: Call(tls13_long_padding_alone),
            },
            Case {
                input: "TLS 1.2 content over 2^14 bytes",
                phrase: "the content and padding",
                made: Call(tls12_long_content),
            },
            Case {
                input: "a TLS 1.3 record with a length field of 2^14 + 18",
                phrase: "the length field of a record to open is over its limit (2^14 + 17 in TLS 1.3",
                made: Call(tls13_long_record),
            },
            Case {
                input: "a TLS 1.2 record with a length field of 2^14 + 25",
                phrase: "2^14 + 24 in TLS 1.2)",
                made: Call(tls12_long_record),
            },
        ],
    },
];

const LENGTH_MISMATCH: [Row; 4] = [
    Row {
        cause: "the output buffer is not the length the function writes",
        actions: &["pass an output buffer of the length the function documents"],
        cases: &[
            Case {
                input: "a CTR output one byte short",
                phrase: "CTR,",
                made: Call(ctr_short_output),
            },
            Case {
                input: "a GCM output one byte short",
                phrase: "GCM,",
                made: Call(gcm_short_output),
            },
            Case {
                input: "a CCM output one byte short",
                phrase: "CCM,",
                made: Call(ccm_short_output),
            },
            Case {
                input: "a KW output one byte short",
                phrase: "KW,",
                made: Call(kw_short_output),
            },
            Case {
                input: "an XTS output one byte short",
                phrase: "XTS,",
                made: Call(xts_short_output),
            },
            Case {
                input: "a KWP unwrap output one byte long",
                phrase: "a KWP unwrap",
                made: Call(kwp_unwrap_long_output),
            },
            // `cmac_error_text` of `oxicrypt-cmac` makes the call.
            Case {
                input: "a CMAC output of another length",
                phrase: "a CMAC)",
                made: TextOnly,
            },
            Case {
                input: "a KWP wrap output one byte short",
                phrase: "is shorter than that (a KWP wrap",
                made: Call(kwp_wrap_short_output),
            },
            Case {
                input: "a sealed TLS record output one byte short",
                phrase: "a TLS record)",
                made: Call(tls13_seal_short_output),
            },
            Case {
                input: "an opened TLS record output one byte short",
                phrase: "a TLS record)",
                made: Call(tls13_open_short_output),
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
                made: Call(kw_8_bytes),
            },
            Case {
                input: "a 16-byte KW ciphertext",
                phrase: "24 to unwrap)",
                made: Call(kw_unwrap_16_bytes),
            },
            Case {
                input: "a 20-byte KW input",
                phrase: "or not a multiple of 8 bytes",
                made: Call(kw_20_bytes),
            },
            Case {
                input: "a 20-byte KWP ciphertext",
                phrase: "the KWP ciphertext is under 16 bytes or not a multiple of 8",
                made: Call(kwp_unwrap_20_bytes),
            },
            Case {
                input: "an 8-byte KWP ciphertext",
                phrase: "the KWP ciphertext is under 16 bytes",
                made: Call(kwp_unwrap_8_bytes),
            },
            Case {
                input: "an empty KWP plaintext",
                phrase: "the KWP plaintext is empty",
                made: Call(kwp_empty),
            },
        ],
    },
    Row {
        cause: "the XTS input is not as long as the key's data unit",
        actions: &[
            "pass one whole data unit",
            "set the key for another data unit length",
        ],
        cases: &[Case {
            input: "an XTS input one byte short, with an output of the same length",
            phrase: "the XTS input is not as long",
            made: Call(xts_short_input),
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
                made: Call(tls13_part_of_header),
            },
            Case {
                input: "a TLS 1.2 record of 4 bytes",
                phrase: "shorter than its 5-byte header",
                made: Call(tls12_part_of_header),
            },
            Case {
                input: "a TLS 1.3 record with a wrong length field",
                phrase: "disagrees with the record",
                made: Call(tls13_wrong_length_field),
            },
            Case {
                input: "a TLS 1.2 record with a wrong length field",
                phrase: "disagrees with the record",
                made: Call(tls12_wrong_length_field),
            },
            Case {
                input: "a TLS 1.3 record with a length field of 16",
                phrase: "under the minimum (17 in TLS 1.3",
                made: Call(tls13_short_record),
            },
            Case {
                input: "a TLS 1.2 record with a length field of 23",
                phrase: "24 in TLS 1.2)",
                made: Call(tls12_short_record),
            },
        ],
    },
];

const KEY: [u8; 32] = [0x71; 32];

fn gcm_key() -> GcmKey {
    let mut key = GcmKey::new();
    key.set_key(&KEY).unwrap();
    key
}

fn ccm_key() -> CcmKey {
    let mut key = CcmKey::new();
    key.set_key(&KEY, 16).unwrap();
    key
}

fn kw_key() -> KwKey {
    let mut key = KwKey::new();
    key.set_key(&KEY).unwrap();
    key
}

/// An XTS-AES-256 key for data units of 32 bytes.
fn xts_key() -> XtsKey {
    let mut bytes = [0x71; 64];
    bytes[32..].fill(0x2c);
    let mut key = XtsKey::new();
    key.set_key(&bytes, 32).unwrap();
    key
}

fn ccm_long_plaintext() -> ModeError {
    let mut out = vec![0; 1 << 16];
    let plaintext = out.clone();
    ccm_encrypt(
        &ccm_key(),
        &[0; 13],
        &[],
        &plaintext,
        &mut out,
        &mut [0; 16],
    )
    .unwrap_err()
}

fn cbc_empty() -> ModeError {
    let mut key = CbcKey::new();
    key.set_key(&KEY).unwrap();
    cbc_encrypt(&key, &[0; 16], &[], &mut []).unwrap_err()
}

fn ecb_empty() -> ModeError {
    let mut key = EcbKey::new();
    key.set_key(&KEY).unwrap();
    ecb_encrypt(&key, &[], &mut []).unwrap_err()
}

fn tls13_seal(content: usize, padding: usize, out: usize) -> ModeError {
    let mut key = Tls13RecordKey::new();
    key.set_seal_key(&KEY, &[0; 12]).unwrap();
    key.seal(23, &vec![0; content], padding, &mut vec![0; out])
        .unwrap_err()
}

fn tls13_open(record: &[u8], out: usize) -> ModeError {
    let mut key = Tls13RecordKey::new();
    key.set_open_key(&KEY, &[0; 12]).unwrap();
    key.open(record, &mut vec![0; out]).unwrap_err()
}

fn tls12_open(record: &[u8], out: usize) -> ModeError {
    let mut key = Tls12RecordKey::new();
    key.set_open_key(&KEY, &[0; 4]).unwrap();
    key.open(record, &mut vec![0; out]).unwrap_err()
}

/// A record with the length field `field` and `body` zero bytes after its
/// header.
fn record(field: u16, body: usize) -> Vec<u8> {
    let mut record = vec![23, 3, 3];
    record.extend(field.to_be_bytes());
    record.resize(body.checked_add(5).unwrap(), 0);
    record
}

fn tls13_long_content() -> ModeError {
    tls13_seal((1 << 14) + 1, 0, 1 << 15)
}

fn tls13_long_padding() -> ModeError {
    tls13_seal(1, 1 << 14, 1 << 15)
}

fn tls13_long_padding_alone() -> ModeError {
    tls13_seal(0, (1 << 14) + 1, 1 << 15)
}

fn tls12_long_content() -> ModeError {
    let mut key = Tls12RecordKey::new();
    key.set_seal_key(&KEY, &[0; 4]).unwrap();
    key.seal(23, &vec![0; (1 << 14) + 1], &mut vec![0; 1 << 15])
        .unwrap_err()
}

fn tls13_long_record() -> ModeError {
    tls13_open(&record((1 << 14) + 18, (1 << 14) + 18), 1 << 15)
}

fn tls12_long_record() -> ModeError {
    tls12_open(&record((1 << 14) + 25, (1 << 14) + 25), 1 << 15)
}

fn ctr_short_output() -> ModeError {
    let mut key = CtrKey::new();
    key.set_key(&KEY).unwrap();
    ctr(&key, &[0; 16], &[0; 20], &mut [0; 19]).unwrap_err()
}

fn gcm_short_output() -> ModeError {
    gcm_decrypt(&gcm_key(), &[0; 12], &[], &[0; 20], &[0; 16], &mut [0; 19]).unwrap_err()
}

fn ccm_short_output() -> ModeError {
    ccm_encrypt(
        &ccm_key(),
        &[0; 13],
        &[],
        &[0; 20],
        &mut [0; 19],
        &mut [0; 16],
    )
    .unwrap_err()
}

fn kw_short_output() -> ModeError {
    kw_wrap(&kw_key(), &[0; 16], &mut [0; 23]).unwrap_err()
}

fn xts_short_output() -> ModeError {
    xts_encrypt(&xts_key(), 0, &[0; 32], &mut [0; 31]).unwrap_err()
}

fn kwp_unwrap_long_output() -> ModeError {
    kwp_unwrap(&kw_key(), &[0; 24], &mut [0; 17]).unwrap_err()
}

fn kwp_wrap_short_output() -> ModeError {
    kwp_wrap(&kw_key(), &[0; 9], &mut [0; 23]).unwrap_err()
}

fn tls13_seal_short_output() -> ModeError {
    tls13_seal(7, 0, 5 + 7 + 1 + 16 - 1)
}

fn tls13_open_short_output() -> ModeError {
    tls13_open(&record(24, 24), 7)
}

fn kw_8_bytes() -> ModeError {
    kw_wrap(&kw_key(), &[0; 8], &mut [0; 16]).unwrap_err()
}

fn kw_20_bytes() -> ModeError {
    kw_wrap(&kw_key(), &[0; 20], &mut [0; 28]).unwrap_err()
}

fn kw_unwrap_16_bytes() -> ModeError {
    kw_unwrap(&kw_key(), &[0; 16], &mut [0; 8]).unwrap_err()
}

fn kwp_unwrap_20_bytes() -> ModeError {
    kwp_unwrap(&kw_key(), &[0; 20], &mut [0; 12]).unwrap_err()
}

fn kwp_unwrap_8_bytes() -> ModeError {
    kwp_unwrap(&kw_key(), &[0; 8], &mut []).unwrap_err()
}

fn kwp_empty() -> ModeError {
    kwp_wrap(&kw_key(), &[], &mut [0; 16]).unwrap_err()
}

fn xts_short_input() -> ModeError {
    xts_encrypt(&xts_key(), 0, &[0; 31], &mut [0; 31]).unwrap_err()
}

fn tls13_part_of_header() -> ModeError {
    tls13_open(&record(24, 24)[..4], 64)
}

fn tls12_part_of_header() -> ModeError {
    tls12_open(&record(30, 30)[..4], 64)
}

fn tls13_wrong_length_field() -> ModeError {
    tls13_open(&record(25, 24), 64)
}

fn tls12_wrong_length_field() -> ModeError {
    tls12_open(&record(31, 30), 64)
}

fn tls13_short_record() -> ModeError {
    tls13_open(&record(16, 16), 64)
}

fn tls12_short_record() -> ModeError {
    tls12_open(&record(23, 23), 64)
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

/// The text of `ModeError::InvalidPayloadLength` and of
/// `ModeError::LengthMismatch` has one clause for each row of its table. In
/// the text of the error each input returns, the clause of its cause names
/// that input and holds every part of its own row's action and of no other.
#[test]
fn mode_error_texts() {
    start_module();
    let mut faults = Vec::new();
    for (variant, rows) in [
        (ModeError::InvalidPayloadLength, &INVALID_PAYLOAD_LENGTH[..]),
        (ModeError::LengthMismatch, &LENGTH_MISMATCH[..]),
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
                    Call(call) => call(),
                    TextOnly => variant,
                };
                assert_eq!(error, variant, "{}", case.input);
                faults.extend(case_faults(&error.to_string(), case, row, rows));
            }
        }
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}
