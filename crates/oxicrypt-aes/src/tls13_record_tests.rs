//! The TLS 1.3 record format: seals and opens against the trace of RFC 8448
//! section 3 and against records the tests build with the GCM core.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use oxicrypt_module::Error;
use std::vec::Vec;

use crate::block::KeySchedule;
use crate::kat::TLS13_RECORD;
use crate::modes::{gcm_encrypt_core, gf_mul};
use crate::test_support::start_module;
use crate::tls13_record::seal_core;
use crate::xts::vectors::unhex;
use crate::{GcmKey, ModeError, Tls13RecordKey};

const KEY: [u8; 32] = [0x71; 32];
/// Twelve bytes that differ, so that a number XORed into the wrong ones
/// shows.
const IV: [u8; 12] = *b"\x01\x23\x45\x67\x89\xab\xcd\xef\x10\x32\x54\x76";
/// The longest content of a record.
const MAX: usize = 1 << 14;
const SENTINEL: u8 = 0xa5;

const INVALID: ModeError = ModeError::Module(Error::InvalidInput);

fn sealing(key: &[u8], iv: &[u8; 12]) -> Tls13RecordKey {
    let mut sealing = Tls13RecordKey::new();
    sealing.set_seal_key(key, iv).unwrap();
    sealing
}

fn opening(key: &[u8], iv: &[u8; 12]) -> Tls13RecordKey {
    let mut opening = Tls13RecordKey::new();
    opening.set_open_key(key, iv).unwrap();
    opening
}

/// `len` bytes, none of them zero.
fn content(len: usize) -> Vec<u8> {
    (0..=u8::MAX)
        .filter(|&b| b != 0)
        .cycle()
        .take(len)
        .collect()
}

/// The record of `inner` under the header `header`, built from the
/// definition: the IV of RFC 8446 §5.3 as a 96-bit number, and the five
/// header bytes as additional data.
pub(crate) fn protect(
    key: &[u8],
    iv: &[u8; 12],
    sequence: u64,
    header: [u8; 3],
    inner: &[u8],
) -> Vec<u8> {
    let mut gcm = GcmKey::new();
    gcm.set_key(key).unwrap();
    let schedule: &KeySchedule = &gcm.schedule;

    let mut wide = [0u8; 16];
    wide[4..].copy_from_slice(iv);
    let nonce = (u128::from_be_bytes(wide) ^ u128::from(sequence)).to_be_bytes();

    let body_len = u16::try_from(inner.len() + 16).unwrap().to_be_bytes();
    let aad = [&header[..], &body_len].concat();
    let (mut ciphertext, mut tag) = (std::vec![0; inner.len()], [0; 16]);
    gcm_encrypt_core(
        schedule,
        &gf_mul,
        &nonce[4..],
        &aad,
        inner,
        &mut ciphertext,
        &mut tag,
    )
    .unwrap();
    [&aad[..], &ciphertext, &tag].concat()
}

/// A record that verifies and holds no content type: `len` zero bytes.
pub(crate) fn record_of_zeros(key: &[u8], iv: &[u8; 12], sequence: u64, len: usize) -> Vec<u8> {
    protect(key, iv, sequence, [23, 3, 3], &std::vec![0; len])
}

// ----- the trace -----

/// One record of RFC 8448 section 3.
struct Sent {
    /// The step of the section that shows it.
    message: &'static str,
    content_type: u8,
    payload: Vec<u8>,
    record: Vec<u8>,
}

/// The records sent under one traffic key, from sequence number 0.
struct Sender {
    key: Vec<u8>,
    iv: [u8; 12],
    sent: Vec<Sent>,
}

/// Bytes written as the trace writes them.
fn bytes(digits: &str) -> Vec<u8> {
    let digits: std::string::String = digits.split_whitespace().collect();
    unhex(&digits)
}

fn sender(key: &str, iv: &str, sent: &[(&'static str, u8, &str, &str)]) -> Sender {
    Sender {
        key: bytes(key),
        iv: bytes(iv).try_into().unwrap(),
        sent: sent
            .iter()
            .map(|&(message, content_type, payload, record)| Sent {
                message,
                content_type,
                payload: bytes(payload),
                record: bytes(record),
            })
            .collect(),
    }
}

/// The 50 bytes of application data that each side sends.
const APPLICATION_DATA: &str = "
    00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e
    0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20 21 22 23
    24 25 26 27 28 29 2a 2b 2c 2d 2e 2f 30 31";

/// The section's four traffic keys, with every protected record it shows.
/// All are AES-128.
#[allow(clippy::too_many_lines, reason = "the lines are data")]
fn trace() -> [Sender; 4] {
    [
        // "{server} derive write traffic keys for handshake data"
        sender(
            "3f ce 51 60 09 c2 17 27 d0 f2 e4 e8 6e e4 03 bc",
            "5d 31 3e b2 67 12 76 ee 13 00 0b 30",
            &[(
                "{server} send handshake record, the server's flight",
                22,
                "08 00 00 24 00 22 00 0a 00 14 00 12 00 1d
                 00 17 00 18 00 19 01 00 01 01 01 02 01 03 01 04 00 1c 00 02 40
                 01 00 00 00 00 0b 00 01 b9 00 00 01 b5 00 01 b0 30 82 01 ac 30
                 82 01 15 a0 03 02 01 02 02 01 02 30 0d 06 09 2a 86 48 86 f7 0d
                 01 01 0b 05 00 30 0e 31 0c 30 0a 06 03 55 04 03 13 03 72 73 61
                 30 1e 17 0d 31 36 30 37 33 30 30 31 32 33 35 39 5a 17 0d 32 36
                 30 37 33 30 30 31 32 33 35 39 5a 30 0e 31 0c 30 0a 06 03 55 04
                 03 13 03 72 73 61 30 81 9f 30 0d 06 09 2a 86 48 86 f7 0d 01 01
                 01 05 00 03 81 8d 00 30 81 89 02 81 81 00 b4 bb 49 8f 82 79 30
                 3d 98 08 36 39 9b 36 c6 98 8c 0c 68 de 55 e1 bd b8 26 d3 90 1a
                 24 61 ea fd 2d e4 9a 91 d0 15 ab bc 9a 95 13 7a ce 6c 1a f1 9e
                 aa 6a f9 8c 7c ed 43 12 09 98 e1 87 a8 0e e0 cc b0 52 4b 1b 01
                 8c 3e 0b 63 26 4d 44 9a 6d 38 e2 2a 5f da 43 08 46 74 80 30 53
                 0e f0 46 1c 8c a9 d9 ef bf ae 8e a6 d1 d0 3e 2b d1 93 ef f0 ab
                 9a 80 02 c4 74 28 a6 d3 5a 8d 88 d7 9f 7f 1e 3f 02 03 01 00 01
                 a3 1a 30 18 30 09 06 03 55 1d 13 04 02 30 00 30 0b 06 03 55 1d
                 0f 04 04 03 02 05 a0 30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05
                 00 03 81 81 00 85 aa d2 a0 e5 b9 27 6b 90 8c 65 f7 3a 72 67 17
                 06 18 a5 4c 5f 8a 7b 33 7d 2d f7 a5 94 36 54 17 f2 ea e8 f8 a5
                 8c 8f 81 72 f9 31 9c f3 6b 7f d6 c5 5b 80 f2 1a 03 01 51 56 72
                 60 96 fd 33 5e 5e 67 f2 db f1 02 70 2e 60 8c ca e6 be c1 fc 63
                 a4 2a 99 be 5c 3e b7 10 7c 3c 54 e9 b9 eb 2b d5 20 3b 1c 3b 84
                 e0 a8 b2 f7 59 40 9b a3 ea c9 d9 1d 40 2d cc 0c c8 f8 96 12 29
                 ac 91 87 b4 2b 4d e1 00 00 0f 00 00 84 08 04 00 80 5a 74 7c 5d
                 88 fa 9b d2 e5 5a b0 85 a6 10 15 b7 21 1f 82 4c d4 84 14 5a b3
                 ff 52 f1 fd a8 47 7b 0b 7a bc 90 db 78 e2 d3 3a 5c 14 1a 07 86
                 53 fa 6b ef 78 0c 5e a2 48 ee aa a7 85 c4 f3 94 ca b6 d3 0b be
                 8d 48 59 ee 51 1f 60 29 57 b1 54 11 ac 02 76 71 45 9e 46 44 5c
                 9e a5 8c 18 1e 81 8e 95 b8 c3 fb 0b f3 27 84 09 d3 be 15 2a 3d
                 a5 04 3e 06 3d da 65 cd f5 ae a2 0d 53 df ac d4 2f 74 f3 14 00
                 00 20 9b 9b 14 1d 90 63 37 fb d2 cb dc e7 1d f4 de da 4a b4 2c
                 30 95 72 cb 7f ff ee 54 54 b7 8f 07 18",
                "17 03 03 02 a2 d1 ff 33 4a 56 f5 bf
                 f6 59 4a 07 cc 87 b5 80 23 3f 50 0f 45 e4 89 e7 f3 3a f3 5e df
                 78 69 fc f4 0a a4 0a a2 b8 ea 73 f8 48 a7 ca 07 61 2e f9 f9 45
                 cb 96 0b 40 68 90 51 23 ea 78 b1 11 b4 29 ba 91 91 cd 05 d2 a3
                 89 28 0f 52 61 34 aa dc 7f c7 8c 4b 72 9d f8 28 b5 ec f7 b1 3b
                 d9 ae fb 0e 57 f2 71 58 5b 8e a9 bb 35 5c 7c 79 02 07 16 cf b9
                 b1 18 3e f3 ab 20 e3 7d 57 a6 b9 d7 47 76 09 ae e6 e1 22 a4 cf
                 51 42 73 25 25 0c 7d 0e 50 92 89 44 4c 9b 3a 64 8f 1d 71 03 5d
                 2e d6 5b 0e 3c dd 0c ba e8 bf 2d 0b 22 78 12 cb b3 60 98 72 55
                 cc 74 41 10 c4 53 ba a4 fc d6 10 92 8d 80 98 10 e4 b7 ed 1a 8f
                 d9 91 f0 6a a6 24 82 04 79 7e 36 a6 a7 3b 70 a2 55 9c 09 ea d6
                 86 94 5b a2 46 ab 66 e5 ed d8 04 4b 4c 6d e3 fc f2 a8 94 41 ac
                 66 27 2f d8 fb 33 0e f8 19 05 79 b3 68 45 96 c9 60 bd 59 6e ea
                 52 0a 56 a8 d6 50 f5 63 aa d2 74 09 96 0d ca 63 d3 e6 88 61 1e
                 a5 e2 2f 44 15 cf 95 38 d5 1a 20 0c 27 03 42 72 96 8a 26 4e d6
                 54 0c 84 83 8d 89 f7 2c 24 46 1a ad 6d 26 f5 9e ca ba 9a cb bb
                 31 7b 66 d9 02 f4 f2 92 a3 6a c1 b6 39 c6 37 ce 34 31 17 b6 59
                 62 22 45 31 7b 49 ee da 0c 62 58 f1 00 d7 d9 61 ff b1 38 64 7e
                 92 ea 33 0f ae ea 6d fa 31 c7 a8 4d c3 bd 7e 1b 7a 6c 71 78 af
                 36 87 90 18 e3 f2 52 10 7f 24 3d 24 3d c7 33 9d 56 84 c8 b0 37
                 8b f3 02 44 da 8c 87 c8 43 f5 e5 6e b4 c5 e8 28 0a 2b 48 05 2c
                 f9 3b 16 49 9a 66 db 7c ca 71 e4 59 94 26 f7 d4 61 e6 6f 99 88
                 2b d8 9f c5 08 00 be cc a6 2d 6c 74 11 6d bd 29 72 fd a1 fa 80
                 f8 5d f8 81 ed be 5a 37 66 89 36 b3 35 58 3b 59 91 86 dc 5c 69
                 18 a3 96 fa 48 a1 81 d6 b6 fa 4f 9d 62 d5 13 af bb 99 2f 2b 99
                 2f 67 f8 af e6 7f 76 91 3f a3 88 cb 56 30 c8 ca 01 e0 c6 5d 11
                 c6 6a 1e 2a c4 c8 59 77 b7 c7 a6 99 9b bf 10 dc 35 ae 69 f5 51
                 56 14 63 6c 0b 9b 68 c1 9e d2 e3 1c 0b 3b 66 76 30 38 eb ba 42
                 f3 b3 8e dc 03 99 f3 a9 f2 3f aa 63 97 8c 31 7f c9 fa 66 a7 3f
                 60 f0 50 4d e9 3b 5b 84 5e 27 55 92 c1 23 35 ee 34 0b bc 4f dd
                 d5 02 78 40 16 e4 b3 be 7e f0 4d da 49 f4 b4 40 a3 0c b5 d2 af
                 93 98 28 fd 4a e3 79 4e 44 f9 4d f5 a6 31 ed e4 2c 17 19 bf da
                 bf 02 53 fe 51 75 be 89 8e 75 0e dc 53 37 0d 2b",
            )],
        ),
        // "{server} derive read traffic keys for handshake data"
        sender(
            "db fa a6 93 d1 76 2c 5b 66 6a f5 d9 50 25 8d 01",
            "5b d3 c7 1b 83 6e 0b 76 bb 73 26 5f",
            &[(
                "{client} send handshake record",
                22,
                "14 00 00 20 a8 ec 43 6d 67 76 34 ae 52 5a c1
                 fc eb e1 1a 03 9e c1 76 94 fa c6 e9 85 27 b6 42 f2 ed d5 ce 61",
                "17 03 03 00 35 75 ec 4d c2 38 cc e6
                 0b 29 80 44 a7 1e 21 9c 56 cc 77 b0 51 7f e9 b9 3c 7a 4b fc 44
                 d8 7f 38 f8 03 38 ac 98 fc 46 de b3 84 bd 1c ae ac ab 68 67 d7
                 26 c4 05 46",
            )],
        ),
        // "{server} derive write traffic keys for application data"
        sender(
            "9f 02 28 3b 6c 9c 07 ef c2 6b b9 f2 ac 92 e3 56",
            "cf 78 2b 88 dd 83 54 9a ad f1 e9 84",
            &[
                (
                    "{server} send handshake record",
                    22,
                    "04 00 00 c9 00 00 00 1e fa d6 aa c5 02 00
                     00 00 b2 2c 03 5d 82 93 59 ee 5f f7 af 4e c9 00 00 00 00 26 2a
                     64 94 dc 48 6d 2c 8a 34 cb 33 fa 90 bf 1b 00 70 ad 3c 49 88 83
                     c9 36 7c 09 a2 be 78 5a bc 55 cd 22 60 97 a3 a9 82 11 72 83 f8
                     2a 03 a1 43 ef d3 ff 5d d3 6d 64 e8 61 be 7f d6 1d 28 27 db 27
                     9c ce 14 50 77 d4 54 a3 66 4d 4e 6d a4 d2 9e e0 37 25 a6 a4 da
                     fc d0 fc 67 d2 ae a7 05 29 51 3e 3d a2 67 7f a5 90 6c 5b 3f 7d
                     8f 92 f2 28 bd a4 0d da 72 14 70 f9 fb f2 97 b5 ae a6 17 64 6f
                     ac 5c 03 27 2e 97 07 27 c6 21 a7 91 41 ef 5f 7d e6 50 5e 5b fb
                     c3 88 e9 33 43 69 40 93 93 4a e4 d3 57 00 08 00 2a 00 04 00 00
                     04 00",
                    "17 03 03 00 de 3a 6b 8f 90 41 4a 97
                     d6 95 9c 34 87 68 0d e5 13 4a 2b 24 0e 6c ff ac 11 6e 95 d4 1d
                     6a f8 f6 b5 80 dc f3 d1 1d 63 c7 58 db 28 9a 01 59 40 25 2f 55
                     71 3e 06 1d c1 3e 07 88 91 a3 8e fb cf 57 53 ad 8e f1 70 ad 3c
                     73 53 d1 6d 9d a7 73 b9 ca 7f 2b 9f a1 b6 c0 d4 a3 d0 3f 75 e0
                     9c 30 ba 1e 62 97 2a c4 6f 75 f7 b9 81 be 63 43 9b 29 99 ce 13
                     06 46 15 13 98 91 d5 e4 c5 b4 06 f1 6e 3f c1 81 a7 7c a4 75 84
                     00 25 db 2f 0a 77 f8 1b 5a b0 5b 94 c0 13 46 75 5f 69 23 2c 86
                     51 9d 86 cb ee ac 87 aa c3 47 d1 43 f9 60 5d 64 f6 50 db 4d 02
                     3e 70 e9 52 ca 49 fe 51 37 12 1c 74 bc 26 97 68 7e 24 87 46 d6
                     df 35 30 05 f3 bc e1 86 96 12 9c 81 53 55 6b 3b 6c 67 79 b3 7b
                     f1 59 85 68 4f",
                ),
                (
                    "{server} send application_data record",
                    23,
                    APPLICATION_DATA,
                    "17 03 03 00 43 2e 93 7e 11 ef 4a c7
                     40 e5 38 ad 36 00 5f c4 a4 69 32 fc 32 25 d0 5f 82 aa 1b 36 e3
                     0e fa f9 7d 90 e6 df fc 60 2d cb 50 1a 59 a8 fc c4 9c 4b f2 e5
                     f0 a2 1c 00 47 c2 ab f3 32 54 0d d0 32 e1 67 c2 95 5d",
                ),
                (
                    "{server} send alert record",
                    21,
                    "01 00",
                    "17 03 03 00 13 b5 8f d6 71 66 eb f5
                     99 d2 47 20 cf be 7e fa 7a 88 64 a9",
                ),
            ],
        ),
        // "{client} derive write traffic keys for application data"
        sender(
            "17 42 2d da 59 6e d5 d9 ac d8 90 e3 c6 3f 50 51",
            "5b 78 92 3d ee 08 57 90 33 e5 23 d9",
            &[
                (
                    "{client} send application_data record",
                    23,
                    APPLICATION_DATA,
                    "17 03 03 00 43 a2 3f 70 54 b6 2c 94
                     d0 af fa fe 82 28 ba 55 cb ef ac ea 42 f9 14 aa 66 bc ab 3f 2b
                     98 19 a8 a5 b4 6b 39 5b d5 4a 9a 20 44 1e 2b 62 97 4e 1f 5a 62
                     92 a2 97 70 14 bd 1e 3d ea e6 3a ee bb 21 69 49 15 e4",
                ),
                (
                    "{client} send alert record",
                    21,
                    "01 00",
                    "17 03 03 00 13 c9 87 27 60 65 56 66
                     b7 4d 7f f1 15 3e fd 6d b6 d0 b0 e3",
                ),
            ],
        ),
    ]
}

/// The records of the trace, sealed in the order they were sent, so that the
/// second and third of a key are at sequence numbers 1 and 2.
#[test]
fn tls13_seal_reproduces_the_trace() {
    start_module();
    let mut records = 0;
    for sender in trace() {
        let mut key = sealing(&sender.key, &sender.iv);
        for sent in sender.sent {
            let mut out = std::vec![SENTINEL; sent.record.len() + 3];
            let sealed = key.seal(sent.content_type, &sent.payload, 0, &mut out);
            assert_eq!(sealed, Ok(sent.record.len()), "{}", sent.message);
            assert_eq!(out[..sent.record.len()], sent.record, "{}", sent.message);
            assert_eq!(out[sent.record.len()..], [SENTINEL; 3], "{}", sent.message);
            records += 1;
        }
    }
    assert_eq!(records, 7);
}

#[test]
fn tls13_open_reads_the_trace() {
    start_module();
    let mut records = 0;
    for sender in trace() {
        let mut key = opening(&sender.key, &sender.iv);
        for sent in sender.sent {
            let mut out = std::vec![SENTINEL; sent.payload.len() + 1];
            let opened = key.open(&sent.record, &mut out);
            let expected = Ok((sent.content_type, sent.payload.len()));
            assert_eq!(opened, expected, "{}", sent.message);
            assert_eq!(out[..sent.payload.len()], sent.payload, "{}", sent.message);
            assert_eq!(out[sent.payload.len()], 0, "{}", sent.message);
            records += 1;
        }
    }
    assert_eq!(records, 7);
}

/// The constants of the two self-tests are the application data record of
/// the server in the trace.
#[test]
fn tls13_self_tests_hold_a_record_of_the_trace() {
    let [_, _, server, _] = trace();
    assert_eq!(server.key, TLS13_RECORD.key);
    assert_eq!(server.iv, TLS13_RECORD.iv);
    let sent = &server.sent[usize::try_from(TLS13_RECORD.sequence).unwrap()];
    assert_eq!(sent.message, "{server} send application_data record");
    assert_eq!(sent.content_type, TLS13_RECORD.content_type);
    assert_eq!(sent.payload, TLS13_RECORD.content);
    assert_eq!(sent.record, TLS13_RECORD.record);
}

// ----- records the tests build -----

/// Content lengths and paddings: none, a part of a block, and more than one.
const SHAPES: [(usize, usize); 8] = [
    (0, 0),
    (0, 7),
    (1, 0),
    (15, 0),
    (33, 7),
    (33, 0),
    (16, 100),
    (300, 1),
];

/// The content type, content and padding of each record that the tests seal
/// under one key, from sequence number 0. All content ends in a zero, which
/// is not padding.
fn shaped() -> impl Iterator<Item = (u8, Vec<u8>, usize)> {
    let types = [255, 1, 22].into_iter().cycle();
    SHAPES
        .into_iter()
        .zip(types)
        .map(|((len, padding), content_type)| {
            let mut content = content(len);
            if let Some(last) = content.last_mut() {
                *last = 0;
            }
            (content_type, content, padding)
        })
}

#[test]
fn tls13_seal_is_gcm_over_the_inner_plaintext() {
    start_module();
    for key_len in [16, 32] {
        let mut key = sealing(&KEY[..key_len], &IV);
        for (sequence, (content_type, content, padding)) in shaped().enumerate() {
            let len = content.len();
            let inner = [&content[..], &[content_type], &std::vec![0; padding]].concat();
            let expected = protect(&KEY[..key_len], &IV, sequence as u64, [23, 3, 3], &inner);

            let mut out = std::vec![SENTINEL; expected.len() + 5];
            let sealed = key.seal(content_type, &content, padding, &mut out);
            assert_eq!(sealed, Ok(5 + len + 1 + padding + 16));
            assert_eq!(out[..expected.len()], expected, "{len} and {padding}");
            assert_eq!(out[expected.len()..], [SENTINEL; 5]);
        }
    }
}

/// Every refusal of an argument of a seal, each on a new key and a new
/// output, writes nothing, takes no sequence number and leaves the count
/// that `block_calls` reads as it was: the next seal makes record 0.
fn seal_refusals(block_calls: fn() -> u64) {
    /// An output with room for more than the longest record.
    const LONG: usize = 5 + MAX + 100;
    let first = protect(&KEY, &IV, 0, [23, 3, 3], b"abc\x17\0\0");
    let full = content(MAX);
    for (content_type, content, padding, out_len, expected) in [
        // A content type of 0, before any length.
        (0, &b"abc"[..], 0, LONG, INVALID),
        (0, &full, 1, LONG, INVALID),
        // Over the limit, before the length of the buffer.
        (23, &full, 1, LONG, ModeError::InvalidPayloadLength),
        (23, b"", MAX + 1, 3, ModeError::InvalidPayloadLength),
        (
            23,
            b"abc",
            usize::MAX,
            LONG,
            ModeError::InvalidPayloadLength,
        ),
        // One byte short of the record.
        (23, b"abc", 2, 26, ModeError::LengthMismatch),
        (23, b"abc", 0, 0, ModeError::LengthMismatch),
    ] {
        let what = std::format!(
            "type {content_type}, {} bytes and {padding} into {out_len}",
            content.len()
        );
        let mut key = sealing(&KEY, &IV);
        let mut out = std::vec![SENTINEL; LONG];
        let calls = block_calls();
        let refused = key.seal(content_type, content, padding, &mut out[..out_len]);
        assert_eq!(refused, Err(expected), "{what}");
        assert_eq!(block_calls(), calls, "{what}: cipher calls");
        assert!(out.iter().all(|&b| b == SENTINEL), "{what}: output");
        assert_eq!(key.seal(23, b"abc", 2, &mut out[..27]), Ok(27), "{what}");
        assert_eq!(out[..27], first, "{what}");
    }
}

#[test]
fn tls13_seal_refusals() {
    start_module();
    // The calls are counted in `tls13_seal_refusals_call_no_cipher`.
    seal_refusals(|| 0);
}

/// A refusal of an argument of a seal comes before the cipher runs.
#[test]
#[cfg(feature = "fault-injection")]
#[cfg_attr(miri, ignore = "starts a child process")]
fn tls13_seal_refusals_call_no_cipher() {
    use crate::observe::seam::block_calls;
    crate::test_support::isolated(
        "tls13_record_tests::tls13_seal_refusals_call_no_cipher",
        &["every refusal"],
        |_| {
            start_module();
            let mut key = sealing(&KEY, &IV);
            let before = block_calls();
            assert_eq!(key.seal(23, b"", 0, &mut [0; 22]), Ok(22));
            assert_ne!(block_calls(), before, "a seal that succeeds counts");
            seal_refusals(block_calls);
        },
    );
}

/// The core refuses a record with no room for the content type, and one
/// longer than a record, before it writes a byte.
#[test]
fn tls13_seal_core_length_refusals() {
    start_module();
    let key = sealing(&KEY, &IV);
    let content = content(33);
    for len in [0, 4, 5, 20, 21, 5 + 32 + 16, 5 + 33 + 16, 5 + MAX + 2 + 16] {
        let mut record = std::vec![SENTINEL; len];
        let schedule = &key.key.schedule;
        let refused = seal_core(schedule, &gf_mul, &IV, 0, 23, &content, &mut record);
        assert_eq!(refused, Err(ModeError::LengthMismatch), "{len} bytes");
        assert!(record.iter().all(|&b| b == SENTINEL), "{len} bytes");
    }
}

/// Sequence numbers that set each byte of the eight alone, and one whose
/// eight bytes all differ.
fn numbers() -> impl Iterator<Item = u64> {
    let alone = (0..8).map(|i| 0xc3 << (8 * i));
    alone.chain([0x0102_0304_0506_0708])
}

/// The IV holds the whole number. A record of one of [`numbers`] is that of
/// the definition, from a seal key as far as its limit and from the core
/// past it.
#[test]
fn tls13_seal_uses_every_byte_of_the_number() {
    start_module();
    for number in numbers() {
        let expected = protect(&KEY, &IV, number, [23, 3, 3], b"content\x17");
        let mut key = sealing(&KEY, &IV);
        let mut record = [0; 5 + 8 + 16];
        let schedule = &key.key.schedule;
        seal_core(schedule, &gf_mul, &IV, number, 23, b"content", &mut record).unwrap();
        assert_eq!(record[..], expected, "{number:#x}");

        key.key.sequence = number;
        if key.records_left() != 0 {
            let mut record = [0; 5 + 8 + 16];
            assert_eq!(key.seal(23, b"content", 0, &mut record), Ok(29));
            assert_eq!(record[..], expected, "{number:#x}");
        }
    }
}

/// The counterpart of [`tls13_seal_uses_every_byte_of_the_number`].
#[test]
fn tls13_open_uses_every_byte_of_the_number() {
    start_module();
    for number in numbers() {
        let record = protect(&KEY, &IV, number, [23, 3, 3], b"content\x17");
        let mut key = opening(&KEY, &IV);
        key.key.sequence = number;
        let mut out = [SENTINEL; 8];
        assert_eq!(key.open(&record, &mut out), Ok((23, 7)), "{number:#x}");
        assert_eq!(&out, b"content\0", "{number:#x}");
    }
}

/// The two longest records, all content and all padding, sealed in turn
/// under one key, each with its content.
fn longest() -> [(Vec<u8>, Vec<u8>); 2] {
    let mut key = sealing(&KEY, &IV);
    [(MAX, 0), (0, MAX)].map(|(len, padding)| {
        let content = content(len);
        let mut record = std::vec![0; 5 + MAX + 1 + 16];
        let sealed = key.seal(23, &content, padding, &mut record);
        assert_eq!(sealed, Ok(16_406));
        (record, content)
    })
}

#[test]
#[cfg_attr(miri, ignore = "two records of 16 KiB, each made twice")]
fn tls13_seal_makes_the_longest_record() {
    start_module();
    for (number, (record, content)) in longest().into_iter().enumerate() {
        let padding = std::vec![0; MAX - content.len()];
        let inner = [&content[..], &[23], &padding].concat();
        let expected = protect(&KEY, &IV, number as u64, [23, 3, 3], &inner);
        assert!(record == expected, "record {number}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "two records of 16 KiB, sealed and opened")]
fn tls13_open_reads_the_longest_record() {
    start_module();
    let mut key = opening(&KEY, &IV);
    for (record, content) in longest() {
        let len = content.len();
        let mut out = std::vec![SENTINEL; MAX + 1];
        assert_eq!(key.open(&record, &mut out), Ok((23, len)));
        assert!(out[..len] == content, "{len}");
        assert!(out[len..].iter().all(|&b| b == 0), "{len}");
    }
}

/// What a seal makes, an open gives back, with every byte of the decrypted
/// body past the content zero and every byte past that body as it was. The
/// records are those of [`tls13_seal_is_gcm_over_the_inner_plaintext`].
#[test]
fn tls13_open_returns_what_was_sealed() {
    start_module();
    for key_len in [16, 32] {
        let mut sealing = sealing(&KEY[..key_len], &IV);
        let mut opening = opening(&KEY[..key_len], &IV);
        for (content_type, content, padding) in shaped() {
            let len = content.len();
            let mut record = std::vec![0; 5 + len + 1 + padding + 16];
            sealing
                .seal(content_type, &content, padding, &mut record)
                .unwrap();

            let inner = len + 1 + padding;
            let mut out = std::vec![SENTINEL; inner + 4];
            assert_eq!(opening.open(&record, &mut out), Ok((content_type, len)));
            assert_eq!(out[..len], content, "{len} and {padding}");
            assert_eq!(out[len..inner], std::vec![0; 1 + padding]);
            assert_eq!(out[inner..], [SENTINEL; 4]);
        }
    }
}

/// Every content type a record can have opens as itself, with padding after
/// it.
#[test]
#[cfg_attr(miri, ignore = "255 records, sealed and opened")]
fn tls13_open_returns_every_content_type() {
    start_module();
    let mut sealing = sealing(&KEY, &IV);
    let mut opening = opening(&KEY, &IV);
    for content_type in 1..=u8::MAX {
        let mut record = [0; 5 + 3 + 1 + 2 + 16];
        sealing.seal(content_type, b"abc", 2, &mut record).unwrap();
        let mut out = [SENTINEL; 6];
        assert_eq!(opening.open(&record, &mut out), Ok((content_type, 3)));
        assert_eq!(&out, b"abc\0\0\0", "{content_type}");
    }
}

/// The header is authenticated as it was received. A record made under
/// another type or version opens, since nothing compares those bytes, and
/// one whose header was changed does not verify.
#[test]
fn tls13_open_authenticates_the_received_header() {
    start_module();
    let inner = b"content\x17";
    let good = protect(&KEY, &IV, 0, [23, 3, 3], inner);
    let mut out = [SENTINEL; 8];
    for i in 0..3 {
        let mut changed = good.clone();
        changed[i] ^= 1;
        let refused = opening(&KEY, &IV).open(&changed, &mut out);
        assert_eq!(refused, Err(ModeError::TagMismatch), "byte {i}");
        assert_eq!(out, [SENTINEL; 8], "byte {i}");
    }
    let other = protect(&KEY, &IV, 0, [22, 3, 1], inner);
    assert_eq!(opening(&KEY, &IV).open(&other, &mut out), Ok((23, 7)));
    assert_eq!(&out, b"content\0");
}

/// Every refusal of a length, each on a new key, leaves the output, the key
/// and the count that `block_calls` reads as they were: the good record then
/// opens as record 0.
fn length_refusals(block_calls: fn() -> u64) {
    /// An output with room for more than the longest record holds.
    const LONG: usize = MAX + 20;
    let good = protect(&KEY, &IV, 0, [23, 3, 3], b"content\x17");
    let with_field = |field: u16, len: usize| {
        let mut record = std::vec![0x5a; len];
        record[..3].copy_from_slice(&[23, 3, 3]);
        record[3..5].copy_from_slice(&field.to_be_bytes());
        record
    };
    let changed = |i: usize, bit: u8| {
        let mut record = good.clone();
        record[i] ^= bit;
        record
    };
    let mut longer = good.clone();
    longer.push(0);

    let mut out = std::vec![SENTINEL; LONG];
    for (record, out_len, expected) in [
        // The length bytes changed: the high one to a length within the
        // limit and to one over it, and the low one.
        (changed(3, 1), LONG, ModeError::LengthMismatch),
        (changed(3, 0x80), LONG, ModeError::InvalidPayloadLength),
        (changed(4, 1), LONG, ModeError::LengthMismatch),
        (longer, LONG, ModeError::LengthMismatch),
        (
            good[..good.len() - 1].to_vec(),
            LONG,
            ModeError::LengthMismatch,
        ),
        // No whole header.
        (Vec::new(), LONG, ModeError::LengthMismatch),
        (good[..4].to_vec(), LONG, ModeError::LengthMismatch),
        (with_field(0, 5), LONG, ModeError::LengthMismatch),
        // One byte under the shortest length field and one over the longest.
        (with_field(16, 5 + 16), LONG, ModeError::LengthMismatch),
        (
            with_field(16_402, 5 + 16_402),
            LONG,
            ModeError::InvalidPayloadLength,
        ),
        // The output is one byte shorter than the decrypted body.
        (good.clone(), 7, ModeError::LengthMismatch),
    ] {
        let what = std::format!("{} bytes into {out_len}", record.len());
        let mut key = opening(&KEY, &IV);
        let calls = block_calls();
        let refused = key.open(&record, &mut out[..out_len]);
        assert_eq!(refused, Err(expected), "{what}");
        assert_eq!(block_calls(), calls, "{what}");
        assert!(out.iter().all(|&b| b == SENTINEL), "{what}");
        assert_eq!(key.records_left(), u64::MAX, "{what}");
        let mut content = [SENTINEL; 8];
        assert_eq!(key.open(&good, &mut content), Ok((23, 7)), "{what}");
    }
}

#[test]
fn tls13_open_length_refusals() {
    start_module();
    // Other tests of this process call the cipher too, so the calls are
    // counted in the test below.
    length_refusals(|| 0);
}

/// A refusal of a length comes before the cipher runs.
#[test]
#[cfg(feature = "fault-injection")]
fn tls13_open_length_refusals_call_no_cipher() {
    use crate::observe::seam::block_calls;
    crate::test_support::isolated(
        "tls13_record_tests::tls13_open_length_refusals_call_no_cipher",
        &["every length"],
        |_| {
            start_module();
            let before = block_calls();
            length_refusals(block_calls);
            assert_ne!(block_calls(), before, "the opens that succeed count");
        },
    );
}

/// A record of zeros alone verifies and holds no content type: the call
/// clears the output over the decrypted body and closes the key, whose
/// sequence number stays.
#[test]
fn tls13_open_without_a_content_type() {
    start_module();
    for len in [1, 16, 40] {
        let zeros = record_of_zeros(&KEY, &IV, 0, len);
        let mut key = opening(&KEY, &IV);
        let mut out = std::vec![SENTINEL; len + 4];
        assert_eq!(key.open(&zeros, &mut out), Err(INVALID), "{len}");
        assert_eq!(out[..len], std::vec![0; len], "{len}");
        assert_eq!(out[len..], [SENTINEL; 4], "{len}");
        assert_eq!(key.key.sequence, 0, "{len}");
        let next = protect(&KEY, &IV, 0, [23, 3, 3], b"content\x17");
        let exhausted = ModeError::Module(Error::KeyExhausted);
        assert_eq!(key.open(&next, &mut out), Err(exhausted), "{len}");
    }
}
