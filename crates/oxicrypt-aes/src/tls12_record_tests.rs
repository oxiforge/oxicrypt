//! The TLS 1.2 record format: seals and opens against the records of
//! `scripts/gen-tls12-record-vectors.py`, which shares no code with this
//! crate, and against records the tests build with the GCM core.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::trivially_copy_pass_by_ref
)]

use oxicrypt_module::Error;
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;

use crate::block::KeySchedule;
use crate::kat::TLS12_RECORD;
use crate::modes::{gcm_encrypt_core, gf_mul};
use crate::test_support::start_module;
use crate::tls12_record::{open_core, seal_core};
use crate::xts::vectors::{unhex, vendored};
use crate::{GcmKey, ModeError, Tls12RecordKey};

const KEY: [u8; 32] = [0x71; 32];
const SALT: [u8; 4] = *b"\x01\x23\x45\x67";
/// The longest content of a record.
const MAX: usize = 1 << 14;
/// The bytes of a record beside its content.
const OVERHEAD: usize = 5 + 8 + 16;
const SENTINEL: u8 = 0xa5;

const EXHAUSTED: ModeError = ModeError::Module(Error::KeyExhausted);

fn sealing(key: &[u8], salt: &[u8; 4]) -> Tls12RecordKey {
    let mut sealing = Tls12RecordKey::new();
    sealing.set_seal_key(key, salt).unwrap();
    sealing
}

fn opening(key: &[u8], salt: &[u8; 4]) -> Tls12RecordKey {
    let mut opening = Tls12RecordKey::new();
    opening.set_open_key(key, salt).unwrap();
    opening
}

fn content(len: usize) -> Vec<u8> {
    (0..=u8::MAX).cycle().take(len).collect()
}

/// The record `sequence` of `content` with the explicit bytes `explicit`,
/// under the type and version of `header`, built from the definition: RFC
/// 5288 §3 for the IV and RFC 5246 §6.2.3.3 for the additional data.
pub(crate) fn protect(
    key: &[u8],
    salt: &[u8; 4],
    sequence: u64,
    explicit: u64,
    header: [u8; 3],
    content: &[u8],
) -> Vec<u8> {
    let mut gcm = GcmKey::new();
    gcm.set_key(key).unwrap();
    let schedule: &KeySchedule = &gcm.schedule;

    let explicit = explicit.to_be_bytes();
    let nonce = [&salt[..], &explicit].concat();
    let field = |len: usize| u16::try_from(len).unwrap().to_be_bytes();
    let aad = [&sequence.to_be_bytes()[..], &header, &field(content.len())].concat();
    let (mut ciphertext, mut tag) = (std::vec![0; content.len()], [0; 16]);
    gcm_encrypt_core(
        schedule,
        &gf_mul,
        &nonce,
        &aad,
        content,
        &mut ciphertext,
        &mut tag,
    )
    .unwrap();
    let body_len = field(8 + content.len() + 16);
    [&header[..], &body_len, &explicit, &ciphertext, &tag].concat()
}

/// The record a seal key makes as its record `sequence`.
fn sealed(key: &[u8], sequence: u64, content_type: u8, content: &[u8]) -> Vec<u8> {
    let header = [content_type, 3, 3];
    protect(key, &SALT, sequence, sequence, header, content)
}

/// Asserts that a new key, whose next record is `sequence`, refuses
/// `record` for its tag, writes nothing and is closed.
fn assert_unverified(sequence: u64, record: &[u8], what: &str) {
    let mut key = opening(&KEY, &SALT);
    key.key.sequence = sequence;
    let mut out = std::vec![SENTINEL; record.len()];
    let refused = key.open(record, &mut out);
    assert_eq!(refused, Err(ModeError::TagMismatch), "{what}");
    assert!(out.iter().all(|&b| b == SENTINEL), "{what}");
    assert_eq!(key.records_left(), 0, "{what}");
}

// ----- the generator's records -----

/// One object of `tls12-records.json`, by field.
struct Vector(BTreeMap<String, String>);

impl Vector {
    fn text(&self, field: &str) -> &str {
        self.0.get(field).map(String::as_str).unwrap()
    }

    fn bytes(&self, field: &str) -> Vec<u8> {
        unhex(self.text(field))
    }

    fn number(&self, field: &str) -> u64 {
        self.text(field).parse().unwrap()
    }

    fn content_type(&self) -> u8 {
        self.text("content_type").parse().unwrap()
    }

    fn salt(&self) -> [u8; 4] {
        self.bytes("salt").try_into().unwrap()
    }

    fn sealing(&self) -> Tls12RecordKey {
        sealing(&self.bytes("key"), &self.salt())
    }

    fn opening(&self) -> Tls12RecordKey {
        opening(&self.bytes("key"), &self.salt())
    }
}

/// The objects of the array `section`. The file holds one
/// `"field": value` on a line, and a brace that opens or closes an object
/// of an array on a line of its own.
fn vectors(section: &str) -> Vec<Vector> {
    let text = vendored("independent/tls12-records.json");
    let start = std::format!("\"{section}\": [");
    let mut found = Vec::new();
    let lines = text.lines().map(str::trim);
    for line in lines.skip_while(|&line| line != start).skip(1) {
        match line {
            "{" => found.push(Vector(BTreeMap::new())),
            "]" | "]," => break,
            _ => found.last_mut().unwrap().0.extend(field(line)),
        }
    }
    found
}

/// The name and the value on a line of the file, if it holds a field.
fn field(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once(": ")?;
    let value = value.trim_end_matches(',').trim_matches('"');
    Some((name.trim_matches('"').to_string(), value.to_string()))
}

/// The constants of the two self-tests are the generator's record for them.
#[test]
#[cfg_attr(miri, ignore = "reads a vector file, which Miri's isolation refuses")]
fn tls12_self_tests_hold_the_generators_record() {
    let text = vendored("independent/tls12-records.json");
    let lines = text.lines().map(str::trim);
    let object = lines
        .skip_while(|&line| line != "\"self_test\": {")
        .skip(1)
        .take_while(|&line| line != "}");
    let v = Vector(object.filter_map(field).collect());
    assert_eq!(v.text("key_bits"), "256");
    assert_eq!(v.bytes("key"), TLS12_RECORD.key);
    assert_eq!(v.salt(), TLS12_RECORD.iv);
    assert_eq!(v.number("sequence_number"), TLS12_RECORD.sequence);
    assert_eq!(v.content_type(), TLS12_RECORD.content_type);
    assert_eq!(v.bytes("content"), TLS12_RECORD.content);
    assert_eq!(v.bytes("record"), TLS12_RECORD.record);
}

/// The two key sizes of the generator's records, in bits.
const SIZES: [&str; 2] = ["128", "256"];

/// The records of `key_bits` with `names`, each of which must be there once.
fn named(key_bits: &str, names: &[&str]) -> Vec<Vector> {
    let records = vectors("records");
    assert_eq!(records.len(), 14);
    let mut chosen: Vec<Vector> = records
        .into_iter()
        .filter(|v| v.text("key_bits") == key_bits && names.contains(&v.text("name")))
        .collect();
    chosen.sort_by_key(|v| names.iter().position(|&name| name == v.text("name")));
    let found: Vec<&str> = chosen.iter().map(|v| v.text("name")).collect();
    assert_eq!(found, names, "{key_bits}");
    chosen
}

/// Asserts that `key` opens `v` to its type and content, with every byte of
/// the output past the content as it was.
fn assert_opens(key: &mut Tls12RecordKey, v: &Vector) {
    let (record, content) = (v.bytes("record"), v.bytes("content"));
    let what = std::format!("{} {}", v.text("key_bits"), v.text("name"));
    let mut out = std::vec![SENTINEL; content.len() + 4];
    let opened = key.open(&record, &mut out);
    assert_eq!(opened, Ok((v.content_type(), content.len())), "{what}");
    assert_eq!(out[..content.len()], content, "{what}");
    assert_eq!(out[content.len()..], [SENTINEL; 4], "{what}");
}

/// A key seals the records of numbers 0, 1 and 2 in turn, then that of a
/// number of four bytes.
#[test]
#[cfg_attr(miri, ignore = "reads a vector file, which Miri's isolation refuses")]
fn tls12_seal_reproduces_the_vectors() {
    start_module();
    for key_bits in SIZES {
        let vectors = named(key_bits, &["first", "second", "empty", "later"]);
        let mut key = vectors[0].sealing();
        for v in &vectors {
            if v.text("name") == "later" {
                key.key.sequence = v.number("sequence_number");
            }
            assert_eq!(key.key.sequence, v.number("sequence_number"));
            let expected = v.bytes("record");
            let mut out = std::vec![SENTINEL; expected.len() + 3];
            let sealed = key.seal(v.content_type(), &v.bytes("content"), &mut out);
            let what = std::format!("{key_bits} {}", v.text("name"));
            assert_eq!(sealed, Ok(expected.len()), "{what}");
            assert_eq!(out[..expected.len()], expected, "{what}");
            assert_eq!(out[expected.len()..], [SENTINEL; 3], "{what}");
        }
    }
}

/// An open key reads the same four records, and one whose number no seal
/// key reaches.
#[test]
#[cfg_attr(miri, ignore = "reads a vector file, which Miri's isolation refuses")]
fn tls12_open_reads_the_vectors() {
    start_module();
    for key_bits in SIZES {
        let vectors = named(key_bits, &["first", "second", "empty", "later", "high"]);
        let mut key = vectors[0].opening();
        for v in &vectors {
            if ["later", "high"].contains(&v.text("name")) {
                key.key.sequence = v.number("sequence_number");
            }
            assert_eq!(key.key.sequence, v.number("sequence_number"));
            assert_opens(&mut key, v);
        }
        let high = &vectors[4];
        let mut key = high.sealing();
        key.key.sequence = high.number("sequence_number");
        let mut out = [SENTINEL; 64];
        assert_eq!(key.seal(23, b"content", &mut out), Err(EXHAUSTED));
        assert_eq!(out, [SENTINEL; 64]);
    }
}

/// The two records whose explicit bytes or version are not those a seal
/// writes open as the first record of a key.
#[test]
#[cfg_attr(miri, ignore = "reads a vector file, which Miri's isolation refuses")]
fn tls12_open_reads_what_other_peers_send() {
    start_module();
    for key_bits in SIZES {
        let vectors = named(key_bits, &["other explicit nonce", "other version"]);
        assert_ne!(vectors[0].bytes("record")[5..13], [0; 8]);
        assert_eq!(vectors[1].bytes("record")[1..3], [3, 1]);
        for v in &vectors {
            assert_opens(&mut v.opening(), v);
        }
    }
}

/// A record key of each size seals 2^14 bytes of content to the generator's
/// record, every byte of it, and opens the generator's record to that
/// content. A failure lists each part of the record and each answer that
/// differs.
#[test]
#[cfg_attr(miri, ignore = "reads a vector file, which Miri's isolation refuses")]
fn record_key_full_record() {
    start_module();
    let mut key_lens = Vec::new();
    let mut wrong = Vec::new();
    for v in vectors("full_size_records") {
        assert_eq!(v.number("content_len"), 1 << 14);
        let expected = v.bytes("record");
        assert_eq!(expected.len(), 16_413);
        let content: Vec<u8> = (0..251).cycle().take(MAX).collect();

        let mut record = std::vec![SENTINEL; OVERHEAD + MAX];
        let sealed = v.sealing().seal(v.content_type(), &content, &mut record);
        assert_eq!(sealed, Ok(16_413));
        let mut back = std::vec![SENTINEL; MAX];
        let opened = v.opening().open(&expected, &mut back);
        let key_len = v.bytes("key").len();
        let tag = 13 + MAX;
        for (what, holds) in [
            ("header", record[..5] == expected[..5]),
            ("explicit nonce", record[5..13] == expected[5..13]),
            ("ciphertext", record[13..tag] == expected[13..tag]),
            ("tag", record[tag..] == expected[tag..]),
            ("tag accepted", opened == Ok((v.content_type(), MAX))),
            ("content", back == content),
        ] {
            if !holds {
                wrong.push((key_len, what));
            }
        }
        key_lens.push(key_len);
    }
    assert_eq!(wrong, [], "(key bytes, answer) that differ");
    assert_eq!(key_lens, [16, 32]);
}

// ----- records the tests build -----

/// The content type and content of each record that the tests seal under
/// one key, from sequence number 0. The module gives no type a meaning, 0
/// included.
fn shaped() -> impl Iterator<Item = (u8, Vec<u8>)> {
    [(0, 0), (255, 1), (22, 15), (0, 16), (23, 33), (1, 300)]
        .into_iter()
        .map(|(content_type, len)| (content_type, content(len)))
}

#[test]
fn tls12_seal_is_gcm_over_the_content() {
    start_module();
    for key_len in [16, 32] {
        let mut key = sealing(&KEY[..key_len], &SALT);
        for (sequence, (content_type, content)) in shaped().enumerate() {
            let len = content.len();
            let expected = sealed(&KEY[..key_len], sequence as u64, content_type, &content);
            let mut out = std::vec![SENTINEL; expected.len() + 5];
            let sealed = key.seal(content_type, &content, &mut out);
            assert_eq!(sealed, Ok(OVERHEAD + len));
            assert_eq!(out[..expected.len()], expected, "{len} bytes");
            assert_eq!(out[expected.len()..], [SENTINEL; 5], "{len} bytes");
        }
    }
}

/// What a seal makes, an open gives back, with every byte of the output
/// past the content as it was.
#[test]
fn tls12_open_returns_what_was_sealed() {
    start_module();
    for key_len in [16, 32] {
        let mut sealing = sealing(&KEY[..key_len], &SALT);
        let mut opening = opening(&KEY[..key_len], &SALT);
        for (content_type, content) in shaped() {
            let len = content.len();
            let mut record = std::vec![0; OVERHEAD + len];
            sealing.seal(content_type, &content, &mut record).unwrap();
            let mut out = std::vec![SENTINEL; len + 4];
            assert_eq!(opening.open(&record, &mut out), Ok((content_type, len)));
            assert_eq!(out[..len], content, "{len} bytes");
            assert_eq!(out[len..], [SENTINEL; 4], "{len} bytes");
        }
    }
}

/// Every refusal of an argument of a seal, each on a new key and a new
/// output, writes nothing, takes no sequence number and leaves the count
/// that `block_calls` reads as it was: the next seal makes record 0.
fn seal_refusals(block_calls: fn() -> u64) {
    /// An output with room for more than the longest record.
    const LONG: usize = OVERHEAD + MAX + 100;
    let first = sealed(&KEY, 0, 23, b"abc");
    let long = content(MAX + 1);
    for (content, out_len, expected) in [
        // Over the limit, before the length of the buffer.
        (&long[..], LONG, ModeError::InvalidPayloadLength),
        (&long[..], 3, ModeError::InvalidPayloadLength),
        // One byte short of the record.
        (b"abc", 31, ModeError::LengthMismatch),
        (b"", 28, ModeError::LengthMismatch),
        (b"abc", 0, ModeError::LengthMismatch),
    ] {
        let what = std::format!("{} bytes into {out_len}", content.len());
        let mut key = sealing(&KEY, &SALT);
        let mut out = std::vec![SENTINEL; LONG];
        let calls = block_calls();
        let refused = key.seal(23, content, &mut out[..out_len]);
        assert_eq!(refused, Err(expected), "{what}");
        assert_eq!(block_calls(), calls, "{what}: cipher calls");
        assert!(out.iter().all(|&b| b == SENTINEL), "{what}: output");
        assert_eq!(key.seal(23, b"abc", &mut out[..32]), Ok(32), "{what}");
        assert_eq!(out[..32], first, "{what}");
    }
}

#[test]
fn tls12_seal_refusals() {
    start_module();
    // The calls are counted in `tls12_length_refusals_call_no_cipher`.
    seal_refusals(|| 0);
}

/// The cores refuse a record or an output that is not of the content's
/// length, and a content over the limit, before they write a byte.
#[test]
fn tls12_core_length_refusals() {
    start_module();
    let key = sealing(&KEY, &SALT);
    let schedule = &key.key.schedule;
    let refused = Err(ModeError::LengthMismatch);
    let long = content(MAX + 1);
    for (content, record_len) in [
        (&long[..33], 0),
        (&long[..33], 4),
        (&long[..33], 12),
        (&long[..33], 28),
        (&long[..33], OVERHEAD + 32),
        (&long[..33], OVERHEAD + 34),
        (&long[..], OVERHEAD + MAX + 1),
    ] {
        let mut record = std::vec![SENTINEL; record_len];
        let sealed = seal_core(schedule, &gf_mul, &SALT, 0, 23, content, &mut record);
        assert_eq!(sealed, refused, "{record_len} bytes");
        assert!(record.iter().all(|&b| b == SENTINEL), "{record_len} bytes");
    }
    for (record_len, out_len) in [
        (0, 0),
        (4, 0),
        (12, 0),
        (28, 0),
        (OVERHEAD + 33, 32),
        (OVERHEAD + 33, 34),
        (OVERHEAD + MAX + 1, MAX + 1),
    ] {
        let record = std::vec![0x5a; record_len];
        let mut out = std::vec![SENTINEL; out_len];
        let opened = open_core(schedule, &gf_mul, &SALT, 0, &record, &mut out);
        assert_eq!(opened, Err(ModeError::LengthMismatch), "{record_len} bytes");
        assert!(out.iter().all(|&b| b == SENTINEL), "{record_len} bytes");
    }
}

/// Sequence numbers that set each byte of the eight alone, and one whose
/// eight bytes all differ.
fn numbers() -> impl Iterator<Item = u64> {
    let alone = (0..8).map(|i| 0xc3 << (8 * i));
    alone.chain([0x0102_0304_0506_0708])
}

/// The explicit bytes, the IV and the additional data hold the whole
/// number. A record of one of [`numbers`] is that of the definition, from a
/// seal key as far as its limit and from the core past it.
#[test]
fn tls12_seal_uses_every_byte_of_the_number() {
    start_module();
    for number in numbers() {
        let expected = sealed(&KEY, number, 23, b"content");
        let mut key = sealing(&KEY, &SALT);
        let mut record = [0; OVERHEAD + 7];
        let schedule = &key.key.schedule;
        seal_core(
            schedule,
            &gf_mul,
            &SALT,
            number,
            23,
            b"content",
            &mut record,
        )
        .unwrap();
        assert_eq!(record[..], expected, "{number:#x}");

        key.key.sequence = number;
        if key.records_left() != 0 {
            let mut record = [0; OVERHEAD + 7];
            assert_eq!(key.seal(23, b"content", &mut record), Ok(36));
            assert_eq!(record[..], expected, "{number:#x}");
        }
    }
}

/// An open takes every byte of the IV's last eight from the record, and
/// every byte of the additional data's number from the key.
#[test]
fn tls12_open_uses_every_byte_of_both_numbers() {
    start_module();
    for number in numbers() {
        for (sequence, explicit) in [(number, number), (number, 0), (0, number)] {
            let record = protect(&KEY, &SALT, sequence, explicit, [23, 3, 3], b"content");
            let mut key = opening(&KEY, &SALT);
            key.key.sequence = sequence;
            let mut out = [SENTINEL; 7];
            let what = std::format!("{sequence:#x}, {explicit:#x}");
            assert_eq!(key.open(&record, &mut out), Ok((23, 7)), "{what}");
            assert_eq!(&out, b"content", "{what}");
        }
        let record = sealed(&KEY, number, 23, b"content");
        assert_unverified(0, &record, "the number of another record");
    }
}

/// A record out of its order does not verify: the second presented first,
/// and the first presented again.
#[test]
fn tls12_open_refuses_a_record_out_of_order() {
    start_module();
    let mut sealing = sealing(&KEY, &SALT);
    let [first, second] = [b"one", b"two"].map(|content| {
        let mut record = [0; OVERHEAD + 3];
        sealing.seal(23, content, &mut record).unwrap();
        record
    });
    assert_unverified(0, &second, "the second first");

    let mut key = opening(&KEY, &SALT);
    let mut out = [SENTINEL; 3];
    assert_eq!(key.open(&first, &mut out), Ok((23, 3)));
    assert_eq!(&out, b"one");
    let mut out = [SENTINEL; 3];
    assert_eq!(key.open(&first, &mut out), Err(ModeError::TagMismatch));
    assert_eq!(out, [SENTINEL; 3]);
    assert_eq!(key.open(&second, &mut out), Err(EXHAUSTED));
    assert_eq!(out, [SENTINEL; 3]);
}

/// The type and version bytes are authenticated as they were received, and
/// so are the explicit bytes, through the IV. A record made under another
/// type or version opens, and one in which any of these bytes was changed
/// does not verify.
#[test]
fn tls12_open_authenticates_the_received_bytes() {
    start_module();
    let good = sealed(&KEY, 0, 23, b"content");
    for i in (0..3).chain(5..good.len()) {
        let mut changed = good.clone();
        changed[i] ^= 1;
        assert_unverified(0, &changed, &std::format!("byte {i}"));
    }
    let other = protect(&KEY, &SALT, 0, 0, [22, 3, 1], b"content");
    let mut out = [SENTINEL; 7];
    assert_eq!(opening(&KEY, &SALT).open(&other, &mut out), Ok((22, 7)));
    assert_eq!(&out, b"content");
}

/// A record whose version was changed to any other value of either byte is
/// refused for its tag, which closes the key, and not for its form.
#[test]
#[cfg_attr(miri, ignore = "510 records, each opened by a new key")]
fn tls12_open_refuses_every_other_version_by_its_tag() {
    start_module();
    let good = sealed(&KEY, 0, 23, b"content");
    let mut refused = 0;
    for i in [1, 2] {
        for value in (0..=u8::MAX).filter(|&value| value != 3) {
            let mut changed = good.clone();
            changed[i] = value;
            assert_unverified(0, &changed, &std::format!("byte {i} as {value}"));
            refused += 1;
        }
    }
    assert_eq!(refused, 510);
}

#[test]
#[cfg_attr(miri, ignore = "a record of 16 KiB, made twice and opened")]
fn tls12_longest_record() {
    start_module();
    let content = content(MAX);
    let mut record = std::vec![0; OVERHEAD + MAX];
    let sealed_len = sealing(&KEY, &SALT).seal(23, &content, &mut record);
    assert_eq!(sealed_len, Ok(16_413));
    assert_eq!(record, sealed(&KEY, 0, 23, &content));

    let mut out = std::vec![SENTINEL; MAX + 1];
    assert_eq!(opening(&KEY, &SALT).open(&record, &mut out), Ok((23, MAX)));
    assert_eq!(out[..MAX], content);
    assert_eq!(out[MAX], SENTINEL);
}

/// Every refusal of a length by an open, each on a new key, leaves the
/// output, the key and the count that `block_calls` reads as they were: the
/// good record then opens as record 0.
fn open_length_refusals(block_calls: fn() -> u64) {
    /// An output with room for more than the longest record holds.
    const LONG: usize = MAX + 20;
    let good = sealed(&KEY, 0, 23, b"content");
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
        (with_field(23, 5 + 23), LONG, ModeError::LengthMismatch),
        (
            with_field(16_409, 5 + 16_409),
            LONG,
            ModeError::InvalidPayloadLength,
        ),
        // The output is one byte shorter than the content.
        (good.clone(), 6, ModeError::LengthMismatch),
    ] {
        let what = std::format!("{} bytes into {out_len}", record.len());
        let mut key = opening(&KEY, &SALT);
        let calls = block_calls();
        let refused = key.open(&record, &mut out[..out_len]);
        assert_eq!(refused, Err(expected), "{what}");
        assert_eq!(block_calls(), calls, "{what}");
        assert!(out.iter().all(|&b| b == SENTINEL), "{what}");
        assert_eq!(key.records_left(), u64::MAX, "{what}");
        let mut content = [SENTINEL; 7];
        assert_eq!(key.open(&good, &mut content), Ok((23, 7)), "{what}");
    }
}

#[test]
fn tls12_open_length_refusals() {
    start_module();
    // Other tests of this process call the cipher too, so the calls are
    // counted in the test below.
    open_length_refusals(|| 0);
}

/// A refusal of a length comes before the cipher runs, in a seal and in an
/// open.
#[test]
#[cfg(feature = "fault-injection")]
fn tls12_length_refusals_call_no_cipher() {
    use crate::observe::seam::block_calls;
    crate::test_support::isolated(
        "tls12_record_tests::tls12_length_refusals_call_no_cipher",
        &["seal", "open"],
        |case| {
            start_module();
            let mut key = sealing(&KEY, &SALT);
            let mut record = [0; OVERHEAD];
            let before = block_calls();
            assert_eq!(key.seal(23, b"", &mut record), Ok(OVERHEAD));
            assert_ne!(block_calls(), before, "a seal that succeeds counts");
            match case {
                "seal" => seal_refusals(block_calls),
                _ => open_length_refusals(block_calls),
            }
        },
    );
}
