//! The rules every TLS record key follows, run over each type through
//! [`RecordKey`], and the skipping of rejected early data, which TLS 1.3
//! alone has.

#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use oxicrypt_module::{Error, KatEntry, State, enter_error_state, initialize_with_tests, state};
use std::format;
use std::vec::Vec;

use crate::record_key::Direction;
use crate::test_support::{UNSIGNED_TEST_BINARY, isolated, start_module};
use crate::{ModeError, Tls12RecordKey, Tls13RecordKey, tls12_record_tests, tls13_record_tests};

#[path = "../tests/record_keys/mod.rs"]
mod record_keys;

use record_keys::{
    CONTENT_TYPE, EXHAUSTED, IV, KEY128, KEY256, RecordKey, SALT, SENTINEL, UNUSABLE, wrong_tag,
};

const CONTENT: &[u8] = b"content of a record";

/// The longest content of a record.
const MAX: usize = 1 << 14;

/// A record key whose records the tests also build from the definition of
/// its version.
trait Defined: RecordKey {
    /// Record `sequence` of [`CONTENT`] under `key`.
    fn defined(key: &[u8], sequence: u64) -> Vec<u8>;
}

impl Defined for Tls13RecordKey {
    fn defined(key: &[u8], sequence: u64) -> Vec<u8> {
        let inner = [CONTENT, &[CONTENT_TYPE]].concat();
        tls13_record_tests::protect(key, &IV, sequence, [23, 3, 3], &inner)
    }
}

impl Defined for Tls12RecordKey {
    fn defined(key: &[u8], sequence: u64) -> Vec<u8> {
        let header = [CONTENT_TYPE, 3, 3];
        tls12_record_tests::protect(key, &SALT, sequence, sequence, header, CONTENT)
    }
}

/// An open key that a record with a wrong tag has closed.
fn closed<K: RecordKey>(key_bytes: &[u8]) -> K {
    let first = K::sealing(key_bytes).next_record(CONTENT);
    let mut key = K::opening(key_bytes);
    let refused = key.content_of(&wrong_tag(&first));
    assert_eq!(refused, Err(ModeError::TagMismatch), "{}", K::NAME);
    assert_eq!(key.left(), 0, "{}", K::NAME);
    key
}

/// Asserts that `key`, set to seal or to open, makes or reads the first
/// record under `key_bytes`.
fn assert_starts<K: RecordKey>(key: &mut K, key_bytes: &[u8], what: &str) {
    let first = K::sealing(key_bytes).next_record(CONTENT);
    let mut out = [SENTINEL; 64];
    match key.seal_record(CONTENT, &mut out) {
        Ok(len) => assert_eq!(out[..len], first, "{what}"),
        Err(e) => {
            assert_eq!(e, UNUSABLE, "{what}");
            assert_eq!(key.content_of(&first).as_deref(), Ok(CONTENT), "{what}");
        }
    }
}

fn direction<K: RecordKey>() {
    for key_bytes in [&KEY128[..], &KEY256] {
        let mut sealing = K::sealing(key_bytes);
        let mut opening = K::opening(key_bytes);
        let first = sealing.next_record(CONTENT);
        let opened = opening.content_of(&first);
        assert_eq!(opened.as_deref(), Ok(CONTENT), "{}", K::NAME);

        // Refused before an argument is read: a malformed record and a short
        // buffer give the same answer.
        let mut empty = K::default();
        let left = [sealing.left(), opening.left(), empty.left()];
        assert_eq!(left[2], 0, "{}", K::NAME);
        for len in [first.len(), 3, 0] {
            let mut out = [SENTINEL; 64];
            let refusals = [
                sealing.open_record(&first[..len], &mut out).map(drop),
                opening.seal_record(CONTENT, &mut out[..len]).map(drop),
                empty.open_record(&first[..len], &mut out).map(drop),
                empty.seal_record(CONTENT, &mut out[..len]).map(drop),
            ];
            assert_eq!(refusals, [Err(UNUSABLE); 4], "{}", K::NAME);
            assert_eq!(out, [SENTINEL; 64], "{}", K::NAME);
        }
        let mut out = [SENTINEL; 64];
        for key in [&mut opening, &mut empty] {
            for refused in key.bad_seals(&mut out) {
                assert_eq!(refused, Err(UNUSABLE), "{}", K::NAME);
            }
        }
        // The direction comes before the end of the key.
        let mut closed = closed::<K>(key_bytes);
        let refused = closed.seal_record(CONTENT, &mut out);
        assert_eq!(refused, Err(UNUSABLE), "{}", K::NAME);
        assert_eq!(out, [SENTINEL; 64], "{}", K::NAME);
        let after = [sealing.left(), opening.left(), empty.left()];
        assert_eq!(after, left, "{}", K::NAME);

        // Both keys continue at the next sequence number.
        let second = sealing.next_record(CONTENT);
        assert_ne!(first, second, "{}", K::NAME);
        let opened = opening.content_of(&second);
        assert_eq!(opened.as_deref(), Ok(CONTENT), "{}", K::NAME);
    }
}

#[test]
fn record_key_direction() {
    start_module();
    direction::<Tls13RecordKey>();
    direction::<Tls12RecordKey>();
}

/// A refused setter leaves a key already set working at its sequence number,
/// and a closed key closed. One that succeeds starts a closed key again.
fn refused_setter<K: RecordKey>() {
    for (name, set) in K::SETTERS {
        let name = &format!("{} {name}", K::NAME);
        let refuse = |key: &mut K| {
            for len in [0, 15, 17, 24, 31, 33] {
                let refused = set(key, &[0x5a; 33][..len]);
                assert_eq!(refused, Err(Error::InvalidInput), "{name}, {len} bytes");
            }
        };
        let mut sealing = K::sealing(&KEY128);
        let mut opening = K::opening(&KEY128);
        let first = sealing.next_record(CONTENT);
        assert_eq!(opening.content_of(&first).as_deref(), Ok(CONTENT), "{name}");

        // One key at a time: two that both started again would still agree.
        refuse(&mut sealing);
        let second = sealing.next_record(CONTENT);
        let opened = opening.content_of(&second);
        assert_eq!(opened.as_deref(), Ok(CONTENT), "{name}");
        refuse(&mut opening);
        let third = sealing.next_record(CONTENT);
        let opened = opening.content_of(&third);
        assert_eq!(opened.as_deref(), Ok(CONTENT), "{name}");

        let mut closed = closed::<K>(&KEY128);
        refuse(&mut closed);
        assert_eq!(closed.left(), 0, "{name}");
        assert_eq!(closed.content_of(&first), Err(EXHAUSTED), "{name}");
        set(&mut closed, &KEY256).unwrap();
        assert_starts(&mut closed, &KEY256, name);
    }
}

#[test]
fn record_key_refused_setter() {
    start_module();
    assert_eq!(Tls13RecordKey::SETTERS.len(), 3);
    refused_setter::<Tls13RecordKey>();
    assert_eq!(Tls12RecordKey::SETTERS.len(), 2);
    refused_setter::<Tls12RecordKey>();
}

/// The number advances by one for each record, past the 256 values of its
/// low byte: a number that came again would repeat an IV.
fn consecutive_records<K: Defined>() {
    let mut sealing = K::sealing(&KEY128);
    let mut opening = K::opening(&KEY128);
    let left = [sealing.left(), opening.left()];
    for number in 0..257 {
        let what = format!("{} record {number}", K::NAME);
        let record = sealing.next_record(CONTENT);
        assert_eq!(record, K::defined(&KEY128, number), "{what}");
        let opened = opening.content_of(&record);
        assert_eq!(opened.as_deref(), Ok(CONTENT), "{what}");
        let now = [sealing.left(), opening.left()];
        assert_eq!(now, left.map(|left| left - number - 1), "{what}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "257 records for each type, made twice and opened")]
fn record_key_consecutive_records() {
    start_module();
    consecutive_records::<Tls13RecordKey>();
    consecutive_records::<Tls12RecordKey>();
}

/// A content whose length is 0 in 16 bits is over the limit. A length field
/// over the limit is refused as that before the output is found too short,
/// and a good record with more bytes after it than any record has is refused
/// for the mismatch. None of these changes the output or the key.
fn length_refusals<K: Defined>() {
    let first = K::defined(&KEY128, 0);

    let mut key = K::sealing(&KEY128);
    let left = key.left();
    let long = std::vec![0x5a; 1 << 16];
    let mut out = std::vec![SENTINEL; K::OVERHEAD + long.len()];
    let refused = key.seal_record(&long, &mut out);
    assert_eq!(refused, Err(ModeError::InvalidPayloadLength), "{}", K::NAME);
    assert!(out.iter().all(|&b| b == SENTINEL), "{}", K::NAME);
    assert_eq!(key.left(), left, "{}", K::NAME);
    assert_eq!(key.next_record(CONTENT), first, "{}", K::NAME);

    let over = K::OVERHEAD - 5 + MAX + 1;
    let mut over_limit = std::vec![0x5a; 5 + over];
    over_limit[..3].copy_from_slice(&[23, 3, 3]);
    over_limit[3..5].copy_from_slice(&u16::try_from(over).unwrap().to_be_bytes());
    let mut with_tail = first.clone();
    with_tail.resize(20_000, 0x5a);
    for (what, record, expected) in [
        ("over", over_limit, ModeError::InvalidPayloadLength),
        ("tail", with_tail, ModeError::LengthMismatch),
    ] {
        let mut key = K::opening(&KEY128);
        let mut out = std::vec![SENTINEL; MAX];
        let refused = key.open_record(&record, &mut out);
        assert_eq!(refused, Err(expected), "{} {what}", K::NAME);
        assert!(out.iter().all(|&b| b == SENTINEL), "{} {what}", K::NAME);
        assert_eq!(key.left(), u64::MAX, "{} {what}", K::NAME);
        let opened = key.content_of(&first);
        assert_eq!(opened.as_deref(), Ok(CONTENT), "{} {what}", K::NAME);
    }
}

#[test]
fn record_key_length_refusals() {
    start_module();
    length_refusals::<Tls13RecordKey>();
    length_refusals::<Tls12RecordKey>();
}

/// A record with no content opens into the shortest output its version
/// allows: an empty one for TLS 1.2, and one byte, for the content type, for
/// TLS 1.3. With a wrong tag it is refused.
fn empty_content<K: RecordKey>() {
    let record = K::sealing(&KEY128).next_record(b"");
    let mut out = std::vec![SENTINEL; K::INNER_OVERHEAD];
    let opened = K::opening(&KEY128).open_record(&record, &mut out);
    assert_eq!(opened, Ok((CONTENT_TYPE, 0)), "{}", K::NAME);
    assert!(out.iter().all(|&b| b == 0), "{}", K::NAME);
    let refused = K::opening(&KEY128).content_of(&wrong_tag(&record));
    assert_eq!(refused, Err(ModeError::TagMismatch), "{}", K::NAME);
}

#[test]
fn record_key_empty_content() {
    start_module();
    assert_eq!(Tls13RecordKey::INNER_OVERHEAD, 1);
    empty_content::<Tls13RecordKey>();
    assert_eq!(Tls12RecordKey::INNER_OVERHEAD, 0);
    empty_content::<Tls12RecordKey>();
}

/// Opens the first record of a key to its content, then the same record with
/// each single bit of its tag flipped. Each open has a key of its own from
/// `set_open_key`, so that the record is the first of its key. A flipped tag
/// is refused with `TagMismatch` and the whole output holds its fill. A
/// failure lists each case as the byte and the bit of the tag. Returns the
/// number of flipped cases.
fn every_tag_bit<K: RecordKey>() -> usize {
    assert_eq!(CONTENT.len(), 19);
    assert!(CONTENT.iter().all(|&b| b != SENTINEL));
    let record = K::sealing(&KEY128).next_record(CONTENT);
    let opened = K::opening(&KEY128).content_of(&record);
    assert_eq!(opened.as_deref(), Ok(CONTENT), "{}", K::NAME);

    let tag = record.len() - 16;
    let mut cases = 0;
    let mut not_refused = Vec::new();
    let mut output_changed = Vec::new();
    for byte in 0..16 {
        for bit in 0..8 {
            let mut flipped = record.clone();
            flipped[tag + byte] ^= 1 << bit;
            let mut out = [SENTINEL; 64];
            let result = K::opening(&KEY128).open_record(&flipped, &mut out);
            if result != Err(ModeError::TagMismatch) {
                not_refused.push((byte, bit));
            }
            if out != [SENTINEL; 64] {
                output_changed.push((byte, bit));
            }
            cases += 1;
        }
    }
    let name = K::NAME;
    assert_eq!(not_refused, [], "{name}: (byte, bit) not refused");
    assert_eq!(
        output_changed,
        [],
        "{name}: (byte, bit) with the output changed"
    );
    cases
}

#[test]
#[cfg_attr(miri, ignore = "129 records, each opened by a new key")]
fn record_key_every_tag_bit_tls13() {
    start_module();
    assert_eq!(every_tag_bit::<Tls13RecordKey>(), 128);
}

#[test]
#[cfg_attr(miri, ignore = "129 records, each opened by a new key")]
fn record_key_every_tag_bit_tls12() {
    start_module();
    assert_eq!(every_tag_bit::<Tls12RecordKey>(), 128);
}

/// Every content type that a seal accepts goes there and back, with no
/// content and with one byte. Returns the number of types.
fn content_types<K: RecordKey>() -> usize {
    let mut sealing = K::sealing(&KEY128);
    let mut opening = K::opening(&KEY128);
    for content_type in K::TYPES {
        for content in [&b""[..], b"x"] {
            let len = content.len();
            let what = format!("{} type {content_type}, {len} bytes", K::NAME);
            let mut record = std::vec![0; K::OVERHEAD + len];
            let sealed = sealing.seal_typed(content_type, content, &mut record);
            assert_eq!(sealed, Ok(record.len()), "{what}");
            let mut out = [SENTINEL; 4];
            let opened = opening.open_record(&record, &mut out);
            assert_eq!(opened, Ok((content_type, len)), "{what}");
            assert_eq!(&out[..len], content, "{what}");
        }
    }
    K::TYPES.count()
}

#[test]
#[cfg_attr(miri, ignore = "510 or 512 records for each type, sealed and opened")]
fn record_key_content_types() {
    start_module();
    assert_eq!(content_types::<Tls13RecordKey>(), 255);
    assert_eq!(content_types::<Tls12RecordKey>(), 256);
}

/// Asserts that the module is in `expected` and that keys of both types
/// give their counts there: a seal key at number 5 and an open key at 7. The
/// setters refuse outside `Operational`, so the fields are written.
fn assert_counts_in(expected: State) {
    assert_eq!(state(), expected);
    for (direction, sequence, left) in [
        (Direction::Seal, 5, 23_726_561),
        (Direction::Open, 7, u64::MAX - 7),
    ] {
        let mut tls13 = Tls13RecordKey::new();
        tls13.key.direction = Some(direction);
        tls13.key.sequence = sequence;
        let what = format!("Tls13RecordKey {direction:?} in {expected}");
        assert_eq!(tls13.records_left(), left, "{what}");

        let mut tls12 = Tls12RecordKey::new();
        tls12.key.direction = Some(direction);
        tls12.key.sequence = sequence;
        let what = format!("Tls12RecordKey {direction:?} in {expected}");
        assert_eq!(tls12.records_left(), left, "{what}");
    }
}

/// `records_left` has no state gate: it gives the count of a key in every
/// module state.
#[test]
#[cfg_attr(miri, ignore = "starts a child process")]
fn records_left_answers_in_every_module_state() {
    isolated(
        "record_key_tests::records_left_answers_in_every_module_state",
        &[
            "PowerOff",
            "SelfTest and Operational",
            "Error",
            "IntegrityUnverified",
        ],
        |case| match case {
            "PowerOff" => assert_counts_in(State::PowerOff),
            "SelfTest and Operational" => {
                let test = KatEntry {
                    name: "records left",
                    run: || {
                        assert_counts_in(State::SelfTest);
                        Ok(())
                    },
                };
                initialize_with_tests(UNSIGNED_TEST_BINARY, &[test]).unwrap();
                assert_counts_in(State::Operational);
            }
            "Error" => {
                start_module();
                enter_error_state("a test of the count");
                assert_counts_in(State::Error);
            }
            "IntegrityUnverified" => {
                let refused = initialize_with_tests(&[], &[]);
                assert_eq!(refused, Err(Error::IntegrityNotAttested));
                assert_counts_in(State::IntegrityUnverified);
            }
            _ => panic!("no case {case}"),
        },
    );
}

/// The tests that preset a sequence number, count wipes or block calls, or
/// fail the module. Each of their cases runs in a process of its own, which
/// Miri cannot start.
#[cfg(feature = "fault-injection")]
mod faults {
    use super::{
        CONTENT, Defined, EXHAUSTED, KEY128, KEY256, RecordKey, SENTINEL, UNUSABLE, assert_starts,
        wrong_tag,
    };
    use crate::modes::gf_mul;
    use crate::observe::seam::block_calls;
    use crate::observe::setting::take_record_key_cleared;
    use crate::seam::{FailurePoint, fail_at, tls12_key_is_zero, tls13_key_is_zero};
    use crate::test_support::{FAILED, isolated, start_module};
    use crate::tls13_record_tests::record_of_zeros;
    use crate::wipe::WipedBuffer::{RecordIvValue, RoundKeys};
    use crate::wipe::seam::wipes;
    use crate::{ModeError, Tls12RecordKey, Tls13RecordKey, tls12_record, tls13_record};
    use oxicrypt_module::{Error, State, state};
    use std::boxed::Box;
    use std::format;
    use std::vec::Vec;

    /// The whole number below 2^24.5 (RFC 8446 §5.5, RFC 9325 §4.4), the
    /// root of 2^49.
    const SEAL_LIMIT: u64 = (1u64 << 49).isqrt();

    /// What these tests reach beside the public functions.
    trait Inside: Defined {
        fn preset(&mut self, sequence: u64);
        /// The number of the next record.
        fn sequence(&self) -> u64;
        fn is_zero(&self) -> bool;
        /// A record of [`CONTENT`] under `self`'s key at any sequence number,
        /// also at one no seal key reaches.
        fn record_at(&self, sequence: u64) -> Vec<u8>;
    }

    impl Inside for Tls13RecordKey {
        fn preset(&mut self, sequence: u64) {
            self.preset_sequence(sequence);
        }

        fn sequence(&self) -> u64 {
            self.key.sequence
        }

        fn is_zero(&self) -> bool {
            tls13_key_is_zero(self)
        }

        fn record_at(&self, sequence: u64) -> Vec<u8> {
            let mut record = std::vec![0; Self::OVERHEAD + CONTENT.len()];
            let (schedule, iv) = (&self.key.schedule, &self.key.iv);
            tls13_record::seal_core(schedule, &gf_mul, iv, sequence, 23, CONTENT, &mut record)
                .unwrap();
            record
        }
    }

    impl Inside for Tls12RecordKey {
        fn preset(&mut self, sequence: u64) {
            self.preset_sequence(sequence);
        }

        fn sequence(&self) -> u64 {
            self.key.sequence
        }

        fn is_zero(&self) -> bool {
            tls12_key_is_zero(self)
        }

        fn record_at(&self, sequence: u64) -> Vec<u8> {
            let mut record = std::vec![0; Self::OVERHEAD + CONTENT.len()];
            let (schedule, salt) = (&self.key.schedule, &self.key.iv);
            tls12_record::seal_core(schedule, &gf_mul, salt, sequence, 23, CONTENT, &mut record)
                .unwrap();
            record
        }
    }

    /// Asserts that `key` has ended: it reports no record left and refuses
    /// `record` for good, with no call of the cipher.
    fn assert_ended<K: RecordKey>(key: &mut K, record: &[u8]) {
        let calls = block_calls();
        for _ in 0..2 {
            assert_eq!(key.left(), 0, "{}", K::NAME);
            assert_eq!(key.content_of(record), Err(EXHAUSTED), "{}", K::NAME);
        }
        assert_eq!(block_calls(), calls, "{}", K::NAME);
    }

    fn limits<K: Inside>() {
        let mut key = K::sealing(&KEY128);
        assert_eq!(key.left(), SEAL_LIMIT);
        let first = key.next_record(CONTENT);
        assert_eq!(key.left(), SEAL_LIMIT - 1);

        // Numbers that differ from 0 above the low byte alone.
        for number in [1 << 8, 1 << 16] {
            key.preset(number);
            assert_ne!(key.next_record(CONTENT), first, "{} {number}", K::NAME);
        }

        key.preset(SEAL_LIMIT - 1);
        assert_eq!(key.left(), 1);
        key.next_record(CONTENT);
        assert_eq!(key.left(), 0);
        // A short buffer gives the same answer: the limit comes first.
        for len in [64, 3, 64] {
            let mut out = [SENTINEL; 64];
            let refused = key.seal_record(CONTENT, &mut out[..len]);
            assert_eq!(refused, Err(EXHAUSTED), "{}", K::NAME);
            assert_eq!(out, [SENTINEL; 64], "{}", K::NAME);
            assert_eq!(key.left(), 0);
        }
        // So does every other bad argument, and the direction comes before
        // the limit.
        let mut out = [SENTINEL; 64];
        for refused in key.bad_seals(&mut out) {
            assert_eq!(refused, Err(EXHAUSTED), "{}", K::NAME);
        }
        assert_eq!(key.content_of(&first), Err(UNUSABLE), "{}", K::NAME);
        assert_eq!(out, [SENTINEL; 64], "{}", K::NAME);
        // A setter starts the key again.
        key.set_seal(&KEY256).unwrap();
        assert_eq!(key.left(), SEAL_LIMIT);
        assert_starts(&mut key, &KEY256, K::NAME);

        let mut opening = K::opening(&KEY128);
        assert_eq!(opening.left(), u64::MAX);
        assert_eq!(opening.content_of(&first).unwrap(), CONTENT);
        assert_eq!(opening.left(), u64::MAX - 1);
    }

    /// The number carries into the next byte at every boundary a key reaches:
    /// the three below the limit of a seal key, and all seven for an open
    /// key.
    fn byte_boundaries<K: Inside>() {
        for boundary in [1 << 8, 1 << 16, 1 << 24] {
            let mut key = K::sealing(&KEY128);
            key.preset(boundary - 1);
            for number in [boundary - 1, boundary] {
                let what = format!("{} seal {number:#x}", K::NAME);
                let record = key.next_record(CONTENT);
                assert_eq!(record, K::defined(&KEY128, number), "{what}");
                assert_eq!(key.left(), SEAL_LIMIT - number - 1, "{what}");
            }
        }
        for boundary in (1..=7).map(|bytes| 1 << (8 * bytes)) {
            let mut key = K::opening(&KEY128);
            key.preset(boundary - 1);
            for number in [boundary - 1, boundary] {
                let what = format!("{} open {number:#x}", K::NAME);
                let opened = key.content_of(&K::defined(&KEY128, number));
                assert_eq!(opened.as_deref(), Ok(CONTENT), "{what}");
                assert_eq!(key.left(), u64::MAX - number - 1, "{what}");
            }
        }
    }

    /// A seal takes its number before the cipher runs, and one that fails
    /// after that closes the key, whose number is far below the limit.
    fn failed_seal<K: Inside>(point: FailurePoint) {
        let mut out = [SENTINEL; 64];
        // Without the fault the same call succeeds.
        K::sealing(&KEY128).next_record(CONTENT);
        let mut key = K::sealing(&KEY128);
        let opening = K::opening(&KEY128);

        fail_at(point, 0);
        let failed = key.seal_record(CONTENT, &mut out);
        assert_eq!(failed, Err(ModeError::Module(FAILED)));
        assert_eq!(state(), State::Error);
        assert_eq!(key.left(), 0, "{} {point:?}", K::NAME);
        assert_eq!(key.sequence(), 1, "{} {point:?}", K::NAME);
        // The failed module refuses a later seal before the key is read.
        let mut out = [SENTINEL; 64];
        let later = key.seal_record(CONTENT, &mut out);
        assert_eq!(later, Err(ModeError::Module(FAILED)), "{}", K::NAME);
        assert_eq!(out, [SENTINEL; 64], "{}", K::NAME);
        assert_eq!(key.sequence(), 1, "{} {point:?}", K::NAME);
        // The count of a key that nothing closed is answered in a failed
        // module.
        assert_eq!(opening.left(), u64::MAX, "{}", K::NAME);
        assert_eq!(K::default().left(), 0, "{}", K::NAME);
    }

    fn limit_case<K: Inside>(case: &str) {
        match case {
            "limits" => limits::<K>(),
            "byte boundaries" => byte_boundaries::<K>(),
            "first block" => failed_seal::<K>(FailurePoint::BlockCall),
            "final state check" => failed_seal::<K>(FailurePoint::Computed),
            _ => panic!("no case {case}"),
        }
    }

    #[test]
    fn record_key_limit() {
        isolated(
            "record_key_tests::faults::record_key_limit",
            &[
                "Tls13RecordKey limits",
                "Tls13RecordKey byte boundaries",
                "Tls13RecordKey first block",
                "Tls13RecordKey final state check",
                "Tls12RecordKey limits",
                "Tls12RecordKey byte boundaries",
                "Tls12RecordKey first block",
                "Tls12RecordKey final state check",
            ],
            |case| {
                // The count is answered before the module is started too.
                assert_eq!(state(), State::PowerOff);
                let left = [
                    (Tls13RecordKey::NAME, Tls13RecordKey::new().left()),
                    (Tls12RecordKey::NAME, Tls12RecordKey::new().left()),
                ];
                assert_eq!(left.map(|(_, left)| left), [0, 0], "{left:?}");

                start_module();
                match case.split_once(' ').unwrap() {
                    (Tls12RecordKey::NAME, case) => limit_case::<Tls12RecordKey>(case),
                    (Tls13RecordKey::NAME, case) => limit_case::<Tls13RecordKey>(case),
                    _ => panic!("no case {case}"),
                }
            },
        );
    }

    fn failed_opens<K: Inside>() {
        let mut sealing = K::sealing(&KEY128);
        let first = sealing.next_record(CONTENT);
        let second = sealing.next_record(CONTENT);

        // A wrong tag closes the key, and its sequence number stays.
        let mut key = K::opening(&KEY128);
        let refused = key.content_of(&wrong_tag(&first));
        assert_eq!(refused, Err(ModeError::TagMismatch));
        assert_eq!(key.sequence(), 0, "{}", K::NAME);
        assert_ended(&mut key, &first);
        let mut wrong_length = first.clone();
        wrong_length[4] ^= 1;
        for malformed in [&wrong_length[..], &first[..4], &[]] {
            assert_ended(&mut key, malformed);
        }

        // A later record closes the key as the first does.
        let mut key = K::opening(&KEY128);
        assert_eq!(key.content_of(&first).unwrap(), CONTENT);
        let refused = key.content_of(&wrong_tag(&second));
        assert_eq!(refused, Err(ModeError::TagMismatch));
        assert_eq!(key.sequence(), 1, "{}", K::NAME);
        assert_ended(&mut key, &second);

        // A refusal before the cipher runs closes nothing.
        let mut key = K::opening(&KEY128);
        let refused = key.content_of(&wrong_length);
        assert_eq!(refused, Err(ModeError::LengthMismatch));
        assert_eq!(key.left(), u64::MAX, "{}", K::NAME);
        assert_eq!(key.content_of(&first).unwrap(), CONTENT);

        // The last sequence number an open key uses.
        let mut key = K::opening(&KEY128);
        key.preset(u64::MAX - 1);
        assert_eq!(key.left(), 1);
        let last = key.record_at(u64::MAX - 1);
        assert_eq!(key.content_of(&last).unwrap(), CONTENT);
        let wrapped = key.record_at(0);
        // The limit comes before the length of a record.
        for record in [&wrapped[..], &wrong_length, &first[..4], &[]] {
            assert_ended(&mut key, record);
        }
    }

    /// A TLS 1.3 key that skips `skip_bytes`.
    fn skipping(skip_bytes: u64) -> Tls13RecordKey {
        let mut key = Tls13RecordKey::new();
        // The IV value of `RecordKey`'s setters.
        key.set_open_key_skipping(&KEY128, &[0x1c; 12], skip_bytes)
            .unwrap();
        key
    }

    /// Asserts that `key` refuses `record` for its tag and still skips.
    fn assert_skips(key: &mut Tls13RecordKey, record: &[u8]) {
        assert_eq!(key.content_of(record), Err(ModeError::TagMismatch));
        assert_eq!(key.left(), u64::MAX);
    }

    /// Asserts that `key` refuses `record` for its tag and is closed by it.
    fn assert_closed_by(key: &mut Tls13RecordKey, record: &[u8], good: &[u8]) {
        assert_eq!(key.content_of(record), Err(ModeError::TagMismatch));
        assert_ended(key, good);
    }

    fn skipped_records() {
        let mut sealing = Tls13RecordKey::sealing(&KEY128);
        let first = sealing.next_record(CONTENT);
        let second = sealing.next_record(CONTENT);
        let wrong = wrong_tag(&first);
        let body = wrong.len() as u64 - 5;

        for (skip_bytes, tolerated) in [
            (0, 0),
            (body - 1, 0),
            (body, 1),
            (3 * body, 3),
            (4 * body - 1, 3),
        ] {
            // Up to the total, then a good record as record 0.
            let mut key = skipping(skip_bytes);
            for _ in 0..tolerated {
                assert_skips(&mut key, &wrong);
            }
            assert_eq!(key.content_of(&first).unwrap(), CONTENT, "{skip_bytes}");
            assert_eq!(key.content_of(&second).unwrap(), CONTENT, "{skip_bytes}");
            // Past it.
            let mut key = skipping(skip_bytes);
            for _ in 0..tolerated {
                assert_skips(&mut key, &wrong);
            }
            assert_closed_by(&mut key, &wrong, &first);
        }

        // Totals that lose their only bit in a narrower count.
        for skip_bytes in [1 << 16, 1 << 32, 1 << 63] {
            assert_skips(&mut skipping(skip_bytes), &wrong);
        }

        // One record whose body is one byte over the total: bytes are
        // counted, not records.
        let long = std::vec![0x5a; 3 * (wrong.len() - 5) + 1 - 17];
        let long = Tls13RecordKey::sealing(&KEY256).next_record(&long);
        assert_eq!(long.len() as u64 - 5, 3 * body + 1);
        assert_closed_by(&mut skipping(3 * body), &long, &first);
        assert_skips(&mut skipping(3 * body + 1), &long);

        // The first record that opens ends the tolerance, with bytes of it
        // unspent.
        let mut key = skipping(100 * body);
        assert_skips(&mut key, &wrong);
        assert_skips(&mut key, &wrong);
        assert_eq!(key.content_of(&first).unwrap(), CONTENT);
        assert_closed_by(&mut key, &wrong_tag(&second), &second);

        // A refusal before the cipher runs counts nothing.
        let mut key = skipping(body);
        for _ in 0..3 {
            let refused = key.content_of(&wrong[..wrong.len() - 1]);
            assert_eq!(refused, Err(ModeError::LengthMismatch));
        }
        assert_skips(&mut key, &wrong);
        assert_closed_by(&mut key, &wrong, &first);

        // No tolerance covers a record with no content type.
        let zeros = record_of_zeros(&KEY128, &[0x1c; 12], 0, 40);
        let mut key = skipping(100 * body);
        let refused = key.open(&zeros, &mut [SENTINEL; 64]);
        assert_eq!(refused, Err(ModeError::Module(Error::InvalidInput)));
        assert_ended(&mut key, &first);
    }

    #[test]
    fn record_key_failed_opens() {
        isolated(
            "record_key_tests::faults::record_key_failed_opens",
            &["Tls13RecordKey", "Tls12RecordKey", "skipping"],
            |case| {
                start_module();
                match case {
                    "skipping" => skipped_records(),
                    Tls12RecordKey::NAME => failed_opens::<Tls12RecordKey>(),
                    Tls13RecordKey::NAME => failed_opens::<Tls13RecordKey>(),
                    _ => panic!("no case {case}"),
                }
            },
        );
    }

    /// A module that fails during an open by a key that skips: a refused
    /// block leaves the key as it was, and what an operation that has run
    /// brought about stays when the final state check refuses. For a wrong
    /// tag that is the bytes it spent of the total, or the end of the key,
    /// and for a good record the next number and the end of the skipping.
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn tls13_skipping_open_module_failure_state() {
        /// Whether the record's tag is wrong, the failure with the calls to
        /// let pass, and the bodies that the key may skip.
        type Case = (bool, FailurePoint, u32, u64);
        /// The sequence number, the records left, which are 0 when the key
        /// is closed, and the bodies that the key may still skip.
        type After = (u64, u64, u64);

        // The hash subkey and the tag mask, then two blocks of keystream.
        let cases: [(&str, Case, After); 7] = [
            (
                "wrong tag, first block",
                (true, FailurePoint::BlockCall, 0, 3),
                (0, u64::MAX, 3),
            ),
            (
                "wrong tag, last block",
                (true, FailurePoint::BlockCall, 1, 3),
                (0, u64::MAX, 3),
            ),
            (
                "good, last block",
                (false, FailurePoint::BlockCall, 3, 3),
                (0, u64::MAX, 3),
            ),
            (
                "wrong tag, final check",
                (true, FailurePoint::Computed, 0, 3),
                (0, u64::MAX, 2),
            ),
            (
                "last wrong tag, final check",
                (true, FailurePoint::Computed, 0, 1),
                (0, u64::MAX, 0),
            ),
            (
                "one wrong tag too many, final check",
                (true, FailurePoint::Computed, 0, 0),
                (0, 0, 0),
            ),
            (
                "good, final check",
                (false, FailurePoint::Computed, 0, 3),
                (1, u64::MAX - 1, 0),
            ),
        ];
        isolated(
            "record_key_tests::faults::tls13_skipping_open_module_failure_state",
            &cases.map(|(name, ..)| name),
            |name| {
                start_module();
                let mut found = cases.iter().filter(|(case, ..)| *case == name);
                let &(_, (is_wrong, point, skip, bodies), after) = found.next().unwrap();
                let mut record = Tls13RecordKey::sealing(&KEY128).next_record(CONTENT);
                let body = record.len() as u64 - 5;
                if is_wrong {
                    record = wrong_tag(&record);
                }
                let mut key = skipping(bodies * body);

                fail_at(point, skip);
                let failed = key.open_record(&record, &mut [SENTINEL; 64]);
                assert_eq!(failed, Err(ModeError::Module(FAILED)), "{name}");
                assert_eq!(state(), State::Error, "{name}");
                let (sequence, left, bodies_left) = after;
                let now = (key.sequence(), key.left(), key.key.skip_left);
                assert_eq!(now, (sequence, left, bodies_left * body), "{name}");
            },
        );
    }

    /// The wipes that `call` makes of a schedule and of an IV value.
    fn wiped_by(call: impl FnOnce()) -> [u64; 2] {
        let counted = || [RoundKeys, RecordIvValue].map(wipes);
        let before = counted();
        call();
        let after = counted();
        [after[0] - before[0], after[1] - before[1]]
    }

    fn key_wipes<K: Inside>() {
        for (name, set) in K::SETTERS {
            let mut key = Box::new(K::sealing(&KEY256));
            assert!(!key.is_zero(), "{name}");

            // The second setter wipes the first key before it derives.
            let _ = take_record_key_cleared();
            let wiped = wiped_by(|| set(&mut key, &KEY128).unwrap());
            assert_eq!(wiped, [1, 1], "{name}");
            assert_eq!(take_record_key_cleared(), Some([true; 2]), "{name}");
            assert!(!key.is_zero(), "{name}");

            // The drop of the box drops the key where it lies. The key wipes
            // its schedule, and the schedule wipes itself after.
            let wiped = wiped_by(|| drop(key));
            assert_eq!(wiped, [2, 1], "{name}");
            assert_eq!(take_record_key_cleared(), Some([true; 2]), "{name}");
        }
    }

    #[test]
    fn record_key_wipes() {
        isolated(
            "record_key_tests::faults::record_key_wipes",
            &["Tls13RecordKey", "Tls12RecordKey"],
            |case| {
                start_module();
                match case {
                    Tls12RecordKey::NAME => key_wipes::<Tls12RecordKey>(),
                    Tls13RecordKey::NAME => key_wipes::<Tls13RecordKey>(),
                    _ => panic!("no case {case}"),
                }
            },
        );
    }
}
