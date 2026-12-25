//! TLS record keys against a module that fails during a call or has failed
//! before it.
//!
//! A failure during a call gives `NotOperational` in place of a record, of
//! content and of either refusal of a record. At a block it leaves the
//! output zero over the length the call would have written, or as it was
//! when nothing had been written to it. At the final state check it leaves
//! the output zero over that length in every case, also for a wrong tag,
//! which had written nothing. A failure while a setter derives leaves the
//! key empty. A module that has failed refuses every seal and open before it
//! reads the key or an argument.
//!
//! The error state is permanent, so each case runs in a process of its own.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "record_keys/mod.rs"]
mod record_keys;
#[path = "record_keys/start.rs"]
mod start;

use oxicrypt_aes::seam::{FailurePoint, fail_at, tls12_key_is_zero, tls13_key_is_zero};
use oxicrypt_aes::{GcmKey, ModeError, Tls12RecordKey, Tls13RecordKey, gcm_encrypt};
use oxicrypt_module::{AlgorithmProfile, Error, Rbg, RbgError, State, enter_error_state, state};
use record_keys::{CONTENT_TYPE, KEY128, KEY256, RecordKey, SENTINEL, UNUSABLE, wrong_tag};
use start::{isolated_case, start};

const FAILED: Error = Error::NotOperational {
    current: State::Error,
};

/// More than two blocks of content, so that a block can fail after output
/// was written.
const CONTENT: [u8; 40] = [0x3e; 40];

type Opened = Result<(u8, usize), ModeError>;

/// A failure point with the calls to let pass, and the output it leaves over
/// the length the call would have written.
type Fault = (&'static str, FailurePoint, u32, u8);

/// Asserts that `out` holds `value` over its first `len` bytes and was not
/// written past them.
fn assert_output(out: &[u8], len: usize, value: u8, what: &str) {
    assert!(out[..len].iter().all(|&b| b == value), "{what}: {out:?}");
    assert!(out[len..].iter().all(|&b| b == SENTINEL), "{what}: {out:?}");
}

/// One case for each fault: a seal succeeds, and then a seal by a new key
/// fails at the fault.
fn seals<K: RecordKey>(name: &str) {
    // The hash subkey, three blocks of keystream and the tag mask. The
    // header is written before any of them.
    let faults: [Fault; 4] = [
        ("before a block", FailurePoint::BlockCall, 0, 0),
        ("partway", FailurePoint::BlockCall, 2, 0),
        ("tag", FailurePoint::BlockCall, 4, 0),
        ("end", FailurePoint::Computed, 0, 0),
    ];
    for (case, point, skip, left) in faults {
        let case = format!("{} seal {case}", K::NAME);
        isolated_case(module_path!(), name, &case, || {
            start(AlgorithmProfile::Unrestricted);
            let len = K::OVERHEAD + CONTENT.len();
            K::sealing(&KEY128).next_record(&CONTENT);

            let mut key = K::sealing(&KEY128);
            let mut out = [SENTINEL; 100];
            fail_at(point, skip);
            let refused = key.seal_record(&CONTENT, &mut out);
            assert_eq!(refused, Err(ModeError::Module(FAILED)), "{case}");
            assert_eq!(state(), State::Error, "{case}");
            assert_output(&out, len, left, &case);
            assert_eq!(key.left(), 0, "{case}");
        });
    }
}

/// Opens `record`, whose answer in an operational module is `answer`, once
/// with no fault and once with each of `faults`. The key's count after the
/// failed call is `left`: the module's failure hides the verdict and does
/// not undo it.
fn opens<K: RecordKey>(
    name: &str,
    kind: &str,
    record: fn() -> Vec<u8>,
    answer: Opened,
    faults: &[(Fault, u64)],
) {
    for &((case, point, skip, value), left) in faults {
        let case = format!("{} open {kind} {case}", K::NAME);
        isolated_case(module_path!(), name, &case, || {
            start(AlgorithmProfile::Unrestricted);
            let record = record();
            let mut out = [SENTINEL; 100];
            let opened = K::opening(&KEY128).open_record(&record, &mut out);
            assert_eq!(opened, answer, "{case}");
            let inner_len = CONTENT.len() + K::INNER_OVERHEAD;
            match answer {
                Ok((_, len)) => {
                    assert_eq!(out[..len], CONTENT, "{case}");
                    assert_output(&out[len..], inner_len - len, 0, &case);
                }
                Err(ModeError::TagMismatch) => assert_output(&out, inner_len, SENTINEL, &case),
                Err(_) => assert_output(&out, inner_len, 0, &case),
            }

            let mut key = K::opening(&KEY128);
            let mut out = [SENTINEL; 100];
            fail_at(point, skip);
            let refused = key.open_record(&record, &mut out);
            assert_eq!(refused, Err(ModeError::Module(FAILED)), "{case}");
            assert_eq!(state(), State::Error, "{case}");
            assert_output(&out, inner_len, value, &case);
            assert_eq!(key.left(), left, "{case}");
        });
    }
}

const END: Fault = ("end", FailurePoint::Computed, 0, 0);

fn good_and_wrong<K: RecordKey>(name: &str) {
    // The hash subkey, the tag mask and three blocks of keystream.
    opens::<K>(
        name,
        "good",
        || K::sealing(&KEY128).next_record(&CONTENT),
        Ok((CONTENT_TYPE, CONTENT.len())),
        &[
            (
                ("before output", FailurePoint::BlockCall, 2, SENTINEL),
                u64::MAX,
            ),
            (("partway", FailurePoint::BlockCall, 3, 0), u64::MAX),
            (END, u64::MAX - 1),
        ],
    );
    opens::<K>(
        name,
        "wrong tag",
        || wrong_tag(&K::sealing(&KEY128).next_record(&CONTENT)),
        Err(ModeError::TagMismatch),
        &[(END, 0)],
    );
}

/// A generator of the IV value the keys of these tests are set with, which
/// is the IV of a TLS 1.3 record 0.
struct FirstIv;

impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for FirstIv {}

impl Rbg for FirstIv {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        out.fill(0x1c);
        Ok(())
    }

    fn strength_bits(&self) -> u32 {
        256
    }
}

/// A TLS 1.3 record 0 that verifies and holds no content type, which no
/// record key seals.
fn record_of_zeros() -> Vec<u8> {
    let mut key = GcmKey::new();
    key.set_key(&KEY128).unwrap();
    let inner = [0; CONTENT.len() + 1];
    let header = [23, 3, 3, 0, u8::try_from(inner.len() + 16).unwrap()];
    let mut ciphertext = inner;
    let sealed = gcm_encrypt(&key, &mut FirstIv, &header, &inner, &mut ciphertext).unwrap();
    [&header[..], &ciphertext, &sealed.tag].concat()
}

#[test]
fn failure_replaces_the_answer() {
    let name = "failure_replaces_the_answer";
    seals::<Tls13RecordKey>(name);
    good_and_wrong::<Tls13RecordKey>(name);
    opens::<Tls13RecordKey>(
        name,
        "no content type",
        record_of_zeros,
        Err(UNUSABLE),
        &[(END, 0)],
    );
    seals::<Tls12RecordKey>(name);
    good_and_wrong::<Tls12RecordKey>(name);
}

/// Asserts that a module that has failed gives its own refusal to every seal
/// and open, of good arguments and of bad ones, by a key of each state, and
/// that the output and the key's count stay.
fn failed_module<K: RecordKey>() {
    let case = K::NAME;
    isolated_case(module_path!(), "failed_module_answers_first", case, || {
        start(AlgorithmProfile::Unrestricted);
        let good = K::sealing(&KEY128).next_record(&CONTENT);
        let mut used = K::sealing(&KEY128);
        used.next_record(&CONTENT);
        let mut closed = K::opening(&KEY128);
        let refused = closed.content_of(&wrong_tag(&good));
        assert_eq!(refused, Err(ModeError::TagMismatch), "{case}");
        let keys = [
            ("seal", used),
            ("open", K::opening(&KEY128)),
            ("closed", closed),
            ("empty", K::default()),
        ];
        let left = keys.each_ref().map(|(_, key)| key.left());
        assert!(left[0] != 0 && left[1] != 0, "{case}");
        assert_eq!(left[2..], [0, 0], "{case}");

        enter_error_state("a test of the state gate");
        for ((what, mut key), left) in keys.into_iter().zip(left) {
            let mut out = [SENTINEL; 100];
            let mut answers = key.bad_seals(&mut out);
            answers.push(key.seal_record(&CONTENT, &mut out));
            for record in [&good[..], &wrong_tag(&good), &good[..4], &[]] {
                let opened = key.open_record(record, &mut out);
                answers.push(opened.map(|(_, len)| len));
                answers.push(key.open_record(record, &mut []).map(|(_, len)| len));
            }
            for (i, answer) in answers.into_iter().enumerate() {
                let failed = Err(ModeError::Module(FAILED));
                assert_eq!(answer, failed, "{case} {what} {i}");
            }
            assert_eq!(out, [SENTINEL; 100], "{case} {what}");
            assert_eq!(key.left(), left, "{case} {what}");
        }
    });
}

#[test]
fn failed_module_answers_first() {
    failed_module::<Tls13RecordKey>();
    failed_module::<Tls12RecordKey>();
}

/// A module that fails once a setter has derived the schedule leaves no byte
/// of the schedule or of the IV value, of the new key or of the old one.
fn setter_release<K: RecordKey>(is_zero: fn(&K) -> bool) {
    for (name, set) in K::SETTERS {
        let case = format!("{} {name}", K::NAME);
        isolated_case(module_path!(), "setter_release_check", &case, || {
            start(AlgorithmProfile::Unrestricted);
            // Without the fault the same call succeeds.
            let mut key = K::default();
            assert_eq!(set(&mut key, &KEY128), Ok(()), "{case}");
            assert!(!is_zero(&key), "{case}");

            fail_at(FailurePoint::KeyExpanded, 0);
            assert_eq!(set(&mut key, &KEY256), Err(FAILED), "{case}");
            assert_eq!(state(), State::Error, "{case}");
            assert!(is_zero(&key), "{case}");
            assert_eq!(key.left(), 0, "{case}");
        });
    }
}

#[test]
fn setter_release_check() {
    assert_eq!(Tls13RecordKey::SETTERS.len(), 3);
    setter_release::<Tls13RecordKey>(tls13_key_is_zero);
    assert_eq!(Tls12RecordKey::SETTERS.len(), 2);
    setter_release::<Tls12RecordKey>(tls12_key_is_zero);
}
