//! ct-validation target: `Tls13RecordKey::open` of `oxicrypt-aes`.
//!
//! The claim is that the time of an open does not show how much of a record
//! is padding (RFC 8446 §5.4). The secret is the plaintext of the record.
//!
//! Fixed class = a record of content and no padding, every call.
//! Random class = a record of the same length that is padding but for its
//! content type, every call.
//!
//! Both records are the first of a key, under the same key and IV value, so
//! the cipher runs over the same blocks for both. The key is set anew before
//! the counter is read, in every iteration and with no regard to its class.
//! The timed region opens the record and stores the answer whole. The two
//! classes give different content lengths, and the check of the answer, which
//! follows the second read of the counter, stops the run at any answer but
//! the content type and length of the record's class.

use crate::measure::{DrawFn, RunConfig, run_target_checked};
use crate::stats::VerdictReport;
use core::cell::{Cell, RefCell};
use oxicrypt_aes::{ModeError, Tls13RecordKey};

pub(crate) const KEY: [u8; 16] = [0x2b; 16];
pub(crate) const IV: [u8; 12] = [0x1c; 12];

const CONTENT_TYPE: u8 = 23;

/// The content of the one record and the padding of the other. With the
/// content type each plaintext is 1,024 bytes.
const LEN: usize = 1023;

/// The header, a plaintext and the tag.
const RECORD_LEN: usize = 5 + LEN + 1 + 16;

type Opened = Result<(u8, usize), ModeError>;

/// How an open under test is keyed and called.
pub(crate) struct Open<K> {
    pub(crate) key: K,
    /// Sets the key anew from [`KEY`] and [`IV`].
    pub(crate) set: fn(&mut K),
    pub(crate) call: fn(&mut K, &[u8], &mut [u8]) -> Opened,
}

/// The first record of a key: `content` and `padding` zero bytes.
fn sealed(content: &[u8], padding: usize) -> [u8; RECORD_LEN] {
    let mut key = Tls13RecordKey::new();
    key.set_seal_key(&KEY, &IV).expect("TLS 1.3 key");
    let mut record = [0u8; RECORD_LEN];
    let len = key
        .seal(CONTENT_TYPE, content, padding, &mut record)
        .expect("TLS 1.3 seal");
    assert_eq!(len, RECORD_LEN);
    record
}

/// Measure `under_test` on the classes of this module, reported as `name`.
pub(crate) fn run_open<K>(
    name: &'static str,
    under_test: Open<K>,
    cfg: &RunConfig,
) -> VerdictReport {
    let unpadded = sealed(&[0x5a; LEN], 0);
    let all_padding = sealed(&[], LEN);

    let Open { key, set, call } = under_test;
    let call = std::hint::black_box(call);
    let key = RefCell::new(key);
    let answer = Cell::new(Ok((0, 0)));
    let mut out = [0u8; LEN + 1];
    let draw: DrawFn<'_> = Box::new(|_, input| {
        input.copy_from_slice(&all_padding);
        set(&mut key.borrow_mut());
    });
    let target = Box::new(|record: &[u8]| {
        answer.set(call(&mut key.borrow_mut(), record, &mut out));
    });
    let mut wrong = 0usize;
    let check = |class: u8| {
        let content_len = if class == 0 { LEN } else { 0 };
        wrong += usize::from(answer.get() != Ok((CONTENT_TYPE, content_len)));
    };
    let report = run_target_checked(name, &unpadded, draw, target, check, cfg);
    assert_eq!(
        wrong, 0,
        "ct-validation: {name} gave wrong answers while it was timed"
    );
    report
}

/// The open of `oxicrypt-aes`.
fn module_open() -> Open<Tls13RecordKey> {
    Open {
        key: Tls13RecordKey::new(),
        set: |key| key.set_open_key(&KEY, &IV).expect("TLS 1.3 key"),
        call: Tls13RecordKey::open,
    }
}

/// Measure `Tls13RecordKey::open` under the paired-class protocol and return
/// the cropped t-test report.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    run_open("tls13_open_padding", module_open(), cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const CFG: RunConfig = RunConfig {
        samples: 400,
        warmup: 10,
        seed: 7,
    };

    #[test]
    fn tls13_open_answers_every_sample() {
        crate::targets::start_module();
        assert_eq!(run(&CFG).target, "tls13_open_padding");
    }

    /// The warm-up makes the first ten calls, so the wrong answer falls on a
    /// sample.
    #[test]
    #[should_panic(expected = "gave wrong answers while it was timed")]
    fn one_refused_record_stops_the_run() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        crate::targets::start_module();
        let refused_once = Open {
            call: |key: &mut Tls13RecordKey, record, out| {
                let opened = key.open(record, out);
                if CALLS.fetch_add(1, Ordering::Relaxed) == 200 {
                    return Err(ModeError::TagMismatch);
                }
                opened
            },
            ..module_open()
        };
        run_open("refused_once", refused_once, &CFG);
    }
}
