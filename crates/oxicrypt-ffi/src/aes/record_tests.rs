//! The TLS record functions under failures that need a seam, and what else the
//! C tests cannot see: a copy that is refused, memory that cannot be had, a
//! second call while one runs, a module that fails during a call, and the
//! memory a call or a free leaves. Every test calls the exported functions,
//! once for each TLS version that has the property.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::hash::STAGING_WIPED;
use crate::kdf::counting;
use crate::rbg::{WIPED_AND_FREED, WRITES_BEFORE_REFUSAL, last_freed_bytes_zero};
use crate::test_process::{case_in_own_process, in_own_process};
use core::cell::Cell;
use core::ffi::c_void;
use core::ptr::{null_mut, without_provenance_mut};
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicBool, AtomicUsize};
use oxicrypt_aes::seam::{FailurePoint, fail_at, tls12_key_is_zero, tls13_key_is_zero};
use oxicrypt_module::{AlgorithmProfile, KatEntry, initialize_with_profile};
use std::sync::Arc;

const OK: c_int = R::Ok as c_int;
const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const INVALID: c_int = R::InvalidInput as c_int;
const TOO_SMALL: c_int = R::BufferTooSmall as c_int;
const TAG: c_int = R::TagMismatch as c_int;
const PAYLOAD_LENGTH: c_int = R::InvalidPayloadLength as c_int;
const BUSY: c_int = R::Busy as c_int;
const EXHAUSTED: c_int = R::KeyExhausted as c_int;
const INTERNAL: c_int = R::Internal as c_int;

const KEY: [u8; 16] = [0x0b; 16];
/// The TLS 1.3 IV value; its first 4 bytes are the TLS 1.2 salt.
const IV: [u8; 12] = [0x21, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const CONTENT: &[u8] = b"content of a record";
const TYPE: u8 = 23;
const SENTINEL: u8 = 0xA5;
const SEAL_LIMIT: u64 = 23_726_566;
const OPEN_LIMIT: u64 = u64::MAX;

thread_local! {
    /// What this thread does the next time one of its calls has taken the
    /// hold on a record handle.
    static AT_HOLD: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}

/// Runs and clears what [`AT_HOLD`] holds.
pub(super) fn reach_hold() {
    if let Some(run) = AT_HOLD.take() {
        run();
    }
}

/// The number of a copy, from 0, and what is done before it.
type BeforeCopy = (usize, Box<dyn FnOnce()>);

thread_local! {
    /// What this thread does the next time one of its calls is about to make
    /// its copy of this number.
    static AT_COPY: Cell<Option<BeforeCopy>> = const { Cell::new(None) };
}

/// Runs and clears what [`AT_COPY`] holds for the copy `number`.
pub(super) fn reach_copy(number: usize) {
    if let Some((at, run)) = AT_COPY.take() {
        if at == number {
            run();
        } else {
            AT_COPY.set(Some((at, run)));
        }
    }
}

fn init() {
    let unsigned_test_binary = [KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];
    initialize_with_profile(&unsigned_test_binary, &[], AlgorithmProfile::Unrestricted)
        .unwrap_or_else(|e| panic!("module failed to initialise: {e:?}"));
}

type Handle = *mut c_void;
type SealFn = fn(Handle, u8, &[u8], usize, &mut [u8], &mut usize) -> c_int;
/// What a call on a Rust key returned, and the records the key had left.
type RustAnswer<T> = (Result<T, ModeError>, u64);

/// The exported functions of one TLS version, on handles of an erased type.
///
/// Every caller passes a handle that the same entry's `new_seal` or
/// `new_open` wrote and no free has released.
#[derive(Clone, Copy)]
struct Version {
    name: &'static str,
    /// The bytes of a sealed record without padding that are not content.
    overhead: usize,
    /// The bytes of a decrypted body without padding that are not content.
    type_len: usize,
    new_seal: fn(*mut Handle) -> c_int,
    new_open: fn(*mut Handle) -> c_int,
    /// Handle, content type, content, padding, output with its capacity, and
    /// `written`. A TLS 1.2 seal ignores the padding.
    seal: SealFn,
    open: fn(Handle, &[u8], &mut [u8], &mut u8, &mut usize) -> c_int,
    left: fn(Handle, &mut u64) -> c_int,
    free: fn(Handle),
    preset: fn(Handle, u64),
    /// Whether the key and IV value of a handle that is not in use are zero.
    key_is_zero: fn(Handle) -> bool,
}

// SAFETY, for every block of this table: a handle is a live one of the
// entry's own version, by the contract of `Version`; `KEY` and `IV` have the
// lengths the constructors read; every other pointer is a reference or a slice
// with its own length.
const VERSIONS: [Version; 2] = [
    Version {
        name: "TLS 1.3",
        overhead: 22,
        type_len: 1,
        // SAFETY: as stated above the table.
        new_seal: |out| unsafe {
            oxi_aes_tls13_seal_key_new(KEY.as_ptr(), KEY.len(), IV.as_ptr(), out.cast())
        },
        // SAFETY: as stated above the table.
        new_open: |out| unsafe {
            oxi_aes_tls13_open_key_new(KEY.as_ptr(), KEY.len(), IV.as_ptr(), 0, out.cast())
        },
        seal: |k, content_type, content, padding, out, written| {
            let (p, n) = (content.as_ptr(), content.len());
            let (to, cap) = (out.as_mut_ptr(), out.len());
            // SAFETY: as stated above the table.
            unsafe { oxi_aes_tls13_seal(k.cast(), content_type, p, n, padding, to, cap, written) }
        },
        open: |k, record, out, content_type, written| {
            let (p, n) = (record.as_ptr(), record.len());
            let (to, cap) = (out.as_mut_ptr(), out.len());
            // SAFETY: as stated above the table.
            unsafe { oxi_aes_tls13_open(k.cast(), p, n, to, cap, content_type, written) }
        },
        // SAFETY: as stated above the table.
        left: |k, out| unsafe { oxi_aes_tls13_key_records_left(k.cast(), out) },
        // SAFETY: as stated above the table; the handle is not used again.
        free: |k| unsafe { oxi_aes_tls13_key_free(k.cast()) },
        // SAFETY: as stated above the table, and one thread uses the handle.
        preset: |k, sequence| unsafe { set_tls13_sequence(k.cast(), sequence) },
        key_is_zero: |k| {
            // SAFETY: as stated above the table.
            let slot = unsafe { handle_key::<Tls13Slot>(k.cast()) }.unwrap();
            // SAFETY: no call is using the handle, so nothing writes its key.
            tls13_key_is_zero(unsafe { &*slot.key.get() })
        },
    },
    Version {
        name: "TLS 1.2",
        overhead: 29,
        type_len: 0,
        // SAFETY: as stated above the table.
        new_seal: |out| unsafe {
            oxi_aes_tls12_seal_key_new(KEY.as_ptr(), KEY.len(), IV.as_ptr(), out.cast())
        },
        // SAFETY: as stated above the table.
        new_open: |out| unsafe {
            oxi_aes_tls12_open_key_new(KEY.as_ptr(), KEY.len(), IV.as_ptr(), out.cast())
        },
        seal: |k, content_type, content, _, out, written| {
            let (p, n) = (content.as_ptr(), content.len());
            let (to, cap) = (out.as_mut_ptr(), out.len());
            // SAFETY: as stated above the table.
            unsafe { oxi_aes_tls12_seal(k.cast(), content_type, p, n, to, cap, written) }
        },
        open: |k, record, out, content_type, written| {
            let (p, n) = (record.as_ptr(), record.len());
            let (to, cap) = (out.as_mut_ptr(), out.len());
            // SAFETY: as stated above the table.
            unsafe { oxi_aes_tls12_open(k.cast(), p, n, to, cap, content_type, written) }
        },
        // SAFETY: as stated above the table.
        left: |k, out| unsafe { oxi_aes_tls12_key_records_left(k.cast(), out) },
        // SAFETY: as stated above the table; the handle is not used again.
        free: |k| unsafe { oxi_aes_tls12_key_free(k.cast()) },
        // SAFETY: as stated above the table, and one thread uses the handle.
        preset: |k, sequence| unsafe { set_tls12_sequence(k.cast(), sequence) },
        key_is_zero: |k| {
            // SAFETY: as stated above the table.
            let slot = unsafe { handle_key::<Tls12Slot>(k.cast()) }.unwrap();
            // SAFETY: no call is using the handle, so nothing writes its key.
            tls12_key_is_zero(unsafe { &*slot.key.get() })
        },
    },
];

/// What a seal returned and left in its outputs, which held `SENTINEL`.
#[derive(Debug, PartialEq, Eq)]
struct Sealed {
    code: c_int,
    out: Vec<u8>,
    written: usize,
}

/// What an open returned and left in its outputs, which held `SENTINEL`.
#[derive(Debug, PartialEq, Eq)]
struct Opened {
    code: c_int,
    out: Vec<u8>,
    content_type: u8,
    written: usize,
}

const NOT_WRITTEN: usize = usize::from_ne_bytes([SENTINEL; size_of::<usize>()]);
const COUNT_NOT_WRITTEN: u64 = u64::from_ne_bytes([SENTINEL; size_of::<u64>()]);

impl Version {
    fn handle(&self, new: fn(*mut Handle) -> c_int) -> Handle {
        let mut k = null_mut();
        assert_eq!(new(&raw mut k), OK, "{}", self.name);
        k
    }

    fn seal_with(&self, k: Handle, content_type: u8, content: &[u8], cap: usize) -> Sealed {
        let (mut out, mut written) = (vec![SENTINEL; cap], NOT_WRITTEN);
        let code = (self.seal)(k, content_type, content, 0, &mut out, &mut written);
        Sealed { code, out, written }
    }

    /// A seal of `CONTENT` with 3 bytes of room to spare.
    fn seal(&self, k: Handle) -> Sealed {
        self.seal_with(k, TYPE, CONTENT, self.record_len() + 3)
    }

    /// The length of a record of `CONTENT`.
    fn record_len(&self) -> usize {
        CONTENT.len() + self.overhead
    }

    fn open_with(&self, k: Handle, record: &[u8], cap: usize) -> Opened {
        let (mut out, mut written) = (vec![SENTINEL; cap], NOT_WRITTEN);
        let mut content_type = SENTINEL;
        let code = (self.open)(k, record, &mut out, &mut content_type, &mut written);
        Opened {
            code,
            out,
            content_type,
            written,
        }
    }

    /// An open with 3 bytes of room past the decrypted body of `CONTENT`.
    fn open(&self, k: Handle, record: &[u8]) -> Opened {
        self.open_with(k, record, CONTENT.len() + self.type_len + 3)
    }

    /// What [`Self::open`] gives for a record of `CONTENT`.
    fn opened(&self) -> Opened {
        let mut out = CONTENT.to_vec();
        out.resize(CONTENT.len() + self.type_len, 0);
        out.extend([SENTINEL; 3]);
        Opened {
            code: OK,
            out,
            content_type: TYPE,
            written: CONTENT.len(),
        }
    }

    fn left(&self, k: Handle) -> u64 {
        let mut left = 0;
        let rc = (self.left)(k, &mut left);
        assert_eq!(rc, OK, "{}: the count, on a handle not in use", self.name);
        left
    }

    /// The first two records a key makes of `CONTENT`.
    fn records(&self) -> [Vec<u8>; 2] {
        let k = self.handle(self.new_seal);
        let records = [(); 2].map(|()| {
            let mut sealed = self.seal(k);
            assert_eq!((sealed.code, sealed.written), (OK, self.record_len()));
            sealed.out.truncate(sealed.written);
            sealed.out
        });
        assert_ne!(records[0], records[1], "{}: two numbers", self.name);
        (self.free)(k);
        records
    }
}

/// The outputs of a seal that returned `code` and wrote nothing.
fn sealed_nothing(code: c_int, cap: usize) -> Sealed {
    Sealed {
        code,
        out: vec![SENTINEL; cap],
        written: NOT_WRITTEN,
    }
}

/// The outputs of an open that returned `code` and wrote nothing.
fn opened_nothing(code: c_int, cap: usize) -> Opened {
    Opened {
        code,
        out: vec![SENTINEL; cap],
        content_type: SENTINEL,
        written: NOT_WRITTEN,
    }
}

/// Zeros over the first `len` of `cap` bytes that held `SENTINEL`.
fn zeroed(len: usize, cap: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    out.resize(cap, SENTINEL);
    out
}

/// Runs `call` with its copy number `at` refused, and requires that the
/// refusal was reached and that the one staging buffer of the call was
/// zeroized.
fn with_copy_refused<T>(at: u32, call: impl FnOnce() -> T) -> T {
    let wiped = STAGING_WIPED.get();
    WRITES_BEFORE_REFUSAL.set(Some(at));
    let result = call();
    assert_eq!(WRITES_BEFORE_REFUSAL.replace(None), None, "copy {at}");
    assert_eq!(STAGING_WIPED.get() - wiped, 1, "copy {at}: the staging");
    result
}

/// Each copy of a seal and of an open refused in turn: the call returns 1,
/// the copies before it are zeroed and the outputs after it are not written.
/// A seal that has its copy refused leaves its key closed and zeroized.
/// Memory that cannot be had returns 255 and leaves the key as it was, so the
/// next seal is under the number the refused one would have had. Staging that
/// held content is zeroized on each of these paths and on a wrong tag.
#[test]
fn tls_record_copies() {
    if !in_own_process("aes::record_tests::tls_record_copies") {
        return;
    }
    init();
    for v in &VERSIONS {
        seal_copies(v);
        open_copies(v);
    }
}

fn seal_copies(v: &Version) {
    let name = v.name;
    let records = v.records();
    let cap = v.record_len() + 3;

    let k = v.handle(v.new_seal);
    for (n, record) in records.iter().enumerate() {
        let left = SEAL_LIMIT - u64::try_from(n).unwrap();
        // The first request is this test's own output buffer.
        counting::refuse_after(1);
        let refused = v.seal(k);
        assert!(counting::was_refused(), "{name}: nothing was allocated");
        assert_eq!(refused, sealed_nothing(INTERNAL, cap), "{name}");
        assert_eq!(v.left(k), left, "{name}: a number was taken");
        let wiped = STAGING_WIPED.get();
        let sealed = v.seal(k);
        assert_eq!(STAGING_WIPED.get() - wiped, 1, "{name}: the staging");
        assert_eq!((sealed.code, sealed.written), (OK, v.record_len()));
        assert_eq!(sealed.out[..v.record_len()], record[..], "{name}: seal {n}");
        assert_eq!(sealed.out[v.record_len()..], [SENTINEL; 3], "{name}");
        assert_eq!(v.left(k), left - 1, "{name}");
    }
    (v.free)(k);

    for at in 0..2 {
        let k = v.handle(v.new_seal);
        assert!(!(v.key_is_zero)(k), "{name}: the control");
        let refused = with_copy_refused(at, || v.seal(k));
        assert_eq!(refused.code, NOT_OPERATIONAL, "{name}: copy {at}");
        let copied = if at == 0 { 0 } else { v.record_len() };
        assert_eq!(refused.out, zeroed(copied, cap), "{name}: copy {at}");
        assert_eq!(refused.written, NOT_WRITTEN, "{name}: copy {at}");
        assert_eq!(v.left(k), 0, "{name}: copy {at}: the key is closed");
        assert!((v.key_is_zero)(k), "{name}: copy {at}: the key");
        assert_eq!(v.seal(k), sealed_nothing(EXHAUSTED, cap), "{name}");
        (v.free)(k);
    }
}

fn open_copies(v: &Version) {
    let name = v.name;
    let [first, second] = v.records();
    let body = CONTENT.len() + v.type_len;
    let cap = body + 3;

    let k = v.handle(v.new_open);
    // The first request is this test's own output buffer.
    counting::refuse_after(1);
    let refused = v.open(k, &first);
    assert!(counting::was_refused(), "{name}: nothing was allocated");
    assert_eq!(refused, opened_nothing(INTERNAL, cap), "{name}");
    assert_eq!(v.left(k), OPEN_LIMIT, "{name}: a number was taken");
    let wiped = STAGING_WIPED.get();
    assert_eq!(v.open(k, &first), v.opened(), "{name}");
    assert_eq!(STAGING_WIPED.get() - wiped, 1, "{name}: the staging");
    assert_eq!(v.left(k), OPEN_LIMIT - 1, "{name}");
    let mut wrong = second;
    *wrong.last_mut().unwrap() ^= 1;
    let wiped = STAGING_WIPED.get();
    assert_eq!(v.open(k, &wrong), opened_nothing(TAG, cap), "{name}");
    assert_eq!(STAGING_WIPED.get() - wiped, 1, "{name}: a wrong tag");
    assert_eq!(v.left(k), 0, "{name}: closed");
    (v.free)(k);

    for at in 0..3 {
        let k = v.handle(v.new_open);
        let refused = with_copy_refused(at, || v.open(k, &first));
        let want = Opened {
            code: NOT_OPERATIONAL,
            out: zeroed(if at == 0 { 0 } else { body }, cap),
            content_type: if at == 2 { 0 } else { SENTINEL },
            written: NOT_WRITTEN,
        };
        assert_eq!(refused, want, "{name}: copy {at}");
        (v.free)(k);
    }
}

/// A raw handle for a thread that only makes calls the hold must refuse.
struct Shared(Handle);

// SAFETY: a record handle may be used from any thread, one call at a time,
// which is what these tests check.
unsafe impl Send for Shared {}

/// Calls each of seal, open and the count query from a second thread, and
/// requires 32 with every output as it was.
fn refused_as_busy(v: Version, k: &Shared, record: &[u8]) {
    let k = Shared(k.0);
    let record = record.to_vec();
    let calls = std::thread::spawn(move || {
        let k = { k }.0;
        let mut left = COUNT_NOT_WRITTEN;
        let rc = (v.left)(k, &mut left);
        (v.seal(k), v.open(k, &record), rc, left)
    });
    let (sealed, opened, rc, left) = calls.join().unwrap();
    let name = v.name;
    let cap = v.record_len() + 3;
    assert_eq!(sealed, sealed_nothing(BUSY, cap), "{name}: seal");
    let cap = CONTENT.len() + v.type_len + 3;
    assert_eq!(opened, opened_nothing(BUSY, cap), "{name}: open");
    assert_eq!((rc, left), (BUSY, COUNT_NOT_WRITTEN), "{name}: the count");
}

/// Has the next call of this thread, once it has the hold on `k`, make the
/// calls of [`refused_as_busy`].
fn meet_at_hold(v: &Version, k: Handle, record: &[u8]) {
    let (v, k, record) = (*v, Shared(k), record.to_vec());
    AT_HOLD.set(Some(Box::new(move || refused_as_busy(v, &k, &record))));
}

/// Whether the calls [`meet_at_hold`] set up were made.
fn met() -> bool {
    AT_HOLD.take().is_none()
}

/// While one call has a handle, a second thread's seal, open and count query
/// return 32 and change nothing: the first call then succeeds, and makes or
/// opens the record it would have alone. A seal keeps the hold until its last
/// copy. Every call gives the hold back, a refused one included. A free
/// zeroizes the key and the IV value where they lie, and the whole allocation
/// reads as zero when the allocator gets it.
#[test]
fn tls_record_handle_hold() {
    if !in_own_process("aes::record_tests::tls_record_handle_hold") {
        return;
    }
    init();
    for v in &VERSIONS {
        one_call_at_a_time(v);
        seal_holds_until_copied(v);
        hold_is_given_back(v);
        free_zeroizes(v);
        (v.free)(null_mut());
    }
}

fn one_call_at_a_time(v: &Version) {
    let name = v.name;
    let records = v.records();
    let (sealer, opener) = (v.handle(v.new_seal), v.handle(v.new_open));
    for (n, record) in (1..).zip(&records) {
        meet_at_hold(v, sealer, record);
        let made = v.seal(sealer);
        assert!(met(), "{name}: the seal did not take the hold");
        assert_eq!(made.code, OK, "{name}");
        assert_eq!(made.out[..v.record_len()], record[..], "{name}");
        meet_at_hold(v, sealer, record);
        assert_eq!(v.left(sealer), SEAL_LIMIT - n, "{name}");
        assert!(met(), "{name}: the count did not take the hold");

        meet_at_hold(v, opener, record);
        assert_eq!(v.open(opener, record), v.opened(), "{name}");
        assert!(met(), "{name}: the open did not take the hold");
        meet_at_hold(v, opener, record);
        assert_eq!(v.left(opener), OPEN_LIMIT - n, "{name}");
        assert!(met(), "{name}: the count did not take the hold");
    }
    (v.free)(sealer);
    (v.free)(opener);
}

/// At each of its two copies a seal still has the handle. When a copy is
/// refused it empties the key, which it may do only then.
fn seal_holds_until_copied(v: &Version) {
    let name = v.name;
    let k = v.handle(v.new_seal);
    for (copy, record) in v.records().into_iter().enumerate() {
        let (other, shared, opened) = (*v, Shared(k), record.clone());
        let meet = move || refused_as_busy(other, &shared, &opened);
        AT_COPY.set(Some((copy, Box::new(meet))));
        let made = v.seal(k);
        assert!(AT_COPY.take().is_none(), "{name}: no copy {copy}");
        assert_eq!(made.code, OK, "{name}: copy {copy}");
        assert_eq!(made.out[..v.record_len()], record[..], "{name}");
    }
    (v.free)(k);
}

/// After a refusal at each check that follows the hold, the count query finds
/// the handle free and, where the refusal closes nothing, the key as it was.
fn hold_is_given_back(v: &Version) {
    let name = v.name;
    let [first, _] = v.records();
    let (sealer, opener) = (v.handle(v.new_seal), v.handle(v.new_open));

    let refused = v.open(sealer, &first).code;
    assert_eq!((refused, v.left(sealer)), (INVALID, SEAL_LIMIT), "{name}");
    let refused = v.seal(opener).code;
    assert_eq!((refused, v.left(opener)), (INVALID, OPEN_LIMIT), "{name}");
    let long = vec![0; (1 << 14) + 1];
    let refused = v.seal_with(sealer, TYPE, &long, long.len() + 64).code;
    assert_eq!(
        (refused, v.left(sealer)),
        (PAYLOAD_LENGTH, SEAL_LIMIT),
        "{name}"
    );
    let short = v.record_len() - 1;
    let refused = v.seal_with(sealer, TYPE, CONTENT, short).code;
    assert_eq!((refused, v.left(sealer)), (TOO_SMALL, SEAL_LIMIT), "{name}");
    let refused = v.open_with(opener, &first, 1).code;
    assert_eq!((refused, v.left(opener)), (TOO_SMALL, OPEN_LIMIT), "{name}");
    let mut count = COUNT_NOT_WRITTEN;
    let refused = with_count_refused(|| (v.left)(sealer, &mut count));
    assert_eq!(
        (refused, count),
        (NOT_OPERATIONAL, COUNT_NOT_WRITTEN),
        "{name}: a refused count"
    );
    assert_eq!(v.left(sealer), SEAL_LIMIT, "{name}");

    let mut wrong = first;
    wrong[5] ^= 1;
    assert_eq!((v.open(opener, &wrong).code, v.left(opener)), (TAG, 0));
    assert_eq!(
        (v.open(opener, &wrong).code, v.left(opener)),
        (EXHAUSTED, 0)
    );
    (v.preset)(sealer, SEAL_LIMIT - 1);
    assert_eq!((v.seal(sealer).code, v.left(sealer)), (OK, 0), "{name}");
    assert_eq!((v.seal(sealer).code, v.left(sealer)), (EXHAUSTED, 0));
    (v.free)(sealer);
    (v.free)(opener);
}

/// Runs a count query with its one copy refused.
fn with_count_refused(call: impl FnOnce() -> c_int) -> c_int {
    WRITES_BEFORE_REFUSAL.set(Some(0));
    let rc = call();
    assert_eq!(WRITES_BEFORE_REFUSAL.replace(None), None);
    rc
}

fn free_zeroizes(v: &Version) {
    let name = v.name;
    for new in [v.new_seal, v.new_open] {
        let k = v.handle(new);
        let _ = last_freed_bytes_zero();
        let freed = WIPED_AND_FREED.get();
        let allocs = handle::LIVE_KEY_ALLOCS.get();
        let other = VERSIONS.iter().find(|o| o.name != name).unwrap();
        counting::watch(k.cast());
        (other.free)(k);
        assert_eq!(WIPED_AND_FREED.get(), freed, "{name}: by the other free");
        assert!(!(v.key_is_zero)(k), "{name}: by the other free");
        let wiped = oxicrypt_aes::seam::schedule_wipes();
        (v.free)(k);
        assert_eq!(counting::watched_was_zero(), Some(true), "{name}");
        // The key clears itself when it drops, and its schedule does too.
        assert_eq!(oxicrypt_aes::seam::schedule_wipes() - wiped, 2, "{name}");
        assert_eq!(last_freed_bytes_zero(), 1, "{name}");
        assert_eq!(WIPED_AND_FREED.get() - freed, 1, "{name}");
        assert_eq!(allocs - handle::LIVE_KEY_ALLOCS.get(), 1, "{name}");
    }
}

/// The exported seal and open refuse a length, a content type and a capacity
/// with the code the Rust key itself gives for them, and the refusal leaves
/// the key as it was, so a check made here and the Rust key's own never
/// disagree.
#[test]
fn tls_record_refusals_are_those_of_the_rust_key() {
    if !in_own_process("aes::record_tests::tls_record_refusals_are_those_of_the_rust_key") {
        return;
    }
    init();
    seal_refusals_13();
    seal_refusals_12();
    open_refusals(&VERSIONS[0], 17, |record, out| {
        let mut key = Tls13RecordKey::new();
        key.set_open_key(&KEY, &IV).unwrap();
        let result = key.open(record, out).map(|_| ());
        (result, key.records_left())
    });
    open_refusals(&VERSIONS[1], 24, |record, out| {
        let mut key = Tls12RecordKey::new();
        key.set_open_key(&KEY, IV.first_chunk().unwrap()).unwrap();
        let result = key.open(record, out).map(|_| ());
        (result, key.records_left())
    });
}

const SEAL_LENGTHS: [usize; 5] = [0, 1, 1 << 13, 1 << 14, (1 << 14) + 1];

/// Seals on the handle and on the Rust key in step, and requires the same
/// code, the same record and the same count.
fn seal_as_the_rust_key(
    v: &Version,
    k: Handle,
    (content_type, content, padding): (u8, &[u8], usize),
    seal: &mut dyn FnMut(&mut [u8]) -> RustAnswer<usize>,
) -> c_int {
    let need = content.len() + padding + v.overhead;
    let mut last = OK;
    for cap in [0, need - 1, need, need + 1] {
        let what = format!(
            "{}: type {content_type}, {} bytes, padding {padding}, {cap}",
            v.name,
            content.len()
        );
        let (mut out, mut written) = (vec![SENTINEL; cap], NOT_WRITTEN);
        let before = v.left(k);
        last = (v.seal)(k, content_type, content, padding, &mut out, &mut written);
        let mut rust_out = vec![SENTINEL; cap];
        let (result, left) = seal(&mut rust_out);
        assert_eq!(v.left(k), left, "{what}: the count");
        match result {
            Ok(len) => {
                assert_eq!((last, written), (OK, len), "{what}");
                assert_eq!(out, rust_out, "{what}");
            }
            Err(e) => {
                // The Rust key's one length mismatch is a short output, for
                // which C has a code of its own.
                let code = match R::from(e) {
                    R::LengthMismatch => TOO_SMALL,
                    code => code as c_int,
                };
                assert_eq!(last, code, "{what}");
                assert_eq!(left, before, "{what}: a number was taken");
                assert!(out.iter().all(|&b| b == SENTINEL), "{what}");
                assert_eq!(written, NOT_WRITTEN, "{what}");
            }
        }
    }
    last
}

fn seal_refusals_13() {
    let v = &VERSIONS[0];
    let k = v.handle(v.new_seal);
    let mut key = Tls13RecordKey::new();
    key.set_seal_key(&KEY, &IV).unwrap();
    let mut codes = Vec::new();
    for content_type in [0, TYPE] {
        for content_len in SEAL_LENGTHS {
            for padding in SEAL_LENGTHS {
                let content = vec![0x42; content_len];
                let args = (content_type, &content[..], padding);
                codes.push(seal_as_the_rust_key(v, k, args, &mut |out| {
                    let result = key.seal(content_type, &content, padding, out);
                    (result, key.records_left())
                }));
            }
        }
    }
    for code in [OK, INVALID, PAYLOAD_LENGTH] {
        assert!(codes.contains(&code), "no case returned {code}");
    }
    // The longest padding step 1 lets through reaches the check on its length.
    let padding = isize::MAX.unsigned_abs();
    let refused = key.seal(TYPE, CONTENT, padding, &mut [0; 64]).unwrap_err();
    assert_eq!(R::from(refused) as c_int, PAYLOAD_LENGTH);
    let (mut out, mut written, left) = ([SENTINEL; 64], NOT_WRITTEN, v.left(k));
    let code = (v.seal)(k, TYPE, CONTENT, padding, &mut out, &mut written);
    assert_eq!(code, PAYLOAD_LENGTH, "padding of SIZE_MAX / 2");
    assert_eq!(
        (out, written, v.left(k)),
        ([SENTINEL; 64], NOT_WRITTEN, left)
    );
    (v.free)(k);
}

fn seal_refusals_12() {
    let v = &VERSIONS[1];
    let k = v.handle(v.new_seal);
    let mut key = Tls12RecordKey::new();
    key.set_seal_key(&KEY, IV.first_chunk().unwrap()).unwrap();
    let mut codes = Vec::new();
    for content_type in [0, TYPE] {
        for content_len in SEAL_LENGTHS {
            let content = vec![0x42; content_len];
            let args = (content_type, &content[..], 0);
            codes.push(seal_as_the_rust_key(v, k, args, &mut |out| {
                let result = key.seal(content_type, &content, out);
                (result, key.records_left())
            }));
        }
    }
    for code in [OK, PAYLOAD_LENGTH] {
        assert!(codes.contains(&code), "no case returned {code}");
    }
    (v.free)(k);
}

/// Opens records of zeros whose length fields and lengths take every value on
/// a boundary, with a new key each time, `rust` opening on the Rust key.
fn open_refusals(v: &Version, least: usize, rust: fn(&[u8], &mut [u8]) -> RustAnswer<()>) {
    let greatest = (1 << 14) + least;
    let mut codes = Vec::new();
    for field in [
        0,
        1,
        least - 1,
        least,
        least + 1,
        greatest,
        greatest + 1,
        0xFFFF,
    ] {
        let len = 5 + field;
        for record_len in [0, 4, 5, 6, len - 1, len, len + 1] {
            let mut record = vec![0; record_len.max(5)];
            record[3..5].copy_from_slice(&u16::try_from(field).unwrap().to_be_bytes());
            record.truncate(record_len);
            let need = (field + v.type_len).saturating_sub(least);
            for cap in [0, need.saturating_sub(1), need, need + 1] {
                let what = format!("{}: field {field}, {record_len}, {cap}", v.name);
                let k = v.handle(v.new_open);
                let opened = v.open_with(k, &record, cap);
                let (result, left) = rust(&record, &mut vec![0; cap]);
                let mut code = R::from(result.unwrap_err()) as c_int;
                // The Rust key has one error for a wrong record length and
                // for a short output, and C has two codes: a record it takes
                // with room enough was refused for the output.
                let (roomy, _) = rust(&record, &mut vec![0; need]);
                if cap < need && R::from(roomy.unwrap_err()) == R::TagMismatch {
                    assert_eq!(code, R::LengthMismatch as c_int, "{what}");
                    code = TOO_SMALL;
                }
                assert_eq!(opened, opened_nothing(code, cap), "{what}");
                assert_eq!(v.left(k), left, "{what}: the count");
                let kept = if code == TAG { 0 } else { OPEN_LIMIT };
                assert_eq!(left, kept, "{what}: the key");
                codes.push(code);
                (v.free)(k);
            }
        }
    }
    let length = R::LengthMismatch as c_int;
    for code in [length, PAYLOAD_LENGTH, TOO_SMALL, TAG] {
        assert!(codes.contains(&code), "{}: no case for {code}", v.name);
    }
}

/// Where two threads that seal on one handle meet. Every access is `Relaxed`,
/// so the hold alone orders their uses of the key, and Miri reports a data
/// race when it does not.
struct Meeting {
    /// The rounds the two threads have come to, added up.
    arrived: AtomicUsize,
    /// The rounds in which a thread's first call has returned, added up.
    returned: AtomicUsize,
    /// The calls that have the hold now.
    holding: AtomicUsize,
    /// Whether two calls had the hold at once.
    together: AtomicBool,
}

impl Meeting {
    /// Waits until both threads have come to `round`, so that their calls
    /// start as one.
    fn start(&self, round: usize) {
        self.arrived.fetch_add(1, Relaxed);
        while self.arrived.load(Relaxed) < 2 * (round + 1) {
            core::hint::spin_loop();
        }
    }

    /// Keeps the hold until the other thread's first call of `round` has
    /// returned, or has the hold too.
    fn hold(&self, round: usize) {
        if self.holding.fetch_add(1, Relaxed) != 0 {
            self.together.store(true, Relaxed);
        }
        while self.returned.load(Relaxed) <= 2 * round && !self.together.load(Relaxed) {
            core::hint::spin_loop();
        }
        self.holding.fetch_sub(1, Relaxed);
    }
}

/// Makes one seal on `k` in each round, again after each 32.
fn seal_each_round(v: Version, k: Handle, meeting: &Arc<Meeting>, rounds: usize) -> Vec<Sealed> {
    let one_round = |round| {
        meeting.start(round);
        let at_hold = Arc::clone(meeting);
        AT_HOLD.set(Some(Box::new(move || at_hold.hold(round))));
        let mut made = v.seal(k);
        meeting.returned.fetch_add(1, Relaxed);
        while made.code == BUSY {
            core::hint::spin_loop();
            made = v.seal(k);
        }
        made
    };
    (0..rounds).map(one_round).collect()
}

/// Two threads seal on one handle, and their calls meet at the hold in every
/// round: one call has it while the other returns 32 and tries again. Every
/// record is under a sequence number of its own, so no two are the same, and
/// the count falls by one for each.
///
/// The calls of a round start together, and there are many rounds, because a
/// hold that is not taken in one step lets both in only when they come within
/// a few instructions of each other. Under Miri four rounds are enough: it
/// reports two uses of the key that the hold does not order, however far
/// apart they are.
#[test]
fn tls_record_two_sealers() {
    if !in_own_process("aes::record_tests::tls_record_two_sealers") {
        return;
    }
    init();
    let rounds = if cfg!(miri) { 4 } else { 5_000 };
    for v in VERSIONS {
        let k = v.handle(v.new_seal);
        let meeting = Arc::new(Meeting {
            arrived: AtomicUsize::new(0),
            returned: AtomicUsize::new(0),
            holding: AtomicUsize::new(0),
            together: AtomicBool::new(false),
        });
        let threads = [(); 2].map(|()| {
            let (k, meeting) = (Shared(k), Arc::clone(&meeting));
            std::thread::spawn(move || seal_each_round(v, { k }.0, &meeting, rounds))
        });
        let made: Vec<Sealed> = threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect();
        assert_eq!(made.len(), 2 * rounds, "{}", v.name);
        assert!(made.iter().all(|s| s.code == OK), "{}", v.name);
        let mut records: Vec<&[u8]> = made.iter().map(|s| &s.out[..]).collect();
        records.sort_unstable();
        records.dedup();
        assert_eq!(
            records.len(),
            made.len(),
            "{}: a number was used twice",
            v.name
        );
        let used = u64::try_from(made.len()).unwrap();
        assert_eq!(v.left(k), SEAL_LIMIT - used, "{}: the count", v.name);
        assert!(
            !meeting.together.load(Relaxed),
            "{}: two calls had the hold",
            v.name
        );
        (v.free)(k);
    }
}

/// A key handle's allocation as `handle` lays it out: 8 bytes of header, then
/// what the handle holds.
#[repr(C)]
struct Laid<K> {
    header: [u32; 2],
    key: K,
}

/// One AES handle type: a live handle, the size of its allocation, and a call
/// that takes the handle and writes to the output it is given.
struct Overlap {
    name: &'static str,
    handle: Handle,
    size: usize,
    call: Box<dyn Fn(*mut u8) -> c_int>,
}

/// An entry for each of the nine AES key handle types.
#[allow(
    clippy::cast_ptr_alignment,
    reason = "the functions take an output of any alignment"
)]
fn overlaps() -> [Overlap; 9] {
    const BLOCK: [u8; 16] = [0; 16];
    let mut xts_key = [1; 32];
    xts_key[16..].fill(2);
    let key = KEY.as_ptr();
    let input = BLOCK.as_ptr();
    let (mut gcm, mut ccm, mut cbc) = (null_mut(), null_mut(), null_mut());
    let (mut ctr, mut kw, mut cmac) = (null_mut(), null_mut(), null_mut());
    let mut xts = null_mut();
    // SAFETY: `key` is the 16 bytes of `KEY`, `xts_key` has 32, and each
    // handle is a writable local.
    let codes = unsafe {
        [
            oxi_aes_gcm_key_new(key, 16, &raw mut gcm),
            oxi_aes_ccm_key_new(key, 16, 16, &raw mut ccm),
            oxi_aes_cbc_key_new(key, 16, &raw mut cbc),
            oxi_aes_ctr_key_new(key, 16, &raw mut ctr),
            oxi_aes_kw_key_new(key, 16, &raw mut kw),
            oxi_aes_cmac_key_new(key, 16, 16, &raw mut cmac),
            oxi_aes_xts_key_new(xts_key.as_ptr(), 32, 16, &raw mut xts),
        ]
    };
    assert_eq!(codes, [OK; 7]);
    let entry = |name, handle, size, call| Overlap {
        name,
        handle,
        size,
        call,
    };
    let [v13, v12] = VERSIONS;
    let (tls13, tls12) = (v13.handle(v13.new_seal), v12.handle(v12.new_seal));
    // SAFETY, for every call below: the handle is live until the process
    // ends and one thread uses it, and `input` is 16 bytes that live as long.
    // The output is not valid for writes. Its caller makes each call in a
    // failed module, which refuses it before anything is written.
    [
        entry(
            "gcm",
            gcm.cast(),
            size_of::<Laid<GcmKey>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe { oxi_aes_gcm_key_invocations(gcm, out.cast()) }),
        ),
        entry(
            "ccm",
            ccm.cast(),
            size_of::<Laid<CcmKey>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe { oxi_aes_ccm_key_invocations(ccm, out.cast()) }),
        ),
        entry(
            "cbc",
            cbc.cast(),
            size_of::<Laid<CbcKey>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe { oxi_aes_cbc_encrypt(cbc, input, input, 16, out) }),
        ),
        entry(
            "ctr",
            ctr.cast(),
            size_of::<Laid<CtrKey>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe { oxi_aes_ctr(ctr, input, input, 16, out) }),
        ),
        entry(
            "kw",
            kw.cast(),
            size_of::<Laid<KwKey>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe { oxi_aes_kw_wrap(kw, input, 16, out) }),
        ),
        entry(
            "cmac",
            cmac.cast(),
            size_of::<Laid<CmacKey>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe { oxi_aes_cmac(cmac, input, 16, out) }),
        ),
        entry(
            "xts",
            xts.cast(),
            size_of::<Laid<XtsKey>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe { oxi_aes_xts_encrypt(xts, input, input, 16, out) }),
        ),
        entry(
            "tls13",
            tls13,
            size_of::<Laid<Tls13Slot>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe {
                oxi_aes_tls13_key_records_left(tls13.cast(), out.cast())
            }),
        ),
        entry(
            "tls12",
            tls12,
            size_of::<Laid<Tls12Slot>>(),
            // SAFETY: as stated above the table.
            Box::new(move |out| unsafe {
                oxi_aes_tls12_key_records_left(tls12.cast(), out.cast())
            }),
        ),
    ]
}

/// The ranges a call is held to cover their whole length. An output that
/// shares one byte with the handle, the last, returns 5 for each AES handle
/// type, and so do an output that shares only the last byte of `written`, and
/// a count whose last byte is the first of the handle. One byte further there
/// is no overlap.
///
/// The module has failed, so a call whose ranges are accepted returns 1 and
/// touches none of them.
#[test]
#[allow(
    clippy::cast_ptr_alignment,
    reason = "the functions take an output of any alignment"
)]
fn tls_record_ranges_cover_their_last_byte() {
    if !in_own_process("aes::record_tests::tls_record_ranges_cover_their_last_byte") {
        return;
    }
    init();
    let handles = overlaps();
    let keys = VERSIONS.map(|v| (v, v.handle(v.new_seal), v.handle(v.new_open)));
    let record = [0; 64];
    oxicrypt_module::enter_error_state("a module that writes no output");

    for o in handles {
        let last = o.handle.cast::<u8>().wrapping_add(o.size - 1);
        let codes = [last, last.wrapping_add(1)].map(&o.call);
        assert_eq!(codes, [INVALID, NOT_OPERATIONAL], "{}", o.name);
    }
    for (v, sealer, opener) in keys {
        // `written` at the start of `words`, and an output from its last byte.
        let mut words = [0_u64; 16];
        let mut content_type = 0;
        let start = words.as_mut_ptr().cast::<u8>();
        let written = start.cast::<usize>();
        let word = size_of::<usize>();
        let outputs = [start.wrapping_add(word - 1), start.wrapping_add(word)];
        let (content, len) = (CONTENT.as_ptr(), CONTENT.len());
        let ty = &raw mut content_type;
        let is_13 = v.type_len == 1;
        // SAFETY: the handles are live and one thread uses them, `content`
        // and `record` are valid for the stated lengths, and the 64 bytes
        // from each output lie in `words`.
        let sealed = outputs.map(|out| unsafe {
            if is_13 {
                oxi_aes_tls13_seal(sealer.cast(), TYPE, content, len, 0, out, 64, written)
            } else {
                oxi_aes_tls12_seal(sealer.cast(), TYPE, content, len, out, 64, written)
            }
        });
        assert_eq!(sealed, [INVALID, NOT_OPERATIONAL], "{}: a seal", v.name);
        // SAFETY: as for the seal.
        let opened = outputs.map(|out| unsafe {
            if is_13 {
                oxi_aes_tls13_open(opener.cast(), record.as_ptr(), 64, out, 64, ty, written)
            } else {
                oxi_aes_tls12_open(opener.cast(), record.as_ptr(), 64, out, 64, ty, written)
            }
        });
        assert_eq!(opened, [INVALID, NOT_OPERATIONAL], "{}: an open", v.name);

        let counts = [7, 8].map(|before| {
            let out = sealer.cast::<u8>().wrapping_sub(before).cast::<u64>();
            // SAFETY: the handle is live. `out` is not valid for writes: the
            // failed module refuses the call before it writes.
            unsafe {
                if is_13 {
                    oxi_aes_tls13_key_records_left(sealer.cast(), out)
                } else {
                    oxi_aes_tls12_key_records_left(sealer.cast(), out)
                }
            }
        });
        assert_eq!(counts, [INVALID, NOT_OPERATIONAL], "{}: a count", v.name);
    }
}

/// `skip_bytes` reaches the Rust key as it was given: a record with a wrong
/// tag leaves the key open while its body is no longer than that, for a value
/// above 32 bits too, and closes it when the body is one byte longer.
#[test]
fn tls_record_skip_bytes_are_exact() {
    if !in_own_process("aes::record_tests::tls_record_skip_bytes_are_exact") {
        return;
    }
    init();
    let v = &VERSIONS[0];
    let [mut wrong, _] = v.records();
    *wrong.last_mut().unwrap() ^= 1;
    let body = u64::try_from(wrong.len() - 5).unwrap();
    for (skip, left) in [(1 << 32, OPEN_LIMIT), (body, OPEN_LIMIT), (body - 1, 0)] {
        let mut k: Handle = null_mut();
        // SAFETY: `KEY` and `IV` have the lengths the constructor reads, and
        // `k` is a writable local.
        let rc = unsafe {
            oxi_aes_tls13_open_key_new(KEY.as_ptr(), 16, IV.as_ptr(), skip, (&raw mut k).cast())
        };
        assert_eq!(rc, OK);
        assert_eq!(v.open(k, &wrong).code, TAG, "skip_bytes {skip}");
        assert_eq!(v.left(k), left, "skip_bytes {skip}");
        (v.free)(k);
    }
}

/// Whether a free of `k` zeroizes the key, its schedule and the whole
/// allocation, and releases it.
#[cfg(unix)]
fn free_wipes(v: &Version, k: Handle) -> bool {
    let _ = last_freed_bytes_zero();
    let (freed, allocs) = (WIPED_AND_FREED.get(), handle::LIVE_KEY_ALLOCS.get());
    let wipes = oxicrypt_aes::seam::schedule_wipes();
    counting::watch(k.cast());
    (v.free)(k);
    counting::watched_was_zero() == Some(true)
        && last_freed_bytes_zero() == 1
        && oxicrypt_aes::seam::schedule_wipes() - wipes == 2
        && WIPED_AND_FREED.get() - freed == 1
        && allocs - handle::LIVE_KEY_ALLOCS.get() == 1
}

/// `_key_free` zeroizes and releases a handle after the module has failed,
/// and in a forked child, which every other call refuses the handle.
#[cfg(unix)]
#[test]
fn tls_record_free_after_a_failure_or_a_fork() {
    unsafe extern "C" {
        safe fn fork() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        safe fn _exit(code: c_int) -> !;
    }
    let name = "aes::record_tests::tls_record_free_after_a_failure_or_a_fork";
    let Some(case) = case_in_own_process(name, &["failed module", "forked child"]) else {
        return;
    };
    init();
    let keys = VERSIONS.map(|v| [v.new_seal, v.new_open].map(|new| (v, v.handle(new))));
    if case == "failed module" {
        oxicrypt_module::enter_error_state("a failure before a free");
        for (v, k) in keys.into_iter().flatten() {
            assert_eq!(v.seal(k).code, NOT_OPERATIONAL, "{}", v.name);
            assert!(free_wipes(&v, k), "{}", v.name);
        }
        return;
    }
    for (v, k) in keys.into_iter().flatten() {
        let pid = fork();
        if pid == 0 {
            let refused = v.seal(k).code == INVALID;
            _exit(match (refused, free_wipes(&v, k)) {
                (true, true) => 0,
                (true, false) => 1,
                (false, _) => 2,
            });
        }
        let mut status = -1;
        // SAFETY: `status` is a writable local.
        assert_eq!(unsafe { waitpid(pid, &raw mut status, 0) }, pid);
        // The status of a child that exited is its code times 256.
        assert_eq!(status, 0, "{}: the child", v.name);
        assert!(free_wipes(&v, k), "{}: the parent", v.name);
    }
}

/// A module that fails while a record is sealed or opened returns 1, in place
/// of 255 for the seal and of 22 for the open of a wrong tag, and writes
/// nothing.
#[test]
fn tls_record_module_fails_during_a_call() {
    const CASES: [&str; 4] = [
        "TLS 1.3 seal",
        "TLS 1.3 open",
        "TLS 1.2 seal",
        "TLS 1.2 open",
    ];
    let name = "aes::record_tests::tls_record_module_fails_during_a_call";
    let Some(case) = case_in_own_process(name, &CASES) else {
        return;
    };
    init();
    let v = VERSIONS.iter().find(|v| case.starts_with(v.name)).unwrap();
    let [mut wrong, _] = v.records();
    *wrong.last_mut().unwrap() ^= 1;
    if case.ends_with("seal") {
        let k = v.handle(v.new_seal);
        fail_at(FailurePoint::Computed, 0);
        let want = sealed_nothing(NOT_OPERATIONAL, v.record_len() + 3);
        assert_eq!(v.seal(k), want, "{case}");
    } else {
        // The control: the record is refused for its tag.
        let k = v.handle(v.new_open);
        assert_eq!(v.open(k, &wrong).code, TAG, "{case}");
        let k = v.handle(v.new_open);
        fail_at(FailurePoint::Computed, 0);
        let cap = CONTENT.len() + v.type_len + 3;
        assert_eq!(
            v.open(k, &wrong),
            opened_nothing(NOT_OPERATIONAL, cap),
            "{case}"
        );
    }
}

/// A closed or exhausted key, and a handle of the other direction, are
/// refused before a byte of the record is read. The records here are at
/// addresses no process maps.
#[cfg(target_pointer_width = "64")]
#[test]
fn tls_record_refused_before_the_record_is_read() {
    if !in_own_process("aes::record_tests::tls_record_refused_before_the_record_is_read") {
        return;
    }
    init();
    for v in &VERSIONS {
        let record: *mut u8 = without_provenance_mut(1 << 63);
        let mut out = [SENTINEL; 64];
        let (mut content_type, mut written) = (SENTINEL, NOT_WRITTEN);
        let mut open = |k: Handle| {
            let (to, cap) = (out.as_mut_ptr(), out.len());
            // SAFETY: `k` is a live handle of the version `v` names and the
            // outputs are locals of the stated lengths. `record` is not valid
            // for reads: the call is refused before it would be read.
            unsafe {
                if v.type_len == 1 {
                    let (ty, n) = (&raw mut content_type, &raw mut written);
                    oxi_aes_tls13_open(k.cast(), record, 64, to, cap, ty, n)
                } else {
                    let (ty, n) = (&raw mut content_type, &raw mut written);
                    oxi_aes_tls12_open(k.cast(), record, 64, to, cap, ty, n)
                }
            }
        };
        let (sealer, opener) = (v.handle(v.new_seal), v.handle(v.new_open));
        assert_eq!(open(sealer), INVALID, "{}: a seal key", v.name);
        (v.preset)(opener, OPEN_LIMIT);
        assert_eq!(open(opener), EXHAUSTED, "{}: at its limit", v.name);
        (v.preset)(opener, 0);
        let garbage = vec![0; v.record_len()];
        let mut garbage_with_length = garbage;
        garbage_with_length[4] = u8::try_from(v.record_len() - 5).unwrap();
        assert_eq!(v.open(opener, &garbage_with_length).code, TAG);
        assert_eq!(open(opener), EXHAUSTED, "{}: closed", v.name);
        assert_eq!((content_type, written), (SENTINEL, NOT_WRITTEN));
        assert_eq!(out, [SENTINEL; 64]);
        (v.free)(sealer);
        (v.free)(opener);
    }
}
