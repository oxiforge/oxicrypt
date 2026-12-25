//! A TLS record key that a forked child inherits is refused there, in both
//! directions, until the child sets it anew, and the parent's key continues
//! at its own sequence number. The child would otherwise seal under the IVs
//! its parent uses.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

#[path = "record_keys/mod.rs"]
mod record_keys;
#[path = "record_keys/start.rs"]
mod start;

use core::ffi::c_int;
use oxicrypt_aes::{ModeError, Tls12RecordKey, Tls13RecordKey};
use oxicrypt_module::{AlgorithmProfile, Error};
use record_keys::{KEY128, KEY256, RecordKey, SENTINEL, UNUSABLE, wrong_tag};
use start::{isolated_case, start};

unsafe extern "C" {
    fn fork() -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

/// Runs `body` in a forked child and returns whether it returned `true`.
fn in_forked_child(body: impl FnOnce() -> bool) -> bool {
    // SAFETY: the child runs `body` on the one thread it has and leaves with
    // `_exit`, so it returns into nothing of the parent's.
    let child = unsafe { fork() };
    if child == 0 {
        let passed = body();
        // SAFETY: ends the child without the parent's exit handlers.
        unsafe { _exit(c_int::from(!passed)) }
    }
    assert!(child > 0, "fork failed");
    let mut status = -1;
    // SAFETY: `status` is a live `c_int` and `child` this process's child.
    let waited = unsafe { waitpid(child, &raw mut status, 0) };
    assert_eq!(waited, child);
    status == 0
}

/// Whether both keys refuse a well-formed call as a key of another process,
/// leave the output as it was and keep their count. The child asserts
/// nothing, since a panic there would unwind into the parent's test.
fn refused_here<K: RecordKey>(sealing: &mut K, opening: &mut K, record: &[u8]) -> bool {
    let mut out = [SENTINEL; 64];
    let left = [sealing.left(), opening.left()];
    sealing.seal_record(b"child", &mut out) == Err(UNUSABLE)
        && opening.open_record(record, &mut out) == Err(UNUSABLE)
        && out == [SENTINEL; 64]
        && [sealing.left(), opening.left()] == left
}

/// Whether every setter refuses a key of 15 bytes on both keys.
fn setters_refuse<K: RecordKey>(sealing: &mut K, opening: &mut K) -> bool {
    K::SETTERS.iter().all(|(_, set)| {
        [&mut *sealing, &mut *opening]
            .into_iter()
            .all(|key| set(key, &[0; 15]) == Err(Error::InvalidInput))
    })
}

/// Whether both keys, set anew by this process, carry a record.
fn set_here<K: RecordKey>(sealing: &mut K, opening: &mut K) -> bool {
    let (mut record, mut out) = ([0; 64], [0; 64]);
    sealing.set_seal(&KEY256).is_ok()
        && opening.set_open(&KEY256).is_ok()
        && sealing
            .seal_record(b"child", &mut record)
            .and_then(|len| opening.open_record(record.get(..len).unwrap(), &mut out))
            .is_ok()
}

fn forked<K: RecordKey>() {
    let mut sealing = K::sealing(&KEY128);
    let mut opening = K::opening(&KEY128);
    let first = sealing.next_record(b"first");
    assert_eq!(opening.content_of(&first).unwrap(), b"first");
    // A copy of the parent's sealing key, to know the next record without
    // moving either key.
    let mut twin = K::sealing(&KEY128);
    twin.next_record(b"first");
    let second = twin.next_record(b"second");

    assert!(
        in_forked_child(|| refused_here(&mut sealing, &mut opening, &second)),
        "{}: an inherited key was not refused",
        K::NAME
    );
    // A refused setter does not make an inherited key the child's.
    assert!(
        in_forked_child(|| {
            setters_refuse(&mut sealing, &mut opening)
                && refused_here(&mut sealing, &mut opening, &second)
        }),
        "{}: an inherited key was not refused after a refused setter",
        K::NAME
    );
    // The process comes before the end of the key and before the record.
    let mut closed = K::opening(&KEY128);
    let refused = closed.content_of(&wrong_tag(&first));
    assert_eq!(refused, Err(ModeError::TagMismatch));
    assert!(
        in_forked_child(|| {
            [&first[..], &[]]
                .iter()
                .all(|record| closed.open_record(record, &mut [0; 64]) == Err(UNUSABLE))
        }),
        "{}: an inherited closed key gave another answer",
        K::NAME
    );
    // A key the child sets is its own, one it inherited included.
    assert!(
        in_forked_child(|| set_here(&mut K::default(), &mut K::default())),
        "{}: a key set in the child was refused",
        K::NAME
    );
    assert!(
        in_forked_child(|| set_here(&mut sealing, &mut opening)),
        "{}: an inherited key set in the child was refused",
        K::NAME
    );

    assert_eq!(sealing.next_record(b"second"), second, "{}", K::NAME);
    assert_eq!(opening.content_of(&second).unwrap(), b"second");
}

#[test]
#[cfg_attr(miri, ignore = "Miri does not fork")]
fn record_key_fork() {
    let cases: [(&str, fn()); 2] = [
        (Tls13RecordKey::NAME, forked::<Tls13RecordKey>),
        (Tls12RecordKey::NAME, forked::<Tls12RecordKey>),
    ];
    for (case, forked) in cases {
        isolated_case(module_path!(), "record_key_fork", case, || {
            start(AlgorithmProfile::Unrestricted);
            forked();
        });
    }
}
