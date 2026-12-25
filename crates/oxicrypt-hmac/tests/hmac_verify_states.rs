//! `Hmac::verify` and `Hmac::verify_in_place` against the module state. A
//! call refused at its entry compresses and compares nothing. A module that
//! fails after the comparison gives its refusal in place of either answer.
//! `verify_in_place` leaves the object zeroized and refused whatever it
//! returns, and an object refused at entry keeps that refusal.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "macs/mod.rs"]
mod common;

use common::{
    Check, FAILED, Mac, REFUSING, UNSIGNED_TEST_BINARY, changed_at, each_mac, ensure_initialized,
    enter, fed, isolated, isolated_case,
};
use oxicrypt_hmac::MacError;
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
    seam as comparison,
};
use oxicrypt_sha::seam::{Checkpoint, Wipe, all_calls, fail_module_at, wipes};
use std::sync::Mutex;

type Answer = Result<(), MacError>;

/// The two functions by name, `verify_in_place` with a read of the object
/// where it lies after the call.
fn forms<T: Mac>() -> [(&'static str, Check<T>); 2] {
    [
        ("verify", T::check),
        ("verify_in_place", |mut object, mac| {
            let answer = object.check_in_place(mac);
            assert!(object.reads_zero(), "{} after {answer:?}", T::NAME);
            assert_eq!(object.phase_name(), "refused", "{}", T::NAME);
            answer
        }),
    ]
}

/// The compressions, the comparisons and the wipes of a computed MAC that
/// `call` makes, with its answer.
fn observed(call: impl FnOnce() -> Answer) -> (Answer, [u64; 3]) {
    let counted = || [all_calls(), comparison::wipes(), wipes(Wipe::ComputedMac)];
    let [compressed, compared, wiped] = counted();
    let answer = call();
    let after = counted();
    (
        answer,
        [after[0] - compressed, after[1] - compared, after[2] - wiped],
    )
}

const fn refusal(current: State) -> Answer {
    Err(MacError::Module(Error::NotOperational { current }))
}

// ----- the release check -----

/// Fails the module between the comparison and the release check, once for
/// each function, over the right MAC or a wrong one.
fn failure_replaces<T: Mac>(name: &str, right: bool, count: &mut usize) {
    for (form, verify) in forms::<T>() {
        isolated_case(module_path!(), name, &format!("{} {form}", T::NAME), || {
            ensure_initialized();
            let (mac, answer) = if right {
                (T::VECTOR[2].to_vec(), Ok(()))
            } else {
                (changed_at::<T>(T::LEN - 1), Err(MacError::Mismatch))
            };
            // Unarmed, the same call answers: the refusal below is the
            // fault's.
            let object = fed::<T>();
            let (unarmed, work) = observed(|| verify(object, &mac));
            assert_eq!(unarmed, answer);
            assert!(work[0] > 0);
            assert_eq!(work[1..], [1, 1]);

            let object = fed::<T>();
            fail_module_at(Checkpoint::Release);
            // The refused call made its one comparison, so it made it before
            // the release check that refused.
            assert_eq!(
                observed(|| verify(object, &mac)),
                (Err(MacError::Module(FAILED)), work)
            );
        });
        *count += 1;
    }
}

#[test]
fn failure_after_the_comparison_replaces_the_right_mac() {
    let name = "failure_after_the_comparison_replaces_the_right_mac";
    let mut count = 0;
    each_mac!(failure_replaces(name, true, &mut count));
    assert_eq!(count, 2 * 11);
}

#[test]
fn failure_after_the_comparison_replaces_a_wrong_mac() {
    let name = "failure_after_the_comparison_replaces_a_wrong_mac";
    let mut count = 0;
    each_mac!(failure_replaces(name, false, &mut count));
    assert_eq!(count, 2 * 11);
}

// ----- the entry check -----

/// Requires each function to refuse its one of `objects`, before any work,
/// for the module state `current`.
fn assert_refused<T: Mac>(objects: [T; 2], current: State) {
    for ((form, verify), object) in forms::<T>().into_iter().zip(objects) {
        assert_eq!(
            observed(|| verify(object, T::VECTOR[2])),
            (refusal(current), [0; 3]),
            "{} {form}",
            T::NAME
        );
    }
}

fn unkeyed_refused<T: Mac>(current: State) {
    assert_refused([T::unkeyed(), T::unkeyed()], current);
}

type Later = Vec<Box<dyn FnOnce()>>;

/// Two keyed objects, each checked once the module has failed.
fn queue<T: Mac + 'static>(later: &mut Later) {
    let objects = [fed::<T>(), fed::<T>()];
    assert!(objects.iter().all(|object| !object.reads_zero()));
    later.push(Box::new(move || assert_refused(objects, State::Error)));
}

#[test]
fn verify_refuses_at_entry() {
    let name = "verify_refuses_at_entry";
    for (case, state) in REFUSING {
        isolated_case(module_path!(), name, case, || {
            enter(state);
            assert_eq!(each_mac!(unkeyed_refused(state)), 11);
        });
    }
    isolated_case(module_path!(), name, "keyed", || {
        ensure_initialized();
        let mut later = Later::new();
        assert_eq!(each_mac!(queue(&mut later)), 11);
        enter_error_state("test");
        for check in later {
            check();
        }
    });
}

/// On the thread that runs the self-tests the entry check admits the call and
/// the release check refuses it. On another thread the entry check refuses,
/// and one object it refused is kept for a call once the module is
/// operational.
fn refused_in_self_test<T: Mac + Send + 'static>() {
    for (form, verify) in forms::<T>() {
        let object = fed::<T>();
        let (answer, work) = observed(|| verify(object, T::VECTOR[2]));
        assert_eq!(answer, refusal(State::SelfTest), "{} {form}", T::NAME);
        assert_eq!(work[1..], [1, 1], "{} {form}", T::NAME);
    }
    let objects = [fed::<T>(), fed::<T>()];
    let mut kept = fed::<T>();
    std::thread::spawn(move || {
        assert_refused(objects, State::SelfTest);
        let answer = kept.check_in_place(T::VECTOR[2]);
        assert_eq!(answer, refusal(State::SelfTest), "{}", T::NAME);
        KEPT.lock().unwrap().push(Box::new(move || {
            let later = kept.check_in_place(T::VECTOR[2]);
            assert_eq!(later, answer, "{}", T::NAME);
        }));
    })
    .join()
    .unwrap();
}

/// A later call on each object `verify_in_place` refused at entry. It
/// requires the refusal the object keeps.
static KEPT: Mutex<Vec<Box<dyn FnOnce() + Send>>> = Mutex::new(Vec::new());

fn refuse_in_self_test() -> Result<(), SelfTestFailure> {
    match each_mac!(refused_in_self_test()) {
        11 => Ok(()),
        _ => Err(SelfTestFailure),
    }
}

#[test]
fn verify_refuses_during_the_self_tests() {
    let name = "verify_refuses_during_the_self_tests";
    isolated(module_path!(), name, || {
        initialize_with_tests(
            UNSIGNED_TEST_BINARY,
            &[KatEntry {
                name: "verify in SelfTest",
                run: refuse_in_self_test,
            }],
        )
        .unwrap();
        let kept = std::mem::take(&mut *KEPT.lock().unwrap());
        assert_eq!(kept.len(), 11);
        for later in kept {
            later();
        }
    });
}

// ----- the object in place -----

/// Reads one object where it lies before and after a call that gives
/// `answer`.
fn read_in_place<T: Mac>(mac: &[u8], answer: Answer) {
    let mut object = fed::<T>();
    assert_eq!(object.phase_name(), "keyed", "{}", T::NAME);
    assert!(!object.reads_zero(), "{}", T::NAME);
    assert_eq!(object.check_in_place(mac), answer, "{}", T::NAME);
    assert_eq!(object.phase_name(), "refused", "{} {answer:?}", T::NAME);
    assert!(object.reads_zero(), "{} {answer:?}", T::NAME);
}

fn read_after_each_answer<T: Mac>(count: &mut usize) {
    let name = "verify_in_place_ends_the_object_after_each_answer";
    isolated_case(module_path!(), name, T::NAME, || {
        ensure_initialized();
        read_in_place::<T>(T::VECTOR[2], Ok(()));
        read_in_place::<T>(&changed_at::<T>(0), Err(MacError::Mismatch));
        fail_module_at(Checkpoint::Release);
        read_in_place::<T>(T::VECTOR[2], Err(MacError::Module(FAILED)));
    });
    *count += 1;
}

#[test]
fn verify_in_place_ends_the_object_after_each_answer() {
    let mut count = 0;
    each_mac!(read_after_each_answer(&mut count));
    assert_eq!(count, 11);
}
