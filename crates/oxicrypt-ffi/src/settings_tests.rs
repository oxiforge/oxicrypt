//! Tests of the acceleration setting and of the implementation list in the C
//! interface.
//!
//! The tests over a list of more than one implementation build it here and
//! pass it to the bodies of `oxi_implementation_count` and
//! `oxi_implementation_info`; the others read the module's own list, whatever
//! its length.

#![allow(clippy::panic, clippy::expect_used)]

use core::ffi::{CStr, c_char, c_int};
use core::mem::MaybeUninit;
use core::ptr;

use oxicrypt_module::{
    Acceleration, AlgorithmProfile, Implementation, KatEntry, State, implementation_status,
};

use crate::test_process::in_own_process;
use crate::{
    R, implementation_count_in, implementation_info_in, implementation_lists,
    oxi_active_acceleration, oxi_active_profile, oxi_implementation_count, oxi_implementation_info,
    oxi_init, oxi_init_accel, power_up,
};

/// Stands in for the pre-operational integrity test, which cannot pass in
/// an unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

const fn entry(
    algorithm: &'static CStr,
    name: &'static CStr,
    accelerated: bool,
    tested: fn() -> bool,
) -> Implementation {
    Implementation {
        algorithm,
        name,
        accelerated,
        tested,
        self_test: "a self-test",
    }
}

/// Two slices: an operation with two tested accelerated implementations, and
/// one whose only accelerated implementation is not tested.
///
/// A static, because `matches_rust` compares the addresses of its strings,
/// which may differ between two uses of a constant.
static LISTS: &[&[Implementation]] = &[
    &[
        entry(c"one", c"one-a", true, || true),
        entry(c"one", c"one-b", true, || true),
        entry(c"one", c"portable", false, || true),
    ],
    &[
        entry(c"two", c"two-a", true, || false),
        entry(c"two", c"portable", false, || true),
    ],
];

const LISTED: usize = 5;

/// The three targets of `oxi_implementation_info`, holding values no call
/// writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Targets {
    algorithm: *const c_char,
    name: *const c_char,
    status: c_int,
}

const UNTOUCHED: Targets = Targets {
    algorithm: ptr::without_provenance(0x5a50),
    name: ptr::without_provenance(0x5a60),
    status: 0x5a5a,
};

/// Calls `f` on fresh targets, with NULL for each target `null` names.
fn call(
    null: [bool; 3],
    f: impl FnOnce(*mut *const c_char, *mut *const c_char, *mut c_int) -> c_int,
) -> (c_int, Targets) {
    let mut t = UNTOUCHED;
    let [no_algorithm, no_name, no_status] = null;
    let code = f(
        if no_algorithm {
            ptr::null_mut()
        } else {
            &raw mut t.algorithm
        },
        if no_name {
            ptr::null_mut()
        } else {
            &raw mut t.name
        },
        if no_status {
            ptr::null_mut()
        } else {
            &raw mut t.status
        },
    );
    (code, t)
}

fn exported(index: usize, null: [bool; 3]) -> (c_int, Targets) {
    call(null, |algorithm, name, status| {
        // SAFETY: each pointer is NULL or that of a live local of its type.
        unsafe { oxi_implementation_info(index, algorithm, name, status) }
    })
}

fn over_the_test_list(index: usize, null: [bool; 3]) -> (c_int, Targets) {
    call(null, |algorithm, name, status| {
        // SAFETY: as in `exported`.
        unsafe { implementation_info_in(LISTS, index, algorithm, name, status) }
    })
}

/// Every combination of NULL targets but the one with none.
fn null_combinations() -> impl Iterator<Item = [bool; 3]> {
    (1u8..8).map(|bits| [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0])
}

/// A code out of range is refused before anything is initialised, whichever
/// argument holds it.
#[test]
fn argument_codes_refused_before_initialisation() {
    if !in_own_process("settings_tests::argument_codes_refused_before_initialisation") {
        return;
    }
    for (profile, acceleration) in [(4, 2), (4, 0), (-1, 1), (0, 2), (3, -1), (0, c_int::MAX)] {
        assert_eq!(
            oxi_init_accel(profile, acceleration),
            R::InvalidInput as c_int,
            "oxi_init_accel({profile}, {acceleration})"
        );
        assert_eq!(oxicrypt_module::state(), State::PowerOff);
        assert_eq!(oxi_active_acceleration(), 0);
        assert_eq!(oxi_active_profile(), 0);
    }
    assert_eq!(oxi_init(4), R::InvalidInput as c_int);
    assert_eq!(oxicrypt_module::state(), State::PowerOff);
}

/// In the power-off state: a NULL is refused before the index is read, an
/// index past the list before the state is, and nothing is written.
#[test]
fn info_checks_in_order_and_writes_nothing_on_refusal() {
    if !in_own_process("settings_tests::info_checks_in_order_and_writes_nothing_on_refusal") {
        return;
    }
    let count = oxi_implementation_count();
    for null in null_combinations() {
        for index in [0, count, usize::MAX] {
            assert_eq!(
                exported(index, null),
                (R::NullPointer as c_int, UNTOUCHED),
                "{index} {null:?}"
            );
        }
        for index in [0, LISTED, usize::MAX] {
            assert_eq!(
                over_the_test_list(index, null),
                (R::NullPointer as c_int, UNTOUCHED),
                "{index} {null:?}"
            );
        }
    }
    for index in [count, usize::MAX] {
        assert_eq!(
            exported(index, [false; 3]),
            (R::InvalidInput as c_int, UNTOUCHED)
        );
    }
    for index in [LISTED, usize::MAX] {
        assert_eq!(
            over_the_test_list(index, [false; 3]),
            (R::InvalidInput as c_int, UNTOUCHED)
        );
    }
    for index in 0..count {
        assert_eq!(
            exported(index, [false; 3]),
            (R::NotOperational as c_int, UNTOUCHED)
        );
    }
    for index in 0..LISTED {
        assert_eq!(
            over_the_test_list(index, [false; 3]),
            (R::NotOperational as c_int, UNTOUCHED)
        );
    }
}

#[test]
fn implementation_count_is_the_sum_of_the_lists() {
    let sum: usize = power_up::IMPLEMENTATIONS.iter().map(|l| l.len()).sum();
    assert_eq!(oxi_implementation_count(), sum);
    assert_eq!(implementation_count_in(LISTS), LISTED);
}

/// Calls the body of `oxi_implementation_info` over the test list with
/// targets no value was ever written to.
fn into_uninitialized(
    index: usize,
) -> (
    c_int,
    MaybeUninit<*const c_char>,
    MaybeUninit<*const c_char>,
    MaybeUninit<c_int>,
) {
    let mut algorithm = MaybeUninit::uninit();
    let mut name = MaybeUninit::uninit();
    let mut status = MaybeUninit::uninit();
    // SAFETY: each pointer is that of a live local, aligned and valid for a
    // write of its type. The function's contract does not require the
    // target to be initialised.
    let code = unsafe {
        implementation_info_in(
            LISTS,
            index,
            algorithm.as_mut_ptr(),
            name.as_mut_ptr(),
            status.as_mut_ptr(),
        )
    };
    (code, algorithm, name, status)
}

/// A refused call reads no target. Only Miri can see such a read.
#[test]
fn info_refusal_leaves_uninitialized_targets_unread() {
    if !in_own_process("settings_tests::info_refusal_leaves_uninitialized_targets_unread") {
        return;
    }
    assert_eq!(into_uninitialized(0).0, R::NotOperational as c_int);
    assert_eq!(into_uninitialized(LISTED).0, R::InvalidInput as c_int);
}

/// A call that succeeds writes each target without reading it, and leaves
/// all three initialised. Only Miri can see such a read.
#[test]
fn info_success_initializes_uninitialized_targets() {
    if !in_own_process("settings_tests::info_success_initializes_uninitialized_targets") {
        return;
    }
    oxicrypt_module::initialize_with(
        UNSIGNED_TEST_BINARY,
        &[],
        AlgorithmProfile::Unrestricted,
        Acceleration::On,
    )
    .expect("the module initialises");
    let (code, algorithm, name, status) = into_uninitialized(0);
    assert_eq!(code, R::Ok as c_int);
    // SAFETY: on code 0 the function has written all three targets, the
    // first two with pointers to NUL-terminated static strings.
    let (algorithm, name, status) = unsafe {
        (
            CStr::from_ptr(algorithm.assume_init()),
            CStr::from_ptr(name.assume_init()),
            status.assume_init(),
        )
    };
    assert_eq!((algorithm, name, status), (c"one", c"one-a", 2));
}

/// Compares `info` at each index with the entry at that place in `lists`:
/// the strings by address, the status with `implementation_status`.
/// Returns the statuses.
fn matches_rust(
    lists: &[&[Implementation]],
    info: fn(usize, [bool; 3]) -> (c_int, Targets),
) -> Vec<c_int> {
    lists
        .iter()
        .flat_map(|list| list.iter().map(move |entry| (*list, entry)))
        .enumerate()
        .map(|(index, (list, entry))| {
            let (code, targets) = info(index, [false; 3]);
            assert_eq!(code, R::Ok as c_int, "index {index}");
            let status = implementation_status(list, entry).expect("the module is operational");
            assert_eq!(
                targets,
                Targets {
                    algorithm: entry.algorithm.as_ptr(),
                    name: entry.name.as_ptr(),
                    status: status as c_int,
                },
                "index {index}"
            );
            targets.status
        })
        .collect()
}

#[test]
fn implementation_info_matches_rust() {
    if !in_own_process("settings_tests::implementation_info_matches_rust") {
        return;
    }
    oxicrypt_module::initialize_with(
        UNSIGNED_TEST_BINARY,
        &[],
        AlgorithmProfile::Unrestricted,
        Acceleration::On,
    )
    .expect("the module initialises");
    assert_eq!(oxi_active_acceleration(), 1);
    assert_eq!(matches_rust(LISTS, over_the_test_list), [2, 1, 1, 0, 2]);
    let count = matches_rust(implementation_lists(), exported).len();
    assert!(count > 0);
    assert_eq!(count, oxi_implementation_count());
}

/// No two accelerated entries of the module's lists share a name, which is
/// what `OXI_REQUIRE_ACCEL` tells them apart by.
#[test]
fn implementation_names_are_unique() {
    let mut names: Vec<&CStr> = power_up::IMPLEMENTATIONS
        .iter()
        .flat_map(|list| list.iter())
        .filter(|entry| entry.accelerated)
        .map(|entry| entry.name)
        .collect();
    assert!(!names.is_empty());
    let listed = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), listed);
}
