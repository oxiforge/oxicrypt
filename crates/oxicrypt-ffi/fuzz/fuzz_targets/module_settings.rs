//! Drives the functions of `oxicrypt.h` that set and read the module's
//! profile and acceleration setting and list its implementations
//! (`oxi_init`, `oxi_init_accel`, `oxi_active_profile`,
//! `oxi_active_acceleration`, `oxi_implementation_count` and
//! `oxi_implementation_info`), over sequences of calls decoded from the
//! input, with codes in and out of range, NULL pointers and indexes on both
//! sides of the count.
//!
//! Each call must return the code of the first check that fails, in the
//! header's order; a refused `oxi_implementation_info` must leave each
//! target as it was; and once a call has initialised the module, no later
//! call may change what either reader returns. AddressSanitizer, built into
//! the library as well as this target, reports any access outside the
//! targets, each an allocation of its own.
//!
//! A process initialises the module once, so the module state carries over
//! from one input to the next. A call that would initialise it is made only
//! behind one value in 4096 of the input, so a run starts with inputs that
//! meet the power-off state. An input that fails after an
//! earlier one initialised the module may need that earlier input to
//! reproduce.

#![no_main]

use core::ffi::{CStr, c_char, c_int};
use core::ptr;
use std::sync::Mutex;

use libfuzzer_sys::fuzz_target;

#[allow(dead_code)] // the handle targets use the rest of it
mod shared;

use shared::{INVALID_INPUT, Input, NOT_OPERATIONAL, NULL_POINTER, OK, expect_eq};

unsafe extern "C" {
    fn oxi_init(profile: c_int) -> c_int;
    fn oxi_init_accel(profile: c_int, acceleration: c_int) -> c_int;
    fn oxi_active_profile() -> c_int;
    fn oxi_active_acceleration() -> c_int;
    fn oxi_implementation_count() -> usize;
    fn oxi_implementation_info(
        index: usize,
        algorithm: *mut *const c_char,
        name: *mut *const c_char,
        status: *mut c_int,
    ) -> c_int;
}

const MAX_OPS: usize = 64;
/// The low 12 bits of the two input bytes that let a call initialise the
/// module. Not zero, which an exhausted input reads as.
const INITIALISE: u16 = 0xa5a;
const UNTOUCHED_STRING: *const c_char = 0x5a5a_5a50 as *const c_char;
const UNTOUCHED_STATUS: c_int = -77;

/// The profile and the setting of the call that initialised the module, or
/// `None` while it is powered off.
static SETTLED: Mutex<Option<(c_int, c_int)>> = Mutex::new(None);

/// A code near the valid ones, or any `int`.
fn code(input: &mut Input) -> c_int {
    let b = input.byte();
    if b < 0xf0 {
        c_int::from(b % 7) - 1
    } else {
        c_int::from_le_bytes([input.byte(), input.byte(), input.byte(), input.byte()])
    }
}

/// An index around the count, at the ends of the range, or any `usize`.
fn index(input: &mut Input, count: usize) -> usize {
    match input.byte() % 6 {
        0 => 0,
        1 => count.wrapping_sub(1),
        2 => count,
        3 => count.wrapping_add(1),
        4 => usize::MAX,
        _ => {
            let mut bytes = [0u8; size_of::<usize>()];
            bytes.fill_with(|| input.byte());
            usize::from_le_bytes(bytes)
        }
    }
}

fn initialise(input: &mut Input, settled: &mut Option<(c_int, c_int)>) {
    let profile = code(input);
    let with_setting = !input.one_in(3);
    let acceleration = if with_setting { code(input) } else { 0 };
    let valid = (0..=3).contains(&profile) && (0..=1).contains(&acceleration);
    if valid && settled.is_none() && input.u16() & 0xfff != INITIALISE {
        return;
    }
    // SAFETY: neither takes a pointer or length, so no caller invariant
    // applies.
    let rc = unsafe {
        if with_setting {
            oxi_init_accel(profile, acceleration)
        } else {
            oxi_init(profile)
        }
    };
    let on = format!("profile {profile}, acceleration {acceleration}");
    expect_eq(
        "an initialiser",
        &on,
        rc,
        if valid { OK } else { INVALID_INPUT },
    );
    if valid && settled.is_none() {
        eprintln!("module initialised: {on}");
        *settled = Some((profile, acceleration));
    }
}

fn info(input: &mut Input, operational: bool) {
    // SAFETY: takes no pointer or length, so no caller invariant applies.
    let count = unsafe { oxi_implementation_count() };
    let index = index(input, count);
    let nulls = input.byte();
    let null = |bit: u8| nulls >= 0x80 && nulls & bit != 0;
    let mut algorithm = Box::new(UNTOUCHED_STRING);
    let mut name = Box::new(UNTOUCHED_STRING);
    let mut status = Box::new(UNTOUCHED_STATUS);
    // SAFETY: each pointer is null or to a live allocation of the type
    // written.
    let rc = unsafe {
        oxi_implementation_info(
            index,
            if null(1) {
                ptr::null_mut()
            } else {
                &raw mut *algorithm
            },
            if null(2) {
                ptr::null_mut()
            } else {
                &raw mut *name
            },
            if null(4) {
                ptr::null_mut()
            } else {
                &raw mut *status
            },
        )
    };
    let want = if null(1) || null(2) || null(4) {
        NULL_POINTER
    } else if index >= count {
        INVALID_INPUT
    } else if !operational {
        NOT_OPERATIONAL
    } else {
        OK
    };
    let on = format!("index {index} of {count}, nulls {nulls:#04x}");
    expect_eq("oxi_implementation_info", &on, rc, want);
    if rc == OK {
        assert!((0..=2).contains(&*status), "status {status} ({on})");
        for text in [*algorithm, *name] {
            assert!(!text.is_null() && text != UNTOUCHED_STRING, "{on}");
            // SAFETY: on code 0 the header states a NUL-terminated string
            // that lives as long as the library.
            assert!(!unsafe { CStr::from_ptr(text) }.is_empty(), "{on}");
        }
    } else {
        assert!(
            *algorithm == UNTOUCHED_STRING
                && *name == UNTOUCHED_STRING
                && *status == UNTOUCHED_STATUS,
            "a call that returned {rc} wrote to a target ({on})"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input { data };
    let mut settled = SETTLED.lock().expect("an earlier input failed");
    for _ in 0..MAX_OPS {
        if input.byte() % 4 == 0 {
            initialise(&mut input, &mut settled);
        } else {
            info(&mut input, settled.is_some());
        }
        // SAFETY: neither takes a pointer or length, so no caller invariant
        // applies.
        let read = unsafe { (oxi_active_profile(), oxi_active_acceleration()) };
        assert_eq!(
            read,
            settled.unwrap_or((0, 0)),
            "the readers' profile and setting"
        );
        if input.is_empty() {
            break;
        }
    }
});
