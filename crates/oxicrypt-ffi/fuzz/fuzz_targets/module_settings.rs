//! Drives the functions of `oxicrypt.h` that set and read the module's
//! profile and acceleration setting, list its implementations and compare
//! two byte strings (`oxi_init`, `oxi_init_accel`, `oxi_active_profile`,
//! `oxi_active_acceleration`, `oxi_implementation_count`,
//! `oxi_implementation_info` and `oxi_secret_eq`), over sequences of calls
//! decoded from the input, with codes in and out of range, NULL pointers,
//! indexes on both sides of the count and strings that are separate, overlap
//! or run past the end of the address space.
//!
//! Each call must return the code of the first check that fails, in the
//! header's order; a refused `oxi_implementation_info` must leave each
//! target as it was; `oxi_secret_eq` must return 0 exactly when it compares
//! two ranges that hold the same bytes, and must write to neither; and once a
//! call has initialised the module, no later call may change what either
//! reader returns. AddressSanitizer, built into the library as well as this
//! target, reports any access outside the targets, each an allocation of its
//! own, and outside the allocations that hold the compared strings.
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
    fn oxi_secret_eq(a: *const u8, b: *const u8, len: usize) -> c_int;
}

const TAG_MISMATCH: c_int = 22;
const MAX_OPS: usize = 64;
/// The longest string compared, past the 255 that one byte counts.
const MAX_LEN: usize = 300;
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

/// Two readable strings of one length: the allocations that hold them, and
/// where the second starts in the first when it has none of its own. A boxed
/// slice has no spare capacity, where a read past its end would go unseen.
struct Strings {
    first: Box<[u8]>,
    second: Result<Box<[u8]>, usize>,
    len: usize,
}

impl Strings {
    fn new(input: &mut Input) -> Self {
        let len = usize::from(input.u16()) % (MAX_LEN + 1);
        // A string is made from two input bytes, so that a comparison leaves
        // the input to the calls after it. A step of 0 repeats one byte,
        // which makes overlapping ranges equal.
        let mut bytes = |n: usize| -> Vec<u8> {
            let (start, step) = (input.byte(), input.byte());
            let step = if step < 0x80 { 0 } else { step };
            (0..n)
                .scan(start, |next, _| {
                    let byte = *next;
                    *next = next.wrapping_add(step);
                    Some(byte)
                })
                .collect()
        };
        let mut first = bytes(len);
        let own = bytes(len);
        let second = match input.byte() % 4 {
            0 => {
                let shift = usize::from(input.byte()) % (len + 1);
                let step = match first[..] {
                    [one, two, ..] => two.wrapping_sub(one),
                    _ => 0,
                };
                for _ in 0..shift {
                    first.push(first[first.len() - 1].wrapping_add(step));
                }
                Err(shift)
            }
            1 => Ok(own.into_boxed_slice()),
            _ => Ok(first.clone().into_boxed_slice()),
        };
        let mut strings = Self {
            first: first.into_boxed_slice(),
            second,
            len,
        };
        // One changed bit, at any place, the first and the last among them.
        if len > 0 && input.one_in(2) {
            let at = match input.byte() {
                0..0x40 => 0,
                0x40..0x80 => len - 1,
                _ => usize::from(input.u16()) % len,
            };
            let bit = 1 << (input.byte() % 8);
            match &mut strings.second {
                Ok(own) => own[at] ^= bit,
                Err(shift) => strings.first[*shift + at] ^= bit,
            }
        }
        strings
    }

    fn a(&self) -> &[u8] {
        &self.first[..self.len]
    }

    fn b(&self) -> &[u8] {
        match &self.second {
            Ok(own) => own,
            Err(shift) => &self.first[*shift..],
        }
    }
}

fn compare(input: &mut Input, operational: bool) {
    let strings = Strings::new(input);
    let was = (strings.first.clone(), strings.second.clone());
    let (mut a, mut b) = (strings.a().as_ptr(), strings.b().as_ptr());
    let mut len = strings.len;
    // Whether a range is too long or passes the end of the address space.
    let mut bad_range = false;
    match input.byte() % 16 {
        0 => {
            len = [isize::MAX as usize + 1, usize::MAX][usize::from(input.byte() % 2)];
            bad_range = true;
        }
        way @ (1 | 2) if len >= 2 => {
            let top = ptr::without_provenance(usize::MAX - len + 2);
            *(if way == 1 { &mut a } else { &mut b }) = top;
            bad_range = true;
        }
        _ => {}
    }
    let nulls = input.byte();
    if nulls >= 0xc0 && nulls & 1 != 0 {
        a = ptr::null();
    }
    if nulls >= 0xc0 && nulls & 2 != 0 {
        b = ptr::null();
    }
    // SAFETY: each pointer is null, or to `len` live bytes that nothing
    // writes, or starts a range that the header says is refused; a refused
    // call reads nothing.
    let rc = unsafe { oxi_secret_eq(a, b, len) };
    let want = if a.is_null() || b.is_null() {
        NULL_POINTER
    } else if bad_range {
        INVALID_INPUT
    } else if !operational {
        NOT_OPERATIONAL
    } else if strings.a() == strings.b() {
        OK
    } else {
        TAG_MISMATCH
    };
    let on = format!(
        "a {a:?} {:02x?}, b {b:?} {:02x?}, length {len}",
        strings.a(),
        strings.b()
    );
    expect_eq("oxi_secret_eq", &on, rc, want);
    assert!(
        was == (strings.first, strings.second),
        "a comparison wrote to its input ({on})"
    );
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input { data };
    let mut settled = SETTLED.lock().expect("an earlier input failed");
    for _ in 0..MAX_OPS {
        match input.byte() % 4 {
            0 => initialise(&mut input, &mut settled),
            1 => compare(&mut input, settled.is_some()),
            _ => info(&mut input, settled.is_some()),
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
