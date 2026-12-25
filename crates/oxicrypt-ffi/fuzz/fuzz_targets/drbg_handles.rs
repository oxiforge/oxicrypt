//! Drives every DRBG function of `oxicrypt.h` (the typed handles, the
//! `_new_rbg` constructors and the `oxi_drbg_*` functions), with the
//! busy-hold, allocation-failure, busy-draw and freed-bytes hooks of
//! `oxicrypt-test.h`, over sequences of calls decoded from the input, with
//! NULL pointers, boundary and oversized lengths, ranges that pass the end of
//! the address space, and buffers that overlap each other or the handle.
//!
//! Each call's return code must be one the header documents for that
//! function, an output buffer must be left unwritten when the call fails,
//! and no call may write to an input or outside its output. AddressSanitizer,
//! built into the library as well as this target, reports any access outside
//! the buffers passed.
//!
//! A seed draw that fails with `EntropyUnavailable` puts the module in its
//! error state for the rest of the process. From then on a service call that passes its pointer checks must
//! return `NotOperational`, which the module checks before the hold (`Busy`).
//! While the module is operational, `NotOperational` fails the run.

#![no_main]

use core::ffi::{c_int, c_void};
use core::ptr;

use libfuzzer_sys::fuzz_target;

#[allow(dead_code)] // the other targets use the rest of it
mod shared;

use shared::{
    ARENA, Arg, BUSY, ENTROPY_UNAVAILABLE, FreeFn, INTERNAL, INVALID_INPUT, Input, NOT_OPERATIONAL,
    NULL_POINTER, NewFn, OK, Place, SENTINEL, UNINSTANTIATED, UNTOUCHED, expect_eq, expect_in,
    freed_bytes_zero, initialise, operational, oxi_drbg_free, oxi_drbg_generate,
    oxi_drbg_instantiate, oxi_test_fail_next_draw_busy, oxi_test_hold_busy, shares_byte,
};

type InputFn = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
type GenerateFn = unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize) -> c_int;

const OUTPUT_TOO_LONG: c_int = 12;

/// The codes each function's documentation in `oxicrypt.h` names.
const NEW_CODES: &[c_int] = &[OK, NULL_POINTER, INTERNAL];
const INSTANTIATE_CODES: &[c_int] = &[
    OK,
    NOT_OPERATIONAL,
    INVALID_INPUT,
    NULL_POINTER,
    BUSY,
    ENTROPY_UNAVAILABLE,
];
const RESEED_CODES: &[c_int] = &[
    OK,
    NOT_OPERATIONAL,
    INVALID_INPUT,
    UNINSTANTIATED,
    NULL_POINTER,
    BUSY,
    ENTROPY_UNAVAILABLE,
];
const GENERATE_CODES: &[c_int] = &[
    OK,
    NOT_OPERATIONAL,
    INVALID_INPUT,
    UNINSTANTIATED,
    NULL_POINTER,
    OUTPUT_TOO_LONG,
    BUSY,
    ENTROPY_UNAVAILABLE,
];
const STRENGTH_CODES: &[c_int] = &[
    OK,
    NOT_OPERATIONAL,
    INVALID_INPUT,
    UNINSTANTIATED,
    NULL_POINTER,
    BUSY,
];

/// The largest request any DRBG serves, SP 800-90A Table 2 and 3
/// `max_number_of_bits_per_request` (2^19 bits).
const MAX_REQUEST: usize = 65_536;
const MAX_HANDLES: usize = 8;
const MAX_OPS: usize = 64;

unsafe extern "C" {
    fn oxi_drbg_reseed(h: *mut c_void, additional: *const u8, additional_len: usize) -> c_int;
    fn oxi_drbg_strength_bits(h: *const c_void, out: *mut u32) -> c_int;
    fn oxi_test_fail_next_alloc();
}

/// Checks a service call that passed its pointer checks against the module
/// state read before the call: `NotOperational` exactly when the module was
/// not operational.
fn expect_state(what: &str, drbg: &str, rc: c_int, live: bool) {
    if live {
        assert_ne!(
            rc, NOT_OPERATIONAL,
            "{what} ({drbg}) returned NotOperational while the module was operational"
        );
    } else {
        expect_eq(what, drbg, rc, NOT_OPERATIONAL);
    }
}

/// The functions of one handle type, typed or `OxiDrbg`.
#[derive(Clone, Copy)]
struct Ops {
    new: NewFn,
    instantiate: InputFn,
    reseed: InputFn,
    generate: GenerateFn,
    free: FreeFn,
}

/// One DRBG and its two handle types. `max_perso` and `max_additional` are
/// the longest personalization string and additional input it accepts from
/// the module.
struct Drbg {
    name: &'static str,
    typed: Ops,
    new_rbg: NewFn,
    max_perso: usize,
    max_additional: usize,
}

macro_rules! drbgs {
    ($($name:literal: $new:ident, $free:ident, $inst:ident, $reseed:ident, $gen:ident,
       $new_rbg:ident, $perso:literal, $add:literal;)*) => {
        unsafe extern "C" {
            $(
                fn $new(out: *mut *mut c_void) -> c_int;
                fn $free(h: *mut c_void);
                fn $inst(h: *mut c_void, perso: *const u8, perso_len: usize) -> c_int;
                fn $reseed(h: *mut c_void, additional: *const u8, additional_len: usize) -> c_int;
                fn $gen(
                    h: *mut c_void,
                    additional: *const u8,
                    additional_len: usize,
                    out: *mut u8,
                    out_len: usize,
                ) -> c_int;
                fn $new_rbg(out: *mut *mut c_void) -> c_int;
            )*
        }
        const DRBGS: &[Drbg] = &[$(
            Drbg {
                name: $name,
                typed: Ops {
                    new: $new,
                    instantiate: $inst,
                    reseed: $reseed,
                    generate: $gen,
                    free: $free,
                },
                new_rbg: $new_rbg,
                max_perso: $perso,
                max_additional: $add,
            },
        )*];
    };
}

drbgs! {
    "HMAC_DRBG-SHA-256": oxi_hmac_drbg_sha256_new, oxi_hmac_drbg_sha256_free,
        oxi_hmac_drbg_sha256_instantiate_from_module, oxi_hmac_drbg_sha256_reseed_from_module,
        oxi_hmac_drbg_sha256_generate, oxi_hmac_drbg_sha256_new_rbg, 720, 736;
    "HMAC_DRBG-SHA-384": oxi_hmac_drbg_sha384_new, oxi_hmac_drbg_sha384_free,
        oxi_hmac_drbg_sha384_instantiate_from_module, oxi_hmac_drbg_sha384_reseed_from_module,
        oxi_hmac_drbg_sha384_generate, oxi_hmac_drbg_sha384_new_rbg, 720, 736;
    "HMAC_DRBG-SHA-512": oxi_hmac_drbg_sha512_new, oxi_hmac_drbg_sha512_free,
        oxi_hmac_drbg_sha512_instantiate_from_module, oxi_hmac_drbg_sha512_reseed_from_module,
        oxi_hmac_drbg_sha512_generate, oxi_hmac_drbg_sha512_new_rbg, 720, 736;
    "Hash_DRBG-SHA-256": oxi_hash_drbg_sha256_new, oxi_hash_drbg_sha256_free,
        oxi_hash_drbg_sha256_instantiate_from_module, oxi_hash_drbg_sha256_reseed_from_module,
        oxi_hash_drbg_sha256_generate, oxi_hash_drbg_sha256_new_rbg, 720, 680;
    "Hash_DRBG-SHA-384": oxi_hash_drbg_sha384_new, oxi_hash_drbg_sha384_free,
        oxi_hash_drbg_sha384_instantiate_from_module, oxi_hash_drbg_sha384_reseed_from_module,
        oxi_hash_drbg_sha384_generate, oxi_hash_drbg_sha384_new_rbg, 720, 624;
    "Hash_DRBG-SHA-512": oxi_hash_drbg_sha512_new, oxi_hash_drbg_sha512_free,
        oxi_hash_drbg_sha512_instantiate_from_module, oxi_hash_drbg_sha512_reseed_from_module,
        oxi_hash_drbg_sha512_generate, oxi_hash_drbg_sha512_new_rbg, 720, 624;
    "CTR_DRBG-AES-128": oxi_ctr_drbg_aes128_new, oxi_ctr_drbg_aes128_free,
        oxi_ctr_drbg_aes128_instantiate_from_module, oxi_ctr_drbg_aes128_reseed_from_module,
        oxi_ctr_drbg_aes128_generate_df, oxi_ctr_drbg_aes128_new_rbg, 144, 160;
    "CTR_DRBG-AES-192": oxi_ctr_drbg_aes192_new, oxi_ctr_drbg_aes192_free,
        oxi_ctr_drbg_aes192_instantiate_from_module, oxi_ctr_drbg_aes192_reseed_from_module,
        oxi_ctr_drbg_aes192_generate_df, oxi_ctr_drbg_aes192_new_rbg, 144, 160;
    "CTR_DRBG-AES-256": oxi_ctr_drbg_aes256_new, oxi_ctr_drbg_aes256_free,
        oxi_ctr_drbg_aes256_instantiate_from_module, oxi_ctr_drbg_aes256_reseed_from_module,
        oxi_ctr_drbg_aes256_generate_df, oxi_ctr_drbg_aes256_new_rbg, 144, 160;
}

/// The `OxiDrbg` functions, shared by every `_new_rbg` handle.
fn rbg_ops(new_rbg: NewFn) -> Ops {
    Ops {
        new: new_rbg,
        instantiate: oxi_drbg_instantiate,
        reseed: oxi_drbg_reseed,
        generate: oxi_drbg_generate,
        free: oxi_drbg_free,
    }
}

struct Slot {
    drbg: usize,
    typed: bool,
    h: *mut c_void,
    held: bool,
}

impl Slot {
    fn ops(&self) -> Ops {
        let d = &DRBGS[self.drbg];
        if self.typed {
            d.typed
        } else {
            rbg_ops(d.new_rbg)
        }
    }
}

impl Arg {
    /// True when the function must refuse this range before reading or
    /// writing it.
    fn malformed(&self) -> bool {
        match self.place {
            Place::Null => self.len > 0,
            Place::Handle | Place::Unbacked => true,
            Place::Fresh(_) | Place::Arena(_) => false,
        }
    }
}

/// Decodes a length: 0, 1, a value at or next to `limit` (the bound the
/// argument is checked against), one at or past `MAX_REQUEST`, or a random
/// byte or u16.
fn length(input: &mut Input<'_>, limit: usize) -> usize {
    match input.byte() % 9 {
        0 => 0,
        1 => 1,
        2 => limit,
        3 => limit + 1,
        4 => usize::from(input.byte()),
        5 => MAX_REQUEST,
        6 => MAX_REQUEST + 1,
        7 => usize::from(input.u16()),
        _ => limit.saturating_sub(1),
    }
}

fn arg(input: &mut Input<'_>, arena: &mut [u8], h: *mut c_void, limit: usize, fill: u8) -> Arg {
    let len = length(input, limit);
    match input.byte() % 16 {
        0 => Arg::null(len),
        1..=6 => Arg::fresh(vec![fill; len]),
        7..=11 => {
            let off = usize::from(input.u16()) % ARENA;
            Arg::arena(arena, off, len.min(ARENA - off))
        }
        12 | 13 if !h.is_null() => {
            let off = usize::from(input.byte() % 16);
            Arg::in_handle(h, off, 1 + usize::from(input.byte() % 16))
        }
        // A valid pointer with a length above `PTRDIFF_MAX`.
        14 => Arg {
            place: Place::Unbacked,
            ptr: arena.as_mut_ptr(),
            len: (isize::MAX as usize) + 1 + usize::from(input.byte()),
        },
        // A range that passes the end of the address space.
        15 => {
            let back = 1 + usize::from(input.byte() % 64);
            let len = back + 1 + usize::from(input.byte());
            Arg::unbacked(usize::MAX - back + 1, len)
        }
        _ => Arg::null(0),
    }
}

/// Checks that a `Fresh` allocation still holds its fill.
fn unchanged_fill(what: &str, a: &Arg, fill: u8) {
    if let Place::Fresh(v) = &a.place {
        assert!(v.iter().all(|&b| b == fill), "{what} wrote to its input");
    }
}

struct State {
    arena: Vec<u8>,
    slots: Vec<Slot>,
}

impl State {
    fn pick(&mut self, input: &mut Input<'_>) -> Option<usize> {
        let b = usize::from(input.byte());
        if self.slots.is_empty() || b % 8 == 0 {
            None
        } else {
            Some(b % self.slots.len())
        }
    }

    fn construct(&mut self, input: &mut Input<'_>) {
        let drbg = usize::from(input.byte()) % DRBGS.len();
        let typed = input.one_in(2);
        let d = &DRBGS[drbg];
        let new = if typed { d.typed.new } else { d.new_rbg };
        let what = if typed { "typed _new" } else { "_new_rbg" };
        if input.one_in(16) {
            // SAFETY: a NULL `out` is a documented argument.
            let rc = unsafe { new(ptr::null_mut()) };
            expect_eq(what, d.name, rc, NULL_POINTER);
            return;
        }
        let mut h = UNTOUCHED;
        // SAFETY: `h` is valid for a write of one pointer.
        let rc = unsafe { new(&raw mut h) };
        expect_in(what, d.name, rc, NEW_CODES);
        if rc != OK {
            assert_eq!(
                h, UNTOUCHED,
                "{what} ({}) failed with {rc} and wrote *out",
                d.name
            );
            return;
        }
        assert!(!h.is_null(), "{what} ({}) succeeded and wrote NULL", d.name);
        let slot = Slot {
            drbg,
            typed,
            h,
            held: false,
        };
        if self.slots.len() < MAX_HANDLES {
            self.slots.push(slot);
        } else {
            free_slot(slot);
        }
    }

    fn free(&mut self, input: &mut Input<'_>) {
        match self.pick(input) {
            Some(i) => free_slot(self.slots.swap_remove(i)),
            None => {
                let d = &DRBGS[usize::from(input.byte()) % DRBGS.len()];
                let free = if input.one_in(2) {
                    d.typed.free
                } else {
                    oxi_drbg_free
                };
                // SAFETY: NULL is a documented argument.
                let zero = unsafe { freed_bytes_zero(free, ptr::null_mut()) };
                assert_eq!(zero, -1, "freeing NULL ({}) released an allocation", d.name);
            }
        }
    }

    /// Calls `_instantiate_from_module`/`oxi_drbg_instantiate` (`reseed`
    /// false) or the matching reseed function.
    fn seed(&mut self, input: &mut Input<'_>, reseed: bool) {
        let target = self.pick(input);
        let (name, ops, h, held, limit) = match target {
            Some(i) => {
                let s = &self.slots[i];
                let d = &DRBGS[s.drbg];
                let limit = if reseed {
                    d.max_additional
                } else {
                    d.max_perso
                };
                (d.name, s.ops(), s.h, s.held, limit)
            }
            None => {
                let d = &DRBGS[usize::from(input.byte()) % DRBGS.len()];
                let ops = if input.one_in(2) {
                    d.typed
                } else {
                    rbg_ops(d.new_rbg)
                };
                (d.name, ops, ptr::null_mut(), false, d.max_perso)
            }
        };
        let fill = input.byte();
        let a = arg(input, &mut self.arena, h, limit, fill);
        let before = self.arena.clone();
        let (f, what, codes) = if reseed {
            (ops.reseed, "reseed", RESEED_CODES)
        } else {
            (ops.instantiate, "instantiate", INSTANTIATE_CODES)
        };
        let live = operational();
        // SAFETY: every range passed is either valid for its length or one
        // the function's contract requires it to refuse before any access.
        let rc = unsafe { f(h, a.ptr, a.len) };
        expect_in(what, name, rc, codes);
        if h.is_null() {
            expect_eq(what, name, rc, NULL_POINTER);
        } else if a.malformed() {
            expect_eq(what, name, rc, INVALID_INPUT);
        } else {
            expect_state(what, name, rc, live);
            if live && held && a.len <= limit {
                expect_eq(what, name, rc, BUSY);
            }
        }
        assert!(self.arena == before, "{what} ({name}) wrote to the arena");
        unchanged_fill(what, &a, fill);
    }

    fn generate(&mut self, input: &mut Input<'_>) {
        let target = self.pick(input);
        let (name, ops, h, held, limit) = match target {
            Some(i) => {
                let s = &self.slots[i];
                let d = &DRBGS[s.drbg];
                (d.name, s.ops(), s.h, s.held, d.max_additional)
            }
            None => {
                let d = &DRBGS[usize::from(input.byte()) % DRBGS.len()];
                let ops = if input.one_in(2) {
                    d.typed
                } else {
                    rbg_ops(d.new_rbg)
                };
                (d.name, ops, ptr::null_mut(), false, d.max_additional)
            }
        };
        let fill = input.byte();
        let add = arg(input, &mut self.arena, h, limit, fill);
        let alias = match add.place {
            _ if !input.one_in(8) => None,
            Place::Arena(off) => Some(Place::Arena(off)),
            Place::Handle => Some(Place::Handle),
            Place::Unbacked => Some(Place::Unbacked),
            Place::Null | Place::Fresh(_) => None,
        };
        let out = match alias {
            // The output is the additional input's own range.
            Some(place) => Arg {
                place,
                ptr: add.ptr,
                len: add.len,
            },
            None => arg(input, &mut self.arena, h, MAX_REQUEST, SENTINEL),
        };
        let before = self.arena.clone();
        let live = operational();
        // SAFETY: every range passed is either valid for its length or one
        // the function's contract requires it to refuse before any access.
        let rc = unsafe { (ops.generate)(h, add.ptr, add.len, out.ptr, out.len) };
        let what = "generate";
        expect_in(what, name, rc, GENERATE_CODES);
        let overlap = matches!((add.range(), out.range()), (Some(a), Some(o)) if shares_byte(a, o));
        if h.is_null() || out.ptr.is_null() {
            expect_eq(what, name, rc, NULL_POINTER);
        } else if add.malformed() || out.malformed() || overlap {
            expect_eq(what, name, rc, INVALID_INPUT);
        } else {
            expect_state(what, name, rc, live);
            if live && held && add.len <= limit {
                expect_eq(what, name, rc, BUSY);
            }
        }
        if rc == OK {
            if let Some((off, len)) = out.range() {
                for (i, (now, was)) in self.arena.iter().zip(&before).enumerate() {
                    if now != was {
                        assert!(
                            i >= off && i < off + len,
                            "generate ({name}) wrote outside out"
                        );
                    }
                }
            } else {
                assert!(self.arena == before, "generate ({name}) wrote to the arena");
            }
            unchanged_fill(what, &add, fill);
        } else {
            assert!(
                self.arena == before,
                "generate ({name}) failed with {rc} and wrote"
            );
            unchanged_fill(what, &out, SENTINEL);
            unchanged_fill(what, &add, fill);
        }
    }

    fn strength(&mut self, input: &mut Input<'_>) {
        let target = self.pick(input);
        let (name, h, held) = match target {
            Some(i) if !self.slots[i].typed => {
                let s = &self.slots[i];
                (DRBGS[s.drbg].name, s.h, s.held)
            }
            _ => ("NULL handle", ptr::null_mut(), false),
        };
        let mut word = vec![SENTINEL; 4];
        let (out, in_handle): (*mut u32, bool) = match input.byte() % 8 {
            0 => (ptr::null_mut(), false),
            1 if !h.is_null() => {
                let off = usize::from(input.byte() % 16);
                (h.cast::<u8>().wrapping_add(off).cast(), true)
            }
            _ => (word.as_mut_ptr().cast(), false),
        };
        let live = operational();
        // SAFETY: `out` is NULL, a 4-byte allocation, or a range inside the
        // handle, which the contract requires the function to refuse.
        let rc = unsafe { oxi_drbg_strength_bits(h, out) };
        let what = "oxi_drbg_strength_bits";
        expect_in(what, name, rc, STRENGTH_CODES);
        if h.is_null() || out.is_null() {
            expect_eq(what, name, rc, NULL_POINTER);
        } else if in_handle {
            expect_eq(what, name, rc, INVALID_INPUT);
        } else {
            expect_state(what, name, rc, live);
            if live && held {
                expect_eq(what, name, rc, BUSY);
            }
        }
        if rc == OK {
            let bits = u32::from_ne_bytes([word[0], word[1], word[2], word[3]]);
            assert!(
                matches!(bits, 128 | 192 | 256),
                "{what} ({name}) wrote {bits}"
            );
        } else {
            assert!(
                word.iter().all(|&b| b == SENTINEL),
                "{what} ({name}) failed with {rc} and wrote"
            );
        }
    }

    fn hold(&mut self, input: &mut Input<'_>) {
        if let Some(i) = self.pick(input) {
            let s = &mut self.slots[i];
            if !s.typed {
                s.held = !s.held;
                // SAFETY: `s.h` is a live `_new_rbg` handle that no call is
                // using.
                unsafe { oxi_test_hold_busy(s.h, c_int::from(s.held)) };
            }
        }
    }

    fn finish(&mut self) {
        for slot in self.slots.drain(..) {
            free_slot(slot);
        }
        // An armed allocation failure is spent on a constructor of its own.
        let mut h = ptr::null_mut();
        // SAFETY: `h` is valid for a write of one pointer.
        if unsafe { (DRBGS[0].new_rbg)(&raw mut h) } == OK {
            // SAFETY: `h` is a live `_new_rbg` handle.
            unsafe { oxi_drbg_free(h) };
        }
        // Moves an armed draw failure out of reach of the next input.
        // SAFETY: arms a counter in the library; no pointer is passed.
        unsafe { oxi_test_fail_next_draw_busy(c_int::MAX) };
    }
}

fn free_slot(slot: Slot) {
    let ops = slot.ops();
    let name = DRBGS[slot.drbg].name;
    if slot.held {
        // SAFETY: `slot.h` is a live `_new_rbg` handle that no call is using.
        unsafe { oxi_test_hold_busy(slot.h, 0) };
    }
    // SAFETY: `slot.h` is a live handle of this type, freed once.
    let zero = unsafe { freed_bytes_zero(ops.free, slot.h) };
    assert_eq!(
        zero, 1,
        "freeing a handle ({name}) did not zeroize all of it: {zero}"
    );
}

fuzz_target!(
    init: initialise(),
    |data: &[u8]| {
        let mut input = Input { data };
        let mut state = State { arena: vec![0; ARENA], slots: Vec::new() };
        for (i, b) in state.arena.iter_mut().enumerate() {
            *b = i as u8;
        }
        for _ in 0..MAX_OPS {
            if input.is_empty() {
                break;
            }
            match input.byte() % 10 {
                0 | 1 => state.construct(&mut input),
                2 => state.free(&mut input),
                3 => state.seed(&mut input, false),
                4 => state.seed(&mut input, true),
                5 | 6 => state.generate(&mut input),
                7 => state.strength(&mut input),
                8 => state.hold(&mut input),
                _ => match input.byte() % 2 {
                    // SAFETY: arms a flag in the library; no pointer is passed.
                    0 => unsafe { oxi_test_fail_next_alloc() },
                    // SAFETY: as above.
                    _ => unsafe { oxi_test_fail_next_draw_busy(c_int::from(input.byte() % 4)) },
                },
            }
        }
        state.finish();
    }
);
