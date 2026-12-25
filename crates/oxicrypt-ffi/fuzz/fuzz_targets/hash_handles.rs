//! Drives every hash, HMAC and SHAKE function of `oxicrypt.h` (the one-shot
//! functions and those of `OxiHash`, `OxiHmac` and `OxiShake`), with the
//! hold and freed-bytes hooks of `oxicrypt-test.h`, over sequences of calls
//! decoded from the input, with NULL pointers, boundary and oversized
//! lengths, ranges that pass the end of the address space, handles of
//! another type, and buffers that overlap each other or the handle.
//!
//! Each call must return the code of its first failing check in the order the
//! header gives, leave its output unwritten when it fails, and write to
//! nothing but its output. Every digest, MAC and output of a handle must be
//! that of the one-shot function over the same message, and the reverse. A
//! verification must return 0 for the MAC the one-shot function gives, and
//! 22 for any other of its length. No call may succeed on a finalized handle.
//! AddressSanitizer, built into the library as well as this target, reports
//! any access outside the buffers passed.
//!
//! The module stays operational, under profile 0 (Unrestricted).

#![no_main]

use core::ffi::{c_int, c_void};
use core::ptr;

use libfuzzer_sys::fuzz_target;

#[allow(dead_code)] // the other targets use the rest of it
mod shared;

use shared::{
    ARENA, Arg, BUSY, FreeFn, INVALID_INPUT, Input, NULL_POINTER, NewFn, OK, Place, SENTINEL,
    UNTOUCHED, expect_eq, freed_bytes_zero, handle_extent, initialise, operational, shares_byte,
};

type DigestFn = unsafe extern "C" fn(*const u8, usize, *mut u8) -> c_int;
type MacFn = unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut u8) -> c_int;
type MacVerifyFn = unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8) -> c_int;
type ShakeFn = unsafe extern "C" fn(*const u8, usize, *mut u8, usize) -> c_int;
type MacNewFn = unsafe extern "C" fn(*const u8, usize, *mut *mut c_void) -> c_int;
type UpdateFn = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
type OutputFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> c_int;
type HoldFn = unsafe extern "C" fn(*mut c_void, c_int);

const BUFFER_TOO_SMALL: c_int = 11;
const OUTPUT_TOO_LONG: c_int = 12;
const TAG_MISMATCH: c_int = 22;

/// The HMAC key lengths the module accepts, in bytes.
const KEY_MIN: usize = 14;
const KEY_MAX: usize = 65_536;
/// The longest output one SHAKE call gives.
const MAX_REQUEST: usize = 65_536;
/// The longest digest or MAC.
const MAX_DIGEST: usize = 64;
/// The longest range placed in the arena.
const MAX_IN_ARENA: usize = 1024;
const MAX_HANDLES: usize = 6;
const MAX_OPS: usize = 48;
/// A prefix of every handle, which holds at least a header, a hold word and a
/// hash state.
const HANDLE_PREFIX: usize = 64;

/// The three handle types.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Hash,
    Hmac,
    Shake,
}

/// The functions of one handle type that every algorithm of it shares.
struct Type {
    kind: Kind,
    update: UpdateFn,
    update_name: &'static str,
    /// The finalize function, or the squeeze of a SHAKE handle.
    output: OutputFn,
    output_name: &'static str,
    free: FreeFn,
    free_name: &'static str,
    hold: HoldFn,
}

#[derive(Clone, Copy)]
enum Functions {
    Hash(DigestFn, NewFn),
    Hmac(MacFn, MacNewFn, MacVerifyFn),
    Shake(ShakeFn, NewFn),
}

/// One algorithm: its functions, its block or rate, and its digest or MAC
/// length, 0 for SHAKE.
struct Algorithm {
    name: &'static str,
    new_name: &'static str,
    /// The one-shot verification of an HMAC, and empty for the others.
    verify_name: &'static str,
    functions: Functions,
    block: usize,
    len: usize,
}

impl Algorithm {
    fn kind(&self) -> Kind {
        match self.functions {
            Functions::Hash(..) => Kind::Hash,
            Functions::Hmac(..) => Kind::Hmac,
            Functions::Shake(..) => Kind::Shake,
        }
    }
}

macro_rules! types {
    ($($kind:ident: $update:ident, $output:ident, $free:ident, $hold:ident;)*) => {
        unsafe extern "C" {
            $(
                fn $update(h: *mut c_void, data: *const u8, data_len: usize) -> c_int;
                fn $output(h: *mut c_void, out: *mut u8, out_len: usize) -> c_int;
                fn $free(h: *mut c_void);
                fn $hold(h: *mut c_void, on: c_int);
            )*
        }

        const TYPES: &[Type] = &[$(Type {
            kind: Kind::$kind,
            update: $update,
            update_name: stringify!($update),
            output: $output,
            output_name: stringify!($output),
            free: $free,
            free_name: stringify!($free),
            hold: $hold,
        }),*];
    };
}

types! {
    Hash: oxi_hash_update, oxi_hash_finalize, oxi_hash_free, oxi_test_hold_hash;
    Hmac: oxi_hmac_update, oxi_hmac_finalize, oxi_hmac_free, oxi_test_hold_hmac;
    Shake: oxi_shake_update, oxi_shake_squeeze, oxi_shake_free, oxi_test_hold_shake;
}

macro_rules! algorithms {
    (hash { $($h:ident, $h_new:ident, $h_block:literal, $h_len:literal;)* }
     hmac { $($m:ident, $m_new:ident, $m_verify:ident, $m_block:literal, $m_len:literal;)* }
     shake { $($s:ident, $s_new:ident, $s_block:literal;)* }) => {
        unsafe extern "C" {
            $(
                fn $h(data: *const u8, data_len: usize, out: *mut u8) -> c_int;
                fn $h_new(out: *mut *mut c_void) -> c_int;
            )*
            $(
                fn $m(
                    key: *const u8,
                    key_len: usize,
                    data: *const u8,
                    data_len: usize,
                    out: *mut u8,
                ) -> c_int;
                fn $m_new(key: *const u8, key_len: usize, out: *mut *mut c_void) -> c_int;
                fn $m_verify(
                    key: *const u8,
                    key_len: usize,
                    data: *const u8,
                    data_len: usize,
                    mac: *const u8,
                ) -> c_int;
            )*
            $(
                fn $s(data: *const u8, data_len: usize, out: *mut u8, out_len: usize) -> c_int;
                fn $s_new(out: *mut *mut c_void) -> c_int;
            )*
        }

        const ALGORITHMS: &[Algorithm] = &[
            $(Algorithm {
                name: stringify!($h),
                new_name: stringify!($h_new),
                verify_name: "",
                functions: Functions::Hash($h, $h_new),
                block: $h_block,
                len: $h_len,
            },)*
            $(Algorithm {
                name: stringify!($m),
                new_name: stringify!($m_new),
                verify_name: stringify!($m_verify),
                functions: Functions::Hmac($m, $m_new, $m_verify),
                block: $m_block,
                len: $m_len,
            },)*
            $(Algorithm {
                name: stringify!($s),
                new_name: stringify!($s_new),
                verify_name: "",
                functions: Functions::Shake($s, $s_new),
                block: $s_block,
                len: 0,
            },)*
        ];
    };
}

algorithms! {
    hash {
        oxi_sha224, oxi_sha224_new, 64, 28;
        oxi_sha256, oxi_sha256_new, 64, 32;
        oxi_sha384, oxi_sha384_new, 128, 48;
        oxi_sha512, oxi_sha512_new, 128, 64;
        oxi_sha512_224, oxi_sha512_224_new, 128, 28;
        oxi_sha512_256, oxi_sha512_256_new, 128, 32;
        oxi_sha3_224, oxi_sha3_224_new, 144, 28;
        oxi_sha3_256, oxi_sha3_256_new, 136, 32;
        oxi_sha3_384, oxi_sha3_384_new, 104, 48;
        oxi_sha3_512, oxi_sha3_512_new, 72, 64;
    }
    hmac {
        oxi_hmac_sha256, oxi_hmac_sha256_new, oxi_hmac_sha256_verify, 64, 32;
        oxi_hmac_sha384, oxi_hmac_sha384_new, oxi_hmac_sha384_verify, 128, 48;
        oxi_hmac_sha512, oxi_hmac_sha512_new, oxi_hmac_sha512_verify, 128, 64;
        oxi_hmac_sha3_224, oxi_hmac_sha3_224_new, oxi_hmac_sha3_224_verify, 144, 28;
        oxi_hmac_sha3_256, oxi_hmac_sha3_256_new, oxi_hmac_sha3_256_verify, 136, 32;
        oxi_hmac_sha3_384, oxi_hmac_sha3_384_new, oxi_hmac_sha3_384_verify, 104, 48;
        oxi_hmac_sha3_512, oxi_hmac_sha3_512_new, oxi_hmac_sha3_512_verify, 72, 64;
    }
    shake {
        oxi_shake128, oxi_shake128_new, 168;
        oxi_shake256, oxi_shake256_new, 136;
    }
}

unsafe extern "C" {
    fn oxi_hmac_verify(h: *mut c_void, mac: *const u8, mac_len: usize) -> c_int;
    fn oxi_aes_ctr_key_new(key: *const u8, key_len: usize, out: *mut *mut c_void) -> c_int;
    fn oxi_aes_ctr_key_free(key: *mut c_void);
}

fn type_of(kind: Kind) -> &'static Type {
    TYPES
        .iter()
        .find(|t| t.kind == kind)
        .expect("every kind has its functions")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Live,
    /// A SHAKE handle that has given this many bytes.
    Squeezing(usize),
    Finalized,
}

/// A live handle, and what the calls on it have done.
struct Slot {
    h: *mut c_void,
    algorithm: &'static Algorithm,
    key: Vec<u8>,
    message: Vec<u8>,
    phase: Phase,
    held: bool,
}

/// What a call's range is to the call.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Read, and refused when it is NULL.
    Required,
    /// Read, and NULL when it is empty.
    Optional,
    /// Written, and refused when it is NULL.
    Output,
}

/// The code of the pointer checks: `NullPointer` for a NULL required
/// pointer, then `InvalidInput` for a foreign handle, a NULL optional pointer
/// with a length, a range that cannot be, and an overlap with a written one.
fn first_check(handle: Option<&Target>, ranges: &[(&Arg, Role)]) -> c_int {
    let null_handle = handle.is_some_and(|t| t.h.is_null());
    if null_handle
        || ranges
            .iter()
            .any(|(a, role)| a.ptr.is_null() && *role != Role::Optional)
    {
        return NULL_POINTER;
    }
    let foreign = handle.is_some_and(|t| !t.own);
    let malformed = ranges
        .iter()
        .any(|(a, _)| matches!(a.place, Place::Unbacked) || (a.ptr.is_null() && a.len > 0));
    if foreign || malformed {
        return INVALID_INPUT;
    }
    let mut spans: Vec<((usize, usize), bool)> = ranges
        .iter()
        .map(|(a, role)| ((a.ptr.addr(), a.len), *role == Role::Output))
        .collect();
    if let Some(t) = handle {
        spans.push(((t.h.addr(), handle_extent(t.h, HANDLE_PREFIX)), true));
    }
    for (i, (a, a_written)) in spans.iter().enumerate() {
        for (b, b_written) in &spans[i + 1..] {
            if (*a_written || *b_written) && shares_byte(*a, *b) {
                return INVALID_INPUT;
            }
        }
    }
    OK
}

/// The handle argument of a call.
struct Target {
    h: *mut c_void,
    /// Whether it is a handle of the called function's type.
    own: bool,
    slot: Option<usize>,
}

struct State {
    arena: Vec<u8>,
    slots: Vec<Slot>,
    /// A key handle, whose type no function of the family accepts.
    foreign: *mut c_void,
}

/// An input of a call and the bytes of its own allocation before the call. The
/// bytes of one in the arena are compared with the arena.
struct Before<'a>(&'a Arg, Vec<u8>);

impl<'a> Before<'a> {
    fn new(arg: &'a Arg) -> Self {
        match &arg.place {
            Place::Fresh(bytes) => Self(arg, bytes.clone()),
            _ => Self(arg, Vec::new()),
        }
    }

    fn assert_unchanged(&self, what: &str) {
        if let Place::Fresh(now) = &self.0.place {
            assert!(*now == self.1, "{what} wrote to an input");
        }
    }
}

fn pick(input: &mut Input<'_>, len: usize) -> usize {
    usize::from(input.byte()) % len
}

/// Input bytes that differ along their length.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(7) ^ seed).collect()
}

/// A length near a limit of the call, or any short one, or one above
/// `isize::MAX`.
fn length(input: &mut Input<'_>, near: usize, long: usize) -> usize {
    match input.byte() % 16 {
        0..=2 => near,
        3 => near - 1,
        4 => near + 1,
        5 => 0,
        6 => 1,
        7 => 2 * near,
        8 => 2 * near + 1,
        9 if input.one_in(2) => long,
        10 if input.one_in(2) => long + 1,
        11 => isize::MAX as usize + 1 + usize::from(input.byte()),
        _ => usize::from(input.byte()),
    }
}

impl State {
    fn new() -> Self {
        let key = [7u8; 16];
        let mut foreign = ptr::null_mut();
        // SAFETY: `key` holds 16 bytes and `foreign` is valid for a write of
        // one pointer.
        let rc = unsafe { oxi_aes_ctr_key_new(key.as_ptr(), key.len(), &raw mut foreign) };
        expect_eq("oxi_aes_ctr_key_new", "foreign handle", rc, OK);
        Self {
            arena: (0..ARENA).map(|i| i as u8).collect(),
            slots: Vec::new(),
            foreign,
        }
    }

    /// Where a range of `len` bytes that a call reads or writes lies. A range
    /// with no memory behind it is one the call must refuse unread.
    fn range(&mut self, input: &mut Input<'_>, h: *mut c_void, len: usize, fill: u8) -> Arg {
        if len > isize::MAX as usize {
            return if input.one_in(4) {
                Arg::null(len)
            } else {
                Arg::unbacked(8, len)
            };
        }
        match input.byte() % 16 {
            0 => Arg::null(len),
            1 if len >= 2 => Arg::unbacked(usize::MAX - len + 2, len),
            2..=5 if len <= MAX_IN_ARENA => {
                let off = usize::from(input.u16()) % (ARENA - len);
                Arg::arena(&mut self.arena, off, len)
            }
            6 if !h.is_null() && len > 0 => {
                let extent = handle_extent(h, HANDLE_PREFIX);
                let off = match input.byte() % 4 {
                    0 => extent - 1,
                    _ => usize::from(input.byte()) % extent,
                };
                Arg::in_handle(h, off, len)
            }
            // Ends with the handle's first byte.
            7 if !h.is_null() && len > 0 => Arg::in_handle(h, 1usize.wrapping_sub(len), len),
            _ if fill == SENTINEL => Arg::fresh(vec![SENTINEL; len]),
            _ => Arg::fresh(pattern(fill, len)),
        }
    }

    /// The bytes a call reads from `arg`, which passed the pointer checks.
    fn contents(&self, arg: &Arg) -> Vec<u8> {
        match &arg.place {
            Place::Fresh(bytes) => bytes.clone(),
            Place::Arena(off) => self.arena[*off..off + arg.len].to_vec(),
            Place::Null => Vec::new(),
            Place::Handle | Place::Unbacked => {
                assert_eq!(arg.len, 0, "a range the call must refuse was accepted");
                Vec::new()
            }
        }
    }

    /// Checks what a call wrote. `out` holds `written` when the call
    /// succeeded and is otherwise as it was, and nothing else changed.
    fn wrote(&self, what: &str, out: Option<&Arg>, before: &[u8], written: Option<&[u8]>) {
        let written = written.unwrap_or(&[]);
        let mut arena = before.to_vec();
        if let Some(out) = out {
            match &out.place {
                Place::Fresh(now) => {
                    assert_eq!(
                        &now[..written.len()],
                        written,
                        "{what} wrote another output"
                    );
                    assert!(
                        now[written.len()..].iter().all(|b| *b == SENTINEL),
                        "{what} wrote past its output, or failed and wrote"
                    );
                }
                Place::Arena(off) => arena[*off..off + written.len()].copy_from_slice(written),
                _ => assert!(written.is_empty(), "{what} accepted a range it must refuse"),
            }
        }
        assert!(self.arena == arena, "{what} wrote outside its output");
    }

    /// One call of a one-shot function, whose result a handle must repeat.
    fn one_shot(&mut self, input: &mut Input<'_>) {
        let a = &ALGORITHMS[pick(input, ALGORITHMS.len())];
        let near = a.block;
        let data_len = length(input, near, MAX_REQUEST);
        let seed = input.byte() & 0x7f;
        let data = self.range(input, ptr::null_mut(), data_len, seed);
        let key = if a.kind() == Kind::Hmac {
            let len = self.key_len(input, a);
            self.range(input, ptr::null_mut(), len, seed ^ 0x55)
        } else {
            Arg::null(0)
        };
        let out_len = match a.functions {
            Functions::Shake(..) => length(input, near, MAX_REQUEST),
            _ => a.len,
        };
        let out = self.range(input, ptr::null_mut(), out_len, SENTINEL);
        let mut ranges = vec![(&data, Role::Optional), (&out, Role::Output)];
        if a.kind() == Kind::Hmac {
            ranges.push((&key, Role::Required));
        }
        let mut want = first_check(None, &ranges);
        if want == OK && a.kind() == Kind::Hmac && !(KEY_MIN..=KEY_MAX).contains(&key.len) {
            want = INVALID_INPUT;
        }
        if want == OK && a.kind() == Kind::Shake && out_len > MAX_REQUEST {
            want = OUTPUT_TOO_LONG;
        }
        let expected = (want == OK).then(|| {
            let (key, data) = (self.contents(&key), self.contents(&data));
            let split = usize::from(input.byte()) % (data.len() + 1);
            by_handle(a, &key, &data, split, out_len)
        });
        let before = self.arena.clone();
        let inputs = [Before::new(&data), Before::new(&key)];
        // SAFETY: each range is NULL, backed by its length of memory, or one
        // the function must refuse before it reads or writes it.
        let rc = unsafe {
            match a.functions {
                Functions::Hash(f, _) => f(data.ptr, data.len, out.ptr),
                Functions::Hmac(f, ..) => f(key.ptr, key.len, data.ptr, data.len, out.ptr),
                Functions::Shake(f, _) => f(data.ptr, data.len, out.ptr, out.len),
            }
        };
        expect_eq(a.name, "one call", rc, want);
        self.wrote(a.name, Some(&out), &before, expected.as_deref());
        for input in inputs {
            input.assert_unchanged(a.name);
        }
    }

    fn key_len(&self, input: &mut Input<'_>, a: &Algorithm) -> usize {
        match input.byte() % 8 {
            0 => KEY_MIN - 1,
            1 => KEY_MIN,
            2 => a.block + 1,
            _ => length(input, a.block, KEY_MAX),
        }
    }

    /// One call of a constructor.
    fn construct(&mut self, input: &mut Input<'_>) {
        let a = &ALGORITHMS[pick(input, ALGORITHMS.len())];
        let key = if a.kind() == Kind::Hmac {
            let len = self.key_len(input, a);
            let seed = input.byte() & 0x7f;
            self.range(input, ptr::null_mut(), len, seed)
        } else {
            Arg::null(0)
        };
        const WORD: usize = size_of::<*mut c_void>();
        let mut fresh = Box::new(UNTOUCHED);
        let out = match input.byte() % 8 {
            0 => Arg::null(WORD),
            1 => Arg::unbacked(usize::MAX - WORD + 2, WORD),
            // Over the key when both lie in the arena.
            2 | 3 => {
                let near = key.range().map_or(0, |(off, _)| off);
                let off = (near + pick(input, 64)) % (ARENA - 2 * WORD);
                let past = (self.arena.as_ptr().addr() + off) % align_of::<*mut c_void>();
                Arg::arena(&mut self.arena, off + (WORD - past) % WORD, WORD)
            }
            _ => Arg {
                place: Place::Null,
                ptr: (&raw mut *fresh).cast(),
                len: WORD,
            },
        };
        let mut ranges = vec![(&out, Role::Output)];
        if a.kind() == Kind::Hmac {
            ranges.push((&key, Role::Required));
        }
        let mut want = first_check(None, &ranges);
        if want == OK && a.kind() == Kind::Hmac && !(KEY_MIN..=KEY_MAX).contains(&key.len) {
            want = INVALID_INPUT;
        }
        let key_bytes = if want == OK {
            self.contents(&key)
        } else {
            Vec::new()
        };
        let before = self.arena.clone();
        let key_before = Before::new(&key);
        let slot = out.ptr.cast::<*mut c_void>();
        // SAFETY: the key is NULL, backed by its length of memory or one the
        // constructor must refuse, and `slot` is NULL, an aligned writable
        // word, or a range it must refuse.
        let rc = unsafe {
            match a.functions {
                Functions::Hash(_, new) | Functions::Shake(_, new) => new(slot),
                Functions::Hmac(_, new, _) => new(key.ptr, key.len, slot),
            }
        };
        expect_eq(a.new_name, "constructor", rc, want);
        key_before.assert_unchanged(a.new_name);
        if rc != OK {
            assert!(self.arena == before, "{} failed and wrote", a.new_name);
            assert_eq!(*fresh, UNTOUCHED, "{} failed and wrote *out", a.new_name);
            return;
        }
        // SAFETY: a constructor that succeeded wrote its handle to `slot`,
        // which is then a live aligned word.
        let h = unsafe { slot.read() };
        if let Some((off, len)) = out.range() {
            let mut arena = before;
            arena[off..off + len].copy_from_slice(&self.arena[off..off + len]);
            assert!(self.arena == arena, "{} wrote outside *out", a.new_name);
        } else {
            assert!(self.arena == before, "{} wrote to the arena", a.new_name);
        }
        let slot = Slot {
            h,
            algorithm: a,
            key: key_bytes,
            message: Vec::new(),
            phase: Phase::Live,
            held: false,
        };
        if self.slots.len() == MAX_HANDLES {
            let i = pick(input, MAX_HANDLES);
            free_slot(&core::mem::replace(&mut self.slots[i], slot));
        } else {
            self.slots.push(slot);
        }
    }

    /// The function type a call names and the handle it is given: one of the
    /// type most of the time, or NULL, a handle of another type or a key
    /// handle.
    fn target(&self, input: &mut Input<'_>) -> (&'static Type, Target) {
        let choice = input.byte();
        let slot = (!self.slots.is_empty()).then(|| pick(input, self.slots.len()));
        let own = slot.map(|i| type_of(self.slots[i].algorithm.kind()));
        let any = &TYPES[usize::from(choice >> 4) % TYPES.len()];
        match (choice % 16, slot, own) {
            (0, _, _) | (_, None, _) | (_, _, None) => (
                any,
                Target {
                    h: ptr::null_mut(),
                    own: false,
                    slot: None,
                },
            ),
            (1, _, _) => (
                any,
                Target {
                    h: self.foreign,
                    own: false,
                    slot: None,
                },
            ),
            (2 | 3, Some(i), Some(own)) => (
                any,
                Target {
                    h: self.slots[i].h,
                    own: any.kind == own.kind,
                    slot: (any.kind == own.kind).then_some(i),
                },
            ),
            (_, Some(i), Some(own)) => (
                own,
                Target {
                    h: self.slots[i].h,
                    own: true,
                    slot: Some(i),
                },
            ),
        }
    }

    fn block(&self, target: &Target) -> usize {
        target.slot.map_or(64, |i| self.slots[i].algorithm.block)
    }

    fn update(&mut self, input: &mut Input<'_>) {
        let (t, target) = self.target(input);
        let len = length(input, self.block(&target), MAX_REQUEST);
        let seed = input.byte() & 0x7f;
        let data = self.range(input, target.h, len, seed);
        let mut want = first_check(Some(&target), &[(&data, Role::Optional)]);
        if let (OK, Some(i)) = (want, target.slot) {
            let s = &self.slots[i];
            want = if s.held {
                BUSY
            } else if s.phase == Phase::Live {
                OK
            } else {
                INVALID_INPUT
            };
        }
        let absorbed = if want == OK {
            self.contents(&data)
        } else {
            Vec::new()
        };
        let before = self.arena.clone();
        let data_before = Before::new(&data);
        // SAFETY: the handle is NULL or live, and the data is NULL, backed by
        // its length of memory, or a range the function must refuse.
        let rc = unsafe { (t.update)(target.h, data.ptr, data.len) };
        expect_eq(t.update_name, "update", rc, want);
        self.wrote(t.update_name, None, &before, None);
        data_before.assert_unchanged(t.update_name);
        if let (OK, Some(i)) = (rc, target.slot) {
            self.slots[i].message.extend_from_slice(&absorbed);
        }
    }

    /// One finalize or squeeze.
    fn output(&mut self, input: &mut Input<'_>) {
        let (t, target) = self.target(input);
        let near = match target.slot.map(|i| self.slots[i].algorithm) {
            Some(a) if a.len > 0 => a.len,
            Some(a) => a.block,
            None => MAX_DIGEST,
        };
        let len = length(input, near, MAX_REQUEST);
        let out = self.range(input, target.h, len, SENTINEL);
        let mut want = first_check(Some(&target), &[(&out, Role::Output)]);
        if let (OK, Some(i)) = (want, target.slot) {
            let s = &self.slots[i];
            want = if s.held {
                BUSY
            } else if s.phase == Phase::Finalized {
                INVALID_INPUT
            } else if len < s.algorithm.len {
                BUFFER_TOO_SMALL
            } else if s.algorithm.len == 0 && len > MAX_REQUEST {
                OUTPUT_TOO_LONG
            } else {
                OK
            };
        }
        let expected = match (want, target.slot) {
            (OK, Some(i)) => Some(self.slots[i].next_output(len)),
            _ => None,
        };
        let before = self.arena.clone();
        // SAFETY: the handle is NULL or live, and the output is NULL, backed
        // by its length of memory, or a range the function must refuse.
        let rc = unsafe { (t.output)(target.h, out.ptr, out.len) };
        if target
            .slot
            .is_some_and(|i| self.slots[i].phase == Phase::Finalized)
        {
            assert_ne!(rc, OK, "{} succeeded on a finalized handle", t.output_name);
        }
        expect_eq(t.output_name, "output", rc, want);
        self.wrote(t.output_name, Some(&out), &before, expected.as_deref());
        if let (OK, Some(i)) = (rc, target.slot) {
            let s = &mut self.slots[i];
            s.phase = match s.phase {
                _ if s.algorithm.len > 0 => Phase::Finalized,
                Phase::Squeezing(n) => Phase::Squeezing(n + len),
                _ => Phase::Squeezing(len),
            };
        }
    }

    /// The received MAC of a verification, at a stated length of `len` bytes:
    /// `right` when the call can compute one, `right` with a bit changed, or
    /// any range.
    fn received(
        &mut self,
        input: &mut Input<'_>,
        h: *mut c_void,
        len: usize,
        right: Option<Vec<u8>>,
    ) -> Arg {
        match (input.byte() % 8, right) {
            (0..=2, Some(mac)) if mac.len() == len => Arg::fresh(mac),
            (3..=4, Some(mut mac)) if mac.len() == len => {
                let at = pick(input, len);
                mac[at] ^= 1 << (input.byte() % 8);
                Arg::fresh(mac)
            }
            _ => {
                let seed = input.byte() & 0x7f;
                self.range(input, h, len, seed)
            }
        }
    }

    /// One call of a one-shot verification, whose three ranges are all read.
    fn verify_one_shot(&mut self, input: &mut Input<'_>) {
        let macs: Vec<_> = ALGORITHMS
            .iter()
            .filter_map(|a| match a.functions {
                Functions::Hmac(_, _, verify) => Some((a, verify)),
                _ => None,
            })
            .collect();
        let (a, verify) = macs[pick(input, macs.len())];
        let data_len = length(input, a.block, MAX_REQUEST);
        let seed = input.byte() & 0x7f;
        let data = self.range(input, ptr::null_mut(), data_len, seed);
        let key_len = self.key_len(input, a);
        let key = self.range(input, ptr::null_mut(), key_len, seed ^ 0x55);
        let key_fits = (KEY_MIN..=KEY_MAX).contains(&key.len);
        let read = [(&data, Role::Optional), (&key, Role::Required)];
        let right = (first_check(None, &read) == OK && key_fits)
            .then(|| by_one_shot(a, &self.contents(&key), &self.contents(&data), a.len));
        let mac = self.received(input, ptr::null_mut(), a.len, right.clone());
        let mut want = first_check(None, &[read[0], read[1], (&mac, Role::Required)]);
        if want == OK {
            want = match right {
                None => INVALID_INPUT,
                Some(right) if right == self.contents(&mac) => OK,
                Some(_) => TAG_MISMATCH,
            };
        }
        let before = self.arena.clone();
        let inputs = [&data, &key, &mac].map(Before::new);
        // SAFETY: each range is NULL, backed by its length of memory, or one
        // the function must refuse before it reads it.
        let rc = unsafe { verify(key.ptr, key.len, data.ptr, data.len, mac.ptr) };
        expect_eq(a.verify_name, "one-shot verification", rc, want);
        self.wrote(a.verify_name, None, &before, None);
        for input in inputs {
            input.assert_unchanged(a.verify_name);
        }
    }

    /// The handle of a verification: an HMAC handle most of the time, or
    /// NULL, a handle of another type or a key handle.
    fn hmac_target(&self, input: &mut Input<'_>) -> Target {
        let choice = input.byte() % 16;
        let is_hmac = |i: usize| self.slots[i].algorithm.kind() == Kind::Hmac;
        let offered: Vec<usize> = (0..self.slots.len())
            .filter(|i| choice < 4 || is_hmac(*i))
            .collect();
        if choice == 1 {
            return Target {
                h: self.foreign,
                own: false,
                slot: None,
            };
        }
        if choice == 0 || offered.is_empty() {
            return Target {
                h: ptr::null_mut(),
                own: false,
                slot: None,
            };
        }
        let i = offered[pick(input, offered.len())];
        Target {
            h: self.slots[i].h,
            own: is_hmac(i),
            slot: is_hmac(i).then_some(i),
        }
    }

    /// One verification of a handle.
    fn verify(&mut self, input: &mut Input<'_>) {
        const NAME: &str = "oxi_hmac_verify";
        let target = self.hmac_target(input);
        let near = target
            .slot
            .map_or(MAX_DIGEST, |i| self.slots[i].algorithm.len);
        let len = if input.one_in(4) {
            length(input, near, MAX_REQUEST)
        } else {
            near
        };
        let right = target.slot.map(|i| self.slots[i].next_output(near));
        let mac = self.received(input, target.h, len, right.clone());
        let mut want = first_check(Some(&target), &[(&mac, Role::Required)]);
        if let (OK, Some(i)) = (want, target.slot) {
            let s = &self.slots[i];
            want = if s.held {
                BUSY
            } else if s.phase == Phase::Finalized || len != s.algorithm.len {
                INVALID_INPUT
            } else if right == Some(self.contents(&mac)) {
                OK
            } else {
                TAG_MISMATCH
            };
        }
        let before = self.arena.clone();
        let mac_before = Before::new(&mac);
        // SAFETY: the handle is NULL or live, and the MAC is NULL, backed by
        // its length of memory, or a range the function must refuse.
        let rc = unsafe { oxi_hmac_verify(target.h, mac.ptr, mac.len) };
        if target
            .slot
            .is_some_and(|i| self.slots[i].phase == Phase::Finalized)
        {
            assert!(
                rc != OK && rc != TAG_MISMATCH,
                "{NAME} answered on a finalized handle"
            );
        }
        expect_eq(NAME, "verification", rc, want);
        self.wrote(NAME, None, &before, None);
        mac_before.assert_unchanged(NAME);
        if let (OK | TAG_MISMATCH, Some(i)) = (rc, target.slot) {
            self.slots[i].phase = Phase::Finalized;
        }
    }

    fn free(&mut self, input: &mut Input<'_>) {
        let (t, target) = self.target(input);
        match target.slot {
            Some(i) => free_slot(&self.slots.swap_remove(i)),
            None => {
                // SAFETY: the handle is NULL or live and of another type,
                // which the function leaves live.
                let freed = unsafe { freed_bytes_zero(t.free, target.h) };
                assert_eq!(freed, -1, "{} released what is not its own", t.free_name);
            }
        }
    }

    fn hold(&mut self, input: &mut Input<'_>) {
        if !self.slots.is_empty() {
            let i = pick(input, self.slots.len());
            let s = &mut self.slots[i];
            s.held = !s.held;
            // SAFETY: `s.h` is a live handle of its algorithm's type that no
            // call is using.
            unsafe { (type_of(s.algorithm.kind()).hold)(s.h, c_int::from(s.held)) };
        }
    }

    fn finish(&mut self) {
        for slot in self.slots.drain(..) {
            free_slot(&slot);
        }
        // SAFETY: `foreign` is the live key handle `State::new` made, freed
        // once.
        unsafe { oxi_aes_ctr_key_free(self.foreign) };
        assert!(operational(), "the module left its operational state");
    }
}

impl Slot {
    /// What the next finalize, or squeeze of `len` bytes, must write.
    fn next_output(&self, len: usize) -> Vec<u8> {
        let a = self.algorithm;
        match (a.functions, self.phase) {
            (Functions::Shake(..), Phase::Squeezing(n)) => {
                by_one_shot(a, &self.key, &self.message, n + len).split_off(n)
            }
            _ => by_one_shot(a, &self.key, &self.message, len),
        }
    }
}

/// The digest, MAC or first `len` bytes of output of the one-shot function.
/// Output past the bound of one request comes from a second handle.
fn by_one_shot(a: &Algorithm, key: &[u8], data: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0; if a.len > 0 { a.len } else { len }];
    // SAFETY: every range is a live slice of the length passed.
    let rc = unsafe {
        match a.functions {
            Functions::Hash(f, _) => f(data.as_ptr(), data.len(), out.as_mut_ptr()),
            Functions::Hmac(f, ..) => f(
                key.as_ptr(),
                key.len(),
                data.as_ptr(),
                data.len(),
                out.as_mut_ptr(),
            ),
            Functions::Shake(..) if len > MAX_REQUEST => {
                return by_handle(a, key, data, data.len(), len);
            }
            Functions::Shake(f, _) => f(data.as_ptr(), data.len(), out.as_mut_ptr(), len),
        }
    };
    expect_eq(a.name, "reference", rc, OK);
    out
}

/// The digest, MAC or first `len` bytes of output of a handle that takes the
/// message in two parts, the first of `split` bytes.
fn by_handle(a: &Algorithm, key: &[u8], data: &[u8], split: usize, len: usize) -> Vec<u8> {
    let t = type_of(a.kind());
    let mut h = ptr::null_mut();
    let mut out = vec![0; if a.len > 0 { a.len } else { len }];
    // SAFETY: every range is a live slice of the length passed, `h` is valid
    // for a write of one pointer, and the handle is live until its free.
    unsafe {
        let rc = match a.functions {
            Functions::Hash(_, new) | Functions::Shake(_, new) => new(&raw mut h),
            Functions::Hmac(_, new, _) => new(key.as_ptr(), key.len(), &raw mut h),
        };
        expect_eq(a.new_name, "reference", rc, OK);
        for part in [&data[..split], &data[split..]] {
            let rc = (t.update)(h, part.as_ptr(), part.len());
            expect_eq(t.update_name, "reference", rc, OK);
        }
        for part in out.chunks_mut(MAX_REQUEST) {
            let rc = (t.output)(h, part.as_mut_ptr(), part.len());
            expect_eq(t.output_name, "reference", rc, OK);
        }
        assert_eq!(
            freed_bytes_zero(t.free, h),
            1,
            "{} did not zeroize all of the handle",
            t.free_name
        );
    }
    out
}

fn free_slot(slot: &Slot) {
    let t = type_of(slot.algorithm.kind());
    // SAFETY: the handle is live, of this type and in use by no call, and its
    // owner has been taken from the state, so it is freed once.
    let freed = unsafe {
        (t.hold)(slot.h, 0);
        freed_bytes_zero(t.free, slot.h)
    };
    assert_eq!(
        freed, 1,
        "{} did not zeroize all of the handle",
        t.free_name
    );
}

fuzz_target!(
    init: initialise(),
    |data: &[u8]| {
        let mut input = Input { data };
        let mut state = State::new();
        for _ in 0..MAX_OPS {
            if input.is_empty() {
                break;
            }
            match input.byte() % 14 {
                0 | 1 => state.one_shot(&mut input),
                2..=4 => state.construct(&mut input),
                5..=7 => state.update(&mut input),
                8 | 9 => state.output(&mut input),
                10 => state.free(&mut input),
                11 => state.hold(&mut input),
                12 => state.verify_one_shot(&mut input),
                _ => state.verify(&mut input),
            }
        }
        state.finish();
    }
);
