//! What the fuzz targets of the C interface share: the input decoder, the
//! pointer arguments and where they point, the refusal of a range, the checks
//! on a call's result and on the memory it was given, the extent of a handle,
//! and the C functions the AES, DRBG and ECC handle targets call.

use core::ffi::{c_int, c_void};
use core::ptr;
use std::sync::{LazyLock, Once};

pub type NewFn = unsafe extern "C" fn(*mut *mut c_void) -> c_int;
pub type FreeFn = unsafe extern "C" fn(*mut c_void);

pub const OK: c_int = 0;
pub const NOT_OPERATIONAL: c_int = 1;
pub const INVALID_INPUT: c_int = 5;
pub const UNINSTANTIATED: c_int = 8;
pub const NULL_POINTER: c_int = 10;
pub const TAG_MISMATCH: c_int = 22;
pub const BUSY: c_int = 32;
pub const ENTROPY_UNAVAILABLE: c_int = 33;
pub const INTERNAL: c_int = 255;

pub const ARENA: usize = 4096;
pub const SENTINEL: u8 = 0xa5;

/// The handle pointer a constructor must leave in place when it fails.
pub const UNTOUCHED: *mut c_void = 0x5a5a_5a50 as *mut c_void;

unsafe extern "C" {
    fn oxi_init(profile: c_int) -> c_int;
    fn oxi_is_operational() -> c_int;
    pub fn oxi_drbg_instantiate(h: *mut c_void, perso: *const u8, perso_len: usize) -> c_int;
    pub fn oxi_drbg_generate(
        h: *mut c_void,
        additional: *const u8,
        additional_len: usize,
        out: *mut u8,
        out_len: usize,
    ) -> c_int;
    pub fn oxi_drbg_free(h: *mut c_void);
    pub fn oxi_test_hold_busy(h: *mut c_void, on: c_int);
    pub fn oxi_test_fail_next_draw_busy(skip: c_int);
    fn oxi_test_last_freed_bytes_zero() -> c_int;
}

/// Powers the module up once, under profile 0 (Unrestricted), which is then
/// the profile of the whole process.
pub fn initialise() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // SAFETY: takes no pointer or length, so no caller invariant applies.
        let rc = unsafe { oxi_init(0) };
        assert_eq!(rc, OK, "oxi_init failed with {rc}: is the target signed?");
    });
}

pub fn operational() -> bool {
    // SAFETY: takes no pointer or length, so no caller invariant applies.
    unsafe { oxi_is_operational() == 1 }
}

/// Calls `free` on `h` and returns what `oxi_test_last_freed_bytes_zero`
/// reports of that call: 1 when it released an allocation it had zeroized,
/// 0 when it released one it had not, -1 when it released none.
///
/// # Safety
///
/// `h` must be valid for `free`.
pub unsafe fn freed_bytes_zero(free: FreeFn, h: *mut c_void) -> c_int {
    // SAFETY: `h` is valid for `free` by contract.
    released(|| unsafe { free(h) }).1
}

/// What `call` returns, and what `oxi_test_last_freed_bytes_zero` reports of
/// it, as for [`freed_bytes_zero`].
pub fn released<T>(call: impl FnOnce() -> T) -> (T, c_int) {
    // SAFETY: takes no pointer or length, so no caller invariant applies.
    unsafe { oxi_test_last_freed_bytes_zero() };
    let returned = call();
    // SAFETY: as above.
    (returned, unsafe { oxi_test_last_freed_bytes_zero() })
}

/// Reads the input a byte at a time; an exhausted input reads as zeros.
pub struct Input<'a> {
    pub data: &'a [u8],
}

impl Input<'_> {
    pub fn byte(&mut self) -> u8 {
        match self.data.split_first() {
            Some((b, rest)) => {
                self.data = rest;
                *b
            }
            None => 0,
        }
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }

    /// True for one byte value in `n`.
    pub fn one_in(&mut self, n: u8) -> bool {
        self.byte().is_multiple_of(n)
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Where a pointer argument points.
pub enum Place {
    Null,
    /// An allocation of exactly the length passed, so one byte past it is
    /// outside every allocation.
    Fresh(Vec<u8>),
    /// A range of the shared arena, which other arguments may overlap.
    Arena(usize),
    /// A range starting inside a handle the call is made on.
    Handle,
    /// A range with no memory behind it, which the function must refuse
    /// before it reads or writes the range.
    Unbacked,
}

/// A pointer argument and its length.
pub struct Arg {
    pub place: Place,
    pub ptr: *mut u8,
    pub len: usize,
}

impl Arg {
    /// The bytes of the argument, empty when it has no memory behind it.
    pub fn contents(&self, arena: &[u8]) -> Vec<u8> {
        match &self.place {
            Place::Fresh(v) => v.clone(),
            Place::Arena(off) => arena[*off..off + self.len].to_vec(),
            Place::Null | Place::Handle | Place::Unbacked => Vec::new(),
        }
    }

    pub fn null(len: usize) -> Self {
        Self {
            place: Place::Null,
            ptr: ptr::null_mut(),
            len,
        }
    }

    pub fn fresh(mut contents: Vec<u8>) -> Self {
        Self {
            ptr: contents.as_mut_ptr(),
            len: contents.len(),
            place: Place::Fresh(contents),
        }
    }

    pub fn arena(arena: &mut [u8], off: usize, len: usize) -> Self {
        Self {
            place: Place::Arena(off),
            ptr: arena[off..off + len].as_mut_ptr(),
            len,
        }
    }

    pub fn in_handle(h: *mut c_void, off: usize, len: usize) -> Self {
        Self {
            place: Place::Handle,
            ptr: h.cast::<u8>().wrapping_add(off),
            len,
        }
    }

    pub fn unbacked(addr: usize, len: usize) -> Self {
        Self {
            place: Place::Unbacked,
            ptr: ptr::without_provenance_mut(addr),
            len,
        }
    }

    /// The range's offset in the arena and its length, when it is there.
    pub fn range(&self) -> Option<(usize, usize)> {
        match self.place {
            Place::Arena(off) => Some((off, self.len)),
            _ => None,
        }
    }
}

/// The bytes that every handle given to [`place`] has at least, for
/// [`handle_extent`].
pub const SHORTEST_HANDLE: usize = 32;

/// An argument that holds `contents`: in an allocation of its own, in the
/// arena, or in no memory the function may use: NULL, a range that starts
/// at any byte of the handle `h` when that is not NULL, or one that passes the
/// end of the address space by up to its whole length.
pub fn place(input: &mut Input<'_>, arena: &mut [u8], h: *mut c_void, contents: &[u8]) -> Arg {
    let len = contents.len();
    match input.byte() % 16 {
        0 => Arg::null(len),
        1 => {
            let back = 1 + usize::from(input.u16()) % len.max(1);
            Arg::unbacked(usize::MAX - back + 1, len)
        }
        2 if !h.is_null() => {
            let off = usize::from(input.u16()) % handle_extent(h, SHORTEST_HANDLE);
            Arg::in_handle(h, off, len)
        }
        // The first bytes of the arena alone, so that two arguments often meet.
        3..=6 => {
            let off = usize::from(input.u16() % 512);
            arena[off..off + len].copy_from_slice(contents);
            Arg::arena(arena, off, len)
        }
        _ => Arg::fresh(contents.to_vec()),
    }
}

/// A valid pointer with a length above `PTRDIFF_MAX`.
pub fn too_long(input: &mut Input<'_>, arena: &mut [u8]) -> Arg {
    Arg {
        place: Place::Unbacked,
        ptr: arena.as_mut_ptr(),
        len: isize::MAX as usize + 1 + usize::from(input.byte()),
    }
}

/// `bytes` as they are, with one byte changed, all 0, all 1 bits, or replaced
/// by the input's.
pub fn varied(input: &mut Input<'_>, mut bytes: Vec<u8>) -> Vec<u8> {
    match input.byte() % 8 {
        0..=3 => {}
        4 | 5 => {
            let at = usize::from(input.u16()) % bytes.len();
            bytes[at] ^= input.byte();
        }
        6 => bytes.fill(if input.one_in(2) { 0 } else { 0xff }),
        _ => bytes.fill_with(|| input.byte()),
    }
    bytes
}

/// The bytes that `digits`, an even number of hexadecimal digits, write.
pub fn hex(digits: &str) -> Vec<u8> {
    let pairs = digits.as_bytes().chunks_exact(2);
    pairs
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// What a call does with an argument.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Use {
    Reads,
    /// Reads it, and accepts NULL with a length of 0.
    ReadsOptional,
    Writes,
}

/// The code of the first checks of the ECC and RSA functions, which come
/// before anything is read or written: `NullPointer` for a required NULL, then
/// `InvalidInput` for a NULL with a length, a range that is longer than
/// `PTRDIFF_MAX` or passes the end of the address space, or a written range
/// that shares a byte with another. `None` when they accept the ranges.
pub fn refusal(ranges: &[(&Arg, Use)]) -> Option<c_int> {
    if ranges
        .iter()
        .any(|(a, how)| a.ptr.is_null() && *how != Use::ReadsOptional)
    {
        return Some(NULL_POINTER);
    }
    let bad = |a: &Arg| {
        a.len > isize::MAX as usize
            || a.ptr.addr().checked_add(a.len).is_none()
            || (a.ptr.is_null() && a.len > 0)
    };
    if ranges.iter().any(|(a, _)| bad(a)) {
        return Some(INVALID_INPUT);
    }
    let meets = |a: &Arg, b: &Arg| shares_byte((a.ptr.addr(), a.len), (b.ptr.addr(), b.len));
    let overlap = ranges.iter().enumerate().any(|(i, (a, how))| {
        ranges[i + 1..]
            .iter()
            .any(|(b, other)| (*how == Use::Writes || *other == Use::Writes) && meets(a, b))
    });
    overlap.then_some(INVALID_INPUT)
}

/// The bytes of the arena, and of each argument with an allocation of its
/// own, before a call.
pub struct Before {
    arena: Vec<u8>,
    fresh: Vec<Option<Vec<u8>>>,
}

impl Before {
    pub fn of(arena: &[u8], args: &[&Arg]) -> Self {
        let fresh = args.iter().map(|a| match &a.place {
            Place::Fresh(v) => Some(v.clone()),
            _ => None,
        });
        Self {
            arena: arena.to_vec(),
            fresh: fresh.collect(),
        }
    }

    /// Checks that the call `what` on `args`, those of [`Before::of`], wrote
    /// to no argument but those that `wrote` marks, and nowhere else in the
    /// arena.
    pub fn check(&self, what: &str, arena: &[u8], args: &[&Arg], wrote: &[bool]) {
        assert_eq!(args.len(), wrote.len());
        let mut expected = self.arena.clone();
        for ((a, before), wrote) in args.iter().zip(&self.fresh).zip(wrote) {
            match (&a.place, before) {
                (Place::Fresh(v), Some(before)) if !wrote => {
                    assert!(v == before, "{what} wrote to an argument it must not");
                }
                (Place::Arena(off), _) if *wrote => {
                    let range = *off..off + a.len;
                    expected[range.clone()].copy_from_slice(&arena[range]);
                }
                _ => {}
            }
        }
        assert!(expected == arena, "{what} wrote outside its outputs");
    }
}

pub fn expect_in(what: &str, on: &str, rc: c_int, codes: &[c_int]) {
    assert!(
        codes.contains(&rc),
        "{what} ({on}) returned {rc}, which its documentation does not name; documented: {codes:?}"
    );
}

pub fn expect_eq(what: &str, on: &str, rc: c_int, want: c_int) {
    assert_eq!(rc, want, "{what} ({on}) returned {rc}, expected {want}");
}

unsafe extern "C" {
    fn malloc_usable_size(p: *mut c_void) -> usize;
}

/// The bytes of the live handle `h` that no argument may share. Under
/// AddressSanitizer this is the whole handle: its `malloc_usable_size` is the
/// size the library asked for. An allocator that rounds sizes up, as the
/// `--coverage` build's does, would count bytes past the handle, so there it
/// is `prefix`, which must not pass the end of any handle the target makes.
pub fn handle_extent(h: *mut c_void, prefix: usize) -> usize {
    static EXACT: LazyLock<bool> = LazyLock::new(|| {
        let mut one = Box::new(0u8);
        // SAFETY: `one` is a live allocation, and Rust's default allocator
        // takes one of this alignment from `malloc`.
        unsafe { malloc_usable_size((&raw mut *one).cast()) == 1 }
    });
    if *EXACT {
        // SAFETY: `h` is the start of a live allocation that the library
        // made with Rust's default allocator, which is `malloc`'s.
        unsafe { malloc_usable_size(h) }
    } else {
        prefix
    }
}

/// The bytes of the live handle `h` that [`handle_extent`] counts, or none for
/// NULL. A call that must leave a handle alone changes none of them.
pub fn handle_bytes(h: *mut c_void, prefix: usize) -> Vec<u8> {
    if h.is_null() {
        return Vec::new();
    }
    (0..handle_extent(h, prefix))
        // SAFETY: the offset lies inside the live allocation at `h`. The
        // library that made it is linked as compiled code, so every byte of
        // it, padding included, holds a value here.
        .map(|at| unsafe { h.cast::<u8>().add(at).read_volatile() })
        .collect()
}

/// Whether two ranges, each a start and a length, share a byte. Neither may
/// pass the end of the address space.
pub fn shares_byte(a: (usize, usize), b: (usize, usize)) -> bool {
    a.1 > 0 && b.1 > 0 && a.0 < b.0 + b.1 && b.0 < a.0 + a.1
}
