//! What the fuzz targets of the C interface share: the input decoder, the
//! pointer arguments and where they point, the checks on a call's result,
//! the extent of a handle, and the C functions the AES and DRBG handle
//! targets call.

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
    // SAFETY: the record functions take no pointer; `h` is valid for `free`
    // by contract.
    unsafe {
        oxi_test_last_freed_bytes_zero();
        free(h);
        oxi_test_last_freed_bytes_zero()
    }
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

/// Whether two ranges, each a start and a length, share a byte. Neither may
/// pass the end of the address space.
pub fn shares_byte(a: (usize, usize), b: (usize, usize)) -> bool {
    a.1 > 0 && b.1 > 0 && a.0 < b.0 + b.1 && b.0 < a.0 + a.1
}
