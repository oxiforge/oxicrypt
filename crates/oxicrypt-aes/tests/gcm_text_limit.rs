//! `gcm_encrypt` and `gcm_decrypt` refuse a text over 2^36 − 32 bytes
//! (SP 800-38D §5.2.1.1), driven through the public functions.
//!
//! The text is address space mapped for reading, which neither function
//! reads: it refuses the length over the limit, and at the limit the
//! output, which is of another length. The limit on associated data,
//! 2^61 − 1 bytes, is not driven, because no address space holds that much.

#![cfg(all(target_os = "linux", target_pointer_width = "64"))]
#![allow(clippy::unwrap_used, clippy::panic)]

use core::ffi::{c_int, c_long, c_void};
use oxicrypt_aes::{GcmKey, ModeError, gcm_decrypt, gcm_encrypt};
use oxicrypt_module::{KatEntry, Rbg, RbgError, initialize_with_tests};

/// The longest text GCM accepts, in bytes.
const MAX_TEXT_LEN: usize = (1 << 36) - 32;

unsafe extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: c_long,
    ) -> *mut c_void;
}

/// `len` zero bytes of address space with no memory reserved for them, left
/// mapped until the process ends.
fn mapped(len: usize) -> &'static [u8] {
    const PROT_READ: c_int = 1;
    const MAP_PRIVATE: c_int = 0x02;
    const MAP_ANONYMOUS: c_int = 0x20;
    const MAP_NORESERVE: c_int = 0x4000;
    // SAFETY: an anonymous private mapping at an address the kernel chooses;
    // the result is checked below.
    let base = unsafe {
        mmap(
            core::ptr::null_mut(),
            len,
            PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(base.addr(), usize::MAX, "mmap of {len} bytes failed");
    // SAFETY: the mapping is `len` readable bytes, below `isize::MAX`, that
    // nothing writes or unmaps.
    unsafe { core::slice::from_raw_parts(base.cast::<u8>(), len) }
}

/// A generator of constant bytes. Both lengths are refused before a draw.
struct ConstantRbg;

impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for ConstantRbg {}

impl Rbg for ConstantRbg {
    fn strength_bits(&self) -> u32 {
        256
    }

    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        out.fill(0x24);
        Ok(())
    }
}

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

#[test]
fn gcm_functions_refuse_a_text_over_the_limit() {
    initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap_or_else(|e| panic!("{e}"));
    let mut key = GcmKey::new();
    key.set_key(&[0x0b; 16]).unwrap();

    let over = mapped(MAX_TEXT_LEN + 1);
    let at_limit = over.split_last().unwrap().1;
    for (text, refusal) in [
        (over, ModeError::InvalidPayloadLength),
        (at_limit, ModeError::LengthMismatch),
    ] {
        let mut out = [0u8; 8];
        assert_eq!(
            gcm_encrypt(&key, &mut ConstantRbg, b"", text, &mut out).map(|_| ()),
            Err(refusal),
            "encrypt {} bytes",
            text.len()
        );
        assert_eq!(
            gcm_decrypt(&key, &[0; 12], b"", text, &[0; 16], &mut out),
            Err(refusal),
            "decrypt {} bytes",
            text.len()
        );
    }
}
