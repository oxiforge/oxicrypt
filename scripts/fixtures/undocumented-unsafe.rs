//! Compiled into no crate. `scripts/check-unsafe-safety-comments.sh` lints
//! this file first, and fails unless the lint reports the one `unsafe` block
//! below. Do not document it.

pub fn first(bytes: &[u8; 4]) -> u8 {
    unsafe { *bytes.as_ptr() }
}
