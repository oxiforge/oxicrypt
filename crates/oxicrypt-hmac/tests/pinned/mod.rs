//! The statements of `src/lib.rs` that hold a key-derived value, for the
//! source scans: `key_derived_locals_wiped` here, and those of
//! `tools/doc-guard`, which includes this file.

#![allow(
    dead_code,
    unreachable_pub,
    reason = "each scan reads the part of the table it checks"
)]

/// A function that keys or finalizes an `Hmac` where it lies.
pub struct Pinned {
    pub function: &'static str,
    /// Every `let` of the function, in order.
    pub lets: &'static [&'static str],
    /// What the branch for a key longer than the block does with its
    /// bindings: one update and one finalize form of the hash, whose error
    /// is returned.
    pub long_key: &'static [&'static str],
}

pub const PINNED: [Pinned; 3] = [
    Pinned {
        function: "absorb_key",
        lets: &[
            "let mut k0 = Zeroizing::new([0u8; B]);",
            "let mut digest = Zeroizing::new([0u8; L]);",
            "let mut hash = H::block_empty();",
            "let mut inner_key = Zeroizing::new([0u8; B]);",
            "let mut outer_key = Zeroizing::new([0u8; B]);",
        ],
        long_key: &[
            "hash.block_update(key);",
            "hash.block_finalize_in_place(started, &mut digest)?;",
            "k0[..L].copy_from_slice(&*digest);",
        ],
    },
    Pinned {
        function: "finalize_in_place",
        lets: &["let result = self.compute(started, out);"],
        long_key: &[],
    },
    Pinned {
        function: "compute",
        lets: &["let mut inner_digest = Zeroizing::new([0u8; L]);"],
        long_key: &[],
    },
];
