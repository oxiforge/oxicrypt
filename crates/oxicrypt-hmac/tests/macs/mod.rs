//! The eleven HMAC types behind one trait, so that a test runs over all of
//! them, and the recorded vectors.

// Each test target uses a part of this file.
#![allow(
    dead_code,
    unreachable_pub,
    unused_imports,
    unused_macros,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

#[path = "../../../oxicrypt-sha/tests/common/mod.rs"]
mod process;
pub use process::*;

use oxicrypt_hmac::{
    HmacSha1, HmacSha3_224, HmacSha3_256, HmacSha3_384, HmacSha3_512, HmacSha224, HmacSha256,
    HmacSha384, HmacSha512, HmacSha512_224, HmacSha512_256, MacError,
};
use oxicrypt_module::{Error, SelfTestStarted, Service, State};
use oxicrypt_sha::seam::Inspect;
use oxicrypt_test_vectors::hmac_casts as vectors;
use std::string::String;
use std::vec::Vec;

/// What an output holds before a call that must leave it unchanged.
pub const PATTERN: u8 = 0x5a;

/// The refusal of a module in its error state.
pub const FAILED: Error = Error::NotOperational {
    current: State::Error,
};

pub trait Mac: Sized {
    const NAME: &'static str;
    const SERVICE: Service;
    /// The name of its rows in `vendor/nist/MANIFEST.toml`.
    const ROW: &'static str;
    const BLOCK: usize;
    const LEN: usize;
    /// The key, the message and the MAC of its self-test.
    const VECTOR: [&'static [u8]; 3];

    fn gated(key: &[u8]) -> Result<Self, Error>;
    fn internal(key: &[u8]) -> Result<Self, Error>;
    fn unkeyed() -> Self;
    fn key(&mut self, key: &[u8]) -> Result<(), Error>;
    fn feed(&mut self, data: &[u8]);
    fn into(self, out: &mut [u8]) -> Result<(), Error>;
    fn into_with(self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error>;
    fn in_place(&mut self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error>;
    fn check(self, mac: &[u8]) -> Result<(), MacError>;
    fn check_in_place(&mut self, mac: &[u8]) -> Result<(), MacError>;
    fn phase_name(&self) -> &'static str;
    /// The chaining value, buffer, fill and count of each hash state.
    fn states(&self) -> [(Vec<u8>, Vec<u8>, usize, u64); 2];
    /// Whether both hash states read zero.
    fn reads_zero(&self) -> bool;
}

/// The seven variants whose hash has a message length bound.
pub trait Counted: Mac {
    /// The longest message of the hash in bytes.
    const HASH_BOUND: u64;
    fn preset(&mut self, bytes: u64);
}

macro_rules! mac {
    ($t:ident, $row:literal, $block:literal, $len:literal, $key:ident, $msg:ident, $mac:ident) => {
        impl Mac for $t {
            const NAME: &'static str = stringify!($t);
            const SERVICE: Service = Service::$t;
            const ROW: &'static str = $row;
            const BLOCK: usize = $block;
            const LEN: usize = $len;
            const VECTOR: [&'static [u8]; 3] = [&vectors::$key, &vectors::$msg, &vectors::$mac];

            fn gated(key: &[u8]) -> Result<Self, Error> {
                Self::new(key)
            }
            fn internal(key: &[u8]) -> Result<Self, Error> {
                Self::new_internal(key)
            }
            fn unkeyed() -> Self {
                Self::empty()
            }
            fn key(&mut self, key: &[u8]) -> Result<(), Error> {
                self.set_key(key)
            }
            fn feed(&mut self, data: &[u8]) {
                self.update(data);
            }
            fn into(self, out: &mut [u8]) -> Result<(), Error> {
                self.finalize_into(out.try_into().unwrap())
            }
            fn into_with(self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error> {
                self.finalize_into_with(started, out.try_into().unwrap())
            }
            fn in_place(&mut self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error> {
                self.finalize_in_place(started, out.try_into().unwrap())
            }
            fn check(self, mac: &[u8]) -> Result<(), MacError> {
                self.verify(mac.try_into().unwrap())
            }
            fn check_in_place(&mut self, mac: &[u8]) -> Result<(), MacError> {
                self.verify_in_place(mac.try_into().unwrap())
            }
            fn phase_name(&self) -> &'static str {
                self.phase()
            }
            fn states(&self) -> [(Vec<u8>, Vec<u8>, usize, u64); 2] {
                self.hashers()
                    .map(|h| (h.chaining(), h.buffer(), h.fill(), h.counted()))
            }
            fn reads_zero(&self) -> bool {
                self.hashers().iter().all(|h| h.reads_zero())
            }
        }
    };
}

mac!(
    HmacSha1,
    "HMAC_SHA_1",
    64,
    20,
    HMAC_SHA_1_KEY,
    HMAC_SHA_1_MSG,
    HMAC_SHA_1_MAC
);
mac!(
    HmacSha224,
    "HMAC_SHA2_224",
    64,
    28,
    HMAC_SHA2_224_KEY,
    HMAC_SHA2_224_MSG,
    HMAC_SHA2_224_MAC
);
mac!(
    HmacSha256,
    "HMAC_SHA2_256",
    64,
    32,
    HMAC_SHA2_256_KEY,
    HMAC_SHA2_256_MSG,
    HMAC_SHA2_256_MAC
);
mac!(
    HmacSha384,
    "HMAC_SHA2_384",
    128,
    48,
    HMAC_SHA2_384_KEY,
    HMAC_SHA2_384_MSG,
    HMAC_SHA2_384_MAC
);
mac!(
    HmacSha512,
    "HMAC_SHA2_512",
    128,
    64,
    HMAC_SHA2_512_KEY,
    HMAC_SHA2_512_MSG,
    HMAC_SHA2_512_MAC
);
mac!(
    HmacSha512_224,
    "HMAC_SHA2_512_224",
    128,
    28,
    HMAC_SHA2_512_224_KEY,
    HMAC_SHA2_512_224_MSG,
    HMAC_SHA2_512_224_MAC
);
mac!(
    HmacSha512_256,
    "HMAC_SHA2_512_256",
    128,
    32,
    HMAC_SHA2_512_256_KEY,
    HMAC_SHA2_512_256_MSG,
    HMAC_SHA2_512_256_MAC
);
mac!(
    HmacSha3_224,
    "HMAC_SHA3_224",
    144,
    28,
    HMAC_SHA3_224_KEY,
    HMAC_SHA3_224_MSG,
    HMAC_SHA3_224_MAC
);
mac!(
    HmacSha3_256,
    "HMAC_SHA3_256",
    136,
    32,
    HMAC_SHA3_256_KEY,
    HMAC_SHA3_256_MSG,
    HMAC_SHA3_256_MAC
);
mac!(
    HmacSha3_384,
    "HMAC_SHA3_384",
    104,
    48,
    HMAC_SHA3_384_KEY,
    HMAC_SHA3_384_MSG,
    HMAC_SHA3_384_MAC
);
mac!(
    HmacSha3_512,
    "HMAC_SHA3_512",
    72,
    64,
    HMAC_SHA3_512_KEY,
    HMAC_SHA3_512_MSG,
    HMAC_SHA3_512_MAC
);

macro_rules! counted {
    ($($t:ident, $bound:expr;)+) => {$(
        impl Counted for $t {
            const HASH_BOUND: u64 = $bound;
            fn preset(&mut self, bytes: u64) {
                self.preset_message_len(bytes);
            }
        }
    )+};
}

counted! {
    HmacSha1, (1 << 61) - 1;
    HmacSha224, (1 << 61) - 1;
    HmacSha256, (1 << 61) - 1;
    HmacSha384, u64::MAX;
    HmacSha512, u64::MAX;
    HmacSha512_224, u64::MAX;
    HmacSha512_256, u64::MAX;
}

/// Calls a generic function for each of `types` and gives their number.
macro_rules! each_of {
    ([$($t:ident),+] $f:ident $args:tt) => {{
        let mut count = 0usize;
        $( $f::<oxicrypt_hmac::$t> $args; count += 1; )+
        count
    }};
}
pub(crate) use each_of;

/// Calls a generic function for each of the eleven variants and gives their
/// number.
macro_rules! each_mac {
    ($f:ident $args:tt) => {
        $crate::common::each_of!(
            [
                HmacSha1, HmacSha224, HmacSha256, HmacSha384, HmacSha512, HmacSha512_224,
                HmacSha512_256, HmacSha3_224, HmacSha3_256, HmacSha3_384, HmacSha3_512
            ] $f $args
        )
    };
}
pub(crate) use each_mac;

/// The same for the seven variants of [`Counted`].
macro_rules! each_counted {
    ($f:ident $args:tt) => {
        $crate::common::each_of!(
            [
                HmacSha1, HmacSha224, HmacSha256, HmacSha384, HmacSha512, HmacSha512_224,
                HmacSha512_256
            ] $f $args
        )
    };
}
pub(crate) use each_counted;

/// An object that absorbed the message of its self-test.
pub fn fed<T: Mac>() -> T {
    let mut mac = T::internal(T::VECTOR[0]).unwrap();
    mac.feed(T::VECTOR[1]);
    mac
}

/// A verify function over an object it takes.
pub type Check<T> = fn(T, &[u8]) -> Result<(), MacError>;

/// The MAC of the self-test of `T` with the byte at `at` changed.
pub fn changed_at<T: Mac>(at: usize) -> Vec<u8> {
    let mut mac = T::VECTOR[2].to_vec();
    *mac.get_mut(at).unwrap() ^= 0x01;
    mac
}

/// An output filled with [`PATTERN`].
pub fn pattern_out<T: Mac>() -> Vec<u8> {
    std::vec![PATTERN; T::LEN]
}

/// `len` bytes, byte `i` being `i` modulo 251.
pub fn counting(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// The bytes of a hexadecimal string.
pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The file `name` of `vendor/nist`.
pub fn vendored(name: &str) -> String {
    let nist = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/nist");
    std::fs::read_to_string(nist.join(name)).unwrap()
}

/// The value after `key` and up to `end` in `text`.
pub fn field<'a>(text: &'a str, key: &str, end: char) -> &'a str {
    let (_, rest) = text.split_once(key).unwrap();
    rest.split(end).next().unwrap().trim()
}

/// The entry of the variant `row` in the file of the independent generator.
pub fn recorded(row: &str) -> String {
    let file = vendored("independent/hmac-vectors.json");
    let (_, entry) = file
        .split_once(&std::format!("\"row\": \"{row}\""))
        .unwrap();
    String::from(entry.split("\"row\"").next().unwrap())
}
