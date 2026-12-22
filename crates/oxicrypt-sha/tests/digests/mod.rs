//! The eleven hash types behind one trait each for what every type has, what
//! the ten digests add and what the seven counted types add, so that a test
//! runs over all of them.

// Each test target uses a part of this file.
#![allow(
    dead_code,
    unreachable_pub,
    unused_imports,
    unused_macros,
    clippy::arithmetic_side_effects
)]

#[path = "../common/mod.rs"]
mod process;
pub use process::*;

use oxicrypt_module::{
    Error, SelfTestStarted, Service, State, require_self_test_started_token, state,
};
use oxicrypt_sha::seam::{Function, Inspect, Wipe, all_calls, calls};
use oxicrypt_sha::sha1::{Sha1, sha1};
use oxicrypt_sha::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use oxicrypt_sha::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use std::vec::Vec;

/// What an output holds before a call that must leave it unchanged.
pub const PATTERN: u8 = 0x5a;

/// What every hash type has.
pub trait Digest: Clone + core::fmt::Debug + Inspect {
    const NAME: &'static str;
    const SERVICE: Service;
    const BLOCK: usize;
    const LEN: usize;
    const FUNCTION: Function;
    const SCRATCH: Wipe;
    /// A NIST message and its digest.
    const VECTOR: (&'static [u8], &'static [u8]);

    fn gated() -> Result<Self, Error>;
    fn internal() -> Result<Self, Error>;
    fn initial() -> Self;
    fn feed(&mut self, data: &[u8]);
    fn into_with(self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error>;
    fn in_place(&mut self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error>;
    fn with(self, started: &SelfTestStarted) -> Vec<u8>;
}

/// What the ten types the module offers as digests add.
pub trait PublicDigest: Digest {
    fn into(self, out: &mut [u8]) -> Result<(), Error>;
    fn by_value(self) -> Result<Vec<u8>, Error>;
    fn one_shot(data: &[u8]) -> Result<Vec<u8>, Error>;
    fn one_shot_into(data: &[u8], out: &mut [u8]) -> Result<(), Error>;
}

/// What the seven types with a message length bound add.
pub trait Counted: Digest {
    /// The longest message in bytes.
    const BOUND: u64;
    fn preset(&mut self, bytes: u64);
}

macro_rules! digest {
    ($t:ty, $new:ident, $service:ident, $block:expr, $len:expr, $function:ident, $scratch:ident,
     $msg:ident, $md:ident) => {
        impl Digest for $t {
            const NAME: &'static str = stringify!($service);
            const SERVICE: Service = Service::$service;
            const BLOCK: usize = $block;
            const LEN: usize = $len;
            const FUNCTION: Function = Function::$function;
            const SCRATCH: Wipe = Wipe::$scratch;
            const VECTOR: (&'static [u8], &'static [u8]) =
                (&oxicrypt_test_vectors::$msg, &oxicrypt_test_vectors::$md);

            fn gated() -> Result<Self, Error> {
                <$t>::$new()
            }
            fn internal() -> Result<Self, Error> {
                <$t>::new_internal()
            }
            fn initial() -> Self {
                <$t>::initial_state()
            }
            fn feed(&mut self, data: &[u8]) {
                self.update(data);
            }
            fn into_with(self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error> {
                self.finalize_into_with(started, out.try_into().unwrap())
            }
            fn in_place(&mut self, started: &SelfTestStarted, out: &mut [u8]) -> Result<(), Error> {
                self.finalize_in_place(started, out.try_into().unwrap())
            }
            fn with(self, started: &SelfTestStarted) -> Vec<u8> {
                self.finalize_with(started).to_vec()
            }
        }
    };
}

macro_rules! public_digest {
    ($t:ty, $one_shot:path, $one_shot_into:path) => {
        impl PublicDigest for $t {
            fn into(self, out: &mut [u8]) -> Result<(), Error> {
                self.finalize_into(out.try_into().unwrap())
            }
            fn by_value(self) -> Result<Vec<u8>, Error> {
                self.finalize().map(|digest| digest.to_vec())
            }
            fn one_shot(data: &[u8]) -> Result<Vec<u8>, Error> {
                $one_shot(data).map(|digest| digest.to_vec())
            }
            fn one_shot_into(data: &[u8], out: &mut [u8]) -> Result<(), Error> {
                $one_shot_into(data, out.try_into().unwrap())
            }
        }
    };
}

macro_rules! counted {
    ($t:ty, $bound:expr) => {
        impl Counted for $t {
            const BOUND: u64 = $bound;
            fn preset(&mut self, bytes: u64) {
                self.preset_message_len(bytes);
            }
        }
    };
}

digest!(
    Sha1,
    new,
    Sha1,
    64,
    20,
    Sha1,
    Sha1Scratch,
    SHA_1_MSG,
    SHA_1_MD
);
digest!(
    Sha224,
    new,
    Sha224,
    64,
    28,
    Sha256,
    Sha256Scratch,
    SHA_224_MSG,
    SHA_224_MD
);
digest!(
    Sha256,
    new,
    Sha256,
    64,
    32,
    Sha256,
    Sha256Scratch,
    SHA_256_MSG,
    SHA_256_MD
);
digest!(
    Sha384,
    new,
    Sha384,
    128,
    48,
    Sha512,
    Sha512Scratch,
    SHA_384_MSG,
    SHA_384_MD
);
digest!(
    Sha512,
    new,
    Sha512,
    128,
    64,
    Sha512,
    Sha512Scratch,
    SHA_512_MSG,
    SHA_512_MD
);
digest!(
    Sha512_224,
    new,
    Sha512_224,
    128,
    28,
    Sha512,
    Sha512Scratch,
    SHA_512_224_MSG,
    SHA_512_224_MD
);
digest!(
    Sha512_256,
    new,
    Sha512_256,
    128,
    32,
    Sha512,
    Sha512Scratch,
    SHA_512_256_MSG,
    SHA_512_256_MD
);
digest!(
    Sha3_224,
    new_224,
    Sha3_224,
    144,
    28,
    Keccak,
    KeccakScratch,
    SHA3_224_MSG,
    SHA3_224_MD
);
digest!(
    Sha3_256,
    new_256,
    Sha3_256,
    136,
    32,
    Keccak,
    KeccakScratch,
    SHA3_256_MSG,
    SHA3_256_MD
);
digest!(
    Sha3_384,
    new_384,
    Sha3_384,
    104,
    48,
    Keccak,
    KeccakScratch,
    SHA3_384_MSG,
    SHA3_384_MD
);
digest!(
    Sha3_512,
    new_512,
    Sha3_512,
    72,
    64,
    Keccak,
    KeccakScratch,
    SHA3_512_MSG,
    SHA3_512_MD
);

public_digest!(
    Sha224,
    oxicrypt_sha::sha224::sha224,
    oxicrypt_sha::sha224::sha224_into
);
public_digest!(
    Sha256,
    oxicrypt_sha::sha256::sha256,
    oxicrypt_sha::sha256::sha256_into
);
public_digest!(
    Sha384,
    oxicrypt_sha::sha384::sha384,
    oxicrypt_sha::sha384::sha384_into
);
public_digest!(
    Sha512,
    oxicrypt_sha::sha512::sha512,
    oxicrypt_sha::sha512::sha512_into
);
public_digest!(
    Sha512_224,
    oxicrypt_sha::sha512_t::sha512_224,
    oxicrypt_sha::sha512_t::sha512_224_into
);
public_digest!(
    Sha512_256,
    oxicrypt_sha::sha512_t::sha512_256,
    oxicrypt_sha::sha512_t::sha512_256_into
);
public_digest!(
    Sha3_224,
    oxicrypt_sha::sha3::sha3_224,
    oxicrypt_sha::sha3::sha3_224_into
);
public_digest!(
    Sha3_256,
    oxicrypt_sha::sha3::sha3_256,
    oxicrypt_sha::sha3::sha3_256_into
);
public_digest!(
    Sha3_384,
    oxicrypt_sha::sha3::sha3_384,
    oxicrypt_sha::sha3::sha3_384_into
);
public_digest!(
    Sha3_512,
    oxicrypt_sha::sha3::sha3_512,
    oxicrypt_sha::sha3::sha3_512_into
);

counted!(Sha1, (1 << 61) - 1);
counted!(Sha224, (1 << 61) - 1);
counted!(Sha256, (1 << 61) - 1);
counted!(Sha384, u64::MAX);
counted!(Sha512, u64::MAX);
counted!(Sha512_224, u64::MAX);
counted!(Sha512_256, u64::MAX);

/// Calls `$f::<T>($args)` for each of the seven counted types and evaluates
/// to their number.
macro_rules! each_counted {
    ($f:ident($($arg:expr),*)) => {{
        $f::<oxicrypt_sha::Sha1>($($arg),*);
        $f::<oxicrypt_sha::Sha224>($($arg),*);
        $f::<oxicrypt_sha::Sha256>($($arg),*);
        $f::<oxicrypt_sha::Sha384>($($arg),*);
        $f::<oxicrypt_sha::Sha512>($($arg),*);
        $f::<oxicrypt_sha::Sha512_224>($($arg),*);
        $f::<oxicrypt_sha::Sha512_256>($($arg),*);
        7_usize
    }};
}
pub(crate) use each_counted;

/// [`each_counted`] for the ten public digests.
macro_rules! each_public {
    ($f:ident($($arg:expr),*)) => {{
        $f::<oxicrypt_sha::Sha224>($($arg),*);
        $f::<oxicrypt_sha::Sha256>($($arg),*);
        $f::<oxicrypt_sha::Sha384>($($arg),*);
        $f::<oxicrypt_sha::Sha512>($($arg),*);
        $f::<oxicrypt_sha::Sha512_224>($($arg),*);
        $f::<oxicrypt_sha::Sha512_256>($($arg),*);
        $f::<oxicrypt_sha::sha3::Sha3_224>($($arg),*);
        $f::<oxicrypt_sha::sha3::Sha3_256>($($arg),*);
        $f::<oxicrypt_sha::sha3::Sha3_384>($($arg),*);
        $f::<oxicrypt_sha::sha3::Sha3_512>($($arg),*);
        10_usize
    }};
}
pub(crate) use each_public;

/// [`each_counted`] for the eleven hash types.
macro_rules! each_digest {
    ($f:ident($($arg:expr),*)) => {{
        $f::<oxicrypt_sha::Sha1>($($arg),*);
        1 + $crate::common::each_public!($f($($arg),*))
    }};
}
pub(crate) use each_digest;

/// Decodes a hex literal.
pub fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The digest of the concatenation of `pieces`, one update for each.
pub fn digest_of<T: Digest>(pieces: &[&[u8]]) -> Vec<u8> {
    ensure_initialized();
    let mut h = T::internal().unwrap();
    for piece in pieces {
        h.feed(piece);
    }
    let mut out = std::vec![0; T::LEN];
    h.into_with(&require_self_test_started_token().unwrap(), &mut out)
        .unwrap();
    out
}

/// `len` bytes that are all non-zero.
pub fn pattern(len: usize) -> Vec<u8> {
    (1..=251).cycle().take(len).collect()
}

/// A message exactly at the length bound yields a digest; one byte more
/// yields no digest through `finalize_into_with`, and through the by-value
/// `finalize_with`, in a process of its own, zeros and a failed module.
pub fn length_bound_arms<T: Counted>(module: &str, name: &str, bound: u64) {
    ensure_initialized();
    assert_eq!(T::BOUND, bound);
    let started = require_self_test_started_token().unwrap();
    let below = bound - T::BLOCK as u64;
    let block = pattern(T::BLOCK);

    let mut h = T::internal().unwrap();
    h.preset(below);
    assert_eq!(h.fill(), T::BLOCK - 1);
    h.feed(&block);
    let mut out = std::vec![PATTERN; T::LEN];
    assert_eq!(h.into_with(&started, &mut out), Ok(()));
    assert_ne!(out, std::vec![PATTERN; T::LEN]);

    let past = || {
        let mut h = T::internal().unwrap();
        h.preset(below);
        let before = all_calls();
        h.feed(&pattern(T::BLOCK + 1));
        assert!(h.reads_zero());
        h.feed(&block);
        assert!(h.reads_zero());
        assert_eq!(all_calls(), before);
        h
    };
    let mut out = std::vec![PATTERN; T::LEN];
    assert_eq!(
        past().into_with(&started, &mut out),
        Err(Error::InvalidInput)
    );
    assert_eq!(out, std::vec![PATTERN; T::LEN]);

    isolated_case(module, name, T::NAME, || {
        assert_eq!(past().with(&started), std::vec![0; T::LEN]);
        assert_eq!(state(), State::Error);
        assert_eq!(
            oxicrypt_sha::sha256(b""),
            Err(Error::NotOperational {
                current: State::Error
            })
        );
    });
}
