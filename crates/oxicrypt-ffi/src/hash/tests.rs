//! The one-shot functions, the handles and their refusals on an operational
//! module. No test here starts a process, so all of them run under Miri.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::aes::{oxi_aes_cbc_key_free, oxi_aes_cbc_key_new};
use crate::rbg::WIPED_AND_FREED;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::{self, null, null_mut};
use core::sync::atomic::AtomicUsize;
use oxicrypt_module::{KatEntry, initialize_with_tests};
use std::sync::Barrier;

pub(super) const OK: c_int = R::Ok as c_int;
pub(super) const INVALID: c_int = R::InvalidInput as c_int;
pub(super) const NULL: c_int = R::NullPointer as c_int;
pub(super) const TOO_SMALL: c_int = R::BufferTooSmall as c_int;
pub(super) const TOO_LONG: c_int = R::OutputTooLong as c_int;
pub(super) const BUSY: c_int = R::Busy as c_int;
pub(super) const MISMATCH: c_int = R::TagMismatch as c_int;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
pub(super) const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// What the caller's output holds before a call.
pub(super) const CANARY: u8 = 0xA5;

/// An HMAC key of 32 bytes, all of which the longest key of a call uses.
pub(super) const KEY: [u8; 32] = [0x0b; 32];

/// Initialisation is process-global and idempotent here, so tests sharing a
/// process each call it.
fn setup() {
    match initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
        Ok(()) | Err(Error::AlreadyInitialized) => {}
        Err(e) => panic!("module failed to initialise: {e:?}"),
    }
}

/// The three handle types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Type {
    Hash,
    Hmac,
    Shake,
}

impl Type {
    pub(super) fn magic(self) -> u32 {
        match self {
            Self::Hash => 0x4F58_4853,
            Self::Hmac => 0x4F58_484D,
            Self::Shake => 0x4F58_5846,
        }
    }

    pub(super) fn handle_size(self) -> usize {
        match self {
            Self::Hash => size_of::<Handle<Digest>>(),
            Self::Hmac => size_of::<Handle<Mac>>(),
            Self::Shake => size_of::<Handle<Xof>>(),
        }
    }

    /// The type's update function over `data`.
    pub(super) fn update(self, h: *mut c_void, data: &[u8]) -> c_int {
        self.update_raw(h, data.as_ptr(), data.len())
    }

    /// The type's update function. Every caller passes a handle a
    /// constructor wrote, or NULL, and a pointer that is NULL, valid for
    /// `len` bytes, or refused before it is read.
    pub(super) fn update_raw(self, h: *mut c_void, data: *const u8, len: usize) -> c_int {
        // SAFETY: the callers' obligation above is the functions' contract.
        unsafe {
            match self {
                Self::Hash => oxi_hash_update(h.cast(), data, len),
                Self::Hmac => oxi_hmac_update(h.cast(), data, len),
                Self::Shake => oxi_shake_update(h.cast(), data, len),
            }
        }
    }

    /// The type's finalize or squeeze function over `out`.
    pub(super) fn output(self, h: *mut c_void, out: &mut [u8]) -> c_int {
        self.output_raw(h, out.as_mut_ptr(), out.len())
    }

    /// The type's finalize or squeeze function. Callers as for
    /// [`Self::update_raw`], the pointer being valid for writes.
    pub(super) fn output_raw(self, h: *mut c_void, out: *mut u8, len: usize) -> c_int {
        // SAFETY: the callers' obligation above is the functions' contract.
        unsafe {
            match self {
                Self::Hash => oxi_hash_finalize(h.cast(), out, len),
                Self::Hmac => oxi_hmac_finalize(h.cast(), out, len),
                Self::Shake => oxi_shake_squeeze(h.cast(), out, len),
            }
        }
    }

    /// The type's free function. Every caller passes NULL, a live handle of
    /// another type, or a handle of this type that is not used again, from
    /// the one thread that has it.
    pub(super) fn free(self, h: *mut c_void) {
        // SAFETY: the callers' obligation above is the functions' contract.
        unsafe {
            match self {
                Self::Hash => oxi_hash_free(h.cast()),
                Self::Hmac => oxi_hmac_free(h.cast()),
                Self::Shake => oxi_shake_free(h.cast()),
            }
        }
    }
}

/// An input as a C caller gives it.
pub(super) type In = (*const u8, usize);

/// An output as a C caller gives it.
pub(super) type Out = (*mut u8, usize);

/// An algorithm of the family: its one-shot function, its constructor and
/// what they return.
pub(super) struct Algorithm {
    /// The one-shot function; the constructor's name is this and `_new`.
    pub(super) name: &'static str,
    pub(super) ty: Type,
    pub(super) service: Service,
    /// The digest or MAC length; for SHAKE the output length these tests ask
    /// for, which is above its rate.
    pub(super) len: usize,
    /// The one-shot function over a key, which HMAC alone takes, the data,
    /// and an output, whose length SHAKE alone takes.
    pub(super) one_shot: fn(In, In, Out) -> c_int,
    new: fn(In, *mut *mut c_void) -> c_int,
    /// The one-shot verification over a key, the data and a received MAC of
    /// `len` bytes. HMAC alone has one.
    verify: Option<fn(In, In, *const u8) -> c_int>,
    /// The Rust service.
    expected: fn(&[u8], &mut [u8]),
}

impl Algorithm {
    /// The one-shot function under a key of `key_len` bytes.
    pub(super) fn one_shot(&self, key_len: usize, data: &[u8], out: &mut [u8]) -> c_int {
        let (data, out) = ((data.as_ptr(), data.len()), (out.as_mut_ptr(), out.len()));
        (self.one_shot)((KEY.as_ptr(), key_len), data, out)
    }

    /// The constructor over [`KEY`]'s first `key_len` bytes.
    pub(super) fn new_with_key(&self, key_len: usize, out: *mut *mut c_void) -> c_int {
        (self.new)((KEY.as_ptr(), key_len), out)
    }

    /// The constructor over any key pointer and `out`.
    pub(super) fn new_raw(&self, key: In, out: *mut *mut c_void) -> c_int {
        (self.new)(key, out)
    }

    /// A live handle.
    pub(super) fn handle(&self) -> *mut c_void {
        let mut h = null_mut();
        assert_eq!(
            self.new_with_key(KEY.len(), &raw mut h),
            OK,
            "{}",
            self.name
        );
        h
    }

    /// The output of the Rust service over `data`.
    pub(super) fn expected(&self, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0; self.len];
        (self.expected)(data, &mut out);
        out
    }

    pub(super) fn is_mac(&self) -> bool {
        self.ty == Type::Hmac
    }

    /// The one-shot verification of an HMAC, over any pointers.
    pub(super) fn verify_raw(&self, key: In, data: In, mac: *const u8) -> c_int {
        (self.verify.unwrap())(key, data, mac)
    }

    /// The one-shot verification under a key of `key_len` bytes.
    pub(super) fn verify(&self, key_len: usize, data: &[u8], mac: &[u8]) -> c_int {
        assert_eq!(mac.len(), self.len);
        let data = (data.as_ptr(), data.len());
        self.verify_raw((KEY.as_ptr(), key_len), data, mac.as_ptr())
    }
}

/// `oxi_hmac_verify` over `mac`.
pub(super) fn verify_handle(h: *mut c_void, mac: &[u8]) -> c_int {
    verify_handle_raw(h, mac.as_ptr(), mac.len())
}

/// `oxi_hmac_verify`. Callers as for [`Type::update_raw`].
pub(super) fn verify_handle_raw(h: *mut c_void, mac: *const u8, len: usize) -> c_int {
    // SAFETY: the callers' obligation above is the function's contract.
    unsafe { oxi_hmac_verify(h.cast(), mac, len) }
}

/// The algorithms that have a verification.
pub(super) fn macs() -> impl Iterator<Item = &'static Algorithm> {
    ALGORITHMS.iter().filter(|a| a.is_mac())
}

/// `mac` with a bit of its byte `at` changed.
pub(super) fn altered(mac: &[u8], at: usize) -> Vec<u8> {
    let mut mac = mac.to_vec();
    mac[at] ^= 1;
    mac
}

/// One row of [`ALGORITHMS`]. Every caller of `one_shot`, `new` and `verify`
/// passes pointers that are NULL, valid for the length beside them, or
/// refused by the span checks; an output is a local of at least the
/// function's length, and so is a received MAC.
macro_rules! algorithm {
    (digest $service:ident, $len:literal, $one_shot:ident, $new:ident, $rust:path) => {
        Algorithm {
            name: stringify!($one_shot),
            ty: Type::Hash,
            service: Service::$service,
            len: $len,
            // SAFETY: the callers' obligation above.
            one_shot: |_, (data, n), (out, _)| unsafe { $one_shot(data, n, out) },
            // SAFETY: the callers' obligation above.
            new: |_, out| unsafe { $new(out.cast()) },
            verify: None,
            expected: |data, out| $rust(data, out.try_into().unwrap()).unwrap(),
        }
    };
    (mac $service:ident, $len:literal, $one_shot:ident, $new:ident, $verify:ident) => {
        Algorithm {
            name: stringify!($one_shot),
            ty: Type::Hmac,
            service: Service::$service,
            len: $len,
            // SAFETY: the callers' obligation above.
            one_shot: |(key, k), (data, n), (out, _)| unsafe { $one_shot(key, k, data, n, out) },
            // SAFETY: the callers' obligation above.
            new: |(key, k), out| unsafe { $new(key, k, out.cast()) },
            // SAFETY: the callers' obligation above.
            verify: Some(|(key, k), (data, n), mac| unsafe { $verify(key, k, data, n, mac) }),
            expected: |data, out| {
                let mut mac = $service::new(&KEY).unwrap();
                mac.update(data);
                mac.finalize_into(out.try_into().unwrap()).unwrap();
            },
        }
    };
    (shake $service:ident, $one_shot:ident, $new:ident, $rust:path) => {
        Algorithm {
            name: stringify!($one_shot),
            ty: Type::Shake,
            service: Service::$service,
            len: 200,
            // SAFETY: the callers' obligation above.
            one_shot: |_, (data, n), (out, len)| unsafe { $one_shot(data, n, out, len) },
            // SAFETY: the callers' obligation above.
            new: |_, out| unsafe { $new(out.cast()) },
            verify: None,
            expected: |data, out| $rust(data, out).unwrap(),
        }
    };
}

pub(super) const ALGORITHMS: [Algorithm; 19] = [
    algorithm!(digest Sha224, 28, oxi_sha224, oxi_sha224_new, sha224_into),
    algorithm!(digest Sha256, 32, oxi_sha256, oxi_sha256_new, sha256_into),
    algorithm!(digest Sha384, 48, oxi_sha384, oxi_sha384_new, sha384_into),
    algorithm!(digest Sha512, 64, oxi_sha512, oxi_sha512_new, sha512_into),
    algorithm!(digest Sha512_224, 28, oxi_sha512_224, oxi_sha512_224_new, sha512_224_into),
    algorithm!(digest Sha512_256, 32, oxi_sha512_256, oxi_sha512_256_new, sha512_256_into),
    algorithm!(digest Sha3_224, 28, oxi_sha3_224, oxi_sha3_224_new, sha3_224_into),
    algorithm!(digest Sha3_256, 32, oxi_sha3_256, oxi_sha3_256_new, sha3_256_into),
    algorithm!(digest Sha3_384, 48, oxi_sha3_384, oxi_sha3_384_new, sha3_384_into),
    algorithm!(digest Sha3_512, 64, oxi_sha3_512, oxi_sha3_512_new, sha3_512_into),
    algorithm!(mac HmacSha256, 32, oxi_hmac_sha256, oxi_hmac_sha256_new, oxi_hmac_sha256_verify),
    algorithm!(mac HmacSha384, 48, oxi_hmac_sha384, oxi_hmac_sha384_new, oxi_hmac_sha384_verify),
    algorithm!(mac HmacSha512, 64, oxi_hmac_sha512, oxi_hmac_sha512_new, oxi_hmac_sha512_verify),
    algorithm!(mac HmacSha3_224, 28, oxi_hmac_sha3_224, oxi_hmac_sha3_224_new, oxi_hmac_sha3_224_verify),
    algorithm!(mac HmacSha3_256, 32, oxi_hmac_sha3_256, oxi_hmac_sha3_256_new, oxi_hmac_sha3_256_verify),
    algorithm!(mac HmacSha3_384, 48, oxi_hmac_sha3_384, oxi_hmac_sha3_384_new, oxi_hmac_sha3_384_verify),
    algorithm!(mac HmacSha3_512, 64, oxi_hmac_sha3_512, oxi_hmac_sha3_512_new, oxi_hmac_sha3_512_verify),
    algorithm!(shake Shake128, oxi_shake128, oxi_shake128_new, shake128_into),
    algorithm!(shake Shake256, oxi_shake256, oxi_shake256_new, shake256_into),
];

/// The first bytes of a live handle.
fn front<'a>(h: *mut c_void) -> &'a Front {
    // SAFETY: every caller passes a live handle, which begins with a `Front`
    // whatever its type and is freed after the last use of the reference.
    unsafe { &*h.cast::<Front>() }
}

/// Every one-shot function, and every handle over the same message in two
/// parts, gives the output of the Rust service, with an empty message given
/// as NULL too.
#[test]
fn one_shots_and_handles_give_the_rust_output() {
    setup();
    let message: Vec<u8> = (0..=150).collect();
    for a in &ALGORITHMS {
        let expected = a.expected(&message);
        let mut out = vec![CANARY; a.len];
        assert_eq!(a.one_shot(KEY.len(), &message, &mut out), OK, "{}", a.name);
        assert_eq!(out, expected, "{}", a.name);

        let h = a.handle();
        assert_eq!(a.ty.update(h, &message[..3]), OK, "{}", a.name);
        assert_eq!(a.ty.update_raw(h, null(), 0), OK, "{}", a.name);
        assert_eq!(a.ty.update(h, &message[3..]), OK, "{}", a.name);
        let mut out = vec![CANARY; a.len + 1];
        assert_eq!(a.ty.output(h, &mut out[..a.len]), OK, "{}", a.name);
        assert_eq!(out[..a.len], expected, "{}", a.name);
        assert_eq!(out[a.len], CANARY, "{}", a.name);
        a.ty.free(h);

        let mut out = vec![CANARY; a.len];
        let (key, out_range) = ((KEY.as_ptr(), KEY.len()), (out.as_mut_ptr(), a.len));
        assert_eq!((a.one_shot)(key, (null(), 0), out_range), OK, "{}", a.name);
        assert_eq!(out, a.expected(b""), "{}", a.name);
    }
}

/// Each constructor writes its service's identifier and its type's magic to
/// the first 8 bytes. A handle whose kind is no kind of its type, or whose
/// magic is another's, is refused by every function, and a free leaves it
/// as it was.
#[test]
fn hash_handle_headers() {
    setup();
    let mut seen = Vec::new();
    for a in &ALGORITHMS {
        let h = a.handle();
        // SAFETY: `h` is live and begins with two `u32`s.
        let header = unsafe { h.cast::<[u32; 2]>().read() };
        assert_eq!(header, [a.service as u32, a.ty.magic()], "{}", a.name);
        seen.push(header[0]);

        let foreign_kind = Service::HashDrbgSha256 as u32;
        for planted in [
            [foreign_kind, a.ty.magic()],
            [a.service as u32, KEY_MAGIC],
            [a.service as u32, a.ty.magic() ^ 1],
        ] {
            // SAFETY: `h` is live, no reference to it exists, and any two
            // `u32`s are a header.
            unsafe { h.cast::<[u32; 2]>().write(planted) };
            let mut out = [CANARY; 200];
            assert_eq!(a.ty.update(h, b"x"), INVALID, "{}", a.name);
            assert_eq!(a.ty.output(h, &mut out), INVALID, "{}", a.name);
            assert_eq!(out, [CANARY; 200], "{}", a.name);
            let freed = WIPED_AND_FREED.get();
            a.ty.free(h);
            assert_eq!(WIPED_AND_FREED.get(), freed, "{}: freed", a.name);
        }
        // SAFETY: as above; this is the header the constructor wrote.
        unsafe { h.cast::<[u32; 2]>().write(header) };
        assert_eq!(a.ty.update(h, b"x"), OK, "{}", a.name);
        let freed = WIPED_AND_FREED.get();
        a.ty.free(h);
        assert_eq!(WIPED_AND_FREED.get() - freed, 1, "{}", a.name);
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 19);
}

/// A handle of each type, and an AES key handle, given to the functions of
/// every other type returns 5 and frees nothing, and each hash, HMAC and
/// SHAKE handle works afterwards.
#[test]
fn handles_of_other_types_are_refused() {
    setup();
    let types = [Type::Hash, Type::Hmac, Type::Shake];
    let refused_by = |ty: Type, h: *mut c_void| {
        let mut out = [CANARY; 64];
        assert_eq!(ty.update(h, b"x"), INVALID);
        assert_eq!(ty.output(h, &mut out), INVALID);
        assert_eq!(out, [CANARY; 64]);
        let freed = WIPED_AND_FREED.get();
        ty.free(h);
        assert_eq!(WIPED_AND_FREED.get(), freed);
    };
    for a in &ALGORITHMS {
        let h = a.handle();
        for ty in types.into_iter().filter(|ty| *ty != a.ty) {
            refused_by(ty, h);
        }
        let mut out = vec![0; a.len];
        assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
        assert_eq!(out, a.expected(b""), "{}", a.name);
        a.ty.free(h);
    }
    let mut key = null_mut();
    // SAFETY: `KEY` is 32 readable bytes and `key` a writable local.
    let made = unsafe { oxi_aes_cbc_key_new(KEY.as_ptr(), 32, &raw mut key) };
    assert_eq!(made, OK);
    for ty in types {
        refused_by(ty, key.cast());
    }
    // SAFETY: `key` is live, as every refusal left it, and is not used again.
    unsafe { oxi_aes_cbc_key_free(key) };
}

/// A NULL required pointer returns 10 whatever its length, and before any
/// `InvalidInput` of the same call.
#[test]
fn null_required_pointers_return_10() {
    setup();
    let long = isize::MAX.unsigned_abs() + 1;
    for a in &ALGORITHMS {
        let name = a.name;
        let mut out = [CANARY; 200];
        let (out_ptr, key) = (out.as_mut_ptr(), (KEY.as_ptr(), KEY.len()));
        for data in [(b"x".as_ptr(), 1), (null(), 1), (b"x".as_ptr(), long)] {
            for len in [0, a.len] {
                assert_eq!((a.one_shot)(key, data, (null_mut(), len)), NULL, "{name}");
            }
            if a.is_mac() {
                for key_len in [0, 32, long] {
                    let rc = (a.one_shot)((null(), key_len), data, (out_ptr, a.len));
                    assert_eq!(rc, NULL, "{name}");
                }
            }
            assert_eq!(a.ty.update_raw(null_mut(), data.0, data.1), NULL, "{name}");
        }
        assert_eq!(a.new_raw(key, null_mut()), NULL, "{name}");
        if a.is_mac() {
            let sentinel = ptr::dangling_mut::<c_void>();
            let mut slot = sentinel;
            for key_len in [0, 32, long] {
                assert_eq!(a.new_raw((null(), key_len), &raw mut slot), NULL, "{name}");
            }
            assert_eq!(slot, sentinel, "{name}");
        }
        let h = a.handle();
        for len in [0, 1, long] {
            assert_eq!(a.ty.output_raw(null_mut(), out_ptr, len), NULL, "{name}");
            assert_eq!(a.ty.output_raw(h, null_mut(), len), NULL, "{name}");
        }
        a.ty.free(h);
        a.ty.free(null_mut());
        assert_eq!(out, [CANARY; 200], "{name}");
    }
}

/// NULL data with a length, a length above `isize::MAX`, a range that wraps
/// and an output or handle that shares a byte with another range return 5,
/// and the handle is unchanged.
#[test]
fn malformed_ranges_return_5() {
    setup();
    let long = isize::MAX.unsigned_abs() + 1;
    let top = ptr::without_provenance_mut::<u8>(usize::MAX - 1);
    for a in &ALGORITHMS {
        let name = a.name;
        // The message is the first 100 bytes, and the output starts at its
        // last one.
        let mut buf = [CANARY; 400];
        let base = buf.as_mut_ptr();
        let (last, after) = (base.wrapping_add(99), base.wrapping_add(100));
        let key = (KEY.as_ptr(), KEY.len());
        let one_shot = |data: In, out| (a.one_shot)(key, data, (out, a.len));
        for data in [
            (null(), 1),
            (base.cast_const(), long),
            (top.cast_const(), 2),
        ] {
            assert_eq!(one_shot(data, after), INVALID, "{name}");
        }
        assert_eq!(one_shot((base, 100), last), INVALID, "{name}");
        assert_eq!(one_shot((base, 100), base), INVALID, "{name}");
        assert_eq!(one_shot((base, 100), top), INVALID, "{name}");

        let h = a.handle();
        let handle: *mut u8 = h.cast();
        let handle_end = handle.wrapping_add(a.ty.handle_size());
        for data in [
            (null(), 1),
            (base.cast_const(), long),
            (top.cast_const(), 2),
            (handle.cast_const(), 1),
            (handle_end.wrapping_sub(1).cast_const(), 1),
        ] {
            assert_eq!(a.ty.update_raw(h, data.0, data.1), INVALID, "{name}");
        }
        for out in [
            (base, long),
            (top, 2),
            (handle, 64),
            (handle_end.wrapping_sub(1), 64),
        ] {
            assert_eq!(a.ty.output_raw(h, out.0, out.1), INVALID, "{name}");
        }
        assert_eq!(buf, [CANARY; 400], "{name}");
        let mut out = vec![0; a.len];
        assert_eq!(a.ty.output(h, &mut out), OK, "{name}");
        assert_eq!(out, a.expected(b""), "{name}: a refusal changed the handle");
        a.ty.free(h);

        let slot = ptr::without_provenance_mut::<*mut c_void>(usize::MAX - 7);
        assert_eq!(a.new_raw(key, slot), INVALID, "{name}");
        if a.is_mac() {
            let mut words = [ptr::dangling_mut::<c_void>(); 4];
            let shared = words.as_mut_ptr();
            let rc = a.new_raw((shared.cast_const().cast(), 32), shared.wrapping_add(3));
            assert_eq!(rc, INVALID, "{name}");
            assert_eq!(words, [ptr::dangling_mut::<c_void>(); 4], "{name}");
            for bad in [(KEY.as_ptr(), long), (top.cast_const(), 2)] {
                let mut slot = null_mut();
                assert_eq!(a.new_raw(bad, &raw mut slot), INVALID, "{name}");
                assert_eq!((a.one_shot)(bad, (null(), 0), (after, a.len)), INVALID);
            }
            // The output starts at the last byte of the key.
            let rc = (a.one_shot)((base, 100), (null(), 0), (last, a.len));
            assert_eq!(rc, INVALID, "{name}");
        }

        // The control: the same data and output one byte apart succeed.
        assert_eq!(one_shot((base, 100), after), OK, "{name}");
        assert_eq!(buf[100..100 + a.len], a.expected(&[CANARY; 100]), "{name}");
    }
}

/// A key of 13 bytes and one of 65,537 return 5 from the one-shot functions,
/// the one-shot verifications and the constructors, and keys of 14 and 65,536
/// are accepted.
#[test]
fn hmac_key_bounds() {
    setup();
    let long = vec![0x0b_u8; 65_537];
    for a in ALGORITHMS.iter().filter(|a| a.is_mac()) {
        for (key_len, expected) in [(13, INVALID), (14, OK), (65_536, OK), (65_537, INVALID)] {
            // Miri takes minutes to hash a key of 65,536 bytes, so there one
            // algorithm stands for the seven.
            if cfg!(miri) && key_len == 65_536 && a.name != "oxi_hmac_sha256" {
                continue;
            }
            let mut out = vec![CANARY; a.len];
            let key = (long.as_ptr(), key_len);
            let rc = (a.one_shot)(key, (b"x".as_ptr(), 1), (out.as_mut_ptr(), a.len));
            assert_eq!(rc, expected, "{}: {key_len}", a.name);
            assert_eq!(out == vec![CANARY; a.len], rc != OK, "{}", a.name);
            let rc = a.verify_raw(key, (b"x".as_ptr(), 1), out.as_ptr());
            assert_eq!(rc, expected, "{}: {key_len}", a.name);

            let sentinel = ptr::dangling_mut::<c_void>();
            let mut h = sentinel;
            assert_eq!(a.new_raw(key, &raw mut h), expected, "{}", a.name);
            assert_eq!(h == sentinel, expected != OK, "{}", a.name);
            if h != sentinel {
                a.ty.free(h);
            }
        }
    }
}

/// A finalize one byte short returns 11 and leaves the handle as it was;
/// after a finalize that succeeds every function but the free returns 5.
#[test]
fn a_finalized_handle_accepts_only_its_free() {
    setup();
    for a in ALGORITHMS.iter().filter(|a| a.ty != Type::Shake) {
        let h = a.handle();
        assert_eq!(a.ty.update(h, b"abc"), OK, "{}", a.name);
        let mut out = vec![CANARY; a.len + 1];
        assert_eq!(
            a.ty.output(h, &mut out[..a.len - 1]),
            TOO_SMALL,
            "{}",
            a.name
        );
        assert_eq!(out, vec![CANARY; a.len + 1], "{}", a.name);
        assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
        assert_eq!(out[..a.len], a.expected(b"abc"), "{}", a.name);
        assert_eq!(out[a.len], CANARY, "{}", a.name);

        out.fill(CANARY);
        assert_eq!(a.ty.update(h, b"abc"), INVALID, "{}", a.name);
        assert_eq!(a.ty.output(h, &mut out), INVALID, "{}", a.name);
        // The state is checked before the capacity.
        assert_eq!(a.ty.output(h, &mut out[..1]), INVALID, "{}", a.name);
        assert_eq!(out, vec![CANARY; a.len + 1], "{}", a.name);
        a.ty.free(h);
    }
}

/// The MAC of the message returns 0 and one with a changed first or last byte
/// returns 22, from the one-shot verification and from that of a handle. A
/// handle that gave either answer returns 5 to every function but its free.
#[test]
fn hmac_verify_answers() {
    setup();
    let message: Vec<u8> = (0..=150).collect();
    assert_eq!(macs().count(), 7);
    for a in macs() {
        let name = a.name;
        let mac = a.expected(&message);
        for (received, answer) in [
            (mac.clone(), OK),
            (altered(&mac, 0), MISMATCH),
            (altered(&mac, a.len - 1), MISMATCH),
        ] {
            assert_eq!(a.verify(KEY.len(), &message, &received), answer, "{name}");
            let h = a.handle();
            assert_eq!(a.ty.update(h, &message[..3]), OK, "{name}");
            assert_eq!(a.ty.update(h, &message[3..]), OK, "{name}");
            assert_eq!(verify_handle(h, &received), answer, "{name}");

            // The update is first: another call would itself end a handle left
            // live.
            assert_eq!(a.ty.update(h, b"x"), INVALID, "{name}");
            assert_eq!(verify_handle(h, &mac), INVALID, "{name}");
            assert_eq!(verify_handle(h, &mac[1..]), INVALID, "{name}");
            let mut out = vec![CANARY; a.len];
            assert_eq!(a.ty.output(h, &mut out), INVALID, "{name}");
            assert_eq!(out, vec![CANARY; a.len], "{name}");
            assert_eq!(front(h).holder.load(Ordering::SeqCst), 0, "{name}");
            a.ty.free(h);
        }
        let none = (null(), 0);
        let empty = a.expected(b"");
        let key = (KEY.as_ptr(), KEY.len());
        assert_eq!(a.verify_raw(key, none, empty.as_ptr()), OK, "{name}");
    }
}

/// The key, the data and the received MAC of a one-shot verification may be
/// the same bytes.
#[test]
fn hmac_verify_inputs_may_overlap() {
    setup();
    for a in macs() {
        // The received MAC is the start of the key and of the data, and is not
        // the MAC of the data.
        let bytes = [0x0b_u8; 64];
        let all = (bytes.as_ptr(), bytes.len());
        assert_eq!(a.verify_raw(all, all, all.0), MISMATCH, "{}", a.name);

        // The data ends where the received MAC begins.
        let mut joined = b"abc".to_vec();
        joined.extend(a.expected(b"abc"));
        let key = (KEY.as_ptr(), KEY.len());
        let rc = a.verify_raw(key, (joined.as_ptr(), 3), joined[3..].as_ptr());
        assert_eq!(rc, OK, "{}", a.name);
    }
}

/// A verification refused by its pointers, its key length or its hold, or for
/// a MAC length that is not the handle's, gives no answer about the MAC and
/// leaves the handle as it was.
#[test]
fn hmac_verify_refusals() {
    setup();
    let long = isize::MAX.unsigned_abs() + 1;
    let top = ptr::without_provenance::<u8>(usize::MAX - 1);
    for a in macs() {
        let name = a.name;
        let mac = a.expected(b"abc");
        let (key, data) = ((KEY.as_ptr(), KEY.len()), (b"abc".as_ptr(), 3));
        for data in [data, (null(), 1), (data.0, long)] {
            assert_eq!(a.verify_raw(key, data, null()), NULL, "{name}");
            for key_len in [0, 32, long] {
                let rc = a.verify_raw((null(), key_len), data, mac.as_ptr());
                assert_eq!(rc, NULL, "{name}");
            }
        }
        for bad in [(null(), 1), (data.0, long), (top, 2)] {
            assert_eq!(a.verify_raw(key, bad, mac.as_ptr()), INVALID, "{name}");
        }
        for bad in [(key.0, long), (top, 2)] {
            assert_eq!(a.verify_raw(bad, data, mac.as_ptr()), INVALID, "{name}");
        }
        assert_eq!(a.verify_raw(key, data, top), INVALID, "{name}");
        // A MAC whose end is one past the last address, which one byte less
        // would not be.
        let one_past = ptr::without_provenance::<u8>(usize::MAX - a.len + 1);
        assert_eq!(a.verify_raw(key, data, one_past), INVALID, "{name}");
        // A key too short under the MAC that key gives in full.
        assert_eq!(a.verify(13, b"abc", &mac), INVALID, "{name}");

        let h = a.handle();
        assert_eq!(a.ty.update(h, b"ab"), OK, "{name}");
        for len in [0, a.len, long] {
            let rc = verify_handle_raw(null_mut(), mac.as_ptr(), len);
            assert_eq!(rc, NULL, "{name}");
            assert_eq!(verify_handle_raw(h, null(), len), NULL, "{name}");
        }
        let handle: *const u8 = h.cast_const().cast();
        let last = handle.wrapping_add(a.ty.handle_size() - 1);
        for bad in [(mac.as_ptr(), long), (top, 2), (handle, a.len), (last, 1)] {
            assert_eq!(verify_handle_raw(h, bad.0, bad.1), INVALID, "{name}");
        }
        let mut longer = mac.clone();
        longer.push(0);
        for received in [&mac[..0], &mac[..16], &mac[..a.len - 1], &longer] {
            assert_eq!(verify_handle(h, received), INVALID, "{name}");
        }
        for (holder, expected) in [(current_process(), BUSY), (current_process() + 1, INVALID)] {
            front(h).holder.store(holder, Ordering::SeqCst);
            assert_eq!(verify_handle(h, &mac), expected, "{name}");
            // The hold is checked before the length.
            assert_eq!(verify_handle(h, &mac[..1]), expected, "{name}");
            assert_eq!(front(h).holder.load(Ordering::SeqCst), holder);
        }
        front(h).holder.store(0, Ordering::SeqCst);

        // The control: the message goes on, and its MAC verifies.
        assert_eq!(a.ty.update(h, b"c"), OK, "{name}");
        assert_eq!(verify_handle(h, &mac), OK, "{name}");
        a.ty.free(h);
    }
}

/// A verification of a handle of another type returns 5 and leaves it as it
/// was.
#[test]
fn hmac_verify_refuses_other_handles() {
    setup();
    for a in ALGORITHMS.iter().filter(|a| !a.is_mac()) {
        let h = a.handle();
        for len in [28, 32, 48, 64] {
            assert_eq!(verify_handle(h, &[0; 64][..len]), INVALID, "{}", a.name);
        }
        let mut out = vec![0; a.len];
        assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
        assert_eq!(out, a.expected(b""), "{}", a.name);
        a.ty.free(h);
    }
}

/// Successive squeezes continue one output string, the first one, of any
/// length, ends the message, and a request above 65,536 bytes returns 12 and
/// changes nothing.
#[test]
fn squeezes_continue_one_output() {
    setup();
    for a in ALGORITHMS.iter().filter(|a| a.ty == Type::Shake) {
        let h = a.handle();
        let mut long = vec![CANARY; MAX_SHAKE_REQUEST + 1];
        assert_eq!(a.ty.output(h, &mut long), TOO_LONG, "{}", a.name);
        assert_eq!(a.one_shot(0, b"", &mut long), TOO_LONG, "{}", a.name);
        assert!(long.iter().all(|b| *b == CANARY), "{}", a.name);
        assert_eq!(a.ty.update(h, b"abc"), OK, "{}", a.name);
        assert_eq!(a.ty.output(h, &mut []), OK, "{}", a.name);
        assert_eq!(a.ty.update(h, b"abc"), INVALID, "{}", a.name);
        let mut out = vec![0; a.len];
        for part in [0..1, 1..138, 138..a.len] {
            assert_eq!(a.ty.output(h, &mut out[part]), OK, "{}", a.name);
        }
        assert_eq!(out, a.expected(b"abc"), "{}", a.name);
        a.ty.free(h);
    }
}

/// A handle another call of this process holds returns 32, one a call of
/// another process held at a fork returns 5, and neither call changes the
/// handle.
#[test]
fn held_handles_are_refused() {
    setup();
    for a in &ALGORITHMS {
        let h = a.handle();
        for (holder, expected) in [(current_process(), BUSY), (current_process() + 1, INVALID)] {
            front(h).holder.store(holder, Ordering::SeqCst);
            let mut out = [CANARY; 200];
            assert_eq!(a.ty.update(h, b"x"), expected, "{}", a.name);
            assert_eq!(a.ty.output(h, &mut out), expected, "{}", a.name);
            // The hold is checked before the capacity.
            if a.ty != Type::Shake {
                assert_eq!(a.ty.output(h, &mut out[..1]), expected, "{}", a.name);
            }
            assert_eq!(out, [CANARY; 200], "{}", a.name);
            assert_eq!(front(h).holder.load(Ordering::SeqCst), holder);
        }
        front(h).holder.store(0, Ordering::SeqCst);
        let mut out = vec![0; a.len];
        assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
        assert_eq!(out, a.expected(b""), "{}", a.name);
        assert_eq!(front(h).holder.load(Ordering::SeqCst), 0);
        a.ty.free(h);
    }
}

/// Threads that share a handle each absorb a block or are told it is busy,
/// and the digest is that of the blocks absorbed.
///
/// A round in which no update met the hold shows nothing about it, so rounds
/// run until one did, and ten at least, since two updates that both take the
/// hold need not meet in every round. Miri checks each access of the threads
/// for a race itself, so there one short round is enough.
#[test]
fn threads_share_a_handle() {
    const THREADS: usize = 4;
    setup();
    let (least, most, updates) = if cfg!(miri) {
        (1, 1, 2)
    } else {
        (10, 100, 5_000)
    };
    let a = &ALGORITHMS[1];
    let mut refused = 0;
    for round in 1..=most {
        let h = a.handle();
        let address = h.expose_provenance();
        let start = Barrier::new(THREADS);
        let absorbed: usize = std::thread::scope(|s| {
            let run = || {
                let h = ptr::with_exposed_provenance_mut::<c_void>(address);
                let update = |_: &usize| {
                    let rc = Type::Hash.update(h, &[0x61; 64]);
                    assert!(rc == OK || rc == BUSY, "{rc}");
                    rc == OK
                };
                start.wait();
                (0..updates).filter(update).count()
            };
            let threads: Vec<_> = (0..THREADS).map(|_| s.spawn(run)).collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert!(absorbed > 0);
        let mut out = [0; 32];
        assert_eq!(a.ty.output(h, &mut out), OK);
        assert_eq!(out.to_vec(), a.expected(&vec![0x61; 64 * absorbed]));
        a.ty.free(h);
        refused += THREADS * updates - absorbed;
        if refused > 0 && round >= least {
            break;
        }
    }
    assert!(cfg!(miri) || refused > 0, "no update met the hold");
}

/// Of two threads that verify one handle, one gets the answer. The other gets
/// 32 while the first computes, or 5 once it is done.
///
/// A round in which neither met the hold shows nothing about it, so rounds
/// run until one did. Only Miri sees a hold released before the computation:
/// it reports the race, so there one round is enough.
#[test]
fn hmac_verify_holds_its_handle() {
    setup();
    let a = macs().next().unwrap();
    let mac = a.expected(b"");
    let most = if cfg!(miri) { 1 } else { 200_000 };
    let mut busy = 0;
    for _ in 0..most {
        let h = a.handle();
        let address = h.expose_provenance();
        let ready = AtomicUsize::new(0);
        let run = || {
            let h = ptr::with_exposed_provenance_mut::<c_void>(address);
            // A `Barrier` wakes its threads too far apart to meet. Relaxed,
            // so that the start orders nothing in the calls for Miri.
            ready.fetch_add(1, Ordering::Relaxed);
            while ready.load(Ordering::Relaxed) < 2 {
                std::thread::yield_now();
            }
            verify_handle(h, &mac)
        };
        let codes = std::thread::scope(|s| {
            let other = s.spawn(run);
            [run(), other.join().unwrap()]
        });
        a.ty.free(h);
        let answers = codes.iter().filter(|rc| **rc == OK).count();
        assert_eq!(answers, 1, "{codes:?}");
        assert!(
            codes.iter().all(|rc| [OK, INVALID, BUSY].contains(rc)),
            "{codes:?}"
        );
        if codes.contains(&BUSY) {
            busy += 1;
            break;
        }
    }
    assert!(cfg!(miri) || busy > 0, "no verification met the hold");
}

/// A constructor writes `*out` without reading it: a C caller may leave the
/// pointer uninitialized. One algorithm stands for each handle type.
#[test]
fn constructors_do_not_read_out() {
    setup();
    for a in [&ALGORITHMS[1], &ALGORITHMS[10], &ALGORITHMS[17]] {
        let mut slot = MaybeUninit::<*mut c_void>::uninit();
        let rc = a.new_raw((KEY.as_ptr(), KEY.len()), slot.as_mut_ptr());
        assert_eq!(rc, OK, "{}", a.name);
        // SAFETY: a constructor that returns 0 wrote the handle to its `out`.
        let h = unsafe { slot.assume_init() };
        let mut out = vec![0; a.len];
        assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
        assert_eq!(out, a.expected(b""), "{}", a.name);
        a.ty.free(h);
    }
}

/// The staging buffer of a call that succeeds is zeroized. That of a call
/// refused after it staged is held to the same by
/// `fault_tests::hash_final_state_check`.
#[test]
fn staging_is_zeroized_on_success() {
    setup();
    for a in &ALGORITHMS {
        let mut out = vec![0; a.len];
        let before = STAGING_WIPED.get();
        assert_eq!(a.one_shot(KEY.len(), b"abc", &mut out), OK, "{}", a.name);
        assert_eq!(STAGING_WIPED.get() - before, 1, "{}", a.name);
        let h = a.handle();
        assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
        assert_eq!(STAGING_WIPED.get() - before, 2, "{}", a.name);
        a.ty.free(h);
    }
}
