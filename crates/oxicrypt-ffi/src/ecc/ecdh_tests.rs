//! The tests of the ECDH key handles: the code of each refusal, the order in
//! which the refusals come, what a call leaves in the caller's buffers, and
//! that a handle is wiped and freed once.
//!
//! The module's state and profile belong to the process and only move one
//! way, and the DRBG switches are shared by every thread, so a test that
//! needs one of them set runs in a process of its own.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::similar_names,
    clippy::cast_ptr_alignment
)]

use core::ffi::{c_int, c_void};
use core::ptr::{null, null_mut, without_provenance, without_provenance_mut};
use core::sync::atomic::Ordering;

use oxicrypt_module::{AlgorithmProfile, Error, KatEntry, State, initialize_with_profile, state};

use super::{EcdhKey, EcdhP256PrivateKey, EcdhP384PrivateKey, KeyHandle, Owned};
use crate::error::OxiResult as R;
use crate::rbg::{
    OxiDrbg, WIPED_AND_FREED, WRITES_BEFORE_REFUSAL, oxi_ctr_drbg_aes128_new_rbg,
    oxi_ctr_drbg_aes256_new_rbg, oxi_drbg_free, oxi_drbg_instantiate, oxi_hash_drbg_sha384_new_rbg,
    oxi_hmac_drbg_sha256_new_rbg, oxi_hmac_drbg_sha384_new_rbg,
};
use crate::test_process::{case_in_own_process, in_own_process};

const OK: c_int = R::Ok as c_int;
const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const INVALID: c_int = R::InvalidInput as c_int;
const RESTRICTED: c_int = R::AlgorithmRestricted as c_int;
const UNINSTANTIATED: c_int = R::Uninstantiated as c_int;
const NULL: c_int = R::NullPointer as c_int;
const TOO_WEAK: c_int = R::RbgTooWeak as c_int;
const BUSY: c_int = R::Busy as c_int;

/// The byte every output holds before a call.
const SENTINEL: u8 = 0xA5;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Handle = *mut c_void;
type PublicKeyAndSecret = (Vec<u8>, Vec<u8>);
type NewDrbg = unsafe extern "C" fn(*mut *mut OxiDrbg) -> c_int;

/// The three functions of one curve, on handles of an erased type.
///
/// Every caller passes pointers that are NULL, refused before they are
/// followed, or valid for the lengths of the curve, and handles that are
/// live.
struct Curve {
    name: &'static str,
    public_len: usize,
    secret_len: usize,
    new: fn(*mut OxiDrbg, *mut u8, *mut Handle) -> c_int,
    shared_secret: fn(*mut Handle, *const u8, *mut u8) -> c_int,
    free: fn(Handle),
    /// A handle with no key, which no caller can make.
    empty: fn() -> Handle,
    /// `Z` from the Rust service, for a key pair of its own and the peer
    /// key, with the public key of that pair.
    rust_peer: fn(&[u8]) -> PublicKeyAndSecret,
    handle_size: usize,
}

fn empty<K: EcdhKey>() -> Handle {
    let owned = Owned::<K>::new().unwrap();
    let handle = owned.0.as_ptr().cast();
    core::mem::forget(owned);
    handle
}

fn rust_peer<K: EcdhKey>(peer: &[u8]) -> PublicKeyAndSecret {
    let mut drbg = crate::rbg::DrbgKind::HmacSha384(oxicrypt_drbg::HmacDrbgSha384::new());
    let crate::rbg::DrbgKind::HmacSha384(inner) = &mut drbg else {
        panic!("another kind")
    };
    inner.instantiate_from_module(b"peer").unwrap();
    let (key, public) = K::generate(&mut drbg).unwrap();
    let secret = key.agree(K::public_key(peer).unwrap()).unwrap();
    (public.as_ref().to_vec(), K::bytes(&secret).to_vec())
}

// SAFETY, for every block of this table: the contract of `Curve`.
const CURVES: [Curve; 2] = [
    Curve {
        name: "P-256",
        public_len: 65,
        secret_len: 32,
        // SAFETY: as stated above the table.
        new: |drbg, public, out| unsafe {
            super::oxi_ecdh_p256_private_key_new_generate_rbg(drbg, public, out.cast())
        },
        // SAFETY: as stated above the table.
        shared_secret: |key, peer, z| unsafe {
            super::oxi_ecdh_p256_private_key_shared_secret(key.cast(), peer, z)
        },
        // SAFETY: as stated above the table.
        free: |key| unsafe { super::oxi_ecdh_p256_private_key_free(key.cast()) },
        empty: empty::<EcdhP256PrivateKey>,
        rust_peer: rust_peer::<EcdhP256PrivateKey>,
        handle_size: size_of::<KeyHandle<EcdhP256PrivateKey>>(),
    },
    Curve {
        name: "P-384",
        public_len: 97,
        secret_len: 48,
        // SAFETY: as stated above the table.
        new: |drbg, public, out| unsafe {
            super::oxi_ecdh_p384_private_key_new_generate_rbg(drbg, public, out.cast())
        },
        // SAFETY: as stated above the table.
        shared_secret: |key, peer, z| unsafe {
            super::oxi_ecdh_p384_private_key_shared_secret(key.cast(), peer, z)
        },
        // SAFETY: as stated above the table.
        free: |key| unsafe { super::oxi_ecdh_p384_private_key_free(key.cast()) },
        empty: empty::<EcdhP384PrivateKey>,
        rust_peer: rust_peer::<EcdhP384PrivateKey>,
        handle_size: size_of::<KeyHandle<EcdhP384PrivateKey>>(),
    },
];

/// The value `*out` holds before a call, and the pointers after `*key` where
/// another range overlaps that. It is never followed.
fn not_written() -> Handle {
    without_provenance_mut(usize::from_ne_bytes([SENTINEL; size_of::<usize>()]))
}

/// What a key generation returned and left in its outputs.
#[derive(Debug, PartialEq, Eq)]
struct Made {
    code: c_int,
    public: Vec<u8>,
    key: Handle,
}

impl Curve {
    fn generate(&self, drbg: *mut OxiDrbg) -> Made {
        let mut made = Made {
            code: 0,
            public: vec![SENTINEL; self.public_len],
            key: not_written(),
        };
        made.code = (self.new)(drbg, made.public.as_mut_ptr(), &raw mut made.key);
        made
    }

    /// What a key generation that writes nothing leaves.
    fn refused(&self, code: c_int) -> Made {
        Made {
            code,
            public: vec![SENTINEL; self.public_len],
            key: not_written(),
        }
    }

    /// A key and its public key.
    fn key(&self, drbg: *mut OxiDrbg) -> (Handle, Vec<u8>) {
        let made = self.generate(drbg);
        assert_eq!(made.code, OK, "{}", self.name);
        (made.key, made.public)
    }

    /// A handle for a call that refuses it, or frees it, before it reads the
    /// key: a generated one, or one with no key under Miri, where a
    /// generation takes minutes.
    fn unread_key(&self, drbg: *mut OxiDrbg) -> Handle {
        if cfg!(miri) {
            (self.empty)()
        } else {
            self.key(drbg).0
        }
    }

    /// Calls the shared-secret function and returns its code and output,
    /// after checking that it left `key` NULL and freed one handle.
    fn consume(&self, mut key: Handle, peer: &[u8]) -> (c_int, Vec<u8>) {
        assert_eq!(peer.len(), self.public_len);
        let mut z = vec![SENTINEL; self.secret_len];
        let freed = WIPED_AND_FREED.get();
        let code = (self.shared_secret)(&raw mut key, peer.as_ptr(), z.as_mut_ptr());
        self.check_consumed(key, freed);
        (code, z)
    }

    fn check_consumed(&self, key: Handle, freed_before: usize) {
        assert!(key.is_null(), "{}: *key is not NULL", self.name);
        assert_eq!(WIPED_AND_FREED.get() - freed_before, 1, "{}", self.name);
        #[cfg(feature = "fault-injection")]
        if ALONE.get() {
            assert_eq!(crate::rbg::last_freed_bytes_zero(), 1, "{}", self.name);
        }
    }

    fn untouched(&self) -> Vec<u8> {
        vec![SENTINEL; self.secret_len]
    }
}

std::thread_local! {
    /// Whether this test has the process to itself, so that the process-wide
    /// record of the last freed allocation is its own.
    static ALONE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Starts the module for a test that has the process to itself.
fn alone_under(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
    assert_eq!(state(), State::Operational);
    ALONE.set(true);
}

/// Starts the module for the tests that share a process.
fn shared() {
    let started =
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Unrestricted);
    assert!(matches!(started, Ok(()) | Err(Error::AlreadyInitialized)));
}

fn uninstantiated(new: NewDrbg) -> *mut OxiDrbg {
    let mut h = null_mut();
    // SAFETY: `h` is a writable local.
    assert_eq!(unsafe { new(&raw mut h) }, OK);
    h
}

fn drbg_of(new: NewDrbg) -> *mut OxiDrbg {
    super::tests::replace_the_seed_draw();
    let h = uninstantiated(new);
    // SAFETY: `h` is live and the personalization string is empty.
    assert_eq!(unsafe { oxi_drbg_instantiate(h, null(), 0) }, OK);
    h
}

fn drbg() -> *mut OxiDrbg {
    drbg_of(oxi_hmac_drbg_sha384_new_rbg)
}

fn free_drbg(h: *mut OxiDrbg) {
    // SAFETY: `h` is a live handle no other thread uses.
    unsafe { oxi_drbg_free(h) };
}

/// Makes `h` one that another process instantiated, or one of this process
/// again.
fn set_inherited(h: *mut OxiDrbg, on: bool) {
    // SAFETY: `h` is a live handle; only its atomic is reached.
    let pid = unsafe { &(*h).pid };
    let own = crate::rbg::current_process();
    pid.store(if on { own.wrapping_add(1) } else { own }, Ordering::SeqCst);
}

/// Takes or releases the hold on `h`, as a call of this process does.
fn set_held(h: *mut OxiDrbg, on: bool) {
    // SAFETY: `h` is a live handle; only its atomic is reached.
    let holder = unsafe { &(*h).holder };
    let value = if on { crate::rbg::current_process() } else { 0 };
    holder.store(value, Ordering::SeqCst);
}

/// The last address at which `len` bytes end inside the address space, and
/// the first at which they do not.
fn end_of_space(len: usize) -> (usize, usize) {
    let last = usize::MAX.checked_sub(len).unwrap();
    (last, last.checked_add(1).unwrap())
}

/// A second handle with the key of the live P-384 handle `first`, which costs
/// no key generation.
fn second_p384_handle(first: Handle) -> Handle {
    let mut second = Owned::<EcdhP384PrivateKey>::new().unwrap();
    // SAFETY: `first` is a live `KeyHandle<EcdhP384PrivateKey>`. Its key owns
    // nothing but its bytes, so a copy of it is a key with a drop of its own.
    let key = unsafe {
        let first = &*first.cast::<KeyHandle<EcdhP384PrivateKey>>();
        first.key.as_ref().map(|key| core::ptr::read(key))
    };
    assert!(key.is_some());
    *second.key() = key;
    let handle = second.0.as_ptr().cast();
    core::mem::forget(second);
    handle
}

/// Two handles agree on `Z`, and a handle agrees with a key of the Rust
/// service.
#[test]
fn ecdh_handles_agree() {
    shared();
    // Under Miri, where a generation is slow, one P-384 key agrees with its
    // own public key.
    if cfg!(miri) {
        let (c, drbg) = (&CURVES[1], drbg());
        let (key, public) = c.key(drbg);
        // The free of a handle with a key, on a second handle.
        let (second, freed) = (second_p384_handle(key), WIPED_AND_FREED.get());
        (c.free)(second);
        c.check_consumed(null_mut(), freed);
        let (code, z) = c.consume(key, &public);
        assert_eq!(code, OK);
        assert_ne!(z, c.untouched());
        free_drbg(drbg);
        return;
    }
    for c in &CURVES {
        for new in [
            oxi_hmac_drbg_sha384_new_rbg as NewDrbg,
            oxi_hash_drbg_sha384_new_rbg,
            oxi_ctr_drbg_aes256_new_rbg,
        ] {
            let drbg = drbg_of(new);
            let (a, public_a) = c.key(drbg);
            let (b, public_b) = c.key(drbg);
            assert_ne!(public_a, public_b);
            let (code_a, z_a) = c.consume(a, &public_b);
            let (code_b, z_b) = c.consume(b, &public_a);
            assert_eq!((code_a, code_b), (OK, OK), "{}", c.name);
            assert_eq!(z_a, z_b, "{}", c.name);
            assert_ne!(z_a, c.untouched());

            let (key, public) = c.key(drbg);
            let (peer, z) = (c.rust_peer)(&public);
            assert_eq!(c.consume(key, &peer), (OK, z), "{}", c.name);
            free_drbg(drbg);
        }
    }
}

/// From the point where the handle is known to be the curve's own, every
/// return wipes and frees it and leaves `*key` NULL.
#[test]
fn ecdh_handle_is_consumed() {
    let name = "ecc::ecdh_tests::ecdh_handle_is_consumed";
    let cases = ["unrestricted", "error state", "refusing profile"];
    let Some(case) = case_in_own_process(name, &cases) else {
        return;
    };
    if case == "refusing profile" {
        alone_under(AlgorithmProfile::Cnsa2);
        for c in &CURVES {
            let zeros = vec![0; c.public_len];
            let refused = (RESTRICTED, c.untouched());
            assert_eq!(c.consume((c.empty)(), &zeros), refused, "{}", c.name);
        }
        return;
    }
    alone_under(AlgorithmProfile::Unrestricted);
    let drbg = drbg();
    // Under Miri, where a generation is slow, only the calls refused before
    // they read the key. `ecdh_handles_agree` has a P-384 key there, and
    // `faults::ecdh_every_end_of_a_handle_wipes_the_key` a P-256 one.
    if cfg!(miri) {
        for c in &CURVES {
            let mut made = 0;
            let mut next = || {
                made += 1;
                c.unread_key(drbg)
            };
            check_argument_refusals(c, &mut next, &vec![0; c.public_len]);
            assert_eq!(made, 13);
        }
        free_drbg(drbg);
        return;
    }
    let keys: Vec<_> = CURVES
        .iter()
        .map(|c| {
            let keys: Vec<_> = (0..18).map(|_| c.key(drbg).0).collect();
            (c, keys, c.key(drbg))
        })
        .collect();
    if case == "error state" {
        oxicrypt_module::enter_error_state("test");
    }
    let or_failed = |code| {
        if case == "error state" {
            NOT_OPERATIONAL
        } else {
            code
        }
    };
    for (c, mut keys, (unused, peer)) in keys {
        let mut next = || keys.pop().unwrap();
        let (code, z) = c.consume(next(), &peer);
        assert_eq!(code, or_failed(OK), "{}", c.name);
        assert_eq!(z == c.untouched(), code != OK, "{}", c.name);

        for (at, bits) in [(0, 6), (0, 4), (1, 0xff), (c.public_len - 1, 1)] {
            let mut invalid = peer.clone();
            invalid[at] ^= bits;
            let refused = (or_failed(INVALID), c.untouched());
            assert_eq!(c.consume(next(), &invalid), refused, "{}: {at}", c.name);
        }
        check_argument_refusals(c, &mut next, &peer);
        assert!(keys.is_empty(), "a case took no key");
        (c.free)(unused);
    }
    free_drbg(drbg);
}

/// The refusals of another argument once the handle is the call's, which
/// come before the module state: thirteen keys.
fn check_argument_refusals(c: &Curve, next: &mut dyn FnMut() -> Handle, peer: &[u8]) {
    let mut z = c.untouched();
    let mut call = |what: &str, peer: *const u8, out: Option<*mut u8>, code: c_int| {
        let mut key = next();
        let freed = WIPED_AND_FREED.get();
        let out = out.unwrap_or(z.as_mut_ptr());
        let got = (c.shared_secret)(&raw mut key, peer, out);
        assert_eq!(got, code, "{}: {what}", c.name);
        c.check_consumed(key, freed);
    };
    let (_, peer_past) = end_of_space(c.public_len);
    let (_, out_past) = end_of_space(c.secret_len);
    let mut both = peer.to_vec();
    let last_shared = both.as_mut_ptr().wrapping_add(c.public_len - 1);
    let p = peer.as_ptr();
    call("NULL output", p, Some(null_mut()), NULL);
    call("NULL peer", null(), None, NULL);
    let past = without_provenance(peer_past);
    call("NULL output, wrapping peer", past, Some(null_mut()), NULL);
    call("wrapping peer", past, None, INVALID);
    let past = without_provenance_mut(out_past);
    call("wrapping output", p, Some(past), INVALID);
    let on_peer = both.as_ptr();
    call("output on the peer", on_peer, Some(last_shared), INVALID);
    assert_eq!(z, c.untouched(), "{}", c.name);
    assert_eq!(both, peer, "{}", c.name);

    // A peer key and an output that share a byte with `*key`, then with the
    // handle. A peer key read from either is no valid point, so only in the
    // error state is this refusal told from the one the service would give.
    let last_of_key = size_of::<Handle>() - 1;
    for (what, peer_at, out_at) in [
        ("peer on the end of *key", Some(last_of_key), None),
        ("output on *key", None, Some(0)),
        ("output on the end of *key", None, Some(last_of_key)),
    ] {
        let mut cells = vec![not_written(); 16];
        cells[0] = next();
        let key = cells.as_mut_ptr();
        let at = |offset| key.cast::<u8>().wrapping_add(offset);
        let peer = peer_at.map_or(p, |offset| at(offset).cast_const());
        let out = out_at.map_or(z.as_mut_ptr(), at);
        let freed = WIPED_AND_FREED.get();
        let got = (c.shared_secret)(key, peer, out);
        assert_eq!(got, INVALID, "{}: {what}", c.name);
        c.check_consumed(cells[0], freed);
        // Of the bytes around `*key`, only its own change.
        for (i, cell) in cells.iter().enumerate().skip(1) {
            assert_eq!(*cell, not_written(), "{}: {what}, cell {i}", c.name);
        }
    }
    for what in ["peer in the handle", "output in the handle"] {
        let mut key = next();
        let last = key.cast::<u8>().wrapping_add(c.handle_size - 1);
        let (peer, out) = if what == "peer in the handle" {
            (last.cast_const(), z.as_mut_ptr())
        } else {
            (p, last)
        };
        let freed = WIPED_AND_FREED.get();
        let got = (c.shared_secret)(&raw mut key, peer, out);
        assert_eq!(got, INVALID, "{}: {what}", c.name);
        c.check_consumed(key, freed);
    }
    assert_eq!(z, c.untouched(), "{}", c.name);

    // The last address at which each range ends inside the address space
    // passes the check, so in the error state the state refuses the call.
    let (last_peer, _) = end_of_space(c.public_len);
    let (last_out, _) = end_of_space(c.secret_len);
    for (peer, out) in [
        (without_provenance(last_peer), z.as_mut_ptr()),
        (p, without_provenance_mut(last_out)),
    ] {
        let mut key = next();
        if state() != State::Error {
            (c.free)(key);
            continue;
        }
        let freed = WIPED_AND_FREED.get();
        let got = (c.shared_secret)(&raw mut key, peer, out);
        assert_eq!(got, NOT_OPERATIONAL, "{}: last address", c.name);
        c.check_consumed(key, freed);
    }
}

/// A live handle of another type, and what its own free does with it.
struct Foreign {
    name: &'static str,
    handle: Handle,
    free: fn(Handle),
}

/// Handles of three other types that start with the same header, the other
/// curve's first.
fn foreign_to(c: &Curve, drbg: *mut OxiDrbg) -> [Foreign; 3] {
    let other = CURVES.iter().find(|o| o.name != c.name).unwrap();
    let (mut aes, mut hash) = (null_mut(), null_mut());
    // SAFETY: the key is 32 readable bytes and both handles go to locals.
    unsafe {
        let key = [7_u8; 32];
        let made = crate::aes::oxi_aes_gcm_key_new(key.as_ptr(), key.len(), &raw mut aes);
        assert_eq!(made, OK);
        assert_eq!(crate::hash::oxi_sha384_new(&raw mut hash), OK);
    }
    [
        Foreign {
            name: "other curve",
            handle: other.unread_key(drbg),
            free: other.free,
        },
        Foreign {
            name: "AES key",
            handle: aes.cast(),
            // SAFETY: called once, on the live GCM key handle above.
            free: |h| unsafe { crate::aes::oxi_aes_gcm_key_free(h.cast()) },
        },
        Foreign {
            name: "hash",
            handle: hash.cast(),
            // SAFETY: called once, on the live hash handle above.
            free: |h| unsafe { crate::hash::oxi_hash_free(h.cast()) },
        },
    ]
}

/// Both functions of `c` that take a key refuse an allocation that starts with
/// the header of another type, and change no byte of it. A real handle has
/// padding, which a test cannot read, so this one is filled by the test.
fn check_no_byte_changes(c: &Curve, peer: *const u8) {
    #[repr(C, align(16))]
    struct StandIn([u8; 512]);
    assert!(c.handle_size < size_of::<StandIn>());
    let (own, other) = if c.name == "P-256" { (1, 2) } else { (2, 1) };
    for (kind, magic) in [
        (other, super::ECDH_MAGIC),
        (own, crate::aes::KEY_MAGIC),
        (own, 0),
    ] {
        let mut filled = StandIn(core::array::from_fn(|i| u8::try_from(i % 251).unwrap()));
        let handle: Handle = (&raw mut filled).cast();
        // SAFETY: the allocation is live, longer than a header and aligned for
        // one.
        unsafe {
            handle
                .cast::<super::OxiKeyHeader>()
                .write(super::OxiKeyHeader { kind, magic });
        }
        let before = filled.0;
        let handle: Handle = (&raw mut filled).cast();
        let (mut key, mut z) = (handle, c.untouched());
        let freed = WIPED_AND_FREED.get();
        let code = (c.shared_secret)(&raw mut key, peer, z.as_mut_ptr());
        assert_eq!((code, key), (INVALID, handle), "{}", c.name);
        assert_eq!(z, c.untouched(), "{}", c.name);
        assert!(filled.0 == before, "{}: a call changed it", c.name);
        let handle: Handle = (&raw mut filled).cast();
        (c.free)(handle);
        assert!(filled.0 == before, "{}: a free changed it", c.name);
        assert_eq!(WIPED_AND_FREED.get(), freed, "{}", c.name);
    }
}

/// A handle of another type is refused before every other argument is
/// looked at, stays where it is with every byte as it was, and is still the
/// one its own free accepts.
#[test]
fn ecdh_handle_of_another_kind_is_left_alone() {
    let name = "ecc::ecdh_tests::ecdh_handle_of_another_kind_is_left_alone";
    let cases = ["unrestricted", "error state"];
    let Some(case) = case_in_own_process(name, &cases) else {
        return;
    };
    alone_under(AlgorithmProfile::Unrestricted);
    let drbg = drbg();
    let held: Vec<_> = CURVES
        .iter()
        .map(|c| {
            // No call here reads the peer key under Miri either.
            let own = if cfg!(miri) {
                ((c.empty)(), vec![0; c.public_len])
            } else {
                c.key(drbg)
            };
            (c, foreign_to(c, drbg), own)
        })
        .collect();
    if case == "error state" {
        oxicrypt_module::enter_error_state("test");
    }
    for (c, foreign, (own, peer)) in held {
        check_no_byte_changes(c, peer.as_ptr());
        let mut z = c.untouched();
        for f in foreign {
            let freed = WIPED_AND_FREED.get();
            let mut key = f.handle;
            for (peer, out) in [
                (peer.as_ptr(), z.as_mut_ptr()),
                (peer.as_ptr(), null_mut()),
                (null(), z.as_mut_ptr()),
            ] {
                let code = (c.shared_secret)(&raw mut key, peer, out);
                assert_eq!(code, INVALID, "{}: {}", c.name, f.name);
                assert_eq!(key, f.handle, "{}: {}", c.name, f.name);
            }
            (c.free)(key);
            assert_eq!(WIPED_AND_FREED.get(), freed, "{}: {}", c.name, f.name);
            (f.free)(key);
            assert_eq!(WIPED_AND_FREED.get() - freed, 1, "{}: {}", c.name, f.name);
        }
        // With no handle, NULL is the answer whatever the other arguments are.
        let freed = WIPED_AND_FREED.get();
        let past = without_provenance(end_of_space(c.public_len).1);
        let mut key = null_mut();
        for (cell, peer) in [
            (null_mut(), peer.as_ptr()),
            (&raw mut key, peer.as_ptr()),
            (null_mut(), past),
            (&raw mut key, past),
        ] {
            assert_eq!((c.shared_secret)(cell, peer, z.as_mut_ptr()), NULL);
        }
        assert_eq!(z, c.untouched());
        (c.free)(null_mut());
        assert_eq!(WIPED_AND_FREED.get(), freed, "{}", c.name);
        (c.free)(own);
        c.check_consumed(null_mut(), freed);
    }
    free_drbg(drbg);
}

/// The pointer and range refusals of key generation, each with every other
/// argument valid or refused later. Returns the number of calls.
fn check_generate_ranges(c: &Curve, drbg: *mut OxiDrbg) -> usize {
    let mut public = vec![SENTINEL; c.public_len];
    let mut key = not_written();
    let mut cells = vec![not_written(); 16];
    let (q, out) = (public.as_mut_ptr(), &raw mut key);
    let public_past = without_provenance_mut(end_of_space(c.public_len).1);
    let out_past = without_provenance_mut(end_of_space(size_of::<Handle>()).1);
    let last_of_drbg = drbg.cast::<u8>().wrapping_add(size_of::<OxiDrbg>() - 1);
    // An output slot that starts with the last byte of the public key.
    let on_cells = cells.as_mut_ptr().cast::<u8>();
    let slot = on_cells.wrapping_add(c.public_len - 1).cast::<Handle>();
    let calls = [
        ("NULL drbg", null_mut(), q, out, NULL),
        ("NULL public key", drbg, null_mut(), out, NULL),
        ("NULL out", drbg, q, null_mut(), NULL),
        (
            "NULL out, wrapping key",
            drbg,
            public_past,
            null_mut(),
            NULL,
        ),
        ("NULL drbg, one buffer", null_mut(), out.cast(), out, NULL),
        ("wrapping public key", drbg, public_past, out, INVALID),
        ("wrapping out", drbg, q, out_past, INVALID),
        ("public key on the drbg", drbg, last_of_drbg, out, INVALID),
        ("out on the drbg", drbg, q, drbg.cast(), INVALID),
        ("out on the public key", drbg, on_cells, slot, INVALID),
    ];
    let freed = WIPED_AND_FREED.get();
    for (what, drbg, public, out, code) in calls {
        assert_eq!((c.new)(drbg, public, out), code, "{}: {what}", c.name);
    }
    assert_eq!(public, vec![SENTINEL; c.public_len], "{}", c.name);
    assert_eq!(key, not_written(), "{}", c.name);
    assert!(cells.iter().all(|&k| k == not_written()), "{}", c.name);
    assert_eq!(WIPED_AND_FREED.get(), freed, "{}: no handle", c.name);
    calls.len()
}

/// A NULL pointer is refused before a range or an overlap, and both before
/// the module state.
#[test]
fn ecdh_generate_refuses_pointers_and_ranges_first() {
    if !in_own_process("ecc::ecdh_tests::ecdh_generate_refuses_pointers_and_ranges_first") {
        return;
    }
    alone_under(AlgorithmProfile::Unrestricted);
    let drbg = drbg();
    for c in &CURVES {
        assert_eq!(check_generate_ranges(c, drbg), 10);
        // Under Miri, where a generation is slow, P-256 alone.
        if cfg!(miri) && c.name != "P-256" {
            continue;
        }
        // Buffers that touch and do not overlap are accepted.
        let mut cells = vec![not_written(); 16];
        let start = cells.as_mut_ptr();
        let public = start.cast::<u8>();
        let slot = start.wrapping_add(c.public_len.div_ceil(size_of::<Handle>()));
        let touching = slot.cast::<u8>().wrapping_sub(c.public_len);
        assert!(touching >= public);
        assert_eq!((c.new)(drbg, touching, slot), OK, "{}", c.name);
        // SAFETY: `slot` is an element of `cells`, which the call wrote.
        (c.free)(unsafe { slot.read() });
    }
    oxicrypt_module::enter_error_state("test");
    for c in &CURVES {
        assert_eq!(check_generate_ranges(c, drbg), 10);
        // The last address at which each range ends inside the address
        // space passes the check, so the state refuses these calls.
        let (mut public, mut key) = (vec![SENTINEL; c.public_len], not_written());
        let last = without_provenance_mut(end_of_space(c.public_len).0);
        assert_eq!((c.new)(drbg, last, &raw mut key), NOT_OPERATIONAL);
        let last = without_provenance_mut(end_of_space(size_of::<Handle>()).0);
        let code = (c.new)(drbg, public.as_mut_ptr(), last);
        assert_eq!(code, NOT_OPERATIONAL);
    }
    free_drbg(drbg);
}

/// The refusals after the module state, with two conditions true at once for
/// each adjacent pair that has two codes, except the pairs with the memory
/// for the handle, which `faults::ecdh_generate_without_memory` has. Each
/// refusal that comes after the memory for the handle wipes and frees that
/// memory.
#[test]
fn ecdh_generate_walks_the_order_of_checks() {
    let name = "ecc::ecdh_tests::ecdh_generate_walks_the_order_of_checks";
    let Some(case) = case_in_own_process(name, &["unrestricted", "cnsa1"]) else {
        return;
    };
    let refuses = |c: &Curve, h: *mut OxiDrbg, code: c_int| {
        let freed = WIPED_AND_FREED.get();
        assert_eq!(c.generate(h), c.refused(code), "{}", c.name);
        c.check_consumed(null_mut(), freed);
    };
    let [p256, p384] = &CURVES;
    if case == "cnsa1" {
        alone_under(AlgorithmProfile::Cnsa1);
        let (drbg, weak) = (drbg(), uninstantiated(oxi_hmac_drbg_sha256_new_rbg));
        // The profile before the process and the hold of the DRBG: the
        // curve's refuses P-256, and the DRBG's own P-384.
        for (c, h) in [(p256, drbg), (p384, weak)] {
            refuses(c, h, RESTRICTED);
            set_inherited(h, true);
            refuses(c, h, RESTRICTED);
            set_inherited(h, false);
            set_held(h, true);
            refuses(c, h, RESTRICTED);
            set_held(h, false);
        }
        // The module state before the profile.
        oxicrypt_module::enter_error_state("test");
        assert_eq!(p256.generate(drbg), p256.refused(NOT_OPERATIONAL));
        assert_eq!(p384.generate(weak), p384.refused(NOT_OPERATIONAL));
        free_drbg(weak);
        free_drbg(drbg);
        return;
    }
    alone_under(AlgorithmProfile::Unrestricted);
    let (strong, weak) = (drbg(), uninstantiated(oxi_ctr_drbg_aes128_new_rbg));
    let never = uninstantiated(oxi_hmac_drbg_sha384_new_rbg);
    for c in &CURVES {
        // Another process before the hold.
        set_inherited(strong, true);
        refuses(c, strong, INVALID);
        set_held(strong, true);
        refuses(c, strong, INVALID);
        set_inherited(strong, false);
        refuses(c, strong, BUSY);
        set_held(strong, false);
        // The hold before the strength and the instantiation.
        for h in [weak, never] {
            set_held(h, true);
            refuses(c, h, BUSY);
            set_held(h, false);
        }
        refuses(c, never, UNINSTANTIATED);
        // The refusals changed nothing: the handle still serves. Not under
        // Miri, where a generation is slow.
        if !cfg!(miri) {
            (c.free)(c.key(strong).0);
        }
    }
    // P-384 needs 192 bits and P-256 no more than every DRBG has. The
    // strength comes before the instantiation.
    refuses(p384, weak, TOO_WEAK);
    // SAFETY: `weak` is live and the personalization string is empty.
    assert_eq!(unsafe { oxi_drbg_instantiate(weak, null(), 0) }, OK);
    refuses(p384, weak, TOO_WEAK);
    if !cfg!(miri) {
        (p256.free)(p256.key(weak).0);
    }
    // The module state before the hold, the strength and the instantiation.
    oxicrypt_module::enter_error_state("test");
    set_held(strong, true);
    for c in &CURVES {
        for h in [strong, weak, never] {
            assert_eq!(c.generate(h), c.refused(NOT_OPERATIONAL), "{}", c.name);
        }
    }
    for h in [strong, weak, never] {
        free_drbg(h);
    }
}

/// The shared-secret call checks the profile before the peer key and after
/// the pointers, and the module state before the profile.
#[test]
fn ecdh_shared_secret_walks_the_order_of_checks() {
    if !in_own_process("ecc::ecdh_tests::ecdh_shared_secret_walks_the_order_of_checks") {
        return;
    }
    alone_under(AlgorithmProfile::Cnsa2);
    let invalid = |c: &Curve| vec![0xff; c.public_len];
    for c in &CURVES {
        let refused = (RESTRICTED, c.untouched());
        assert_eq!(c.consume((c.empty)(), &invalid(c)), refused, "{}", c.name);
        let mut key = (c.empty)();
        let freed = WIPED_AND_FREED.get();
        let code = (c.shared_secret)(&raw mut key, invalid(c).as_ptr(), null_mut());
        assert_eq!(code, NULL, "{}", c.name);
        c.check_consumed(key, freed);
    }
    oxicrypt_module::enter_error_state("test");
    for c in &CURVES {
        let refused = (NOT_OPERATIONAL, c.untouched());
        assert_eq!(c.consume((c.empty)(), &invalid(c)), refused, "{}", c.name);
    }
}

/// A module that fails between the two copies of key generation leaves a
/// zeroed public key and no handle, and one that fails before the first
/// copy leaves both outputs as they were.
#[test]
fn ecdh_generate_refused_at_a_copy() {
    shared();
    let drbg = drbg();
    for c in &CURVES {
        // Under Miri, where a generation is slow, P-256 alone at the second
        // copy.
        if cfg!(miri) && c.name != "P-256" {
            continue;
        }
        for (at, public) in [(0, SENTINEL), (1, 0)] {
            if cfg!(miri) && at == 0 {
                continue;
            }
            let freed = WIPED_AND_FREED.get();
            WRITES_BEFORE_REFUSAL.set(Some(at));
            let made = c.generate(drbg);
            assert_eq!(WRITES_BEFORE_REFUSAL.replace(None), None, "copy {at}");
            let expected = Made {
                public: vec![public; c.public_len],
                ..c.refused(NOT_OPERATIONAL)
            };
            assert_eq!(made, expected, "{}: copy {at}", c.name);
            assert_eq!(WIPED_AND_FREED.get() - freed, 1, "{}: copy {at}", c.name);
        }
        if cfg!(miri) {
            continue;
        }
        let (key, peer) = c.key(drbg);
        WRITES_BEFORE_REFUSAL.set(Some(0));
        let answer = c.consume(key, &peer);
        assert_eq!(WRITES_BEFORE_REFUSAL.replace(None), None);
        assert_eq!(answer, (NOT_OPERATIONAL, c.untouched()), "{}", c.name);
    }
    free_drbg(drbg);
}

/// Under a profile that admits P-384 and not P-256, P-384 agrees and P-256
/// is refused, and a DRBG the profile does not admit is refused with the
/// same code.
fn restricted_profile(profile: AlgorithmProfile) {
    alone_under(profile);
    let [p256, p384] = &CURVES;
    let drbg = drbg();
    // Under Miri, where a generation is slow, the refusals alone.
    if !cfg!(miri) {
        let (a, public_a) = p384.key(drbg);
        let (b, public_b) = p384.key(drbg);
        let (code_a, z_a) = p384.consume(a, &public_b);
        let (code_b, z_b) = p384.consume(b, &public_a);
        assert_eq!((code_a, code_b), (OK, OK));
        assert_eq!(z_a, z_b);
        assert_ne!(z_a, p384.untouched());
    }

    assert_eq!(p256.generate(drbg), p256.refused(RESTRICTED));
    let refused = (RESTRICTED, p256.untouched());
    let zeros = vec![0; p256.public_len];
    assert_eq!(p256.consume((p256.empty)(), &zeros), refused);

    let refused_drbg = uninstantiated(oxi_hmac_drbg_sha256_new_rbg);
    assert_eq!(p384.generate(refused_drbg), p384.refused(RESTRICTED));
    free_drbg(refused_drbg);
    free_drbg(drbg);
}

#[test]
fn ecdh_p384_under_cnsa1() {
    if in_own_process("ecc::ecdh_tests::ecdh_p384_under_cnsa1") {
        restricted_profile(AlgorithmProfile::Cnsa1);
    }
}

#[test]
fn ecdh_p384_under_migration() {
    if in_own_process("ecc::ecdh_tests::ecdh_p384_under_migration") {
        restricted_profile(AlgorithmProfile::Migration);
    }
}

/// The failures only the fault-injection switches reach.
#[cfg(feature = "fault-injection")]
mod faults {
    use oxicrypt_drbg::seam::{DrawFailure, fail_draw_after, set_reseed_output_bits};
    use oxicrypt_ecdh::seam::{self, WipedBytes};

    use super::*;
    use crate::rbg::oxi_drbg_generate;

    const TEST_FAILED: c_int = R::ConditionalTestFailed as c_int;
    const NO_ENTROPY: c_int = R::EntropyUnavailable as c_int;
    const REJECTED: c_int = R::RbgOutputRejected as c_int;
    const INTERNAL: c_int = R::Internal as c_int;

    /// The curve and the rest of a case written `<curve>: <what>`.
    fn split(case: &str) -> (&'static Curve, &str) {
        let (curve, what) = case.split_once(": ").unwrap();
        (CURVES.iter().find(|c| c.name == curve).unwrap(), what)
    }

    fn private_key_bytes(c: &Curve, wiped: WipedBytes) -> usize {
        if c.name == "P-256" {
            assert_eq!(wiped.p384_private_key, 0);
            wiped.p256_private_key
        } else {
            assert_eq!(wiped.p256_private_key, 0);
            wiped.p384_private_key
        }
    }

    fn shared_secret_bytes(c: &Curve, wiped: WipedBytes) -> usize {
        if c.name == "P-256" {
            assert_eq!(wiped.p384_shared_secret, 0);
            wiped.p256_shared_secret
        } else {
            assert_eq!(wiped.p256_shared_secret, 0);
            wiped.p384_shared_secret
        }
    }

    /// Each failure of the generator or of the pair's tests: its code, the
    /// state after it, nothing written, and the one handle freed.
    #[test]
    fn ecdh_generate_failures() {
        let name = "ecc::ecdh_tests::faults::ecdh_generate_failures";
        let cases = [
            "P-256: pairwise test",
            "P-256: own key",
            "P-256: rejected draws",
            "P-256: reseed busy",
            "P-256: reseed without entropy",
            "P-384: pairwise test",
            "P-384: own key",
            "P-384: rejected draws",
            "P-384: reseed busy",
            "P-384: reseed without entropy",
        ];
        let Some(case) = case_in_own_process(name, &cases) else {
            return;
        };
        let (c, what) = split(case);
        alone_under(AlgorithmProfile::Unrestricted);
        let drbg = drbg();
        // Unarmed, the same call answers: the refusal below is the fault's.
        // Under Miri, where a generation is slow, a draw stands in for it: a
        // reseed is due only after an output.
        if cfg!(miri) {
            let mut drawn = [0; 32];
            // SAFETY: `drbg` is live and `drawn` is valid for its length.
            let code = unsafe { oxi_drbg_generate(drbg, null(), 0, drawn.as_mut_ptr(), 32) };
            assert_eq!(code, OK);
        } else {
            (c.free)(c.key(drbg).0);
        }
        let _ = crate::rbg::last_freed_bytes_zero();
        let (code, after) = match what {
            "pairwise test" => {
                seam::corrupt_next_pk();
                (TEST_FAILED, State::Error)
            }
            "own key" => {
                seam::fail_own_key_validation();
                (TEST_FAILED, State::Error)
            }
            "rejected draws" => {
                seam::reject_draws();
                (REJECTED, State::Operational)
            }
            "reseed busy" => {
                set_reseed_output_bits(8);
                fail_draw_after(0, DrawFailure::Busy);
                (BUSY, State::Operational)
            }
            "reseed without entropy" => {
                set_reseed_output_bits(8);
                fail_draw_after(0, DrawFailure::Entropy);
                (NO_ENTROPY, State::Error)
            }
            _ => panic!("{case}"),
        };
        let freed = WIPED_AND_FREED.get();
        let (made, wiped) = seam::wiped_by(|| c.generate(drbg));
        assert_eq!(made, c.refused(code), "{case}");
        assert_eq!(state(), after, "{case}");
        c.check_consumed(null_mut(), freed);
        if code == TEST_FAILED {
            assert!(private_key_bytes(c, wiped) >= c.secret_len, "{case}");
        }
        if cfg!(miri) {
            free_drbg(drbg);
            return;
        }
        let next = c.generate(drbg);
        let expected = if after == State::Error {
            NOT_OPERATIONAL
        } else {
            OK
        };
        assert_eq!(next.code, expected, "{case}: the next call");
        if next.code == OK {
            (c.free)(next.key);
        }
        free_drbg(drbg);
    }

    /// Without memory for the handle key generation returns 255. The
    /// pointers and the module state come before it, and the profile and the
    /// DRBG after it.
    #[test]
    fn ecdh_generate_without_memory() {
        let name = "ecc::ecdh_tests::faults::ecdh_generate_without_memory";
        let Some(case) = case_in_own_process(name, &["unrestricted", "cnsa1"]) else {
            return;
        };
        let [p256, _] = &CURVES;
        if case == "cnsa1" {
            alone_under(AlgorithmProfile::Cnsa1);
            let drbg = drbg();
            crate::rbg::fail_next_alloc();
            assert_eq!(p256.generate(drbg), p256.refused(INTERNAL));
            assert_eq!(p256.generate(drbg), p256.refused(RESTRICTED));
            free_drbg(drbg);
            return;
        }
        alone_under(AlgorithmProfile::Unrestricted);
        let drbg = drbg();
        let freed = WIPED_AND_FREED.get();
        for c in &CURVES {
            set_inherited(drbg, true);
            crate::rbg::fail_next_alloc();
            assert_eq!(c.generate(drbg), c.refused(INTERNAL), "{}", c.name);
            set_inherited(drbg, false);
            assert_eq!(WIPED_AND_FREED.get(), freed, "{}", c.name);
            // A refused pointer leaves the switch for the next call.
            crate::rbg::fail_next_alloc();
            let mut public = vec![SENTINEL; c.public_len];
            let code = (c.new)(drbg, public.as_mut_ptr(), null_mut());
            assert_eq!(code, NULL, "{}", c.name);
            assert_eq!(c.generate(drbg), c.refused(INTERNAL), "{}", c.name);
        }
        crate::rbg::fail_next_alloc();
        oxicrypt_module::enter_error_state("test");
        for c in &CURVES {
            assert_eq!(c.generate(drbg), c.refused(NOT_OPERATIONAL), "{}", c.name);
        }
        free_drbg(drbg);
    }

    /// The final state check of the shared secret comes before both answers,
    /// and the call wipes the key whichever it is.
    #[test]
    fn ecdh_shared_secret_refused_after_error_state() {
        let name = "ecc::ecdh_tests::faults::ecdh_shared_secret_refused_after_error_state";
        let cases = [
            "P-256: valid",
            "P-256: invalid",
            "P-384: valid",
            "P-384: invalid",
        ];
        let Some(case) = case_in_own_process(name, &cases) else {
            return;
        };
        let (c, what) = split(case);
        alone_under(AlgorithmProfile::Unrestricted);
        let drbg = drbg();
        let [(first, _), (second, mut peer)] = [c.key(drbg), c.key(drbg)];
        let mut answer = OK;
        if what == "invalid" {
            peer[0] ^= 6;
            answer = INVALID;
        }
        // Unarmed, the same call answers: the refusal below is the fault's.
        assert_eq!(c.consume(first, &peer).0, answer, "{case}");
        seam::fail_after_shared_secret();
        let (refused, wiped) = seam::wiped_by(|| c.consume(second, &peer));
        assert_eq!(refused, (NOT_OPERATIONAL, c.untouched()), "{case}");
        assert_eq!(state(), State::Error, "{case}");
        assert_eq!(private_key_bytes(c, wiped), c.secret_len, "{case}");
        free_drbg(drbg);
    }

    /// Each way a handle ends wipes the private key once and leaves the
    /// allocation zero before it is released. The Rust service wipes its
    /// storage for `Z` whatever it answers, and the C function wipes the `Z`
    /// it was given, whether or not the copy to the caller is refused.
    #[test]
    fn ecdh_every_end_of_a_handle_wipes_the_key() {
        let name = "ecc::ecdh_tests::faults::ecdh_every_end_of_a_handle_wipes_the_key";
        if !in_own_process(name) {
            return;
        }
        alone_under(AlgorithmProfile::Unrestricted);
        let drbg = drbg();
        // Under Miri, where a generation is slow, P-256 alone, freed in the
        // error state or consumed with an answer.
        let curves = if cfg!(miri) { &CURVES[..1] } else { &CURVES };
        let mut keys = Vec::new();
        for c in curves {
            let ((key, peer), wiped) = seam::wiped_by(|| c.key(drbg));
            keys.push((key, c));
            // Once in the Rust service, and once where its answer was.
            assert_eq!(private_key_bytes(c, wiped), 2 * c.secret_len);
            let wiped_once = |what: &str, secret: usize, end: &dyn Fn(Handle)| {
                let key = c.key(drbg).0;
                // The header is in the allocation, so it is not zero yet.
                // SAFETY: the handle is live and starts with an 8-byte header.
                assert_ne!(unsafe { key.cast::<[u8; 8]>().read() }, [0; 8]);
                let _ = crate::rbg::last_freed_bytes_zero();
                let freed = WIPED_AND_FREED.get();
                let ((), wiped) = seam::wiped_by(|| end(key));
                assert_eq!(private_key_bytes(c, wiped), c.secret_len, "{what}");
                assert_eq!(shared_secret_bytes(c, wiped), secret, "{what}");
                c.check_consumed(null_mut(), freed);
            };
            let answer = |mut key: Handle, peer: &[u8]| {
                let mut z = c.untouched();
                (c.shared_secret)(&raw mut key, peer.as_ptr(), z.as_mut_ptr())
            };
            let twice = 2 * c.secret_len;
            wiped_once("success", twice, &|key| assert_eq!(answer(key, &peer), OK));
            if cfg!(miri) {
                continue;
            }
            wiped_once("free", 0, &|key| (c.free)(key));
            wiped_once("NULL output", 0, &|mut key| {
                let code = (c.shared_secret)(&raw mut key, peer.as_ptr(), null_mut());
                assert_eq!(code, NULL);
            });
            wiped_once("refused copy", twice, &|key| {
                WRITES_BEFORE_REFUSAL.set(Some(0));
                assert_eq!(answer(key, &peer), NOT_OPERATIONAL);
                assert_eq!(WRITES_BEFORE_REFUSAL.replace(None), None);
            });
            let zeros = vec![0; c.public_len];
            wiped_once("invalid peer", c.secret_len, &|key| {
                assert_eq!(answer(key, &zeros), INVALID);
            });
        }
        // In the error state the free does the same.
        oxicrypt_module::enter_error_state("test");
        for (key, c) in keys {
            let freed = WIPED_AND_FREED.get();
            let ((), wiped) = seam::wiped_by(|| (c.free)(key));
            assert_eq!(private_key_bytes(c, wiped), c.secret_len);
            c.check_consumed(null_mut(), freed);
        }
        free_drbg(drbg);
    }
}
