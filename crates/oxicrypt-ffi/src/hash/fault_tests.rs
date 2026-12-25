//! The failures of the hash, HMAC and SHAKE functions that need a seam or a
//! process of its own: a module that fails while a call runs, a profile that
//! refuses, memory that cannot be had, and a message at its length bound.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::tests::{
    ALGORITHMS, Algorithm, BUSY, CANARY, INVALID, In, KEY, MISMATCH, NULL, OK, TOO_LONG, TOO_SMALL,
    Type, UNSIGNED_TEST_BINARY, altered, macs, verify_handle,
};
use super::*;
use crate::kdf::counting;
use crate::rbg::{WIPED_AND_FREED, last_freed_bytes_zero};
use crate::test_process::{case_in_own_process, in_own_process};
use core::ffi::c_void;
use core::ptr::{self, null, null_mut};
use oxicrypt_module::{
    AlgorithmProfile, KatEntry, SelfTestFailure, State as ModuleState, enter_error_state,
    initialize_with_profile, state,
};
use oxicrypt_sha::seam::Inspect;

const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const RESTRICTED: c_int = R::AlgorithmRestricted as c_int;
const INTERNAL: c_int = R::Internal as c_int;

/// The profile that admits SHA-384 and HMAC-SHA-384 alone of the family.
const REFUSING: AlgorithmProfile = AlgorithmProfile::Cnsa1;

fn init(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile)
        .unwrap_or_else(|e| panic!("module failed to initialise: {e:?}"));
    assert_eq!(state(), ModuleState::Operational);
}

fn refused_by_profile(a: &Algorithm) -> bool {
    !matches!(a.service, Service::Sha384 | Service::HmacSha384)
}

fn named(name: &str) -> &'static Algorithm {
    ALGORITHMS.iter().find(|a| a.name == name).unwrap()
}

/// Runs the calling test once per case, each a kind and an algorithm for
/// which `applies` holds, in a process of its own. Returns the pair in the
/// child, and `None` elsewhere.
fn pair_in_own_process(
    test: &str,
    kinds: &[&'static str],
    applies: impl Fn(&str, &Algorithm) -> bool,
) -> Option<(&'static str, &'static Algorithm)> {
    let mut names = Vec::new();
    for kind in kinds {
        for a in ALGORITHMS.iter().filter(|a| applies(kind, a)) {
            names.push(format!("{kind}:{}", a.name));
        }
    }
    let cases: Vec<&str> = names.iter().map(String::as_str).collect();
    let (kind, name) = case_in_own_process(test, &cases)?.split_once(':').unwrap();
    let kind = kinds.iter().find(|k| **k == kind).unwrap();
    Some((*kind, named(name)))
}

/// The body of a live handle of `F`'s type.
fn body<'a, F: Family>(h: *mut c_void) -> &'a mut Body<F> {
    // SAFETY: every caller passes a live handle of `F`'s type that no call
    // is using, and drops the reference before the handle's next use.
    unsafe { &mut *(*h.cast::<Handle<F>>()).body.get() }
}

/// Whether [`bytes`] reads a handle: `/proc/self/mem` is Linux's alone. What
/// needs it is not checked on another system.
const READS_BYTES: bool = cfg!(target_os = "linux");

/// The bytes of a live handle, read by the kernel, for which padding is
/// memory like any other. Empty without [`READS_BYTES`].
fn bytes(a: &Algorithm, h: *mut c_void) -> Vec<u8> {
    use std::io::{Read, Seek, SeekFrom};
    if !READS_BYTES {
        return Vec::new();
    }
    let mut memory = std::fs::File::open("/proc/self/mem").unwrap();
    let mut copy = vec![0; a.ty.handle_size()];
    let at = u64::try_from(h.addr()).unwrap();
    memory.seek(SeekFrom::Start(at)).unwrap();
    memory.read_exact(&mut copy).unwrap();
    copy
}

macro_rules! each_object {
    ($object:expr, $family:ident: $($variant:ident)*, |$o:ident| $body:expr) => {
        match $object {
            $($family::$variant($o) => $body,)*
        }
    };
}

/// Whether [`object_reads_zero`] can read the object of `a`.
fn is_readable(a: &Algorithm) -> bool {
    READS_BYTES || a.ty != Type::Shake
}

/// Whether the state of the object in a live handle reads as all zero, for
/// an algorithm that [`is_readable`].
fn object_reads_zero(a: &Algorithm, h: *mut c_void) -> bool {
    match a.ty {
        Type::Hash => {
            let object = body::<Digest>(h).object.as_ref().unwrap();
            each_object!(object, Digest: Sha224 Sha256 Sha384 Sha512 Sha512_224 Sha512_256
                Sha3_224 Sha3_256 Sha3_384 Sha3_512, |o| o.reads_zero())
        }
        Type::Hmac => {
            let object = body::<Mac>(h).object.as_ref().unwrap();
            each_object!(object, Mac: HmacSha256 HmacSha384 HmacSha512 HmacSha3_224
                HmacSha3_256 HmacSha3_384 HmacSha3_512, |o| {
                o.hashers().iter().all(|hasher| hasher.reads_zero())
            })
        }
        // A sponge state is 200 consecutive bytes, and the only part of the
        // object as long as that.
        Type::Shake => bytes(a, h).windows(200).any(|w| w.iter().all(|b| *b == 0)),
    }
}

fn state_word(a: &Algorithm, h: *mut c_void) -> State {
    match a.ty {
        Type::Hash => body::<Digest>(h).state,
        Type::Hmac => body::<Mac>(h).state,
        Type::Shake => body::<Xof>(h).state,
    }
}

/// A module that fails after the result is staged and before it is copied:
/// every one-shot function, finalize and squeeze returns 1, the caller's
/// output is as it was and the staging buffer is zeroized. A handle is left
/// finalized with its object zeroized. A SHAKE request of length 0 is no
/// exception.
#[test]
fn hash_final_state_check() {
    let test = "hash::fault_tests::hash_final_state_check";
    let kinds = ["one-shot", "handle", "empty-one-shot", "empty-handle"];
    let applies = |kind: &str, a: &Algorithm| a.ty == Type::Shake || !kind.starts_with("empty");
    let Some((kind, a)) = pair_in_own_process(test, &kinds, applies) else {
        return;
    };
    init(AlgorithmProfile::Unrestricted);
    let mut out = vec![CANARY; a.len];

    // The control: without the fault each returns 0 with the output.
    assert_eq!(a.one_shot(KEY.len(), b"abc", &mut out), OK);
    assert_eq!(out, a.expected(b"abc"));
    let h = a.handle();
    assert_eq!(a.ty.update(h, b"abc"), OK);

    out.fill(CANARY);
    let wiped = STAGING_WIPED.get();
    FAIL_AT.set(Some(Checkpoint::Staged));
    let requested = if kind.starts_with("empty") {
        &mut out[..0]
    } else {
        &mut out[..]
    };
    let rc = if kind.ends_with("one-shot") {
        a.one_shot(KEY.len(), b"abc", requested)
    } else {
        a.ty.output(h, requested)
    };
    assert_eq!(FAIL_AT.get(), None, "the checkpoint was not reached");
    assert_eq!(state(), ModuleState::Error);
    assert_eq!(rc, NOT_OPERATIONAL);
    assert_eq!(out, vec![CANARY; a.len], "output was released");
    assert_eq!(
        STAGING_WIPED.get() - wiped,
        1,
        "the staging was not zeroized"
    );
    if kind.ends_with("handle") {
        assert!(state_word(a, h) == State::Finalized);
        assert!(!is_readable(a) || object_reads_zero(a, h));
    }
    a.ty.free(h);
}

/// A module that fails after a verification compared the MACs and before it
/// answers: each one-shot verification, and that of a handle, returns 1 for
/// the right MAC and for a wrong one. The computed MAC is zeroized, and a
/// handle is left finalized with its object zeroized.
#[test]
fn hmac_verify_release_check() {
    use oxicrypt_sha::seam::{Checkpoint as Inside, Wipe, fail_module_at, wipes};
    let test = "hash::fault_tests::hmac_verify_release_check";
    let kinds = [
        "one-shot-right",
        "one-shot-wrong",
        "handle-right",
        "handle-wrong",
    ];
    let applies = |_: &str, a: &Algorithm| a.is_mac();
    let Some((kind, a)) = pair_in_own_process(test, &kinds, applies) else {
        return;
    };
    init(AlgorithmProfile::Unrestricted);
    let mac = a.expected(b"abc");
    let (received, answer) = if kind.ends_with("right") {
        (mac, OK)
    } else {
        (altered(&mac, 0), MISMATCH)
    };
    let live = || {
        let h = a.handle();
        assert_eq!(a.ty.update(h, b"abc"), OK);
        h
    };

    // The control: without the fault each gives its answer.
    assert_eq!(a.verify(KEY.len(), b"abc", &received), answer);
    let h = live();
    assert!(!object_reads_zero(a, h));
    assert_eq!(verify_handle(h, &received), answer);
    assert!(state_word(a, h) == State::Finalized);
    assert!(object_reads_zero(a, h));
    a.ty.free(h);

    let h = live();
    let wiped = wipes(Wipe::ComputedMac);
    fail_module_at(Inside::Release);
    let rc = if kind.starts_with("one-shot") {
        a.verify(KEY.len(), b"abc", &received)
    } else {
        verify_handle(h, &received)
    };
    assert_eq!(
        state(),
        ModuleState::Error,
        "the checkpoint was not reached"
    );
    assert_eq!(rc, NOT_OPERATIONAL);
    assert_eq!(wipes(Wipe::ComputedMac) - wiped, 1);
    if kind.starts_with("handle") {
        assert!(state_word(a, h) == State::Finalized);
        assert!(object_reads_zero(a, h));
    }
    a.ty.free(h);
}

/// A module that fails while a one-shot verification sets the key gives 1,
/// and not the 5 of a key it refuses.
#[test]
fn hmac_verify_fails_while_keying() {
    use oxicrypt_sha::seam::{Checkpoint as Inside, fail_module_at};
    let test = "hash::fault_tests::hmac_verify_fails_while_keying";
    let applies = |_: &str, a: &Algorithm| a.is_mac();
    let Some((_, a)) = pair_in_own_process(test, &["inner-key"], applies) else {
        return;
    };
    init(AlgorithmProfile::Unrestricted);
    let mac = a.expected(b"abc");
    // The control: without the fault the MAC verifies.
    assert_eq!(a.verify(KEY.len(), b"abc", &mac), OK);
    fail_module_at(Inside::InnerKey);
    let rc = a.verify(KEY.len(), b"abc", &mac);
    assert_eq!(
        state(),
        ModuleState::Error,
        "the checkpoint was not reached"
    );
    assert_eq!(rc, NOT_OPERATIONAL);
}

/// A handle of HMAC-SHA-384, the one HMAC that CNSA 1.0 admits, answers for
/// the right MAC and for a wrong one under that profile.
#[test]
fn hmac_verify_handle_under_cnsa1() {
    if !in_own_process("hash::fault_tests::hmac_verify_handle_under_cnsa1") {
        return;
    }
    init(REFUSING);
    let a = named("oxi_hmac_sha384");
    let mac = a.expected(b"abc");
    for (received, answer) in [(altered(&mac, 0), MISMATCH), (mac, OK)] {
        let h = a.handle();
        assert_eq!(a.ty.update(h, b"abc"), OK);
        assert_eq!(verify_handle(h, &received), answer);
        a.ty.free(h);
    }
}

/// Runs `call`, a call of `a`, and returns what it returns and how many
/// allocations it asked for.
fn requests<T>(a: &Algorithm, call: impl FnOnce() -> T) -> (T, usize) {
    // SHA-224 and SHA-256 share a state type, as do the SHA-512 family, and
    // SHA-3 and SHAKE. An unkeyed HMAC object exists in every module state.
    let drop_object: fn() = if a.ty == Type::Shake || a.name.contains("sha3_") {
        || drop(HmacSha3_256::empty())
    } else if a.name.ends_with("sha224") || a.name.ends_with("sha256") {
        || drop(HmacSha256::empty())
    } else {
        || drop(HmacSha512::empty())
    };
    counting::requests_without_seam(drop_object, call)
}

/// Runs a constructor that is to fail with `expected` after it allocated:
/// `*out` is as it was, and the one allocation is zeroized and released.
fn fails_after_allocating(a: &Algorithm, key_len: usize, expected: c_int) {
    let sentinel = ptr::dangling_mut::<c_void>();
    let mut out = sentinel;
    let freed = WIPED_AND_FREED.get();
    let _ = last_freed_bytes_zero();
    let (rc, asked) = requests(a, || a.new_with_key(key_len, &raw mut out));
    assert_eq!(rc, expected, "{}", a.name);
    assert_eq!(out, sentinel, "{}: the handle was written", a.name);
    assert_eq!(asked, 1, "{}", a.name);
    assert_eq!(WIPED_AND_FREED.get() - freed, asked, "{}: leaked", a.name);
    assert_eq!(last_freed_bytes_zero(), 1, "{}: not zeroized", a.name);
}

/// Every constructor, over each failure that follows its allocation, and in
/// success, where the object is keyed inside the allocation and gives the
/// vector.
#[test]
fn hash_handle_new() {
    let test = "hash::fault_tests::hash_handle_new";
    let count = |ty| ALGORITHMS.iter().filter(|a| a.ty == ty).count();
    assert_eq!([Type::Hash, Type::Hmac, Type::Shake].map(count), [10, 7, 2]);
    // One process per constructor and fault, since a failed module stays
    // failed: after the build, or after the allocation and before the object
    // is built or keyed, alone and with a second fault that comes later.
    let kinds = [
        "success",
        "profile",
        "built",
        "allocated",
        "allocated-profile",
        "allocated-short-key",
    ];
    let one_process = |kind: &str, a: &Algorithm| match kind {
        "success" | "profile" => a.name == "oxi_sha224",
        "built" => true,
        "allocated-profile" => refused_by_profile(a),
        _ => a.is_mac(),
    };
    let Some((kind, a)) = pair_in_own_process(test, &kinds, one_process) else {
        return;
    };
    let restricted = matches!(kind, "profile" | "allocated-profile");
    init(if restricted {
        REFUSING
    } else {
        AlgorithmProfile::Unrestricted
    });
    match kind {
        "success" => {
            for a in &ALGORITHMS {
                KEYED_AT.set(0);
                let (h, asked) = requests(a, || a.handle());
                assert_eq!(asked, 1, "{}", a.name);
                let keyed = KEYED_AT.get();
                let allocation = h.addr()..h.addr() + a.ty.handle_size();
                assert_eq!(allocation.contains(&keyed), a.is_mac(), "{}", a.name);
                assert_eq!(a.ty.update(h, b"abc"), OK, "{}", a.name);
                let mut out = vec![0; a.len];
                assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
                assert_eq!(out, a.expected(b"abc"), "{}", a.name);
                a.ty.free(h);
                if a.is_mac() {
                    fails_after_allocating(a, 13, INVALID);
                }
            }
        }
        "profile" => {
            let mut refused = 0;
            for a in &ALGORITHMS {
                if refused_by_profile(a) {
                    refused += 1;
                    fails_after_allocating(a, KEY.len(), RESTRICTED);
                    // The profile is checked before the key length.
                    fails_after_allocating(a, 13, RESTRICTED);
                } else {
                    a.ty.free(a.handle());
                }
            }
            assert_eq!(refused, 17);
        }
        _ => {
            let (at, key_len) = match kind {
                "built" => (Checkpoint::Built, KEY.len()),
                "allocated-short-key" => (Checkpoint::Allocated, 13),
                _ => (Checkpoint::Allocated, KEY.len()),
            };
            FAIL_AT.set(Some(at));
            fails_after_allocating(a, key_len, NOT_OPERATIONAL);
            assert_eq!(FAIL_AT.get(), None, "the checkpoint was not reached");
            assert_eq!(state(), ModuleState::Error);
        }
    }
}

/// The object of a hash or HMAC handle reads zero, and its state word reads
/// finalized, as soon as a finalize returns: on success, and when the release
/// check refuses the output.
#[test]
fn hash_handle_finalize_wipes() {
    let test = "hash::fault_tests::hash_handle_finalize_wipes";
    let applies = |_: &str, a: &Algorithm| a.ty != Type::Shake;
    let Some((kind, a)) = pair_in_own_process(test, &["success", "refused"], applies) else {
        return;
    };
    init(AlgorithmProfile::Unrestricted);
    let h = a.handle();
    assert_eq!(a.ty.update(h, &[0x61; 200]), OK);
    // The control: a live handle holds its state.
    assert!(!object_reads_zero(a, h));
    assert!(state_word(a, h) == State::Live);
    let expected = if kind == "refused" {
        FAIL_AT.set(Some(Checkpoint::Staged));
        NOT_OPERATIONAL
    } else {
        OK
    };
    let mut out = vec![CANARY; a.len];
    assert_eq!(a.ty.output(h, &mut out), expected);
    assert_eq!(FAIL_AT.get(), None);
    assert!(object_reads_zero(a, h));
    assert!(state_word(a, h) == State::Finalized);
    a.ty.free(h);
}

/// A squeeze whose staging cannot be allocated returns 255 and leaves the
/// handle absorbing. One whose release check fails returns 1 and leaves the
/// handle finalized with its state zeroized, on a first squeeze and on a
/// second one, of length 0 included.
#[test]
fn shake_squeeze_faults() {
    let test = "hash::fault_tests::shake_squeeze_faults";
    let kinds = [
        "allocation",
        "first-squeeze",
        "second-squeeze",
        "empty-first-squeeze",
        "empty-second-squeeze",
    ];
    let applies = |_: &str, a: &Algorithm| a.ty == Type::Shake;
    let Some((kind, a)) = pair_in_own_process(test, &kinds, applies) else {
        return;
    };
    init(AlgorithmProfile::Unrestricted);
    let h = a.handle();
    assert_eq!(a.ty.update(h, b"ab"), OK);
    let mut out = vec![CANARY; a.len];
    if kind == "allocation" {
        counting::refuse_after(0);
        assert_eq!(a.ty.output(h, &mut out), INTERNAL);
        assert!(counting::was_refused());
        assert_eq!(out, vec![CANARY; a.len]);
        assert!(state_word(a, h) == State::Live);
        assert_eq!(a.ty.update(h, b"c"), OK);
        assert_eq!(a.ty.output(h, &mut out), OK);
        assert_eq!(out, a.expected(b"abc"));

        // A squeezing handle stays where it was in its output.
        let mut more = [CANARY; 8];
        counting::refuse_after(0);
        assert_eq!(a.ty.output(h, &mut more), INTERNAL);
        assert!(counting::was_refused());
        assert!(state_word(a, h) == State::Squeezing);
        assert_eq!(a.ty.output(h, &mut more), OK);
        let mut whole = vec![0; a.len + 8];
        assert_eq!(a.one_shot(0, b"abc", &mut whole), OK);
        assert_eq!(more, whole[a.len..]);
        a.ty.free(h);
        return;
    }
    if kind.ends_with("second-squeeze") {
        assert_eq!(a.ty.output(h, &mut out), OK);
        assert_eq!(out, a.expected(b"ab"));
        out.fill(CANARY);
    }
    // The control: the handle holds its state before the fault.
    assert!(!is_readable(a) || !object_reads_zero(a, h));
    FAIL_AT.set(Some(Checkpoint::Staged));
    let requested = if kind.starts_with("empty") {
        &mut out[..0]
    } else {
        &mut out[..]
    };
    assert_eq!(a.ty.output(h, requested), NOT_OPERATIONAL);
    assert_eq!(FAIL_AT.get(), None);
    assert_eq!(out, vec![CANARY; a.len]);
    assert!(!is_readable(a) || object_reads_zero(a, h));
    assert!(state_word(a, h) == State::Finalized);
    assert_eq!(a.ty.output(h, &mut out), NOT_OPERATIONAL);
    assert_eq!(out, vec![CANARY; a.len]);
    a.ty.free(h);
}

/// Sets the message bytes counted by the object in a live SHA-2 or
/// HMAC-SHA-2 handle.
fn preset(a: &Algorithm, h: *mut c_void, bytes: u64) {
    if a.is_mac() {
        match body::<Mac>(h).object.as_mut().unwrap() {
            Mac::HmacSha256(o) => o.preset_message_len(bytes),
            Mac::HmacSha384(o) => o.preset_message_len(bytes),
            Mac::HmacSha512(o) => o.preset_message_len(bytes),
            _ => panic!("{} has no length bound", a.name),
        }
    } else {
        match body::<Digest>(h).object.as_mut().unwrap() {
            Digest::Sha224(o) => o.preset_message_len(bytes),
            Digest::Sha256(o) => o.preset_message_len(bytes),
            Digest::Sha384(o) => o.preset_message_len(bytes),
            Digest::Sha512(o) => o.preset_message_len(bytes),
            Digest::Sha512_224(o) => o.preset_message_len(bytes),
            Digest::Sha512_256(o) => o.preset_message_len(bytes),
            _ => panic!("{} has no length bound", a.name),
        }
    }
}

/// The update that passes the bound returns 0 and zeroizes the object, and
/// the finalize refuses: 11 for a short buffer, then 5, which finalizes the
/// handle.
#[test]
fn hash_length_bound() {
    if !in_own_process("hash::fault_tests::hash_length_bound") {
        return;
    }
    init(AlgorithmProfile::Unrestricted);
    let mut driven = 0;
    for a in &ALGORITHMS {
        let bound = match a.service {
            Service::Sha224 | Service::Sha256 | Service::HmacSha256 => (1 << 61) - 1,
            Service::Sha384
            | Service::Sha512
            | Service::Sha512_224
            | Service::Sha512_256
            | Service::HmacSha384
            | Service::HmacSha512 => u64::MAX,
            _ => continue,
        };
        driven += 1;

        // The control: a message that reaches the bound exactly.
        let h = a.handle();
        preset(a, h, bound - 1);
        assert_eq!(a.ty.update(h, b"x"), OK, "{}", a.name);
        let mut out = vec![CANARY; a.len];
        assert_eq!(a.ty.output(h, &mut out), OK, "{}", a.name);
        assert_ne!(out, vec![CANARY; a.len], "{}", a.name);
        a.ty.free(h);

        let h = a.handle();
        preset(a, h, bound);
        assert!(!object_reads_zero(a, h), "{}", a.name);
        assert_eq!(a.ty.update(h, b"x"), OK, "{}", a.name);
        assert!(object_reads_zero(a, h), "{}", a.name);
        out.fill(CANARY);
        let short = a.len - 1;
        assert_eq!(a.ty.output(h, &mut out[..short]), TOO_SMALL, "{}", a.name);
        assert!(state_word(a, h) == State::Live, "{}", a.name);
        assert_eq!(a.ty.output(h, &mut out), INVALID, "{}", a.name);
        assert!(state_word(a, h) == State::Finalized, "{}", a.name);
        assert_eq!(out, vec![CANARY; a.len], "{}", a.name);
        assert_eq!(a.ty.update(h, b"x"), INVALID, "{}", a.name);
        assert_eq!(a.ty.output(h, &mut out[..short]), INVALID, "{}", a.name);
        let freed = WIPED_AND_FREED.get();
        a.ty.free(h);
        assert_eq!(WIPED_AND_FREED.get() - freed, 1, "{}", a.name);

        // A verification finalizes the handle too, and never answers for a
        // message past the bound.
        if a.is_mac() {
            let h = a.handle();
            preset(a, h, bound);
            assert_eq!(a.ty.update(h, b"x"), OK, "{}", a.name);
            assert_eq!(verify_handle(h, &out[..short]), INVALID, "{}", a.name);
            assert!(state_word(a, h) == State::Live, "{}", a.name);
            assert_eq!(verify_handle(h, &out), INVALID, "{}", a.name);
            assert!(state_word(a, h) == State::Finalized, "{}", a.name);
            // The refusal released its hold: 5, and not the 32 of a held
            // handle.
            assert_eq!(a.ty.update(h, b"x"), INVALID, "{}", a.name);
            assert_eq!(verify_handle(h, &out), INVALID, "{}", a.name);
            a.ty.free(h);
        }
    }
    assert_eq!(driven, 9);
}

/// Each one-shot function, each one-shot verification and each constructor
/// returns 1 and writes nothing.
fn entry_functions_refuse() {
    for a in &ALGORITHMS {
        let mut out = vec![CANARY; a.len];
        let rc = a.one_shot(KEY.len(), b"abc", &mut out);
        assert_eq!(rc, NOT_OPERATIONAL, "{}", a.name);
        assert_eq!(out, vec![CANARY; a.len], "{}", a.name);
        if a.is_mac() {
            let rc = a.verify(KEY.len(), b"abc", &out);
            assert_eq!(rc, NOT_OPERATIONAL, "{}_verify", a.name);
        }
        let sentinel = ptr::dangling_mut::<c_void>();
        let mut h = sentinel;
        let rc = a.new_with_key(KEY.len(), &raw mut h);
        assert_eq!(rc, NOT_OPERATIONAL, "{}_new", a.name);
        assert_eq!(h, sentinel, "{}_new", a.name);
    }
}

fn refuse_in_self_test() -> Result<(), SelfTestFailure> {
    assert_eq!(state(), ModuleState::SelfTest);
    std::thread::spawn(entry_functions_refuse)
        .join()
        .map_err(|_| SelfTestFailure)
}

/// The handle functions leave a handle's bytes as they were when the module
/// has failed, and the one-shot functions and constructors refuse before
/// initialization, with the integrity test unverified, while the self-tests
/// run and after a failure.
#[test]
fn hash_handles_not_operational() {
    let test = "hash::fault_tests::hash_handles_not_operational";
    let cases = ["uninitialized", "unverified", "self-test", "error"];
    let Some(case) = case_in_own_process(test, &cases) else {
        return;
    };
    match case {
        "uninitialized" => entry_functions_refuse(),
        "unverified" => {
            let _ = initialize_with_profile(&[], &[], AlgorithmProfile::Unrestricted);
            assert_eq!(state(), ModuleState::IntegrityUnverified);
            entry_functions_refuse();
        }
        "self-test" => {
            let held_open = [KatEntry {
                name: "the family refuses while the self-tests run",
                run: refuse_in_self_test,
            }];
            let profile = AlgorithmProfile::Unrestricted;
            initialize_with_profile(UNSIGNED_TEST_BINARY, &held_open, profile).unwrap();
            // The control: the same calls on the operational module succeed.
            for a in &ALGORITHMS {
                let mut out = vec![CANARY; a.len];
                assert_eq!(a.one_shot(KEY.len(), b"abc", &mut out), OK);
                a.ty.free(a.handle());
            }
        }
        _ => {
            init(AlgorithmProfile::Unrestricted);
            let handles = ALGORITHMS.each_ref().map(|a| {
                let h = a.handle();
                assert_eq!(a.ty.update(h, &[0x61; 5]), OK);
                h
            });
            // The control: an update on the operational module changes them.
            for (a, h) in ALGORITHMS.iter().zip(handles) {
                let before = bytes(a, h);
                assert_eq!(a.ty.update(h, &[0x62; 5]), OK);
                assert!(!READS_BYTES || bytes(a, h) != before, "{}", a.name);
            }
            enter_error_state("test");
            for (a, h) in ALGORITHMS.iter().zip(handles) {
                let before = bytes(a, h);
                let mut out = vec![CANARY; a.len];
                assert_eq!(a.ty.update(h, b"x"), NOT_OPERATIONAL, "{}", a.name);
                assert_eq!(a.ty.output(h, &mut out), NOT_OPERATIONAL, "{}", a.name);
                assert_eq!(out, vec![CANARY; a.len], "{}", a.name);
                if a.is_mac() {
                    assert_eq!(verify_handle(h, &out), NOT_OPERATIONAL, "{}", a.name);
                }
                assert_eq!(bytes(a, h), before, "{}: the handle changed", a.name);
                let freed = WIPED_AND_FREED.get();
                a.ty.free(h);
                assert_eq!(WIPED_AND_FREED.get() - freed, 1, "{}", a.name);
            }
            entry_functions_refuse();
        }
    }
}

/// The allocations a call is to ask for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Memory {
    /// None.
    Unasked,
    /// One, which it gets.
    Given,
    /// One, which is refused.
    Refused,
}
use Memory::{Given, Refused, Unasked};

/// Runs `call`, a call of `a`, requires that it asks for the allocations
/// `memory` says, and returns its code.
fn counted(a: &Algorithm, memory: Memory, call: impl FnOnce() -> c_int) -> c_int {
    let (rc, asked) = requests(a, || {
        if memory == Refused {
            counting::refuse_after(0);
        }
        call()
    });
    assert_eq!(asked, usize::from(memory != Unasked), "{}", a.name);
    if memory == Refused {
        assert!(counting::was_refused(), "{}", a.name);
    }
    rc
}

/// A constructor call with a sentinel in `*out`, which only code 0 changes.
/// The handle is freed.
fn construct(a: &Algorithm, memory: Memory, key: In) -> c_int {
    let sentinel = ptr::dangling_mut::<c_void>();
    let mut out = sentinel;
    let rc = counted(a, memory, || a.new_raw(key, &raw mut out));
    assert_eq!(out == sentinel, rc != OK, "{}", a.name);
    if rc == OK {
        a.ty.free(out);
    }
    rc
}

/// The constructor of `a` with its allocation refused and with it allowed:
/// 255 comes after the pointer checks and before the key length.
fn constructor_allocation(a: &Algorithm) {
    let (key, short) = ((KEY.as_ptr(), KEY.len()), (KEY.as_ptr(), 13));
    let name = a.name;
    assert_eq!(construct(a, Refused, key), INTERNAL, "{name}");
    assert_eq!(construct(a, Given, key), OK, "{name}");
    let rc = counted(a, Unasked, || a.new_raw(key, null_mut()));
    assert_eq!(rc, NULL, "{name}");
    let slot = ptr::without_provenance_mut(usize::MAX - 7);
    let rc = counted(a, Unasked, || a.new_raw(key, slot));
    assert_eq!(rc, INVALID, "{name}");
    if a.is_mac() {
        assert_eq!(construct(a, Refused, short), INTERNAL, "{name}");
        assert_eq!(construct(a, Given, short), INVALID, "{name}");
        assert_eq!(construct(a, Unasked, (null(), 32)), NULL, "{name}");
        let mut slot = [null_mut::<c_void>(); 4];
        let shared = slot.as_mut_ptr();
        let rc = counted(a, Unasked, || a.new_raw((shared.cast(), 32), shared));
        assert_eq!(rc, INVALID, "{name}");
    }
}

/// The operations of `a`, each refused at every step they can be. SHAKE
/// alone stages in memory it asks for.
fn operation_allocations(a: &Algorithm) {
    let name = a.name;
    let shake = a.ty == Type::Shake;
    let h = a.handle();
    let mut out = vec![CANARY; MAX_SHAKE_REQUEST + 1];
    let base = out.as_mut_ptr();
    let long = isize::MAX.unsigned_abs() + 1;
    let refused = |expected: c_int, call: &dyn Fn() -> c_int| {
        assert_eq!(counted(a, Unasked, call), expected, "{name}");
    };
    refused(NULL, &|| a.ty.update_raw(null_mut(), base, 1));
    refused(NULL, &|| a.ty.output_raw(h, null_mut(), a.len));
    refused(INVALID, &|| a.ty.update_raw(h, null(), 1));
    refused(INVALID, &|| a.ty.output_raw(h, base, long));
    let (key, data): (In, In) = ((KEY.as_ptr(), KEY.len()), (b"x".as_ptr(), 1));
    let (shared, target) = ((base.cast_const(), KEY.len()), (base, a.len));
    refused(NULL, &|| (a.one_shot)(key, data, (null_mut(), a.len)));
    refused(INVALID, &|| (a.one_shot)(key, (null(), 1), target));
    refused(INVALID, &|| (a.one_shot)(key, shared, target));
    if a.is_mac() {
        refused(NULL, &|| (a.one_shot)((null(), KEY.len()), data, target));
        refused(INVALID, &|| (a.one_shot)(shared, data, target));
    }
    // SAFETY: `h` is live, and any two `u32`s are a header.
    let set_header = |header: [u32; 2]| unsafe { h.cast::<[u32; 2]>().write(header) };
    set_header([a.service as u32, a.ty.magic() ^ 1]);
    refused(INVALID, &|| a.ty.update_raw(h, base, 1));
    refused(INVALID, &|| a.ty.output_raw(h, base, a.len));
    set_header([a.service as u32, a.ty.magic()]);
    hold(h, current_process());
    refused(BUSY, &|| a.ty.update_raw(h, base, 1));
    refused(BUSY, &|| a.ty.output_raw(h, base, a.len));
    hold(h, current_process() + 1);
    refused(INVALID, &|| a.ty.update_raw(h, base, 1));
    refused(INVALID, &|| a.ty.output_raw(h, base, a.len));
    hold(h, 0);
    let mut other = vec![CANARY; MAX_SHAKE_REQUEST + 1];
    if shake {
        refused(TOO_LONG, &|| {
            a.ty.output_raw(h, base, MAX_SHAKE_REQUEST + 1)
        });
        let rc = counted(a, Unasked, || a.one_shot(0, b"x", &mut other));
        assert_eq!(rc, TOO_LONG, "{name}");
        // The staging failure comes before the release check, which an
        // armed module failure would otherwise reach.
        FAIL_AT.set(Some(Checkpoint::Staged));
        let one_shot = || a.one_shot(0, b"x", &mut other[..a.len]);
        assert_eq!(counted(a, Refused, one_shot), INTERNAL, "{name}");
        let squeeze = || a.ty.output_raw(h, base, a.len);
        assert_eq!(counted(a, Refused, squeeze), INTERNAL, "{name}");
        assert_eq!(FAIL_AT.replace(None), Some(Checkpoint::Staged));
        assert!(other.iter().all(|b| *b == CANARY), "{name}");
    } else {
        refused(TOO_SMALL, &|| a.ty.output_raw(h, base, a.len - 1));
        if a.is_mac() {
            let rc = counted(a, Unasked, || a.one_shot(13, b"x", &mut other));
            assert_eq!(rc, INVALID, "{name}");
        }
        let one_shot = || a.one_shot(KEY.len(), b"x", &mut other);
        assert_eq!(counted(a, Unasked, one_shot), OK, "{name}");
    }
    assert!(out.iter().all(|b| *b == CANARY), "{name}");

    // The control: the refusals left the handle live.
    let base = out.as_mut_ptr();
    assert_eq!(a.ty.update(h, b"abc"), OK, "{name}");
    let output = || a.ty.output_raw(h, base, a.len);
    let memory = if shake { Given } else { Unasked };
    assert_eq!(counted(a, memory, output), OK, "{name}");
    assert_eq!(out[..a.len], a.expected(b"abc"), "{name}");
    // An update after the output is refused while SHAKE is squeezing too.
    let update = || a.ty.update(h, b"x");
    assert_eq!(counted(a, Unasked, update), INVALID, "{name}");
    if shake {
        // As a refused release check leaves the handle, on a module that
        // still runs.
        body::<Xof>(h).state = State::Finalized;
    }
    let base = out.as_mut_ptr();
    let output = || a.ty.output_raw(h, base, a.len);
    assert_eq!(counted(a, Unasked, output), INVALID, "{name}");
    let update = || a.ty.update(h, b"x");
    assert_eq!(counted(a, Unasked, update), INVALID, "{name}");
    a.ty.free(h);
}

/// A constructor whose allocation fails returns 255 after its pointer checks
/// and the module state and before the profile and the key length. The
/// operations allocate in step 7 alone: a SHAKE call whose staging cannot be
/// had returns 255 after 12, and a refusal at any earlier step allocates
/// nothing. A verification never allocates.
#[test]
fn hash_allocation_failure() {
    let test = "hash::fault_tests::hash_allocation_failure";
    let Some(case) = case_in_own_process(test, &["unrestricted", "restricted"]) else {
        return;
    };
    let (key, short) = ((KEY.as_ptr(), KEY.len()), (KEY.as_ptr(), 13));
    if case == "restricted" {
        init(REFUSING);
        for a in ALGORITHMS.iter().filter(|a| refused_by_profile(a)) {
            for key in [key, short] {
                assert_eq!(construct(a, Refused, key), INTERNAL, "{}", a.name);
                assert_eq!(construct(a, Given, key), RESTRICTED, "{}", a.name);
            }
            let mut out = vec![CANARY; a.len];
            let rc = counted(a, Unasked, || a.one_shot(13, b"x", &mut out));
            assert_eq!(rc, RESTRICTED, "{}", a.name);
            if a.is_mac() {
                let rc = counted(a, Unasked, || a.verify(13, b"x", &out));
                assert_eq!(rc, RESTRICTED, "{}", a.name);
            }
        }
        return;
    }
    init(AlgorithmProfile::Unrestricted);
    for a in &ALGORITHMS {
        constructor_allocation(a);
        operation_allocations(a);
    }
    for a in macs() {
        let mac = a.expected(b"");
        for (received, answer) in [(altered(&mac, 0), MISMATCH), (mac, OK)] {
            let rc = counted(a, Unasked, || a.verify(KEY.len(), b"", &received));
            assert_eq!(rc, answer, "{}", a.name);
            let h = a.handle();
            let rc = counted(a, Unasked, || verify_handle(h, &received));
            assert_eq!(rc, answer, "{}", a.name);
            a.ty.free(h);
        }
    }

    let handles = ALGORITHMS.each_ref().map(Algorithm::handle);
    enter_error_state("test");
    for (a, h) in ALGORITHMS.iter().zip(handles) {
        let rc = construct(a, Unasked, short);
        assert_eq!(rc, NOT_OPERATIONAL, "{}", a.name);
        let mut out = vec![CANARY; a.len];
        let rc = counted(a, Unasked, || a.one_shot(13, b"x", &mut out));
        assert_eq!(rc, NOT_OPERATIONAL, "{}", a.name);
        let rc = counted(a, Unasked, || a.ty.update(h, b"x"));
        assert_eq!(rc, NOT_OPERATIONAL, "{}", a.name);
        let base = out.as_mut_ptr();
        let rc = counted(a, Unasked, || a.ty.output_raw(h, base, a.len));
        assert_eq!(rc, NOT_OPERATIONAL, "{}", a.name);
        a.ty.free(h);
    }
}

/// Records `holder` as the process whose call holds a live handle, or no
/// holder for 0.
fn hold(h: *mut c_void, holder: u64) {
    // SAFETY: every caller passes a live handle, which begins with a `Front`
    // whatever its type.
    unsafe { &*h.cast::<Front>() }
        .holder
        .store(holder, Ordering::SeqCst);
}
