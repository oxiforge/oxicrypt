//! The tests of the ECDSA verification functions of the C interface,
//! `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify`, and of the six
//! retired functions of both curves: the code of each refusal and answer,
//! and the order in which they come.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::many_single_char_names
)]

use core::ffi::c_int;
use core::ptr::{null, without_provenance};

use oxicrypt_drbg::HmacDrbgSha384;
use oxicrypt_ecdsa::p256_ecdsa::EcdsaP256PrivateKey;
use oxicrypt_ecdsa::p384_ecdsa::EcdsaP384PrivateKey;
use oxicrypt_module::{AlgorithmProfile, KatEntry, State, initialize_with_profile, state};

use crate::drbg::{OxiHmacDrbgSha256, oxi_hmac_drbg_sha256_free, oxi_hmac_drbg_sha256_new};
use crate::error::OxiResult as R;
use crate::test_process::{case_in_own_process, in_own_process};
use crate::{
    oxi_ecdh_p256_compute_shared_secret, oxi_ecdh_p256_generate_keypair,
    oxi_ecdh_p384_compute_shared_secret, oxi_ecdh_p384_generate_keypair,
    oxi_ecdsa_p256_derive_public_key, oxi_ecdsa_p256_sign_with_k, oxi_ecdsa_p256_verify,
    oxi_ecdsa_p384_derive_public_key, oxi_ecdsa_p384_sign_with_k, oxi_ecdsa_p384_verify,
};

const OK: c_int = R::Ok as c_int;
const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const INVALID: c_int = R::InvalidInput as c_int;
const RESTRICTED: c_int = R::AlgorithmRestricted as c_int;
const NULL: c_int = R::NullPointer as c_int;
const MISMATCH: c_int = R::TagMismatch as c_int;

const MESSAGE: &[u8] = b"message";
const TOO_LONG: usize = isize::MAX.unsigned_abs() + 1;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Verify = unsafe extern "C" fn(*const u8, *const u8, usize, *const u8) -> c_int;

/// One of the two functions, and a key with its signatures of [`MESSAGE`]
/// and of the empty message.
struct Curve {
    name: &'static str,
    verify: Verify,
    order: Vec<u8>,
    key: Vec<u8>,
    sig: Vec<u8>,
    sig_of_empty: Vec<u8>,
}

impl Curve {
    /// Calls the function with whole ranges.
    fn call(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> c_int {
        assert_eq!((key.len(), sig.len()), (self.key.len(), self.sig.len()));
        self.call_raw(key.as_ptr(), msg.as_ptr(), msg.len(), sig.as_ptr())
    }

    fn call_raw(&self, key: *const u8, msg: *const u8, len: usize, sig: *const u8) -> c_int {
        // SAFETY: every caller passes NULL, a range the function refuses
        // before it is read, or a range of a live buffer of the length the
        // function reads, which no thread writes.
        unsafe { (self.verify)(key, msg, len, sig) }
    }

    /// The signature with `r` or `s`, its half number `half`, set to `value`.
    fn sig_with(&self, half: usize, value: &[u8]) -> Vec<u8> {
        let mut sig = self.sig.clone();
        sig.chunks_exact_mut(value.len())
            .nth(half)
            .unwrap()
            .copy_from_slice(value);
        sig
    }
}

fn altered(bytes: &[u8], at: usize, bits: u8) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] ^= bits;
    bytes
}

fn initialise(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
    assert_eq!(state(), State::Operational);
}

/// Both curves with the base point for a key, whose private key is 1, and
/// signatures of the nonce 1: `r` is the x-coordinate of the base point, and
/// `s` the digest plus `r`, reduced. For Miri, where a key generation takes
/// minutes.
fn known_curves() -> [Curve; 2] {
    let known = |c: &Retired, verify: Verify, order, s: [&str; 2]| {
        let key = hex(c.base);
        let [sig, sig_of_empty] = s.map(|s| [&key[1..=c.scalar], &hex(s)].concat());
        Curve {
            name: c.name,
            verify,
            order: hex(order),
            key,
            sig,
            sig_of_empty,
        }
    };
    [
        known(
            &RETIRED[0],
            oxi_ecdsa_p256_verify,
            P256_ORDER,
            [
                "166adc07c58556df2436e09d479fea8789ee76cea9cab2061be35eae22420a62",
                "4ec896367a285e5b93b8dbadfd13fa16e1cac4b7eb6f2868a57d079e5488559a",
            ],
        ),
        known(
            &RETIRED[1],
            oxi_ecdsa_p384_verify,
            P384_ORDER,
            [
                "dfc6817428b2f4ca781ee1508a3385bffe4be5e513c180d2\
                 e500f150aa6464d1cdbd824920b70ca8706e2412bebc715c",
                "e3382aca10379b6fdb8af99da4d290de901af273a065a2db\
                 a604099fe64b0c127c51d11da6c48f680f6f3129bb0ec412",
            ],
        ),
    ]
}

const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P384_ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                          c7634d81f4372ddf581a0db248b0a77aecec196accc52973";

/// Both curves, with keys and signatures the module makes, or under Miri
/// those of [`known_curves`].
fn curves() -> [Curve; 2] {
    if cfg!(miri) {
        return known_curves();
    }
    let mut drbg = drbg();
    let p256 = EcdsaP256PrivateKey::generate(&mut drbg).unwrap();
    [
        Curve {
            name: "P-256",
            verify: oxi_ecdsa_p256_verify,
            order: hex(P256_ORDER),
            key: p256.public_key().unwrap().to_vec(),
            sig: p256.sign_sha256(&mut drbg, MESSAGE).unwrap().to_vec(),
            sig_of_empty: p256.sign_sha256(&mut drbg, b"").unwrap().to_vec(),
        },
        p384(&mut drbg),
    ]
}

/// Under Miri, which cannot run the entropy source's counter reads, replaces
/// the seed path's draw: each draw gives another byte pattern. Nothing
/// otherwise.
pub(super) fn replace_the_seed_draw() {
    #[cfg(all(miri, feature = "fault-injection"))]
    oxicrypt_drbg::seam::set_get_entropy(|out| {
        use core::sync::atomic::{AtomicU8, Ordering};
        static DRAWS: AtomicU8 = AtomicU8::new(0);
        let mut x = DRAWS.fetch_add(1, Ordering::SeqCst);
        for byte in out {
            x = x.wrapping_mul(29).wrapping_add(113);
            *byte = x;
        }
        Ok(())
    });
}

fn drbg() -> HmacDrbgSha384 {
    replace_the_seed_draw();
    let mut drbg = HmacDrbgSha384::new();
    drbg.instantiate_from_module(b"ecc").unwrap();
    drbg
}

/// P-384 alone, with a key and signatures the module makes, or under Miri
/// those of [`known_curves`].
fn p384(drbg: &mut HmacDrbgSha384) -> Curve {
    if cfg!(miri) {
        let [_, known] = known_curves();
        return known;
    }
    let p384 = EcdsaP384PrivateKey::generate(drbg).unwrap();
    Curve {
        name: "P-384",
        verify: oxi_ecdsa_p384_verify,
        order: hex(P384_ORDER),
        key: p384.public_key().unwrap().to_vec(),
        sig: p384.sign_sha384(drbg, MESSAGE).unwrap().to_vec(),
        sig_of_empty: p384.sign_sha384(drbg, b"").unwrap().to_vec(),
    }
}

/// Both curves with zeros in place of a key and a signature, for a profile
/// under which the module makes none.
fn zeroed_curves() -> [Curve; 2] {
    let zeroed = |name, verify: Verify, key, sig| Curve {
        name,
        verify,
        order: Vec::new(),
        key: vec![0; key],
        sig: vec![0; sig],
        sig_of_empty: Vec::new(),
    };
    [
        zeroed("P-256", oxi_ecdsa_p256_verify, 65, 64),
        zeroed("P-384", oxi_ecdsa_p384_verify, 97, 96),
    ]
}

fn hex(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The refusals of a pointer or a length, each given with the other
/// arguments valid or refused later, and the code of each.
fn check_ranges(c: &Curve) -> usize {
    let (key, msg, sig) = (c.key.as_ptr(), MESSAGE.as_ptr(), c.sig.as_ptr());
    // Four bytes from here pass the end of the address space.
    let top = without_provenance(usize::MAX - 2);
    let cases = [
        ("NULL key", null(), msg, 7, sig, NULL),
        ("NULL signature", key, msg, 7, null(), NULL),
        ("NULL key, long message", null(), msg, TOO_LONG, sig, NULL),
        ("NULL sig, long message", key, msg, TOO_LONG, null(), NULL),
        ("NULL sig, NULL message", key, null(), 7, null(), NULL),
        ("NULL key, wrapping sig", null(), msg, 7, top, NULL),
        ("NULL message", key, null(), 7, sig, INVALID),
        ("long message", key, msg, TOO_LONG, sig, INVALID),
        ("longest message", key, msg, usize::MAX, sig, INVALID),
        ("wrapping message", key, top, 4, sig, INVALID),
        ("wrapping key", top, msg, 7, sig, INVALID),
        ("wrapping signature", key, msg, 7, top, INVALID),
    ];
    for (what, key, msg, len, sig, code) in cases {
        assert_eq!(c.call_raw(key, msg, len, sig), code, "{}: {what}", c.name);
    }
    cases.len()
}

/// The body of the test of the same name in the parent module.
pub(super) fn verify_codes() {
    if !in_own_process("ecc::verify_codes") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    for c in &curves() {
        let zero = vec![0; c.order.len()];
        let largest = vec![0xff; c.order.len()];
        let last_of_r = c.order.len().checked_sub(1).unwrap();
        let last_of_y = c.key.len().checked_sub(1).unwrap();
        let (key, sig) = (&c.key, &c.sig);
        let cases = [
            ("valid", key.clone(), MESSAGE, sig.clone(), OK),
            (
                "changed message",
                key.clone(),
                b"massage",
                sig.clone(),
                MISMATCH,
            ),
            (
                "changed r",
                key.clone(),
                MESSAGE,
                altered(sig, last_of_r, 1),
                MISMATCH,
            ),
            ("r = 0", key.clone(), MESSAGE, c.sig_with(0, &zero), INVALID),
            ("s = 0", key.clone(), MESSAGE, c.sig_with(1, &zero), INVALID),
            (
                "r = n",
                key.clone(),
                MESSAGE,
                c.sig_with(0, &c.order),
                INVALID,
            ),
            (
                "s = n",
                key.clone(),
                MESSAGE,
                c.sig_with(1, &c.order),
                INVALID,
            ),
            (
                "r above n",
                key.clone(),
                MESSAGE,
                c.sig_with(0, &largest),
                INVALID,
            ),
            (
                "s above n",
                key.clone(),
                MESSAGE,
                c.sig_with(1, &largest),
                INVALID,
            ),
            (
                "off-curve key",
                altered(key, last_of_y, 1),
                MESSAGE,
                sig.clone(),
                INVALID,
            ),
            (
                "wrong first byte",
                altered(key, 0, 6),
                MESSAGE,
                sig.clone(),
                INVALID,
            ),
            (
                "empty message",
                key.clone(),
                b"",
                c.sig_of_empty.clone(),
                OK,
            ),
        ];
        assert_eq!(cases.len(), 12);
        for (what, key, msg, sig, code) in &cases {
            // Under Miri the refusals of a changed key, and of P-256 one failed
            // signature and the empty message below, for the cost of each
            // validation and verification of the unchanged key.
            let changed_key = matches!(*what, "off-curve key" | "wrong first byte");
            let computed = (c.name, *what) == ("P-256", "changed message");
            if cfg!(miri) && !changed_key && !computed {
                continue;
            }
            assert_eq!(c.call(key, msg, sig), *code, "{}: {what}", c.name);
        }
        if !cfg!(miri) || c.name == "P-256" {
            let empty = c.call_raw(key.as_ptr(), null(), 0, c.sig_of_empty.as_ptr());
            assert_eq!(empty, OK, "{}: NULL message of length 0", c.name);
        }
        assert_eq!(check_ranges(c), 12);
    }
}

/// A pointer or a length is refused before the module state, and the module
/// state before the inputs are looked at.
#[test]
fn verify_codes_in_the_error_state() {
    if !in_own_process("ecc::tests::verify_codes_in_the_error_state") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    let curves = curves();
    oxicrypt_module::enter_error_state("test");
    for c in &curves {
        assert_eq!(check_ranges(c), 12);
        let wrong_key = altered(&c.key, 0, 6);
        assert_eq!(c.call(&c.key, MESSAGE, &c.sig), NOT_OPERATIONAL);
        assert_eq!(c.call(&wrong_key, MESSAGE, &c.sig), NOT_OPERATIONAL);
    }
}

/// A profile that does not admit the service refuses it before the inputs
/// are looked at, after the pointers and lengths and after the module state.
#[test]
fn verify_codes_under_a_refusing_profile() {
    if !in_own_process("ecc::tests::verify_codes_under_a_refusing_profile") {
        return;
    }
    initialise(AlgorithmProfile::Cnsa2);
    let curves = zeroed_curves();
    for c in &curves {
        assert_eq!(check_ranges(c), 12);
        assert_eq!(c.call(&c.key, MESSAGE, &c.sig), RESTRICTED, "{}", c.name);
    }
    oxicrypt_module::enter_error_state("test");
    for c in &curves {
        let code = c.call(&c.key, MESSAGE, &c.sig);
        assert_eq!(code, NOT_OPERATIONAL, "{} in the error state", c.name);
    }
}

/// Each function is gated on the service of its own curve: CNSA 1.0 admits
/// P-384 and not P-256.
#[test]
fn verify_codes_under_cnsa1() {
    if !in_own_process("ecc::tests::verify_codes_under_cnsa1") {
        return;
    }
    initialise(AlgorithmProfile::Cnsa1);
    let [p256, _] = zeroed_curves();
    assert_eq!(p256.call(&p256.key, MESSAGE, &p256.sig), RESTRICTED);
    let p384 = p384(&mut drbg());
    assert_eq!(p384.call(&p384.key, MESSAGE, &p384.sig), OK);
    // One verification under Miri, for the cost of each.
    if cfg!(miri) {
        return;
    }
    assert_eq!(p384.call(&p384.key, b"massage", &p384.sig), MISMATCH);
}

/// A message over 2^24 bytes verifies whole, and neither with its last byte
/// changed nor without it.
#[test]
fn verify_reads_the_whole_message() {
    if !in_own_process("ecc::tests::verify_reads_the_whole_message") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    let message = vec![0x5a; 16_777_217];
    let last = message.len() - 1;
    let changed = altered(&message, last, 1);
    let mut drbg = drbg();
    let p256 = EcdsaP256PrivateKey::generate(&mut drbg).unwrap();
    let p384 = EcdsaP384PrivateKey::generate(&mut drbg).unwrap();
    let signed = [
        (
            oxi_ecdsa_p256_verify as Verify,
            p256.public_key().unwrap().to_vec(),
            p256.sign_sha256(&mut drbg, &message).unwrap().to_vec(),
        ),
        (
            oxi_ecdsa_p384_verify,
            p384.public_key().unwrap().to_vec(),
            p384.sign_sha384(&mut drbg, &message).unwrap().to_vec(),
        ),
    ];
    for (curve, (verify, key, sig)) in ["P-256", "P-384"].iter().zip(&signed) {
        for (what, message, code) in [
            ("whole", &message[..], OK),
            ("the last byte changed", &changed, MISMATCH),
            ("without the last byte", &message[..last], MISMATCH),
        ] {
            // SAFETY: the ranges are of live buffers of the lengths the
            // function reads, which no thread writes.
            let got =
                unsafe { verify(key.as_ptr(), message.as_ptr(), message.len(), sig.as_ptr()) };
            assert_eq!(got, code, "{curve}: {what}");
        }
    }
}

/// The byte every output of a retired function holds before a call.
const SENTINEL: u8 = 0xA5;

/// The three retired functions of one curve, and the function that derives a
/// public key.
struct Retired {
    name: &'static str,
    /// The length of a private key, of `k` and of `Z`.
    scalar: usize,
    /// The base point, which is the public key of the private key 1.
    base: &'static str,
    generate: unsafe extern "C" fn(*mut OxiHmacDrbgSha256, *mut u8, *mut u8) -> c_int,
    shared_secret: unsafe extern "C" fn(*const u8, *const u8, *mut u8) -> c_int,
    sign: unsafe extern "C" fn(*const u8, *const u8, usize, *const u8, *mut u8) -> c_int,
    derive: unsafe extern "C" fn(*const u8, *mut u8) -> c_int,
}

const RETIRED: [Retired; 2] = [
    Retired {
        name: "P-256",
        scalar: 32,
        base: "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
               4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        generate: oxi_ecdh_p256_generate_keypair,
        shared_secret: oxi_ecdh_p256_compute_shared_secret,
        sign: oxi_ecdsa_p256_sign_with_k,
        derive: oxi_ecdsa_p256_derive_public_key,
    },
    Retired {
        name: "P-384",
        scalar: 48,
        base: "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
               5502f25dbf55296c3a545e3872760ab7\
               3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
               0a60b1ce1d7e819d7a431d7c90ea0e5f",
        generate: oxi_ecdh_p384_generate_keypair,
        shared_secret: oxi_ecdh_p384_compute_shared_secret,
        sign: oxi_ecdsa_p384_sign_with_k,
        derive: oxi_ecdsa_p384_derive_public_key,
    },
];

/// The body of the test of the same name in the parent module.
pub(super) fn deprecated_functions_refuse() {
    let profiles = [
        ("Unrestricted", AlgorithmProfile::Unrestricted),
        ("Cnsa1", AlgorithmProfile::Cnsa1),
        ("Cnsa2", AlgorithmProfile::Cnsa2),
        ("Migration", AlgorithmProfile::Migration),
    ];
    // Each process asserts its six refusals, so the four assert 24.
    let test = "ecc::deprecated_functions_refuse";
    let Some(case) = case_in_own_process(test, &profiles.map(|(name, _)| name)) else {
        return;
    };
    let (_, profile) = profiles
        .into_iter()
        .find(|(name, _)| *name == case)
        .unwrap();
    initialise(profile);
    let mut drbg = core::ptr::null_mut();
    // SAFETY: `drbg` is a writable local.
    assert_eq!(unsafe { oxi_hmac_drbg_sha256_new(&raw mut drbg) }, OK);
    let refusals: usize = RETIRED
        .iter()
        .map(|c| check_retired(c, drbg, RESTRICTED))
        .sum();
    assert_eq!(refusals, 6);
    if profile == AlgorithmProfile::Unrestricted {
        replace_the_seed_draw();
        for c in &RETIRED {
            // A DRBG that could serve changes nothing.
            // SAFETY: `drbg` is live and the personalization string is empty.
            let ready = unsafe {
                crate::drbg::oxi_hmac_drbg_sha256_instantiate_from_module(drbg, null(), 0)
            };
            assert_eq!(ready, OK);
            assert_eq!(check_retired(c, drbg, RESTRICTED), 3);
            let base = hex(c.base);
            let mut one = vec![0; c.scalar];
            *one.last_mut().unwrap() = 1;
            let mut public = vec![SENTINEL; base.len()];
            // SAFETY: both buffers have the lengths of the curve.
            let code = unsafe { (c.derive)(one.as_ptr(), public.as_mut_ptr()) };
            assert_eq!((code, public), (OK, base), "{}", c.name);
        }
    }
    // The module state comes before the refusal, and the pointers before it.
    oxicrypt_module::enter_error_state("test");
    for c in &RETIRED {
        assert_eq!(check_retired(c, drbg, NOT_OPERATIONAL), 3);
    }
    // SAFETY: `drbg` is live and no other thread uses it.
    unsafe { oxi_hmac_drbg_sha256_free(drbg) };
}

/// Calls each function of `c` with arguments it once served, which gives
/// `answer`, and with each pointer NULL, out of range or overlapping, which
/// does not depend on the profile or the module state. No output changes.
/// Returns the number of functions that gave `answer` for whole arguments.
fn check_retired(c: &Retired, drbg: *mut OxiHmacDrbgSha256, answer: c_int) -> usize {
    let n = c.scalar;
    let base = hex(c.base);
    let mut one = vec![0; n];
    *one.last_mut().unwrap() = 1;
    let mut out = vec![SENTINEL; base.len()];
    let mut out2 = vec![SENTINEL; base.len()];
    let (d, q, m) = (one.as_ptr(), base.as_ptr(), MESSAGE.as_ptr());
    let (o, o2) = (out.as_mut_ptr(), out2.as_mut_ptr());
    let none = core::ptr::null_mut();
    // `len` bytes from the first address end past the address space, and
    // from the second they do not.
    let past = |len: usize| (usize::MAX - len).checked_add(1).unwrap();
    let last = |len: usize| usize::MAX - len;
    let at = without_provenance;
    let at_mut = core::ptr::without_provenance_mut;
    let len = MESSAGE.len();
    let last_of_drbg = drbg
        .cast::<u8>()
        .wrapping_add(size_of::<OxiHmacDrbgSha256>() - 1);
    let (past_public, past_sig) = (past(base.len()), past(2 * n));
    // The last byte of a private key at `o`.
    let end = o.wrapping_add(n - 1);
    let mut whole = 0;
    let generate = [
        ("whole", drbg, o, o2, answer),
        ("NULL drbg", core::ptr::null_mut(), o, o2, NULL),
        ("NULL private key", drbg, none, o2, NULL),
        ("NULL public key", drbg, o, none, NULL),
        ("NULL, wrapping", drbg, at_mut(past(n)), none, NULL),
        ("wrapping", drbg, at_mut(past(n)), o2, INVALID),
        ("last address", drbg, at_mut(last(n)), o2, answer),
        ("wrapping public", drbg, o, at_mut(past_public), INVALID),
        ("last public", drbg, o, at_mut(last(base.len())), answer),
        ("overlap", drbg, o, end, INVALID),
        ("on the drbg", drbg, o, drbg.cast(), INVALID),
        ("end of the drbg", drbg, o, last_of_drbg, INVALID),
    ];
    for (what, drbg, private, public, code) in generate {
        // SAFETY: the function follows no pointer.
        let got = unsafe { (c.generate)(drbg, private, public) };
        assert_eq!(got, code, "{} generate: {what}", c.name);
        whole += usize::from(what == "whole");
    }
    let shared_secret = [
        ("whole", d, q, o, answer),
        ("NULL key", null(), q, o, NULL),
        ("NULL peer", d, null(), o, NULL),
        ("NULL output", d, q, none, NULL),
        ("NULL, wrapping", at(past(n)), q, none, NULL),
        ("wrapping key", at(past(n)), q, o, INVALID),
        ("wrapping peer", d, at(past(base.len())), o, INVALID),
        ("wrapping output", d, q, at_mut(past(n)), INVALID),
        ("last address", d, at(last(base.len())), o, answer),
        ("last output", d, q, at_mut(last(n)), answer),
        ("overlap", d, o, o.wrapping_add(base.len() - 1), INVALID),
        ("overlap with d", o, q, end, INVALID),
    ];
    for (what, d, peer, z, code) in shared_secret {
        // SAFETY: the function follows no pointer.
        let got = unsafe { (c.shared_secret)(d, peer, z) };
        assert_eq!(got, code, "{} shared secret: {what}", c.name);
        whole += usize::from(what == "whole");
    }
    let sign = [
        ("whole", d, m, len, d, o, answer),
        ("NULL message of length 0", d, null(), 0, d, o, answer),
        ("NULL key", null(), m, len, d, o, NULL),
        ("NULL k", d, m, len, null(), o, NULL),
        ("NULL message", d, null(), 1, d, o, NULL),
        ("NULL output", d, m, len, d, none, NULL),
        ("NULL, long message", d, m, TOO_LONG, null(), o, NULL),
        ("long message", d, m, TOO_LONG, d, o, INVALID),
        ("wrapping d", at(past(n)), m, len, d, o, INVALID),
        ("wrapping k", d, m, len, at(past(n)), o, INVALID),
        ("last d and k", at(last(n)), m, len, at(last(n)), o, answer),
        ("wrapping output", d, m, len, d, at_mut(past_sig), INVALID),
        ("last output", d, m, len, d, at_mut(last(2 * n)), answer),
        ("overlap", d, o, 1, d, o, INVALID),
        ("overlap with d", o, m, len, d, end, INVALID),
        ("overlap with k", d, m, len, o.wrapping_add(n), o, INVALID),
    ];
    for (what, d, m, len, k, sig, code) in sign {
        // SAFETY: the function follows no pointer.
        let got = unsafe { (c.sign)(d, m, len, k, sig) };
        assert_eq!(got, code, "{} sign: {what}", c.name);
        whole += usize::from(what == "whole");
    }
    assert!(out.iter().chain(&out2).all(|&b| b == SENTINEL));
    whole
}

/// The final state check comes before every answer. Each case has a process
/// of its own, since a call in the error state is refused at its gate.
#[cfg(feature = "fault-injection")]
#[test]
fn c_verify_gives_no_verdict_after_error_state() {
    let test = "ecc::tests::c_verify_gives_no_verdict_after_error_state";
    let cases = [
        "P-256: valid",
        "P-256: failed signature",
        "P-256: invalid key",
        "P-384: valid",
        "P-384: failed signature",
        "P-384: invalid key",
    ];
    let Some(case) = case_in_own_process(test, &cases) else {
        return;
    };
    let (curve, input) = case.split_once(": ").unwrap();
    initialise(AlgorithmProfile::Unrestricted);
    let curves = curves();
    let c = curves.iter().find(|c| c.name == curve).unwrap();
    let (key, msg, code) = match input {
        "valid" => (c.key.clone(), MESSAGE, OK),
        "failed signature" => (c.key.clone(), &b"massage"[..], MISMATCH),
        "invalid key" => (altered(&c.key, 0, 6), MESSAGE, INVALID),
        _ => panic!("{case}"),
    };
    // Unarmed, the same call answers: the refusal below is the fault's.
    assert_eq!(c.call(&key, msg, &c.sig), code, "{case}");
    oxicrypt_ecdsa::seam::fail_after_verification();
    assert_eq!(state(), State::Operational);
    assert_eq!(c.call(&key, msg, &c.sig), NOT_OPERATIONAL, "{case}");
    assert_eq!(state(), State::Error);
}
