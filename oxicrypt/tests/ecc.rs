//! ECDH and ECDSA verification on P-256 and P-384: against the library, and
//! against a shim in its place that shows what the crate passes on and what
//! it makes of each status code. A test that needs another profile, a module
//! that is not operational or the shim runs in a process of its own.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;
#[path = "common/rfc6979.rs"]
mod rfc6979;

use common::{array, init, unhex};
use oxicrypt::{Drbg, DrbgKind, EcdhP256PrivateKey, EcdhP384PrivateKey, Error, Module, Profile};
use rfc6979::Vectors;

/// A private key of either curve.
#[derive(Debug)]
enum Key {
    P256(EcdhP256PrivateKey),
    P384(EcdhP384PrivateKey),
}

impl Key {
    fn agree(self, peer: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::P256(key) => key
                .ecdh_shared_secret(&array(peer))
                .map(|z| z.as_bytes().to_vec()),
            Self::P384(key) => key
                .ecdh_shared_secret(&array(peer))
                .map(|z| z.as_bytes().to_vec()),
        }
    }
}

/// One curve's methods, over slices.
#[allow(clippy::type_complexity)]
struct Curve {
    name: &'static str,
    generate: fn(Module, &mut Drbg) -> Result<(Key, Vec<u8>), Error>,
    verify: fn(Module, &[u8], &[u8], &[u8]) -> Result<(), Error>,
    from_der: fn(&[u8]) -> Result<Vec<u8>, Error>,
    /// The bytes of a coordinate, of `Z`, and of `r` and `s`.
    width: usize,
    /// The prime of the field and the order of the curve (SP 800-186
    /// §3.2.1.3, §3.2.1.4).
    p: &'static str,
    n: &'static str,
    rfc: &'static Vectors,
}

const P256: Curve = Curve {
    name: "P-256",
    generate: |m, drbg| {
        m.ecdh_p256_generate(drbg)
            .map(|(key, public)| (Key::P256(key), public.to_vec()))
    },
    verify: |m, key, message, signature| {
        m.ecdsa_p256_verify(&array(key), message, &array(signature))
    },
    from_der: |der| oxicrypt::ecdsa_p256_signature_from_der(der).map(|raw| raw.to_vec()),
    width: 32,
    p: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    n: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    rfc: &rfc6979::P256,
};

const P384: Curve = Curve {
    name: "P-384",
    generate: |m, drbg| {
        m.ecdh_p384_generate(drbg)
            .map(|(key, public)| (Key::P384(key), public.to_vec()))
    },
    verify: |m, key, message, signature| {
        m.ecdsa_p384_verify(&array(key), message, &array(signature))
    },
    from_der: |der| oxicrypt::ecdsa_p384_signature_from_der(der).map(|raw| raw.to_vec()),
    width: 48,
    p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
        ffffffff0000000000000000ffffffff",
    n: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
        581a0db248b0a77aecec196accc52973",
    rfc: &rfc6979::P384,
};

const CURVES: [Curve; 2] = [P256, P384];

impl Curve {
    /// Public keys that fail validation, each with what was done to it.
    fn invalid_keys(&self) -> [(&'static str, Vec<u8>); 5] {
        let valid = unhex(&self.rfc.public_key());
        let with = |at: usize, bytes: &[u8]| {
            let mut key = valid.clone();
            key[at..at + bytes.len()].copy_from_slice(bytes);
            key
        };
        let last = valid.len() - 1;
        let mut identity = vec![0; valid.len()];
        identity[0] = 4;
        [
            ("off the curve", with(last, &[valid[last] ^ 1])),
            ("first byte 02", with(0, &[2])),
            ("x = p", with(1, &unhex(self.p))),
            ("y = p", with(1 + self.width, &unhex(self.p))),
            ("zero coordinates", identity),
        ]
    }

    /// The values outside [1, n − 1], for `r` and `s`.
    fn out_of_range(&self) -> [(&'static str, Vec<u8>); 4] {
        let n = unhex(self.n);
        let mut above = n.clone();
        *above.last_mut().unwrap() += 1;
        [
            ("0", vec![0; self.width]),
            ("n", n),
            ("n + 1", above),
            ("the largest", vec![0xFF; self.width]),
        ]
    }

    /// The raw signature of the first vector with `r`, or `s`, replaced.
    fn signature_with(&self, half: usize, value: &[u8]) -> Vec<u8> {
        let mut signature = unhex(&self.rfc.signed[0].raw());
        signature[half * self.width..][..self.width].copy_from_slice(value);
        signature
    }
}

fn module() -> Module {
    init(Profile::Unrestricted).unwrap()
}

fn drbg(m: Module, kind: DrbgKind) -> Drbg {
    let mut drbg = m.drbg(kind).unwrap();
    drbg.instantiate(b"").unwrap();
    drbg
}

#[test]
fn two_parties_agree_on_z() {
    let m = module();
    let mut drbg = drbg(m, DrbgKind::HmacSha384);
    for curve in &CURVES {
        let mut agreed = || {
            let (a, public_a) = (curve.generate)(m, &mut drbg).unwrap();
            let (b, public_b) = (curve.generate)(m, &mut drbg).unwrap();
            assert_ne!(public_a, public_b, "{}", curve.name);
            assert_eq!(public_a[0], 4, "{}", curve.name);
            // The key works on the thread it moves to.
            let theirs = std::thread::scope(|s| s.spawn(|| b.agree(&public_a)).join().unwrap());
            let z = a.agree(&public_b).unwrap();
            assert_eq!(theirs.unwrap(), z, "{}", curve.name);
            assert_eq!(z.len(), curve.width);
            z
        };
        let (first, second) = (agreed(), agreed());
        assert_ne!(first, vec![0; curve.width], "{}", curve.name);
        assert_ne!(first, second, "{}", curve.name);
    }
}

#[test]
fn an_ecdh_key_debug_prints_only_the_type_name() {
    let m = module();
    let mut drbg = drbg(m, DrbgKind::HmacSha384);
    let p256 = m.ecdh_p256_generate(&mut drbg).unwrap().0;
    let p384 = m.ecdh_p384_generate(&mut drbg).unwrap().0;
    assert_eq!(
        format!("{p256:?} {p384:?}"),
        "EcdhP256PrivateKey EcdhP384PrivateKey"
    );
}

#[test]
fn rfc6979_signatures_verify() {
    let m = module();
    for curve in &CURVES {
        let key = unhex(&curve.rfc.public_key());
        for signed in &curve.rfc.signed {
            let message = signed.message.as_bytes();
            let raw = unhex(&signed.raw());
            assert_eq!((curve.verify)(m, &key, message, &raw), Ok(()));
            let raw = (curve.from_der)(&unhex(&signed.der())).unwrap();
            assert_eq!((curve.verify)(m, &key, message, &raw), Ok(()));
        }
    }
}

#[test]
fn a_changed_signature_is_signature_invalid() {
    let m = module();
    for curve in &CURVES {
        let key = unhex(&curve.rfc.public_key());
        let refused = |message: &[u8], signature: &[u8], what: &str| {
            let got = (curve.verify)(m, &key, message, signature);
            assert_eq!(got, Err(Error::SignatureInvalid), "{} {what}", curve.name);
        };
        let good = unhex(&curve.rfc.signed[0].raw());
        for (at, what) in [(curve.width - 1, "r"), (2 * curve.width - 1, "s")] {
            let mut changed = good.clone();
            changed[at] ^= 1;
            refused(b"sample", &changed, what);
        }
        refused(b"samplf", &good, "message");
        refused(b"", &good, "empty message");
        // The largest value in range, in either place.
        let mut largest = unhex(curve.n);
        *largest.last_mut().unwrap() -= 1;
        for half in [0, 1] {
            refused(b"sample", &curve.signature_with(half, &largest), "n - 1");
        }
    }
}

/// An invalid key and an `r` or `s` out of range, each alone and each with a
/// message the signature is not for.
#[test]
fn an_invalid_key_or_range_is_invalid_input() {
    let m = module();
    for curve in &CURVES {
        let key = unhex(&curve.rfc.public_key());
        let good = unhex(&curve.rfc.signed[0].raw());
        for message in [&b"sample"[..], b"another"] {
            for (what, invalid) in curve.invalid_keys() {
                let got = (curve.verify)(m, &invalid, message, &good);
                assert_eq!(got, Err(Error::InvalidInput), "{} {what}", curve.name);
            }
            for (what, value) in curve.out_of_range() {
                for half in [0, 1] {
                    let signature = curve.signature_with(half, &value);
                    let got = (curve.verify)(m, &key, message, &signature);
                    assert_eq!(got, Err(Error::InvalidInput), "{} {what}", curve.name);
                }
            }
        }
    }
}

/// `from_der` accepts each value of the curve's width, and the verification
/// refuses those out of range.
#[test]
fn verification_refuses_a_range_that_der_accepts() {
    let m = module();
    for curve in &CURVES {
        let key = unhex(&curve.rfc.public_key());
        for (what, value) in curve.out_of_range() {
            let integer = if what == "0" {
                vec![2, 1, 0]
            } else {
                let len = u8::try_from(curve.width + 1).unwrap();
                [&[2, len, 0], &value[..]].concat()
            };
            let mut der = vec![0x30, u8::try_from(2 * integer.len()).unwrap()];
            der.extend([&integer[..], &integer].concat());
            let raw = (curve.from_der)(&der).unwrap();
            assert_eq!(raw, [&value[..], &value].concat(), "{what}");
            let got = (curve.verify)(m, &key, b"sample", &raw);
            assert_eq!(got, Err(Error::InvalidInput), "{} {what}", curve.name);
        }
    }
}

#[test]
fn an_invalid_peer_key_is_refused() {
    let m = module();
    let mut drbg = drbg(m, DrbgKind::HmacSha384);
    for curve in &CURVES {
        for (what, invalid) in curve.invalid_keys() {
            let (key, _) = (curve.generate)(m, &mut drbg).unwrap();
            assert_eq!(
                key.agree(&invalid),
                Err(Error::InvalidInput),
                "{} {what}",
                curve.name
            );
        }
    }
}

/// P-384 takes a DRBG of 192 bits of security strength or more, and P-256
/// every DRBG the library has. The strength is checked before the
/// instantiation.
#[test]
fn a_drbg_that_cannot_serve_is_refused() {
    let m = module();
    let made = |curve: &Curve, drbg: &mut Drbg| (curve.generate)(m, drbg).map(|_| ()).err();
    let mut weak = m.drbg(DrbgKind::CtrAes128).unwrap();
    let mut enough = m.drbg(DrbgKind::CtrAes192).unwrap();
    assert_eq!(made(&P256, &mut weak), Some(Error::Uninstantiated));
    assert_eq!(made(&P384, &mut weak), Some(Error::RbgTooWeak));
    assert_eq!(made(&P384, &mut enough), Some(Error::Uninstantiated));
    weak.instantiate(b"").unwrap();
    enough.instantiate(b"").unwrap();
    assert_eq!(made(&P384, &mut weak), Some(Error::RbgTooWeak));
    assert_eq!(made(&P256, &mut weak), None);
    assert_eq!(made(&P384, &mut enough), None);
}

// ----- profiles and the module state -----

/// Verification and key generation on `curve` are refused with `error`,
/// whatever else is wrong: a key that is invalid, an `r` of 0, a DRBG with no
/// instantiation.
fn assert_refused_first(m: Module, curve: &Curve, error: &Error) {
    let name = curve.name;
    let key = unhex(&curve.rfc.public_key());
    let good = unhex(&curve.rfc.signed[0].raw());
    let zero = curve.signature_with(0, &vec![0; curve.width]);
    let (_, invalid) = &curve.invalid_keys()[0];
    for (key, signature) in [
        (&key, &good),
        (&key, &zero),
        (invalid, &good),
        (invalid, &zero),
    ] {
        let got = (curve.verify)(m, key, b"sample", signature);
        assert_eq!(got.as_ref(), Err(error), "{name}");
    }
    for kind in [DrbgKind::HmacSha384, DrbgKind::CtrAes128] {
        let mut never = m.drbg(kind).unwrap();
        let got = (curve.generate)(m, &mut never).map(|_| ());
        assert_eq!(got.as_ref(), Err(error), "{name} {kind:?}");
    }
}

#[test]
fn profiles_admit_their_curves() {
    common::run_in_child("cnsa1_admits_p384_alone_child");
    common::run_in_child("migration_admits_p384_alone_child");
    common::run_in_child("cnsa2_admits_neither_curve_child");
}

fn admits_p384_alone(profile: Profile) {
    let m = init(profile).unwrap();
    assert_refused_first(m, &P256, &Error::AlgorithmRestricted);

    let mut drbg = drbg(m, DrbgKind::HmacSha384);
    let (a, public_a) = (P384.generate)(m, &mut drbg).unwrap();
    let (b, public_b) = (P384.generate)(m, &mut drbg).unwrap();
    assert_eq!(a.agree(&public_b).unwrap(), b.agree(&public_a).unwrap());
    let signed = &P384.rfc.signed[0];
    let key = unhex(&P384.rfc.public_key());
    let got = (P384.verify)(m, &key, b"sample", &unhex(&signed.raw()));
    assert_eq!(got, Ok(()));
    // A DRBG the profile refuses, which is also too weak and has no
    // instantiation.
    let mut weak = m.drbg(DrbgKind::CtrAes128).unwrap();
    let got = (P384.generate)(m, &mut weak).map(|_| ());
    assert_eq!(got, Err(Error::AlgorithmRestricted));
}

#[test]
#[ignore = "run by profiles_admit_their_curves in a process of its own"]
fn cnsa1_admits_p384_alone_child() {
    admits_p384_alone(Profile::Cnsa1);
}

#[test]
#[ignore = "run by profiles_admit_their_curves in a process of its own"]
fn migration_admits_p384_alone_child() {
    admits_p384_alone(Profile::Migration);
}

#[test]
#[ignore = "run by profiles_admit_their_curves in a process of its own"]
fn cnsa2_admits_neither_curve_child() {
    let m = init(Profile::Cnsa2).unwrap();
    for curve in &CURVES {
        assert_refused_first(m, curve, &Error::AlgorithmRestricted);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ecc_on_a_module_not_operational_is_refused() {
    common::run_in_child_with_shim(
        "ecc_on_a_module_not_operational_is_refused_child",
        &common::shim_without_init("ecc-without-init"),
    );
}

/// The DER conversions answer in this state too.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by ecc_on_a_module_not_operational_is_refused in a process where the library is not initialised"]
fn ecc_on_a_module_not_operational_is_refused_child() {
    let m = init(Profile::Cnsa2).unwrap();
    for curve in &CURVES {
        assert_refused_first(m, curve, &Error::NotOperational);
        let signed = &curve.rfc.signed[0];
        assert_eq!(
            (curve.from_der)(&unhex(&signed.der())),
            Ok(unhex(&signed.raw()))
        );
    }
    let raw = array(&unhex(&P256.rfc.signed[0].raw()));
    let der = unhex(&P256.rfc.signed[0].der());
    assert_eq!(oxicrypt::ecdsa_p256_signature_to_der(&raw), der);
}

// ----- what the crate passes on -----

/// The eight functions, in place of the library's. Each checks its arguments
/// and answers 98 to any it does not expect, else `OXICRYPT_TEST_CODE`. A
/// curve has one handle, `handles[0]` for P-256. The shared-secret call
/// consumes it, unless `OXICRYPT_TEST_LEAVE` is 1: it is then left alone, with
/// code 5. `OXICRYPT_TEST_HANDLES` counts what happened to them, as `<P-256
/// consumed> <P-256 freed> <P-384 consumed> <P-384 freed>`, and
/// `OXICRYPT_TEST_CALLS` the calls of the six functions that are not a
/// `_free`. A message is empty, `message`, or long, with a first byte of 1 and
/// a last byte of 7.
#[cfg(target_os = "linux")]
const SHIM: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static long number(const char *name) { return atol(getenv(name)); }
#define CODE ((int)number("OXICRYPT_TEST_CODE"))
static char handles[2];
static int counts[4];
static void count(int at)
{
    char text[64];
    counts[at]++;
    snprintf(text, sizeof text, "%d %d %d %d", counts[0], counts[1], counts[2], counts[3]);
    setenv("OXICRYPT_TEST_HANDLES", text, 1);
}
static void called(void)
{
    static int calls;
    char text[16];
    snprintf(text, sizeof text, "%d", ++calls);
    setenv("OXICRYPT_TEST_CALLS", text, 1);
}
static int counting_up(const uint8_t *bytes, int n, uint8_t first)
{
    for (int i = 0; i < n; i++)
        if (bytes[i] != (uint8_t)(first + i)) return 0;
    return 1;
}
static int generate(int curve, void *drbg, uint8_t *public_key, int n, void **out)
{
    called();
    if (drbg == NULL) return 98;
    for (int i = 0; i < n; i++) public_key[i] = (uint8_t)(0x40 + i);
    if (CODE == 0) *out = number("OXICRYPT_TEST_HANDLE") ? &handles[curve] : NULL;
    return CODE;
}
static int agree(int curve, void **key, const uint8_t *peer, int n, uint8_t *z, int z_len)
{
    called();
    if (key == NULL || *key != &handles[curve]) return 98;
    if (number("OXICRYPT_TEST_LEAVE")) return 5;
    count(2 * curve);
    *key = NULL;
    if (!counting_up(peer, n, 0x80)) return 98;
    for (int i = 0; i < z_len; i++) z[i] = (uint8_t)(0xA0 + i);
    return CODE;
}
static void release(int curve, void *key)
{
    if (key == NULL) return;
    if (key == &handles[curve]) count(2 * curve + 1);
    else setenv("OXICRYPT_TEST_HANDLES", "another pointer was freed", 1);
}
static int verify(const uint8_t *key, int n, const uint8_t *message, uintptr_t len,
                  const uint8_t *signature, int signature_len)
{
    char text[64];
    called();
    snprintf(text, sizeof text, "%s %llu", message ? "bytes" : "NULL", (unsigned long long)len);
    setenv("OXICRYPT_TEST_MESSAGE", text, 1);
    if (!counting_up(key, n, 0x10) || !counting_up(signature, signature_len, 0x90)) return 98;
    if (len == 0 || (len == 7 && memcmp(message, "message", 7) == 0)) return CODE;
    return len > 7 && message[0] == 1 && message[len - 1] == 7 ? CODE : 98;
}
#define CURVE(name, curve, n, half) \
    int oxi_ecdh_##name##_private_key_new_generate_rbg(void *drbg, uint8_t *public_key, void **out) \
    { return generate(curve, drbg, public_key, n, out); } \
    int oxi_ecdh_##name##_private_key_shared_secret(void **key, const uint8_t *peer, uint8_t *z) \
    { return agree(curve, key, peer, n, z, half); } \
    void oxi_ecdh_##name##_private_key_free(void *key) { release(curve, key); } \
    int oxi_ecdsa_##name##_verify(const uint8_t *key, const uint8_t *message, uintptr_t len, \
                                  const uint8_t *signature) \
    { return verify(key, n, message, len, signature, 2 * half); }
CURVE(p256, 0, 65, 32)
CURVE(p384, 1, 97, 48)
"#;

/// Sets what [`SHIM`] reads.
#[cfg(target_os = "linux")]
fn set(name: &str, value: i64) {
    // SAFETY: the one test of the process runs alone, so no other thread
    // reads or writes the environment.
    unsafe { std::env::set_var(name, value.to_string()) };
}

/// The module and a DRBG of the library's, with [`SHIM`] making keys and
/// answering 0.
#[cfg(target_os = "linux")]
fn with_shim() -> (Module, Drbg) {
    let m = init(Profile::Cnsa2).unwrap();
    set("OXICRYPT_TEST_CODE", 0);
    set("OXICRYPT_TEST_HANDLE", 1);
    set("OXICRYPT_TEST_LEAVE", 0);
    (m, m.drbg(DrbgKind::HmacSha384).unwrap())
}

/// The handles [`SHIM`] has consumed and freed.
#[cfg(target_os = "linux")]
fn handles() -> Option<String> {
    std::env::var("OXICRYPT_TEST_HANDLES").ok()
}

/// What `call` returns, which must be of one call of [`SHIM`].
#[cfg(target_os = "linux")]
fn once<T>(what: &str, call: impl FnOnce() -> T) -> T {
    let calls = || std::env::var("OXICRYPT_TEST_CALLS").map_or(0, |n| n.parse::<u32>().unwrap());
    let before = calls();
    let result = call();
    assert_eq!(calls() - before, 1, "{what}: calls of the library");
    result
}

/// `len` bytes that count up from `first`.
#[cfg(target_os = "linux")]
fn counting_up(first: u8, len: usize) -> Vec<u8> {
    (0..=u8::MAX)
        .map(|i| first.wrapping_add(i))
        .take(len)
        .collect()
}

/// Each code of the three operations, from one call, with what the crate
/// makes of it, and each argument and output unchanged.
#[cfg(target_os = "linux")]
#[test]
fn each_ecc_code_has_its_result() {
    common::run_in_child_with_shim(
        "each_ecc_code_has_its_result_child",
        &common::shim("ecc-codes", SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by each_ecc_code_has_its_result in a process where a shim stands for the library's functions"]
fn each_ecc_code_has_its_result_child() {
    let (m, mut drbg) = with_shim();
    for curve in &CURVES {
        let name = curve.name;
        let public_len = 1 + 2 * curve.width;
        let (own, peer) = (counting_up(0x40, public_len), counting_up(0x80, public_len));
        let (key, signature) = (
            counting_up(0x10, public_len),
            counting_up(0x90, 2 * curve.width),
        );
        let verify = |message: &[u8]| once(name, || (curve.verify)(m, &key, message, &signature));
        let mut generate = || once(name, || (curve.generate)(m, &mut drbg));
        let agree = |made: Key| once(name, || made.agree(&peer));
        let saw = || std::env::var("OXICRYPT_TEST_MESSAGE").unwrap();

        set("OXICRYPT_TEST_CODE", 0);
        let (made, public) = generate().unwrap();
        assert_eq!(public, own, "{name}");
        assert_eq!(agree(made), Ok(counting_up(0xA0, curve.width)), "{name}");
        assert_eq!(verify(b"message"), Ok(()), "{name}");
        assert_eq!(saw(), "bytes 7");
        assert_eq!(verify(b""), Ok(()), "{name}");
        assert_eq!(saw(), "NULL 0");

        // One byte over 2^8, 2^16 and 2^24, so that a length cut or masked
        // at one of these sizes does not arrive whole.
        for len in [257, 65_537, 16_777_217] {
            let mut message = vec![0; len];
            message[0] = 1;
            message[len - 1] = 7;
            for (code, result) in [(0, Ok(())), (22, Err(Error::SignatureInvalid))] {
                set("OXICRYPT_TEST_CODE", code);
                assert_eq!(verify(&message), result, "{name} {len}");
                assert_eq!(saw(), format!("bytes {len}"), "{name}");
            }
        }
        set("OXICRYPT_TEST_CODE", 0);

        set("OXICRYPT_TEST_HANDLE", 0);
        let made = generate().map(|_| ());
        assert_eq!(made, Err(Error::NullPointer), "{name}");
        set("OXICRYPT_TEST_HANDLE", 1);

        for (code, error) in [
            (1, Error::NotOperational),
            (3, Error::ConditionalTestFailed),
            (5, Error::InvalidInput),
            (6, Error::AlgorithmRestricted),
            (8, Error::Uninstantiated),
            (10, Error::NullPointer),
            (22, Error::TagMismatch),
            (31, Error::RbgTooWeak),
            (32, Error::Busy),
            (33, Error::EntropyUnavailable),
            (35, Error::RbgOutputRejected),
            (255, Error::Internal),
            (99, Error::Unknown(99)),
            (-1, Error::Unknown(-1)),
        ] {
            let (made, _) = generate().unwrap();
            set("OXICRYPT_TEST_CODE", code);
            assert_eq!(agree(made).as_ref(), Err(&error), "{name} {code}");
            let made = generate().map(|_| ());
            assert_eq!(made.as_ref(), Err(&error), "{name} {code}");
            let of_verify = if code == 22 {
                Error::SignatureInvalid
            } else {
                error
            };
            assert_eq!(verify(b"message"), Err(of_verify), "{name} {code}");
            set("OXICRYPT_TEST_CODE", 0);
        }
    }
}

/// The crate refuses nothing itself: arguments [`SHIM`] does not expect
/// reach it, and its 98, which the crate makes nowhere, comes back.
#[cfg(target_os = "linux")]
#[test]
fn the_library_decides_every_ecc_refusal() {
    common::run_in_child_with_shim(
        "the_library_decides_every_ecc_refusal_child",
        &common::shim("ecc-library-decides", SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by the_library_decides_every_ecc_refusal in a process where a shim stands for the library's functions"]
fn the_library_decides_every_ecc_refusal_child() {
    let (m, mut drbg) = with_shim();
    for curve in &CURVES {
        let refused = Err(Error::Unknown(98));
        let mut keys = curve.invalid_keys().map(|(_, key)| key).to_vec();
        keys.push(vec![0; 1 + 2 * curve.width]);
        for key in &keys {
            let (made, _) = (curve.generate)(m, &mut drbg).unwrap();
            assert_eq!(made.agree(key), Err(Error::Unknown(98)), "{}", curve.name);
            for (_, value) in curve.out_of_range() {
                for half in [0, 1] {
                    let signature = curve.signature_with(half, &value);
                    for message in [&b""[..], b"another"] {
                        let got = (curve.verify)(m, key, message, &signature);
                        assert_eq!(got, refused, "{}", curve.name);
                    }
                }
            }
        }
    }
}

/// Each handle is released once, by the shared-secret call or by the drop of
/// its key, however the key ends.
#[cfg(target_os = "linux")]
#[test]
fn each_ecdh_handle_is_freed_once() {
    common::run_in_child_with_shim(
        "each_ecdh_handle_is_freed_once_child",
        &common::shim("ecc-frees", SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by each_ecdh_handle_is_freed_once in a process where a shim stands for the library's functions"]
fn each_ecdh_handle_is_freed_once_child() {
    let (m, mut drbg) = with_shim();
    let mut expected = [0; 4];
    for (at, curve) in CURVES.iter().enumerate() {
        let peer = counting_up(0x80, 1 + 2 * curve.width);
        let mut generate = || (curve.generate)(m, &mut drbg).map(|(key, _)| key);
        // `[1, 0]` when the call consumed the handle, `[0, 1]` when a drop
        // freed it.
        let mut check = |ended: [i32; 2], what: &str| {
            expected[2 * at] += ended[0];
            expected[2 * at + 1] += ended[1];
            let text = expected.map(|n| n.to_string()).join(" ");
            assert_eq!(handles().unwrap_or_default(), text, "{} {what}", curve.name);
        };

        drop(generate().unwrap());
        check([0, 1], "a key not used");

        let key = generate().unwrap();
        std::thread::scope(|s| s.spawn(move || drop(key)).join().unwrap());
        check([0, 1], "a key dropped by another thread");

        assert!(generate().unwrap().agree(&peer).is_ok());
        check([1, 0], "a shared secret");

        for code in [1, 5, 6, 10, 255] {
            let key = generate().unwrap();
            set("OXICRYPT_TEST_CODE", code);
            assert!(key.agree(&peer).is_err());
            check([1, 0], "a refused call");
            assert!(generate().is_err());
            check([0, 0], "a refused generation");
            set("OXICRYPT_TEST_CODE", 0);
        }

        let key = generate().unwrap();
        set("OXICRYPT_TEST_LEAVE", 1);
        assert_eq!(key.agree(&peer), Err(Error::InvalidInput));
        set("OXICRYPT_TEST_LEAVE", 0);
        check([0, 1], "a handle the call left alone");

        let key = generate().unwrap();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _key = key;
            panic!("with the key alive");
        }));
        assert!(unwound.is_err());
        check([0, 1], "an unwinding panic");
    }
}
