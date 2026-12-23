//! Which implementation each dispatch site of the library runs, read from the
//! served-call counter of every accelerated module.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unused_crate_dependencies,
    missing_docs
)]

extern crate std;

#[path = "../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;
#[path = "../src/power_up.rs"]
mod power_up;

use oxicrypt_aes::BlockCipher;
use oxicrypt_module::{Acceleration, AlgorithmProfile, Implementation, KatEntry};
use oxicrypt_test_vectors::{self as vectors, hmac_casts, shake_casts};

const TEST: &str = "dispatch_follows_the_setting_and_the_tested_state";

/// The probe and the served-call counter of an accelerated module.
type Module = (fn() -> bool, fn() -> u64);

/// Whether a case probes each module between the initialization and the first
/// call. A module that no self-test entry reached is not probed otherwise.
#[derive(Clone, Copy, PartialEq)]
enum Probe {
    Before,
    After,
}

/// The module of each accelerated entry of the library's lists, in their
/// order.
const MODULES: &[Module] = &[
    (
        oxicrypt_sha_accel::sha_ni::available,
        oxicrypt_sha_accel::sha_ni::served,
    ),
    (
        oxicrypt_keccak_accel::avx2::available,
        oxicrypt_keccak_accel::avx2::served,
    ),
    (
        oxicrypt_aes_accel::aes_ni::available,
        oxicrypt_aes_accel::aes_ni::served,
    ),
    (
        oxicrypt_aes_accel::pclmul::available,
        oxicrypt_aes_accel::pclmul::served,
    ),
];

fn accelerated() -> impl Iterator<Item = &'static Implementation> {
    power_up::IMPLEMENTATIONS
        .iter()
        .flat_map(|list| list.iter())
        .filter(|entry| entry.accelerated)
}

/// Whether `test` is not the self-test of an accelerated entry.
fn is_another(test: &KatEntry) -> bool {
    !accelerated().any(|entry| entry.self_test == test.name)
}

/// Drives a service through every dispatch site and compares each output
/// with its recorded vector.
fn drive() {
    assert_eq!(
        oxicrypt_sha::sha256(&vectors::SHA_256_MSG).unwrap(),
        vectors::SHA_256_MD
    );
    assert_eq!(
        oxicrypt_sha::sha224(&vectors::SHA_224_MSG).unwrap(),
        vectors::SHA_224_MD
    );
    let mut mac = [0u8; 32];
    let mut hmac = oxicrypt_hmac::HmacSha256::new(&hmac_casts::HMAC_SHA2_256_KEY).unwrap();
    hmac.update(&hmac_casts::HMAC_SHA2_256_MSG);
    hmac.finalize_into(&mut mac).unwrap();
    assert_eq!(mac, hmac_casts::HMAC_SHA2_256_MAC);

    let [m1, m2, m3] = &shake_casts::SHAKE128_X4_MSGS;
    let mut sponge = oxicrypt_sha::keccak::Sponge4::<168>::new_internal().unwrap();
    sponge.absorb_4([&vectors::SHAKE128_MSG, m1, m2, m3]);
    sponge.finalize_4(0x1f);
    let mut outs = [[0u8; 512]; 4];
    sponge.squeeze_4(outs.each_mut().map(<[u8; 512]>::as_mut_slice));
    assert_eq!(outs[0], vectors::SHAKE128_OUT);
    assert_eq!(outs[1..], shake_casts::SHAKE128_X4_OUTS);

    drive_aes();
}

/// The bytes of a run of hexadecimal digits.
fn hex<const N: usize>(digits: &str) -> [u8; N] {
    let pairs = digits.as_bytes().chunks(2);
    let bytes: Vec<u8> = pairs
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// A generator that gives the 12-byte IV of a published vector.
struct FixedIv([u8; 12]);

impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for FixedIv {}

impl oxicrypt_module::Rbg for FixedIv {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), oxicrypt_module::RbgError> {
        out.copy_from_slice(&self.0);
        Ok(())
    }

    fn strength_bits(&self) -> u32 {
        256
    }
}

/// An ECB, a CBC and a GCM operation in both directions, with AES-256.
fn drive_aes() {
    // The AES-256 ECB known answer of `oxicrypt-aes`.
    let key: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let plaintext: [u8; 16] = hex("00112233445566778899aabbccddeeff");
    let mut ecb = oxicrypt_aes::EcbKey::new();
    ecb.set_key(&key).unwrap();
    let started = oxicrypt_module::require_self_test_started_token().unwrap();
    let mut block = plaintext;
    ecb.encrypt_block_with(&started, &mut block).unwrap();
    assert_eq!(block, hex("8ea2b7ca516745bfeafc49904b496089"));
    ecb.decrypt_block_with(&started, &mut block).unwrap();
    assert_eq!(block, plaintext);

    // SP 800-38A F.2.5 and F.2.6, the first two blocks.
    let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let iv = hex("000102030405060708090a0b0c0d0e0f");
    let plaintext: [u8; 32] =
        hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    let mut cbc = oxicrypt_aes::modes::CbcKey::new();
    cbc.set_key(&key).unwrap();
    let mut out = [0; 32];
    oxicrypt_aes::modes::cbc_encrypt(&cbc, &iv, &plaintext, &mut out).unwrap();
    let ciphertext: [u8; 32] =
        hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");
    assert_eq!(out, ciphertext);
    oxicrypt_aes::modes::cbc_decrypt(&cbc, &iv, &ciphertext, &mut out).unwrap();
    assert_eq!(out, plaintext);

    // Test case 15 of McGrew and Viega's GCM specification.
    let key: [u8; 32] = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let iv = hex("cafebabefacedbaddecaf888");
    let plaintext: [u8; 64] = hex(concat!(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
    ));
    let mut gcm = oxicrypt_aes::modes::GcmKey::new();
    gcm.set_key(&key).unwrap();
    let mut out = [0; 64];
    let sealed =
        oxicrypt_aes::modes::gcm_encrypt(&gcm, &mut FixedIv(iv), &[], &plaintext, &mut out)
            .unwrap();
    let ciphertext: [u8; 64] = hex(concat!(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
    ));
    assert_eq!((sealed.iv, out), (iv, ciphertext));
    assert_eq!(sealed.tag, hex("b094dac5d93471bdec1a502270e3cc6c"));
    oxicrypt_aes::modes::gcm_decrypt(&gcm, &iv, &[], &ciphertext, &sealed.tag, &mut out).unwrap();
    assert_eq!(out, plaintext);
}

/// Initializes with the library's self-tests that `keep` selects, drives
/// every site, and requires each counter to move only when `serves` and the
/// module's probe is true.
fn case(setting: Acceleration, keep: impl Fn(&KatEntry) -> bool, probe: Probe, serves: bool) {
    let integrity = [KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];
    let mut tests = power_up::algorithm_self_tests();
    tests.retain(keep);
    oxicrypt_module::initialize_with(&integrity, &tests, AlgorithmProfile::Unrestricted, setting)
        .unwrap();
    assert!(MODULES.iter().all(|(_, served)| served() == 0));
    let runs_here = |entry: &Implementation, available: &fn() -> bool| {
        accel::runs(entry.name.to_str().unwrap(), available)
    };
    if probe == Probe::Before {
        for (entry, (available, _)) in accelerated().zip(MODULES) {
            let runs = runs_here(entry, available);
            assert_eq!((entry.tested)(), serves && runs, "{:?}", entry.name);
        }
    }
    drive();
    for (entry, (available, served)) in accelerated().zip(MODULES) {
        let name = entry.name.to_str().unwrap();
        let runs = serves && runs_here(entry, available);
        assert_eq!(served() > 0, runs, "{name}: {} served calls", served());
    }
}

#[test]
fn dispatch_follows_the_setting_and_the_tested_state() {
    assert_eq!(accelerated().count(), MODULES.len());
    let isolated = |name, body: fn()| isolated::isolated_case(module_path!(), TEST, name, body);
    isolated("off", || {
        case(Acceleration::Off, |_| true, Probe::After, false);
    });
    isolated("on", || {
        case(Acceleration::On, |_| true, Probe::After, true);
    });
    isolated("on, accelerated self-tests left out", || {
        case(Acceleration::On, is_another, Probe::After, false);
    });
    // Available and not tested.
    isolated("on, accelerated self-tests left out, probed", || {
        case(Acceleration::On, is_another, Probe::Before, false);
    });
}
