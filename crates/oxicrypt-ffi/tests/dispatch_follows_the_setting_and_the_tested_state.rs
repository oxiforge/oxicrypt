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
