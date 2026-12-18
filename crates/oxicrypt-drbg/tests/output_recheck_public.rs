//! The public generate of each of the nine DRBG types reads the module
//! state after its final state update: when the module fails at that
//! checkpoint, the generate returns `NotOperational` and the caller's buffer
//! is zeroized. The module's error state is process-global and terminal, so
//! the parent test runs each type in a child process of this binary.

#![allow(clippy::unwrap_used, reason = "test assertions panic by design")]

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use oxicrypt_drbg::seam::{self, FaultClass};
use oxicrypt_drbg::{
    CtrDrbgAes128, CtrDrbgAes192, CtrDrbgAes256, DrbgError, HashDrbgSha256, HashDrbgSha384,
    HashDrbgSha512, HmacDrbgSha256, HmacDrbgSha384, HmacDrbgSha512,
};
use oxicrypt_module::{Error, KatEntry, RbgError, initialize_with_tests, is_operational};

/// Names the type a child process checks, by its index in [`TYPES`].
const CHILD_ENV: &str = "OXICRYPT_DRBG_RECHECK_TYPE";

const TYPES: [&str; 9] = [
    "HMAC_DRBG SHA-256",
    "HMAC_DRBG SHA-384",
    "HMAC_DRBG SHA-512",
    "Hash_DRBG SHA-256",
    "Hash_DRBG SHA-384",
    "Hash_DRBG SHA-512",
    "CTR_DRBG AES-128",
    "CTR_DRBG AES-192",
    "CTR_DRBG AES-256",
];

/// Stands in for the pre-operational integrity test, which cannot pass in
/// an unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// A deterministic draw, so the instance exists without constructing the
/// seed path.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is the seam's draw type"
)]
fn fixed_draw(out: &mut [u8]) -> Result<(), RbgError> {
    for (byte, i) in out.iter_mut().zip((0..=u8::MAX).cycle()) {
        *byte = 0x5A ^ i;
    }
    Ok(())
}

type Generate<D> = fn(&mut D, &mut [u8]) -> Result<(), DrbgError>;

/// Seeds an instance with `make`, then fails the module while `generate`
/// is parked after its final state update.
fn withholds_output<D: Send + 'static>(name: &str, make: fn() -> D, generate: Generate<D>) {
    let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    assert!(is_operational(), "{name}");
    seam::clear_all();
    seam::set_get_entropy(fixed_draw);
    let mut instance = make();
    seam::clear_get_entropy();
    // Control: before the failure, the same generate writes output.
    let mut before = [0xA5_u8; 32];
    generate(&mut instance, &mut before).unwrap();
    assert_ne!(before, [0xA5_u8; 32], "{name}: control");
    assert_ne!(before, [0_u8; 32], "{name}: control");

    let parked = thread::spawn(move || {
        seam::park_before_output(true);
        let mut buf = [0xA5_u8; 32];
        let result = generate(&mut instance, &mut buf);
        (result, buf)
    });
    let start = Instant::now();
    while !seam::is_parked() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{name}: the generate never parked"
        );
        thread::yield_now();
    }
    seam::force_operating_system_path();
    seam::fail_next(FaultClass::OsGenerator);
    let mut drawn = [0_u8; 32];
    assert_eq!(seam::draw(&mut drawn), Err(RbgError::EntropyUnavailable));
    assert!(!is_operational(), "{name}");
    seam::release_parked();
    let (result, out) = parked.join().unwrap();

    assert!(
        matches!(result, Err(DrbgError::Module(Error::NotOperational { .. }))),
        "{name}: {result:?}"
    );
    assert_eq!(out, [0_u8; 32], "{name}: out zeroized");
}

macro_rules! check {
    ($name:expr, $ty:ty, $generate:ident) => {
        withholds_output::<$ty>(
            $name,
            || {
                let mut drbg = <$ty>::new();
                drbg.instantiate_from_module(b"").unwrap();
                drbg
            },
            |drbg, out| drbg.$generate(None, out),
        )
    };
}

/// Runs in a child process only, for the type [`CHILD_ENV`] names.
#[test]
fn public_generate_recheck_child() {
    let Ok(index) = std::env::var(CHILD_ENV) else {
        return;
    };
    let index: usize = index.parse().unwrap();
    let name = TYPES.get(index).unwrap();
    match index {
        0 => check!(name, HmacDrbgSha256, generate),
        1 => check!(name, HmacDrbgSha384, generate),
        2 => check!(name, HmacDrbgSha512, generate),
        3 => check!(name, HashDrbgSha256, generate),
        4 => check!(name, HashDrbgSha384, generate),
        5 => check!(name, HashDrbgSha512, generate),
        6 => check!(name, CtrDrbgAes128, generate_df),
        7 => check!(name, CtrDrbgAes192, generate_df),
        _ => check!(name, CtrDrbgAes256, generate_df),
    }
}

/// ISO/IEC 19790 §7.3.3 b): for each of the nine types, the public
/// generate withholds its output when the module fails after the final
/// state update.
#[test]
fn public_generate_rechecks_after_last_block() {
    let exe = std::env::current_exe().unwrap();
    let mut failed = Vec::new();
    for (index, name) in TYPES.iter().enumerate() {
        let output = Command::new(&exe)
            .args([
                "--exact",
                "public_generate_recheck_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, index.to_string())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        // The child must have run its test, not filtered it out.
        let ran = stdout.contains("test result: ok. 1 passed");
        if !output.status.success() || !ran {
            failed.push(std::format!(
                "{name}: {}{}",
                stdout,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
