//! Generate behaviour the nine DRBG types share: the empty additional
//! input, the automatic reseed's use of the additional input, the
//! additional-input limit, and the module-state check after the last
//! computation.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test assertions panic by design"
)]

use std::sync::MutexGuard;

use oxicrypt_module::{Error, RbgError, State, require_operational};

use crate::ctr::{DrbgError, Gate};
use crate::{
    CtrDrbgAes128, CtrDrbgAes192, CtrDrbgAes256, HashDrbgSha256, HashDrbgSha384, HashDrbgSha512,
    HmacDrbgSha256, HmacDrbgSha384, HmacDrbgSha512, seam,
};

/// The reseed interval of every type, SP 800-90A Rev. 1 Tables 2 and 3.
const RESEED_INTERVAL: u64 = 1 << 48;

/// A draw that serves the same bytes on every call, so two instances
/// seeded by the module start from the same state.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature is the seam's draw type"
)]
fn fixed_draw(out: &mut [u8]) -> Result<(), RbgError> {
    for (byte, i) in out.iter_mut().zip((0..=u8::MAX).cycle()) {
        *byte = 0x3C ^ i;
    }
    Ok(())
}

/// An output gate that finds the module in its error state.
#[allow(clippy::unnecessary_wraps, reason = "the signature is the gate type")]
fn module_failed() -> Result<(), Error> {
    Err(Error::NotOperational {
        current: State::Error,
    })
}

/// Serializes the test, resets the seams, makes the module operational and
/// installs [`fixed_draw`].
fn seeded_module() -> MutexGuard<'static, ()> {
    let guard = crate::test_support::serial();
    seam::clear_all();
    crate::test_support::start_module();
    seam::set_get_entropy(fixed_draw);
    guard
}

/// One DRBG type's generate, as the module seeds and calls it.
trait Generator: Sized {
    const MAX_ADDITIONAL_INPUT: usize;
    fn from_module() -> Self;
    /// `generate`, or `generate_df` on CTR_DRBG.
    fn generate_bytes(
        &mut self,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError>;
    /// The same generate with no additional input, its re-check after the
    /// last computation finding the module failed.
    fn generate_module_fails(&mut self, out: &mut [u8]) -> Result<(), DrbgError>;
    fn reseed(&mut self, additional_input: &[u8]);
    fn set_reseed_due(&mut self);
}

macro_rules! hash_family_generator {
    ($ty:ty) => {
        impl Generator for $ty {
            const MAX_ADDITIONAL_INPUT: usize = Self::MAX_MODULE_ADDITIONAL_INPUT;
            fn from_module() -> Self {
                Self::instantiate_from_module(b"").unwrap()
            }
            fn generate_bytes(
                &mut self,
                additional_input: Option<&[u8]>,
                out: &mut [u8],
            ) -> Result<(), DrbgError> {
                self.generate(additional_input, out)
            }
            fn generate_module_fails(&mut self, out: &mut [u8]) -> Result<(), DrbgError> {
                let output: Gate = module_failed;
                self.generate_gated(require_operational, output, None, out)
            }
            fn reseed(&mut self, additional_input: &[u8]) {
                self.reseed_from_module(additional_input).unwrap();
            }
            fn set_reseed_due(&mut self) {
                self.set_reseed_counter(RESEED_INTERVAL);
            }
        }
    };
}

macro_rules! ctr_generator {
    ($ty:ty) => {
        impl Generator for $ty {
            const MAX_ADDITIONAL_INPUT: usize = Self::MAX_MODULE_ADDITIONAL_INPUT;
            fn from_module() -> Self {
                Self::instantiate_from_module(b"").unwrap()
            }
            fn generate_bytes(
                &mut self,
                additional_input: Option<&[u8]>,
                out: &mut [u8],
            ) -> Result<(), DrbgError> {
                self.generate_df(additional_input, out)
            }
            fn generate_module_fails(&mut self, out: &mut [u8]) -> Result<(), DrbgError> {
                let output: Gate = module_failed;
                let body = Self::generate_df_unwiped;
                self.generate_gated(require_operational, output, body, None, out)
            }
            fn reseed(&mut self, additional_input: &[u8]) {
                self.reseed_from_module(additional_input).unwrap();
            }
            fn set_reseed_due(&mut self) {
                self.set_reseed_counter(RESEED_INTERVAL);
            }
        }
    };
}

hash_family_generator!(HmacDrbgSha256);
hash_family_generator!(HmacDrbgSha384);
hash_family_generator!(HmacDrbgSha512);
hash_family_generator!(HashDrbgSha256);
hash_family_generator!(HashDrbgSha384);
hash_family_generator!(HashDrbgSha512);
ctr_generator!(CtrDrbgAes128);
ctr_generator!(CtrDrbgAes192);
ctr_generator!(CtrDrbgAes256);

/// Runs `$check` for each of the nine types.
macro_rules! each_type {
    ($check:ident) => {
        $check::<HmacDrbgSha256>("HMAC_DRBG SHA-256");
        $check::<HmacDrbgSha384>("HMAC_DRBG SHA-384");
        $check::<HmacDrbgSha512>("HMAC_DRBG SHA-512");
        $check::<HashDrbgSha256>("Hash_DRBG SHA-256");
        $check::<HashDrbgSha384>("Hash_DRBG SHA-384");
        $check::<HashDrbgSha512>("Hash_DRBG SHA-512");
        $check::<CtrDrbgAes128>("CTR_DRBG AES-128");
        $check::<CtrDrbgAes192>("CTR_DRBG AES-192");
        $check::<CtrDrbgAes256>("CTR_DRBG AES-256");
    };
}

fn empty_is_null<G: Generator>(name: &str) {
    let mut empty = G::from_module();
    let mut null = G::from_module();
    let mut first_null = [0u8; 48];
    for call in 0..2 {
        let mut a = [0u8; 48];
        let mut b = [0u8; 48];
        empty.generate_bytes(Some(&[]), &mut a).unwrap();
        null.generate_bytes(None, &mut b).unwrap();
        assert_eq!(a, b, "{name}: output {call}");
        if call == 0 {
            first_null = b;
        }
    }
    // Control: one byte of additional input changes the output.
    let mut one = G::from_module();
    let mut c = [0u8; 48];
    one.generate_bytes(Some(&[0x00]), &mut c).unwrap();
    assert_ne!(c, first_null, "{name}: one byte of additional input");
}

/// SP 800-90A Rev. 1 §10.1.1.4, §10.1.2.2, §10.2.1.5.2: an additional input
/// of length zero is the Null input, on the first call and the next.
#[test]
fn empty_additional_input_is_null() {
    let _serial = seeded_module();
    each_type!(empty_is_null);
    seam::clear_all();
}

fn auto_reseed_takes_input<G: Generator>(name: &str) {
    let input = [0x6Bu8; 24];
    let mut auto = G::from_module();
    auto.set_reseed_due();
    let before = seam::draw_count();
    let mut out = [0u8; 48];
    auto.generate_bytes(Some(&input), &mut out).unwrap();
    assert_eq!(
        seam::draw_count(),
        before + 1,
        "{name}: no automatic reseed"
    );

    let mut explicit = G::from_module();
    explicit.reseed(&input);
    let mut expected = [0u8; 48];
    explicit.generate_bytes(None, &mut expected).unwrap();
    assert_eq!(out, expected, "{name}");

    // Control: a reseed with none followed by a generate with the input.
    let mut swapped = G::from_module();
    swapped.reseed(&[]);
    let mut other = [0u8; 48];
    swapped.generate_bytes(Some(&input), &mut other).unwrap();
    assert_ne!(out, other, "{name}: control");
}

/// SP 800-90A Rev. 1 §9.3.2: the automatic reseed takes the caller's
/// additional input, and the generate that follows takes none.
#[test]
fn auto_reseed_uses_additional_input() {
    let _serial = seeded_module();
    each_type!(auto_reseed_takes_input);
    seam::clear_all();
}

fn limit_checked_first<G: Generator>(name: &str) {
    let max = G::MAX_ADDITIONAL_INPUT;
    let long = [0x11u8; 1024];
    for due in [false, true] {
        let mut drbg = G::from_module();
        let mut twin = G::from_module();
        if due {
            drbg.set_reseed_due();
            twin.set_reseed_due();
        }
        let before = seam::draw_count();
        let mut out = [0xA5u8; 32];
        assert_eq!(
            drbg.generate_bytes(Some(&long[..=max]), &mut out),
            Err(DrbgError::InputTooLong),
            "{name}, reseed due {due}"
        );
        assert_eq!(seam::draw_count(), before, "{name}, reseed due {due}");
        assert_eq!(out, [0u8; 32], "{name}, reseed due {due}");

        // The limit itself is accepted, and the refusal changed nothing:
        // the refused instance and its twin give the same output.
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        drbg.generate_bytes(Some(&long[..max]), &mut a).unwrap();
        twin.generate_bytes(Some(&long[..max]), &mut b).unwrap();
        assert_eq!(a, b, "{name}, reseed due {due}");
        let reseeds = if due { 2 } else { 0 };
        assert_eq!(
            seam::draw_count(),
            before + reseeds,
            "{name}, reseed due {due}"
        );
    }
}

/// SP 800-90A Rev. 1 §9.3.1 step 2: an additional input longer than
/// `MAX_MODULE_ADDITIONAL_INPUT` is refused before any draw or state change,
/// whether or not a reseed is due.
#[test]
fn additional_input_limit() {
    let _serial = seeded_module();
    assert_eq!(HmacDrbgSha256::MAX_ADDITIONAL_INPUT, 736);
    assert_eq!(HmacDrbgSha384::MAX_ADDITIONAL_INPUT, 736);
    assert_eq!(HmacDrbgSha512::MAX_ADDITIONAL_INPUT, 736);
    assert_eq!(HashDrbgSha256::MAX_ADDITIONAL_INPUT, 680);
    assert_eq!(HashDrbgSha384::MAX_ADDITIONAL_INPUT, 624);
    assert_eq!(HashDrbgSha512::MAX_ADDITIONAL_INPUT, 624);
    assert_eq!(CtrDrbgAes128::MAX_ADDITIONAL_INPUT, 160);
    assert_eq!(CtrDrbgAes192::MAX_ADDITIONAL_INPUT, 160);
    assert_eq!(CtrDrbgAes256::MAX_ADDITIONAL_INPUT, 160);
    each_type!(limit_checked_first);
    seam::clear_all();
}

fn rechecks_after_last_block<G: Generator>(name: &str) {
    let mut failed = G::from_module();
    let mut control = G::from_module();
    let mut out = [0xA5u8; 48];
    let result = failed.generate_module_fails(&mut out);
    assert!(
        matches!(result, Err(DrbgError::Module(Error::NotOperational { .. }))),
        "{name}: {result:?}"
    );
    assert_eq!(out, [0u8; 48], "{name}");

    // Control: without the fault the output is returned.
    let mut first = [0xA5u8; 48];
    control.generate_bytes(None, &mut first).unwrap();
    assert_ne!(first, [0u8; 48], "{name}: control");
    assert_ne!(first, [0xA5u8; 48], "{name}: control");

    // The check came after the final state update: the refused call left
    // the state where the successful one did.
    let mut a = [0u8; 48];
    let mut b = [0u8; 48];
    failed.generate_bytes(None, &mut a).unwrap();
    control.generate_bytes(None, &mut b).unwrap();
    assert_eq!(a, b, "{name}: state after the refused call");
}

/// ISO/IEC 19790 §7.3.3 b): a generate reads the module state again after
/// its last computation and returns no output once the module has failed.
#[test]
fn generate_rechecks_after_last_block() {
    let _serial = seeded_module();
    each_type!(rechecks_after_last_block);
    seam::clear_all();
}
