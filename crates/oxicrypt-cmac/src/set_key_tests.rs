//! The states a [`CmacKey`] passes through: empty, set, refused and failed.
//!
//! The tests named `set_key_states_*` read the bytes of the schedule, K1
//! and K2 where the key lies, through the seam the `fault-injection`
//! feature of `oxicrypt-aes` provides. `set_key_states_in_process` and
//! `empty_key_refused` leave the module `Operational`, so they run in one
//! process and under Miri. The others enter a one-way state and run through
//! `isolated`, which starts a process and so cannot run under Miri.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use crate::test_support::start_module;
use crate::{CmacKey, cmac, cmac_verify};
use oxicrypt_aes::ModeError;
use oxicrypt_module::Error;

/// [`cmac()`] and [`cmac_verify()`] refuse a key that is not set with
/// `InvalidInput`, on an empty message and with an empty MAC too, and write
/// nothing.
#[test]
fn empty_key_refused() {
    const SENTINEL: u8 = 0xa5;
    start_module();
    let refused = Err(ModeError::Module(Error::InvalidInput));
    let key = CmacKey::new();
    assert_eq!(key.mac_len(), 0);
    for message in [&b""[..], b"message"] {
        for mac_len in [0, 16] {
            let mut mac = [SENTINEL; 16];
            assert_eq!(cmac(&key, message, &mut mac[..mac_len]), refused);
            assert_eq!(mac, [SENTINEL; 16]);
            assert_eq!(cmac_verify(&key, message, &mac[..mac_len]), refused);
        }
    }
}

/// What the tests observe of a key being set, per thread.
#[cfg(feature = "fault-injection")]
pub(crate) mod setting {
    use core::cell::Cell;

    use crate::CmacKey;

    std::thread_local! {
        static CLEARED: Cell<Option<bool>> = const { Cell::new(None) };
        static FAIL: Cell<bool> = const { Cell::new(false) };
    }

    /// Called between the wipe of the old key and the derivation of the new
    /// one.
    pub(crate) fn cleared(key: &CmacKey) {
        CLEARED.set(Some(key.is_zero()));
    }

    /// Called between the derivation of the subkeys and the second read of
    /// the module state.
    pub(crate) fn derived() {
        if FAIL.take() {
            oxicrypt_module::enter_error_state("failure injected after the subkeys");
        }
    }

    /// Whether the schedule, K1 and K2 were zero when the last derivation
    /// on this thread began, or `None` when none began since the last call.
    pub(super) fn take_cleared() -> Option<bool> {
        CLEARED.take()
    }

    /// Puts the module into its error state at the end of the next
    /// derivation on this thread, before the state is read again.
    pub(super) fn fail_next() {
        FAIL.set(true);
    }
}

#[cfg(feature = "fault-injection")]
mod states {
    use super::setting;
    use crate::test_support::{UNSIGNED_TEST_BINARY, isolated, start_module};
    use crate::{CmacKey, cmac};
    use oxicrypt_module::{
        AlgorithmProfile, Error, KatEntry, SelfTestFailure, State, initialize_with_profile,
        initialize_with_tests, state,
    };
    use std::vec::Vec;

    /// The key set first: AES-256, which every profile permits.
    const FIRST: [u8; 32] = [0x71; 32];
    const FIRST_MAC_LEN: usize = 12;
    /// The key set second, of the same size.
    const SECOND: [u8; 32] = [0x2c; 32];
    /// An AES-128 key, which the CNSA 2.0 profile refuses.
    const KEY128: [u8; 16] = [0x2b; 16];
    const FAILED: Error = Error::NotOperational {
        current: State::Error,
    };

    fn mac(key: &CmacKey) -> Vec<u8> {
        let mut out = std::vec![0u8; key.mac_len()];
        cmac(key, b"message", &mut out).unwrap();
        out
    }

    fn assert_empty(key: &CmacKey) {
        assert!(key.is_zero(), "an empty key holds key material");
        assert_eq!(key.mac_len(), 0);
    }

    fn set_first(key: &mut CmacKey) {
        key.set_key(&FIRST, FIRST_MAC_LEN).unwrap();
        assert!(!key.is_zero());
    }

    /// Each argument refusal leaves the key as it was, and a second key is
    /// derived only once the first one's bytes are zero.
    #[test]
    fn set_key_states_in_process() {
        start_module();
        let mut key = CmacKey::new();
        assert_empty(&key);
        assert_eq!(key.set_key(&[0x2c; 15], 16), Err(Error::InvalidInput));
        assert_empty(&key);

        set_first(&mut key);
        let (k1, k2) = (*key.subkeys().0, *key.subkeys().1);
        let first = mac(&key);
        for (key_len, mac_len) in [
            (0, 16),
            (15, 16),
            (17, 16),
            (31, 16),
            (33, 16),
            (32, 0),
            (32, 7),
            (32, 17),
        ] {
            assert_eq!(
                key.set_key(&[0x2c; 33][..key_len], mac_len),
                Err(Error::InvalidInput)
            );
            assert_eq!(key.mac_len(), FIRST_MAC_LEN, "{key_len}, {mac_len}");
            assert_eq!(key.subkeys(), (&k1, &k2), "{key_len}, {mac_len}");
            assert_eq!(mac(&key), first, "{key_len}, {mac_len}");
        }

        let _ = setting::take_cleared();
        key.set_key(&KEY128, 16).unwrap();
        assert_eq!(
            setting::take_cleared(),
            Some(true),
            "the old key was not zeroized before the derivation"
        );
        assert_eq!(key.mac_len(), 16);
        let mut fresh = CmacKey::new();
        fresh.set_key(&KEY128, 16).unwrap();
        assert_eq!(mac(&key), mac(&fresh));
    }

    /// The profile refuses before the MAC length is checked, and changes
    /// nothing.
    #[test]
    fn set_key_states_profile_refused() {
        isolated(
            "set_key_tests::states::set_key_states_profile_refused",
            &["cnsa2"],
            |_| {
                initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2)
                    .unwrap();
                let mut key = CmacKey::new();
                set_first(&mut key);
                let (k1, k2) = (*key.subkeys().0, *key.subkeys().1);
                let first = mac(&key);
                for mac_len in [16, 7] {
                    let refusal = key.set_key(&KEY128, mac_len);
                    assert!(
                        matches!(refusal, Err(Error::AlgorithmRestricted { .. })),
                        "{refusal:?}"
                    );
                    assert_eq!(key.mac_len(), FIRST_MAC_LEN);
                    assert_eq!(key.subkeys(), (&k1, &k2), "{mac_len}");
                    assert_eq!(mac(&key), first);
                }
            },
        );
    }

    /// A module failure after the expansion, and one after the subkeys,
    /// each leave the key empty with every byte zero. The opening state
    /// check then refuses a key that is set, before any other check, and
    /// changes nothing.
    #[test]
    fn set_key_states_module_failed() {
        isolated(
            "set_key_tests::states::set_key_states_module_failed",
            &["after the expansion", "after the subkeys"],
            |setting| {
                start_module();
                let (mut key, mut live) = (CmacKey::new(), CmacKey::new());
                set_first(&mut key);
                set_first(&mut live);
                if setting == "after the expansion" {
                    crate::seam::error_after_next_expansion();
                } else {
                    setting::fail_next();
                }
                assert_eq!(key.set_key(&SECOND, 16), Err(FAILED), "{setting}");
                assert_eq!(state(), State::Error);
                assert_empty(&key);

                let (k1, k2) = (*live.subkeys().0, *live.subkeys().1);
                for (bytes, mac_len) in [(&SECOND[..], 16), (&SECOND[..15], 16), (&SECOND[..], 7)] {
                    assert_eq!(live.set_key(bytes, mac_len), Err(FAILED));
                    assert_eq!(live.mac_len(), FIRST_MAC_LEN);
                    assert_eq!(live.subkeys(), (&k1, &k2));
                    assert!(!live.is_zero());
                }
            },
        );
    }

    /// Sets a key during the self-tests through the crate-private form:
    /// admitted on the thread that runs them, refused on another, and left
    /// empty when the module fails before the second read of its state. The
    /// public setter is refused there.
    fn ungated_during_self_tests() -> Result<(), SelfTestFailure> {
        let self_test = Err(Error::NotOperational {
            current: State::SelfTest,
        });
        let mut key = CmacKey::new();
        assert_eq!(key.set_key(&FIRST, 16), self_test);
        assert_eq!(key.set_key_ungated(&FIRST, 16), Ok(()));
        assert!(!key.is_zero());

        let elsewhere = std::thread::spawn(|| {
            let mut key = CmacKey::new();
            let result = key.set_key_ungated(&FIRST, 16);
            assert_empty(&key);
            result
        });
        assert_eq!(elsewhere.join().unwrap(), self_test);

        setting::fail_next();
        assert_eq!(key.set_key_ungated(&SECOND, 16), Err(FAILED));
        assert_empty(&key);
        // The opening state check comes before the check of the length.
        assert_eq!(key.set_key_ungated(&SECOND[..15], 16), Err(FAILED));
        Err(SelfTestFailure)
    }

    #[test]
    fn set_key_states_self_test_admission() {
        isolated(
            "set_key_tests::states::set_key_states_self_test_admission",
            &["self-test"],
            |_| {
                let test = "CmacKey admission";
                let probe = [KatEntry {
                    name: test,
                    run: ungated_during_self_tests,
                }];
                // The name shows that the probe ran: an initialisation that
                // fails before it names another test.
                assert_eq!(
                    initialize_with_tests(UNSIGNED_TEST_BINARY, &probe),
                    Err(Error::SelfTestFailed { test })
                );
                assert_eq!(state(), State::Error);
            },
        );
    }
}
