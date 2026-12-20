//! The states a key type passes through: empty, set, refused and failed.
//!
//! Every setter of every key type runs through the same checks, which read
//! the schedule's bytes where the key lies. The tests named
//! `*_in_process` and `empty_key_refused` start the module and leave it `Operational`, so they run
//! together in one process and under Miri. The others enter a one-way state
//! and run through [`isolated`], which starts a process and so cannot run
//! under Miri.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::sync::atomic::Ordering;
use std::vec::Vec;

use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, Rbg, RbgError, SelfTestFailure, State, enter_error_state,
    initialize_with_profile, initialize_with_tests, state,
};

use crate::block::KeySchedule;
use crate::observe::setting;
use crate::seam::{FailurePoint, fail_at};
use crate::test_support::{FAILED, UNSIGNED_TEST_BINARY, isolated, start_module};
use crate::{
    CbcKey, CcmKey, CtrKey, EcbKey, GcmKey, KwKey, ModeError, cbc_decrypt, cbc_encrypt,
    ccm_decrypt, ccm_encrypt, ctr, ecb_decrypt, ecb_encrypt, gcm_decrypt, gcm_encrypt, kw_unwrap,
    kw_unwrap_inverse, kw_wrap, kw_wrap_inverse, kwp_unwrap, kwp_unwrap_inverse, kwp_wrap,
    kwp_wrap_inverse,
};

/// The key set first: AES-256, which every profile permits.
const FIRST: [u8; 32] = [0x71; 32];
/// The key set second, of the same size.
const SECOND: [u8; 32] = [0x2c; 32];
/// An AES-128 key, which the CNSA 2.0 profile refuses in every mode.
const KEY128: [u8; 16] = [0x2b; 16];
const PT: [u8; 32] = [0x99; 32];
/// Marks an output buffer that nothing wrote to.
const SENTINEL: u8 = 0xa5;

/// A generator of one fixed byte value, reporting 256 bits.
pub(crate) struct FixedRbg;

impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for FixedRbg {}

impl Rbg for FixedRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        out.fill(0x5a);
        Ok(())
    }

    fn strength_bits(&self) -> u32 {
        256
    }
}

/// What the checks read of a key type.
trait KeyType: Default {
    /// Whether the setter applies an algorithm profile.
    const PROFILE_GATED: bool = true;

    fn schedule(&self) -> &KeySchedule;

    /// Sets [`FIRST`] with settings that differ from those of every call in
    /// the setter tables, so a refused call that writes one shows.
    fn set_first(&mut self) -> Result<(), Error>;

    /// The values the key holds beside its schedule.
    fn settings(&self) -> Vec<u64> {
        Vec::new()
    }

    /// One encryption of [`PT`] under the key.
    fn encrypt(&self) -> Result<Vec<u8>, ModeError>;
}

impl KeyType for EcbKey {
    const PROFILE_GATED: bool = false;

    fn schedule(&self) -> &KeySchedule {
        &self.schedule
    }

    fn set_first(&mut self) -> Result<(), Error> {
        self.set_key(&FIRST)
    }

    /// Through the block cipher, which applies no profile.
    fn encrypt(&self) -> Result<Vec<u8>, ModeError> {
        let mut block = [0x99u8; 16];
        self.encrypt_block(&mut block)?;
        Ok(block.to_vec())
    }
}

impl KeyType for CbcKey {
    fn schedule(&self) -> &KeySchedule {
        &self.schedule
    }

    fn set_first(&mut self) -> Result<(), Error> {
        self.set_key(&FIRST)
    }

    fn encrypt(&self) -> Result<Vec<u8>, ModeError> {
        let mut ct = [0u8; 32];
        cbc_encrypt(self, &[0x0f; 16], &PT, &mut ct)?;
        Ok(ct.to_vec())
    }
}

impl KeyType for CtrKey {
    fn schedule(&self) -> &KeySchedule {
        &self.schedule
    }

    fn set_first(&mut self) -> Result<(), Error> {
        self.set_key(&FIRST)
    }

    fn encrypt(&self) -> Result<Vec<u8>, ModeError> {
        let mut ct = [0u8; 32];
        ctr(self, &[0xf0; 16], &PT, &mut ct)?;
        Ok(ct.to_vec())
    }
}

impl KeyType for KwKey {
    fn schedule(&self) -> &KeySchedule {
        &self.schedule
    }

    fn set_first(&mut self) -> Result<(), Error> {
        self.set_key(&FIRST)
    }

    fn encrypt(&self) -> Result<Vec<u8>, ModeError> {
        let mut ct = [0u8; 40];
        kw_wrap(self, &PT, &mut ct)?;
        Ok(ct.to_vec())
    }
}

impl KeyType for GcmKey {
    fn schedule(&self) -> &KeySchedule {
        &self.schedule
    }

    /// With a limit of 1000 and a count of 1.
    fn set_first(&mut self) -> Result<(), Error> {
        self.set_key_with_limit(&FIRST, 1000)?;
        self.encrypt().unwrap();
        assert_eq!(self.settings(), [1, 1000]);
        Ok(())
    }

    fn settings(&self) -> Vec<u64> {
        assert_eq!(self.invocations(), self.invocations.load(Ordering::Relaxed));
        std::vec![self.invocations(), self.limit]
    }

    fn encrypt(&self) -> Result<Vec<u8>, ModeError> {
        let mut ct = [0u8; 32];
        let sealed = gcm_encrypt(self, &mut FixedRbg, b"aad", &PT, &mut ct)?;
        Ok([&ct[..], &sealed.tag].concat())
    }
}

impl KeyType for CcmKey {
    fn schedule(&self) -> &KeySchedule {
        &self.schedule
    }

    /// With a tag length of 8 and a count of 5.
    fn set_first(&mut self) -> Result<(), Error> {
        self.set_key_with_count(&FIRST, 8, 5)
    }

    fn settings(&self) -> Vec<u64> {
        std::vec![self.invocations(), self.tag_len() as u64]
    }

    fn encrypt(&self) -> Result<Vec<u8>, ModeError> {
        let mut ct = [0u8; 32];
        let mut tag = std::vec![0u8; self.tag_len()];
        ccm_encrypt(self, &[0x1c; 13], b"aad", &PT, &mut ct, &mut tag)?;
        Ok([&ct[..], &tag].concat())
    }
}

/// One setter of `K`, with any parameter beside the key fixed.
struct Setter<K: 'static> {
    name: &'static str,
    set: fn(&mut K, &[u8]) -> Result<(), Error>,
    /// [`KeyType::settings`] after a successful call.
    settings: &'static [u64],
    /// Calls with a parameter other than the key out of range.
    refused: &'static [Refused<K>],
}

/// A call that sets the given key with another parameter out of range.
type Refused<K> = fn(&mut K, &[u8]) -> Result<(), Error>;

const ECB: Setter<EcbKey> = Setter {
    name: "EcbKey::set_key",
    set: EcbKey::set_key,
    settings: &[],
    refused: &[],
};
const CBC: Setter<CbcKey> = Setter {
    name: "CbcKey::set_key",
    set: CbcKey::set_key,
    settings: &[],
    refused: &[],
};
const CTR: Setter<CtrKey> = Setter {
    name: "CtrKey::set_key",
    set: CtrKey::set_key,
    settings: &[],
    refused: &[],
};
const KW: Setter<KwKey> = Setter {
    name: "KwKey::set_key",
    set: KwKey::set_key,
    settings: &[],
    refused: &[],
};
const GCM: [Setter<GcmKey>; 3] = [
    Setter {
        name: "GcmKey::set_key",
        set: GcmKey::set_key,
        settings: &[0, 1 << 32],
        refused: &[],
    },
    Setter {
        name: "GcmKey::set_key_with_count",
        set: |k, key| k.set_key_with_count(key, 7),
        settings: &[7, 1 << 32],
        refused: &[|k, key| k.set_key_with_count(key, (1 << 32) + 1)],
    },
    Setter {
        name: "GcmKey::set_key_with_limit",
        set: |k, key| k.set_key_with_limit(key, 600),
        settings: &[0, 600],
        refused: &[
            |k, key| k.set_key_with_limit(key, 0),
            |k, key| k.set_key_with_limit(key, (1 << 32) + 1),
        ],
    },
];
const CCM: [Setter<CcmKey>; 2] = [
    Setter {
        name: "CcmKey::set_key",
        set: |k, key| k.set_key(key, 12),
        settings: &[0, 12],
        refused: &[|k, key| k.set_key(key, 7)],
    },
    Setter {
        name: "CcmKey::set_key_with_count",
        set: |k, key| k.set_key_with_count(key, 14, 9),
        settings: &[9, 14],
        refused: &[
            |k, key| k.set_key_with_count(key, 7, 9),
            |k, key| k.set_key_with_count(key, 14, (1 << 61) + 1),
        ],
    },
];

/// The setters, by name, for a test that takes one per process.
const SETTER_NAMES: [&str; 9] = [
    ECB.name,
    CBC.name,
    CTR.name,
    KW.name,
    GCM[0].name,
    GCM[1].name,
    GCM[2].name,
    CCM[0].name,
    CCM[1].name,
];

/// A check that applies to every setter of every key type.
trait Check {
    fn run<K: KeyType>(&self, setter: &Setter<K>);
}

fn for_every_setter(check: &impl Check) {
    check.run(&ECB);
    check.run(&CBC);
    check.run(&CTR);
    check.run(&KW);
    for setter in &GCM {
        check.run(setter);
    }
    for setter in &CCM {
        check.run(setter);
    }
}

fn assert_empty<K: KeyType>(key: &K, name: &str) {
    assert!(
        key.schedule().bytes().iter().all(|&b| b == 0),
        "{name}: an empty key holds schedule bytes"
    );
    assert_eq!(key.schedule().round_keys(), Err(Error::InvalidInput));
    assert!(
        key.settings().iter().all(|&v| v == 0),
        "{name}: an empty key reads {:?}",
        key.settings()
    );
}

/// Calls `refuse` on `key`, which holds a key, and checks that it returned
/// `expected` and changed nothing the key holds.
fn assert_unchanged<K: KeyType>(
    key: &mut K,
    name: &str,
    expected: Error,
    refuse: impl FnOnce(&mut K) -> Result<(), Error>,
) {
    let (bytes, settings) = (*key.schedule().bytes(), key.settings());
    assert!(bytes.iter().any(|&b| b != 0), "{name}: no key is set");
    assert_eq!(refuse(key), Err(expected), "{name}");
    assert_eq!(key.settings(), settings, "{name}: a refusal changed these");
    assert_eq!(*key.schedule().bytes(), bytes, "{name}");
    assert!(key.schedule().round_keys().is_ok(), "{name}");
}

/// In-process checks of one setter: the empty key, each argument refusal,
/// and the wipe between two keys.
struct Arguments;

impl Check for Arguments {
    fn run<K: KeyType>(&self, setter: &Setter<K>) {
        let name = setter.name;
        let mut key = K::default();
        assert_empty(&key, name);
        // An empty key stays empty on a refusal.
        assert_eq!(
            (setter.set)(&mut key, &[0x2c; 15]),
            Err(Error::InvalidInput)
        );
        assert_empty(&key, name);

        (setter.set)(&mut key, &FIRST).unwrap();
        assert_eq!(key.settings(), setter.settings, "{name}");

        key.set_first().unwrap();
        let first = key.encrypt().unwrap();
        for len in [0, 15, 17, 31, 33] {
            assert_unchanged(&mut key, name, Error::InvalidInput, |k| {
                (setter.set)(k, &[0x2c; 33][..len])
            });
            assert_eq!(key.encrypt().unwrap(), first, "{name}: the key changed");
        }
        for refused in setter.refused {
            assert_unchanged(&mut key, name, Error::InvalidInput, |k| refused(k, &SECOND));
            assert_eq!(key.encrypt().unwrap(), first, "{name}: the key changed");
        }

        // A shorter key follows a longer one, so bytes of the old schedule
        // past the end of the new one show too.
        let _ = setting::take_cleared();
        (setter.set)(&mut key, &KEY128).unwrap();
        assert_eq!(
            setting::take_cleared(),
            Some(true),
            "{name}: the old schedule was not zeroized before the expansion"
        );
        assert!(key.schedule().bytes()[16 * 11..].iter().all(|&b| b == 0));
        assert_eq!(key.settings(), setter.settings, "{name}");
        let mut fresh = K::default();
        (setter.set)(&mut fresh, &KEY128).unwrap();
        assert_eq!(key.encrypt().unwrap(), fresh.encrypt().unwrap(), "{name}");
        assert_ne!(key.encrypt().unwrap(), first, "{name}: the old key remains");
    }
}

#[test]
fn set_key_states_in_process() {
    start_module();
    for_every_setter(&Arguments);
}

/// The profile refusal, which comes before the checks of the other
/// parameters.
struct Profile;

impl Check for Profile {
    fn run<K: KeyType>(&self, setter: &Setter<K>) {
        let name = setter.name;
        let mut key = K::default();
        key.set_first().unwrap();
        let first = key.encrypt().unwrap();
        if !K::PROFILE_GATED {
            assert_eq!((setter.set)(&mut key, &KEY128), Ok(()), "{name}");
            return;
        }
        for call in [setter.set].iter().chain(setter.refused) {
            let before = (*key.schedule().bytes(), key.settings());
            let refusal = call(&mut key, &KEY128);
            assert!(
                matches!(refusal, Err(Error::AlgorithmRestricted { .. })),
                "{name}: {refusal:?}"
            );
            assert_eq!((*key.schedule().bytes(), key.settings()), before, "{name}");
            assert_eq!(key.encrypt().unwrap(), first, "{name}: the key changed");
        }
    }
}

#[test]
fn set_key_states_profile_refused() {
    isolated(
        "set_key_tests::set_key_states_profile_refused",
        &["cnsa2"],
        |_| {
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
            for_every_setter(&Profile);
        },
    );
}

/// The named setter's failed derivation: the module fails once the schedule
/// is expanded, and the key is left empty. The opening state check then
/// refuses a key that is set, before any other check, and changes nothing.
struct Failure<'a>(&'a str);

impl Check for Failure<'_> {
    fn run<K: KeyType>(&self, setter: &Setter<K>) {
        let name = setter.name;
        if name != self.0 {
            return;
        }
        let (mut key, mut live) = (K::default(), K::default());
        (setter.set)(&mut key, &FIRST).unwrap();
        live.set_first().unwrap();

        fail_at(FailurePoint::KeyExpanded, 0);
        assert_eq!((setter.set)(&mut key, &SECOND), Err(FAILED), "{name}");
        assert_eq!(state(), State::Error);
        assert_empty(&key, name);

        for call in [setter.set].iter().chain(setter.refused) {
            assert_unchanged(&mut live, name, FAILED, |k| call(k, &SECOND));
            assert_unchanged(&mut live, name, FAILED, |k| call(k, &[0x2c; 15]));
        }
    }
}

#[test]
fn set_key_states_module_failed() {
    isolated(
        "set_key_tests::set_key_states_module_failed",
        &SETTER_NAMES,
        |name| {
            start_module();
            for_every_setter(&Failure(name));
            assert_eq!(state(), State::Error, "no setter is named {name}");
        },
    );
}

/// Every mode function refuses a key that is not set with `InvalidInput`,
/// whatever the length of its input, and writes nothing.
#[test]
fn empty_key_refused() {
    start_module();
    let refused = Err(ModeError::Module(Error::InvalidInput));
    let (ecb, cbc, ctr_key) = (EcbKey::new(), CbcKey::new(), CtrKey::new());
    let (gcm, ccm, kw) = (GcmKey::new(), CcmKey::new(), KwKey::new());
    let block = [0x0fu8; 16];
    let tag = [0x0eu8; 16];
    for len in [0, 32] {
        let input = &PT[..len];
        let mut tag_out = [SENTINEL; 16];
        let mut out = [SENTINEL; 32];
        let out = &mut out[..len];
        // A wrap is 8 bytes longer than its plaintext.
        let (mut wrap_out, wrap_in) = ([SENTINEL; 40], [0x99u8; 40]);
        let wrap_out = &mut wrap_out[..len + 8];
        let wrap_in = &wrap_in[..len + 8];
        let results = [
            ("ecb_encrypt", ecb_encrypt(&ecb, input, out)),
            ("ecb_decrypt", ecb_decrypt(&ecb, input, out)),
            ("cbc_encrypt", cbc_encrypt(&cbc, &block, input, out)),
            ("cbc_decrypt", cbc_decrypt(&cbc, &block, input, out)),
            ("ctr", ctr(&ctr_key, &block, input, out)),
            (
                "gcm_encrypt",
                gcm_encrypt(&gcm, &mut FixedRbg, b"", input, out).map(|_| ()),
            ),
            (
                "gcm_decrypt",
                gcm_decrypt(&gcm, &block[..12], b"", input, &tag, out),
            ),
            (
                "ccm_encrypt",
                ccm_encrypt(&ccm, &block[..13], b"", input, out, &mut tag_out),
            ),
            (
                "ccm_decrypt",
                ccm_decrypt(&ccm, &block[..13], b"", input, &tag, out),
            ),
            ("kw_wrap", kw_wrap(&kw, input, wrap_out)),
            ("kw_unwrap", kw_unwrap(&kw, wrap_in, out)),
            ("kw_wrap_inverse", kw_wrap_inverse(&kw, input, wrap_out)),
            ("kw_unwrap_inverse", kw_unwrap_inverse(&kw, wrap_in, out)),
            ("kwp_wrap", kwp_wrap(&kw, input, wrap_out).map(|_| ())),
            ("kwp_unwrap", kwp_unwrap(&kw, wrap_in, out).map(|_| ())),
            (
                "kwp_wrap_inverse",
                kwp_wrap_inverse(&kw, input, wrap_out).map(|_| ()),
            ),
            (
                "kwp_unwrap_inverse",
                kwp_unwrap_inverse(&kw, wrap_in, out).map(|_| ()),
            ),
        ];
        for (name, result) in results {
            assert_eq!(result, refused, "{name}, {len} bytes");
        }
        assert!(out.iter().all(|&b| b == SENTINEL), "{len} bytes");
        assert!(wrap_out.iter().all(|&b| b == SENTINEL), "{len} bytes");
        assert_eq!(tag_out, [SENTINEL; 16], "{len} bytes");
    }
    assert_eq!((gcm.invocations(), ccm.invocations()), (0, 0));
}

/// Sets an `EcbKey` during the self-tests: admitted on the thread that runs
/// them, refused on another, and left empty when the module fails before
/// the second read of its state.
fn admission_during_self_tests() -> Result<(), SelfTestFailure> {
    assert_eq!(state(), State::SelfTest);
    let mut key = EcbKey::new();
    assert_eq!(key.set_key(&FIRST), Ok(()));
    let mut block = [0u8; 16];
    assert_eq!(key.encrypt_block(&mut block), Ok(()));

    let elsewhere = std::thread::spawn(|| {
        let mut key = EcbKey::new();
        let result = key.set_key(&FIRST);
        assert_empty(&key, "another thread");
        result
    });
    assert_eq!(
        elsewhere.join().unwrap(),
        Err(Error::NotOperational {
            current: State::SelfTest
        })
    );

    fail_at(FailurePoint::KeyExpanded, 0);
    assert_eq!(key.set_key(&SECOND), Err(FAILED));
    assert_empty(&key, "EcbKey during the self-tests");
    Err(SelfTestFailure)
}

#[test]
fn ecb_key_self_test_admission() {
    isolated(
        "set_key_tests::ecb_key_self_test_admission",
        &["self-test"],
        |_| {
            let test = "EcbKey admission";
            let probe = [KatEntry {
                name: test,
                run: admission_during_self_tests,
            }];
            // The name shows that the probe ran: an initialisation that
            // fails before it names another test.
            assert_eq!(
                initialize_with_tests(UNSIGNED_TEST_BINARY, &probe),
                Err(Error::SelfTestFailed { test })
            );
            assert_eq!(state(), State::Error);

            let mut key = EcbKey::new();
            enter_error_state("already failed");
            assert_eq!(key.set_key(&FIRST), Err(FAILED));
        },
    );
}
