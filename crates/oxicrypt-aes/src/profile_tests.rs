//! The refusals of every function that checks a service: which service a
//! refusal by the algorithm profile names, that it comes before the lengths,
//! and that the state of the module comes before both.
//!
//! `aes_profile_tables_hold_every_checking_function` of `tools/doc-guard`
//! reads [`CHECKING_FUNCTIONS`] and holds it to the source.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::vec::Vec;

use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, Service, State, enter_error_state, initialize_with_profile,
    initialize_with_tests, require_allowed, require_self_test_started,
};

use crate::block::{KeySchedule, KeySize};
use crate::record_key::{Direction, RecordKey};
use crate::set_key_tests::FixedRbg;
use crate::test_support::{UNSIGNED_TEST_BINARY, isolated};
use crate::{
    CbcKey, CcmKey, CtrKey, EcbKey, GcmKey, KwKey, ModeError, Tls12RecordKey, Tls13RecordKey,
    XtsKey, cbc_decrypt, cbc_encrypt, ccm_decrypt, ccm_encrypt, ctr, ecb_decrypt, ecb_encrypt,
    gcm_decrypt, gcm_encrypt, kw_unwrap, kw_unwrap_inverse, kw_wrap, kw_wrap_inverse, kwp_unwrap,
    kwp_unwrap_inverse, kwp_wrap, kwp_wrap_inverse, xts_decrypt, xts_encrypt,
};

/// The key lengths of a mode in bytes and the service of each, AES-128
/// first.
type Services = &'static [(usize, Service)];

const ECB: Services = &[
    (16, Service::Aes128Ecb),
    (24, Service::Aes192Ecb),
    (32, Service::Aes256Ecb),
];
const CBC: Services = &[
    (16, Service::Aes128Cbc),
    (24, Service::Aes192Cbc),
    (32, Service::Aes256Cbc),
];
const CTR: Services = &[
    (16, Service::Aes128Ctr),
    (24, Service::Aes192Ctr),
    (32, Service::Aes256Ctr),
];
const GCM: Services = &[
    (16, Service::Aes128Gcm),
    (24, Service::Aes192Gcm),
    (32, Service::Aes256Gcm),
];
const CCM: Services = &[
    (16, Service::Aes128Ccm),
    (24, Service::Aes192Ccm),
    (32, Service::Aes256Ccm),
];
const KW: Services = &[
    (16, Service::Aes128Kw),
    (24, Service::Aes192Kw),
    (32, Service::Aes256Kw),
];
const KWP: Services = &[
    (16, Service::Aes128Kwp),
    (24, Service::Aes192Kwp),
    (32, Service::Aes256Kwp),
];
/// An XTS key holds two AES keys.
const XTS: Services = &[(32, Service::Aes128Xts), (64, Service::Aes256Xts)];
const TLS13: Services = &[(16, Service::Aes128GcmTls13), (32, Service::Aes256GcmTls13)];
const TLS12: Services = &[(16, Service::Aes128GcmTls12), (32, Service::Aes256GcmTls12)];

/// Calls one function with the key and the input given. A setter sets the
/// key in an empty one and takes no input. Any other function takes the key
/// set without the profile check, or not set when it has no bytes.
type Call = fn(&[u8], &[u8]) -> Result<(), ModeError>;

/// A function that checks a service.
struct CheckingFunction {
    name: &'static str,
    services: Services,
    call: Call,
}

impl CheckingFunction {
    fn is_setter(&self) -> bool {
        self.name.contains("::set_")
    }
}

const fn row(name: &'static str, services: Services, call: Call) -> CheckingFunction {
    CheckingFunction {
        name,
        services,
        call,
    }
}

const BLOCK: [u8; 16] = [0x0f; 16];
/// The inputs of a call: one that suits the outputs of
/// [`CHECKING_FUNCTIONS`], and one that is a byte longer, which every
/// function that is no setter refuses for a length. Neither is a TLS record.
const INPUTS: [&[u8]; 2] = [&[0x99; 32], &[0x99; 33]];

/// Sets `key` in `schedule` without any setter's gate. A key of no bytes
/// leaves it empty.
fn set_ungated(schedule: &mut KeySchedule, key: &[u8]) {
    if !key.is_empty() {
        let size = KeySize::of(key.len()).unwrap();
        schedule.set(key, size, require_self_test_started).unwrap();
    }
}

/// [`set_ungated`] for the schedule of a record key, which is then set for
/// `direction` by this process unless `key` has no bytes.
fn set_record_key_ungated<const IV: usize>(
    record_key: &mut RecordKey<IV>,
    direction: Direction,
    key: &[u8],
) {
    set_ungated(&mut record_key.schedule, key);
    if !key.is_empty() {
        record_key.direction = Some(direction);
        record_key.process = oxicrypt_platform::process_id();
    }
}

fn ecb(key: &[u8]) -> EcbKey {
    let mut k = EcbKey::new();
    set_ungated(&mut k.schedule, key);
    k
}

fn cbc(key: &[u8]) -> CbcKey {
    let mut k = CbcKey::new();
    set_ungated(&mut k.schedule, key);
    k
}

fn ctr_key(key: &[u8]) -> CtrKey {
    let mut k = CtrKey::new();
    set_ungated(&mut k.schedule, key);
    k
}

fn gcm(key: &[u8]) -> GcmKey {
    let mut k = GcmKey::new();
    set_ungated(&mut k.schedule, key);
    k.limit = 1;
    k
}

fn ccm(key: &[u8]) -> CcmKey {
    let mut k = CcmKey::new();
    set_ungated(&mut k.schedule, key);
    k.tag_len = 16;
    k
}

fn kw(key: &[u8]) -> KwKey {
    let mut k = KwKey::new();
    set_ungated(&mut k.schedule, key);
    k
}

fn xts(key: &[u8]) -> XtsKey {
    let mut k = XtsKey::new();
    let (data, tweak) = key.split_at(key.len() >> 1);
    set_ungated(&mut k.data, data);
    set_ungated(&mut k.tweak, tweak);
    k.data_unit_len = 32;
    k
}

/// Every function of the crate that checks a service, with the service of
/// each key length it takes.
const CHECKING_FUNCTIONS: [CheckingFunction; 37] = [
    row("CbcKey::set_key", CBC, |key, _| {
        CbcKey::new().set_key(key).map_err(ModeError::from)
    }),
    row("CtrKey::set_key", CTR, |key, _| {
        CtrKey::new().set_key(key).map_err(ModeError::from)
    }),
    row("GcmKey::set_key", GCM, |key, _| {
        GcmKey::new().set_key(key).map_err(ModeError::from)
    }),
    row("GcmKey::set_key_with_count", GCM, |key, _| {
        let set = GcmKey::new().set_key_with_count(key, 1);
        set.map_err(ModeError::from)
    }),
    row("GcmKey::set_key_with_limit", GCM, |key, _| {
        let set = GcmKey::new().set_key_with_limit(key, 1);
        set.map_err(ModeError::from)
    }),
    row("CcmKey::set_key", CCM, |key, _| {
        CcmKey::new().set_key(key, 16).map_err(ModeError::from)
    }),
    row("CcmKey::set_key_with_count", CCM, |key, _| {
        let set = CcmKey::new().set_key_with_count(key, 16, 1);
        set.map_err(ModeError::from)
    }),
    row("KwKey::set_key", KW, |key, _| {
        KwKey::new().set_key(key).map_err(ModeError::from)
    }),
    row("XtsKey::set_key", XTS, |key, _| {
        XtsKey::new().set_key(key, 32).map_err(ModeError::from)
    }),
    row("Tls13RecordKey::set_seal_key", TLS13, |key, _| {
        let set = Tls13RecordKey::new().set_seal_key(key, &[0; 12]);
        set.map_err(ModeError::from)
    }),
    row("Tls13RecordKey::set_open_key", TLS13, |key, _| {
        let set = Tls13RecordKey::new().set_open_key(key, &[0; 12]);
        set.map_err(ModeError::from)
    }),
    row("Tls13RecordKey::set_open_key_skipping", TLS13, |key, _| {
        let set = Tls13RecordKey::new().set_open_key_skipping(key, &[0; 12], 1);
        set.map_err(ModeError::from)
    }),
    row("Tls12RecordKey::set_seal_key", TLS12, |key, _| {
        let set = Tls12RecordKey::new().set_seal_key(key, &[0; 4]);
        set.map_err(ModeError::from)
    }),
    row("Tls12RecordKey::set_open_key", TLS12, |key, _| {
        let set = Tls12RecordKey::new().set_open_key(key, &[0; 4]);
        set.map_err(ModeError::from)
    }),
    row("ecb_encrypt", ECB, |key, input| {
        ecb_encrypt(&ecb(key), input, &mut [0; 32])
    }),
    row("ecb_decrypt", ECB, |key, input| {
        ecb_decrypt(&ecb(key), input, &mut [0; 32])
    }),
    row("cbc_encrypt", CBC, |key, input| {
        cbc_encrypt(&cbc(key), &BLOCK, input, &mut [0; 32])
    }),
    row("cbc_decrypt", CBC, |key, input| {
        cbc_decrypt(&cbc(key), &BLOCK, input, &mut [0; 32])
    }),
    row("ctr", CTR, |key, input| {
        ctr(&ctr_key(key), &BLOCK, input, &mut [0; 32])
    }),
    row("gcm_encrypt", GCM, |key, input| {
        gcm_encrypt(&gcm(key), &mut FixedRbg, b"", input, &mut [0; 32]).map(drop)
    }),
    row("gcm_decrypt", GCM, |key, input| {
        gcm_decrypt(&gcm(key), &[0; 12], b"", input, &BLOCK, &mut [0; 32])
    }),
    row("ccm_encrypt", CCM, |key, input| {
        let (mut out, mut tag) = ([0; 32], [0; 16]);
        ccm_encrypt(&ccm(key), &[0; 13], b"", input, &mut out, &mut tag)
    }),
    row("ccm_decrypt", CCM, |key, input| {
        ccm_decrypt(&ccm(key), &[0; 13], b"", input, &BLOCK, &mut [0; 32])
    }),
    row("kw_wrap", KW, |key, input| {
        kw_wrap(&kw(key), input, &mut [0; 40])
    }),
    row("kw_unwrap", KW, |key, input| {
        kw_unwrap(&kw(key), input, &mut [0; 24])
    }),
    row("kw_wrap_inverse", KW, |key, input| {
        kw_wrap_inverse(&kw(key), input, &mut [0; 40])
    }),
    row("kw_unwrap_inverse", KW, |key, input| {
        kw_unwrap_inverse(&kw(key), input, &mut [0; 24])
    }),
    row("kwp_wrap", KWP, |key, input| {
        kwp_wrap(&kw(key), input, &mut [0; 40]).map(drop)
    }),
    row("kwp_unwrap", KWP, |key, input| {
        kwp_unwrap(&kw(key), input, &mut [0; 24]).map(drop)
    }),
    row("kwp_wrap_inverse", KWP, |key, input| {
        kwp_wrap_inverse(&kw(key), input, &mut [0; 40]).map(drop)
    }),
    row("kwp_unwrap_inverse", KWP, |key, input| {
        kwp_unwrap_inverse(&kw(key), input, &mut [0; 24]).map(drop)
    }),
    row("xts_encrypt", XTS, |key, input| {
        xts_encrypt(&xts(key), 1, input, &mut [0; 32])
    }),
    row("xts_decrypt", XTS, |key, input| {
        xts_decrypt(&xts(key), 1, input, &mut [0; 32])
    }),
    row("Tls13RecordKey::seal", TLS13, |key, input| {
        let mut k = Tls13RecordKey::new();
        set_record_key_ungated(&mut k.key, Direction::Seal, key);
        k.seal(23, input, 0, &mut [0; 5 + 32 + 1 + 16]).map(drop)
    }),
    row("Tls13RecordKey::open", TLS13, |key, input| {
        let mut k = Tls13RecordKey::new();
        set_record_key_ungated(&mut k.key, Direction::Open, key);
        k.open(input, &mut [0; 64]).map(drop)
    }),
    row("Tls12RecordKey::seal", TLS12, |key, input| {
        let mut k = Tls12RecordKey::new();
        set_record_key_ungated(&mut k.key, Direction::Seal, key);
        k.seal(23, input, &mut [0; 5 + 8 + 32 + 16]).map(drop)
    }),
    row("Tls12RecordKey::open", TLS12, |key, input| {
        let mut k = Tls12RecordKey::new();
        set_record_key_ungated(&mut k.key, Direction::Open, key);
        k.open(input, &mut [0; 64]).map(drop)
    }),
];

/// The service that the function `name` of [`CHECKING_FUNCTIONS`] checks for
/// AES-128.
pub(crate) fn aes128_service(name: &str) -> Service {
    let function = CHECKING_FUNCTIONS.iter().find(|f| f.name == name).unwrap();
    function.services[0].1
}

/// 64 bytes, whose first 32 or all are an XTS key too: the halves differ.
fn key_bytes() -> Vec<u8> {
    (0..64).collect()
}

const PROFILES: [(&str, AlgorithmProfile); 4] = [
    ("unrestricted", AlgorithmProfile::Unrestricted),
    ("cnsa2", AlgorithmProfile::Cnsa2),
    ("cnsa1", AlgorithmProfile::Cnsa1),
    ("migration", AlgorithmProfile::Migration),
];

/// The pairs of a function of [`CHECKING_FUNCTIONS`] and a service of it that
/// `profile` refuses, and those that it admits. The three restricted profiles
/// admit AES-256 alone, which each of the 37 functions takes. 25 functions
/// take AES-128 and AES-192 beside it, 8 setters and 17 mode functions, for 50
/// refusals. The other 12 take AES-128 beside it, for 12: the 3 of XTS, and
/// the 5 setters and 4 operations of the record keys.
const fn refused_and_admitted(profile: AlgorithmProfile) -> [usize; 2] {
    match profile {
        AlgorithmProfile::Unrestricted => [0, 62 + 37],
        AlgorithmProfile::Cnsa2 | AlgorithmProfile::Cnsa1 | AlgorithmProfile::Migration => [62, 37],
    }
}

/// Under every profile, each function that checks a service the profile does
/// not admit refuses with `AlgorithmRestricted` naming that service, also
/// for an input of a wrong length, and a service that it admits meets no
/// refusal of the module. A key that is not set is refused as that. Which
/// services a profile admits is read from `require_allowed`. A failure lists
/// each function with the service, the input's length and what it returned.
#[test]
#[cfg_attr(miri, ignore = "starts a child process")]
fn profile_refusals_name_the_service() {
    isolated(
        "profile_tests::profile_refusals_name_the_service",
        &PROFILES.map(|(setting, _)| setting),
        |setting| {
            let mut profiles = PROFILES.iter().filter(|(name, _)| *name == setting);
            let (_, profile) = *profiles.next().unwrap();
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();

            let key = key_bytes();
            let not_set = Err(ModeError::Module(Error::InvalidInput));
            let [mut refused, mut admitted] = [0_usize; 2];
            let mut wrong = Vec::new();
            for function in &CHECKING_FUNCTIONS {
                for input in INPUTS {
                    let result = (function.call)(&[], input);
                    if result != not_set {
                        wrong.push((function.name, None, input.len(), result));
                    }
                }
                for &(len, service) in function.services {
                    let admits = require_allowed(service).is_ok();
                    let count = if admits { &mut admitted } else { &mut refused };
                    *count = count.saturating_add(1);
                    for input in INPUTS {
                        let result = (function.call)(&key[..len], input);
                        let due = Error::AlgorithmRestricted { service };
                        let holds = if admits {
                            !matches!(result, Err(ModeError::Module(_)))
                        } else {
                            result == Err(ModeError::Module(due))
                        };
                        if !holds {
                            wrong.push((function.name, Some(service), input.len(), result));
                        }
                    }
                }
            }
            assert_eq!(wrong, [], "(function, service, input length, result)");
            let counts = refused_and_admitted(profile);
            assert_eq!([refused, admitted], counts, "under {setting}");
            let restricted = profile != AlgorithmProfile::Unrestricted;
            assert_eq!(refused > 0, restricted, "refusals under {setting}");
        },
    );
}

/// Inside a self-test and after a failure of the module, each function
/// returns `NotOperational` where an operational module refuses the key or
/// a length.
#[test]
#[cfg_attr(miri, ignore = "starts a child process")]
fn module_state_is_read_first() {
    isolated(
        "profile_tests::module_state_is_read_first",
        &["in a self-test, operational, failed"],
        |_| {
            let test = KatEntry {
                name: "the functions that check a service",
                run: || {
                    let current = State::SelfTest;
                    let refusal = Err(ModeError::Module(Error::NotOperational { current }));
                    assert_keys_not_set(refusal);
                    assert_wrong_lengths(|_, result| result == refusal);
                    Ok(())
                },
            };
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[test]).unwrap();

            assert_keys_not_set(Err(ModeError::Module(Error::InvalidInput)));
            assert_wrong_lengths(|function, result| match result {
                Ok(()) => function.is_setter(),
                Err(ModeError::Module(_) | ModeError::TagMismatch) => false,
                Err(_) => true,
            });

            enter_error_state("a test of the first check of each function");
            // No key can be set any more.
            let current = State::Error;
            assert_keys_not_set(Err(ModeError::Module(Error::NotOperational { current })));
        },
    );
}

/// Asserts that every function answers `due` to a key that is not set, or
/// for a setter to a key of no bytes.
fn assert_keys_not_set(due: Result<(), ModeError>) {
    let mut wrong = Vec::new();
    for function in &CHECKING_FUNCTIONS {
        for input in INPUTS {
            let result = (function.call)(&[], input);
            if result != due {
                wrong.push((function.name, input.len(), result));
            }
        }
    }
    assert_eq!(wrong, [], "(function, input length, result), not {due:?}");
}

/// Asserts that `holds` is true of what every function answers to the second
/// of [`INPUTS`] under a key of each length it takes.
fn assert_wrong_lengths(holds: impl Fn(&CheckingFunction, Result<(), ModeError>) -> bool) {
    let key = key_bytes();
    let mut wrong = Vec::new();
    for function in &CHECKING_FUNCTIONS {
        for &(len, _) in function.services {
            let result = (function.call)(&key[..len], INPUTS[1]);
            if !holds(function, result) {
                wrong.push((function.name, len, result));
            }
        }
    }
    assert_eq!(wrong, [], "(function, key length, result)");
}

/// Under a restricted profile an open reads the profile after the key's
/// direction and before its end and the record, for both versions of TLS.
#[test]
#[cfg_attr(miri, ignore = "starts a child process")]
fn opens_check_the_profile_in_its_place() {
    isolated(
        "profile_tests::opens_check_the_profile_in_its_place",
        &["cnsa2", "cnsa1", "migration"],
        |setting| {
            let mut profiles = PROFILES.iter().filter(|(name, _)| *name == setting);
            let (_, profile) = *profiles.next().unwrap();
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
            assert_open_order(
                Service::Aes128GcmTls13,
                Tls13RecordKey::new,
                |k| &mut k.key,
                Tls13RecordKey::open,
            );
            assert_open_order(
                Service::Aes128GcmTls12,
                Tls12RecordKey::new,
                |k| &mut k.key,
                Tls12RecordKey::open,
            );
        },
    );
}

type Open<K> = fn(&mut K, &[u8], &mut [u8]) -> Result<(u8, usize), ModeError>;

/// Asserts what `open` answers, under a profile that refuses `service`, to an
/// AES-128 key in each state, and that the key and the output stay as they
/// were. `inner` gives the state of a key.
fn assert_open_order<K, const IV: usize>(
    service: Service,
    new: fn() -> K,
    inner: fn(&mut K) -> &mut RecordKey<IV>,
    open: Open<K>,
) {
    /// Sets a key whose other fields differ from those of an empty key.
    fn set<const IV: usize>(key: &mut RecordKey<IV>, direction: Direction) {
        set_record_key_ungated(key, direction, &[0x2b; 16]);
        key.iv = [0x1c; IV];
        key.sequence = 5;
        key.skip_left = 9;
    }

    /// A key's state, and what it does to a key that is not set.
    type KeyState<const IV: usize> = (&'static str, fn(&mut RecordKey<IV>), Error);

    let restricted = Error::AlgorithmRestricted { service };
    let states: [KeyState<IV>; 5] = [
        ("not set", |_| (), Error::InvalidInput),
        (
            "set to seal",
            |k| set(k, Direction::Seal),
            Error::InvalidInput,
        ),
        ("set to open", |k| set(k, Direction::Open), restricted),
        (
            "closed",
            |k| {
                set(k, Direction::Open);
                k.close();
            },
            restricted,
        ),
        (
            "at its limit",
            |k| {
                set(k, Direction::Open);
                k.sequence = u64::MAX;
            },
            restricted,
        ),
    ];
    // One whole record with a wrong tag, and its first bytes.
    let mut record = [0; 5 + 32];
    record[..5].copy_from_slice(&[23, 3, 3, 0, 32]);
    for (state, prepare, due) in states {
        for record in [&record[..], &record[..4]] {
            let what = std::format!("{service:?}, {state}, {} bytes", record.len());
            let mut key = new();
            prepare(inner(&mut key));
            let before = fields(inner(&mut key));
            let mut out = [0xa5; 64];
            let result = open(&mut key, record, &mut out);
            assert_eq!(result, Err(ModeError::Module(due)), "{what}");
            assert_eq!(fields(inner(&mut key)), before, "{what}");
            assert_eq!(out, [0xa5; 64], "{what}");
        }
    }
}

/// The fields of a record key: its schedule and IV value, its sequence
/// number, process and bytes to skip, its direction, and whether it is closed.
type Fields = (Vec<u8>, [u64; 3], Option<Direction>, bool);

fn fields<const IV: usize>(key: &mut RecordKey<IV>) -> Fields {
    let numbers = [key.sequence, key.process, key.skip_left];
    // At number 0 a key that is set has no record left only when it is
    // closed.
    let sequence = core::mem::take(&mut key.sequence);
    let closed = key.direction.is_some() && key.records_left() == 0;
    key.sequence = sequence;
    let bytes = [&key.schedule.bytes()[..], &key.iv].concat();
    (bytes, numbers, key.direction, closed)
}
