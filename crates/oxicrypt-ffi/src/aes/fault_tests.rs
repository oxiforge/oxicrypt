//! The failures of the AES functions that need a seam: a module that fails
//! while a constructor runs, and memory that cannot be had.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use super::*;
use crate::kdf::counting;
use crate::rbg::{
    WIPED_AND_FREED, current_process, last_freed_bytes_zero, oxi_drbg_instantiate,
    oxi_hmac_drbg_sha256_new_rbg,
};
use crate::test_api::oxi_test_hold_busy;
use crate::test_process::{case_in_own_process, in_own_process};
use core::ffi::c_void;
use core::ptr::{self, null, null_mut};
use core::sync::atomic::Ordering;
use oxicrypt_aes::seam::schedule_wipes;
use oxicrypt_hmac::HmacSha256;
use oxicrypt_module::{AlgorithmProfile, KatEntry, State, initialize_with_profile, state};

const OK: c_int = R::Ok as c_int;
const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const INVALID: c_int = R::InvalidInput as c_int;
const RESTRICTED: c_int = R::AlgorithmRestricted as c_int;
const NULL: c_int = R::NullPointer as c_int;
const TOO_SMALL: c_int = R::BufferTooSmall as c_int;
const NOT_ALIGNED: c_int = R::NotBlockAligned as c_int;
const LENGTH: c_int = R::LengthMismatch as c_int;
const NONCE_LENGTH: c_int = R::InvalidNonceLength as c_int;
const PAYLOAD_LENGTH: c_int = R::InvalidPayloadLength as c_int;
const AAD_LENGTH: c_int = R::InvalidAadLength as c_int;
const BUSY: c_int = R::Busy as c_int;
const INTERNAL: c_int = R::Internal as c_int;

const KEY: [u8; 32] = [0x0b; 32];
/// An XTS key whose first 32 bytes are one too: the halves of both differ.
static XTS_KEY: [u8; 64] = {
    let mut key = [0x0b; 64];
    key[16] = 0x0c;
    key[32] = 0x0d;
    key
};
/// An XTS key, and a 32-byte one at its start, whose halves are equal.
static XTS_EQUAL: [u8; 64] = [0x0b; 64];
const SENTINEL: u8 = 0xA5;

fn init(profile: AlgorithmProfile) {
    let unsigned_test_binary = [KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];
    initialize_with_profile(&unsigned_test_binary, &[], profile)
        .unwrap_or_else(|e| panic!("module failed to initialise: {e:?}"));
    assert_eq!(state(), State::Operational);
}

/// The names of the int-returning `oxi_aes_*` functions `oxicrypt.h`
/// declares, sorted: the constructors, or the others.
fn declared(constructors: bool) -> Vec<&'static str> {
    let header = include_str!("../../include/oxicrypt.h");
    let mut names: Vec<_> = header
        .lines()
        .filter_map(|l| l.strip_prefix("int ")?.split('(').next())
        .filter(|n| n.starts_with("oxi_aes_") && n.contains("_key_new") == constructors)
        .collect();
    names.sort_unstable();
    names
}

/// A constructor: its call with a key, a key length, the index of its other
/// argument's value and `out`, and its handle's free function. Value 0 is
/// valid, and the values from 1 to `invalid` are not.
struct Constructor {
    name: &'static str,
    invalid: usize,
    new: fn(*const u8, usize, usize, *mut *mut c_void) -> c_int,
    free: fn(*mut c_void),
}

impl Constructor {
    fn is_xts(&self) -> bool {
        self.name == "oxi_aes_xts_key_new"
    }

    /// A key of the AES-256 service, whose length every profile permits.
    fn key(&self) -> &'static [u8] {
        if self.is_xts() { &XTS_KEY } else { &KEY }
    }

    /// The key length of the AES-128 service, which CNSA does not permit.
    fn len_128(&self) -> usize {
        if self.is_xts() { 32 } else { 16 }
    }

    /// The times a round-key schedule is zeroized when one key is dropped: an
    /// XTS key has two schedules, and a TLS record key clears itself before
    /// its schedule drops.
    fn schedules(&self) -> u64 {
        if self.is_xts() || self.name.contains("_tls1") {
            2
        } else {
            1
        }
    }
}

// Every caller of a `new` passes a key that is NULL or points to the entry's
// `key`, whose bytes are at least the length it gives, and an `out` that is
// NULL or a writable local. Every caller of a `free` passes the handle that
// the same entry's `new` wrote, once, from the one thread that has it.
const CONSTRUCTORS: [Constructor; 14] = [
    Constructor {
        name: "oxi_aes_cbc_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe { oxi_aes_cbc_key_new(k, n, out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_cbc_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_ccm_key_new",
        invalid: 2,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, v, out| unsafe { oxi_aes_ccm_key_new(k, n, [16, 7, 17][v], out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_ccm_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_ccm_key_new_with_count",
        invalid: 3,
        new: |k, n, v, out| {
            let (tag_len, used) = [(16, 0), (7, 0), (17, 0), (16, (1 << 61) + 1)][v];
            // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or
            // writable.
            unsafe { oxi_aes_ccm_key_new_with_count(k, n, tag_len, used, out.cast()) }
        },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_ccm_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_cmac_key_new",
        invalid: 2,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, v, out| unsafe { oxi_aes_cmac_key_new(k, n, [16, 7, 17][v], out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_cmac_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_ctr_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe { oxi_aes_ctr_key_new(k, n, out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_ctr_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_gcm_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe { oxi_aes_gcm_key_new(k, n, out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_gcm_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_gcm_key_new_with_count",
        invalid: 1,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, v, out| unsafe {
            oxi_aes_gcm_key_new_with_count(k, n, [0, (1 << 32) + 1][v], out.cast())
        },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_gcm_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_gcm_key_new_with_limit",
        invalid: 2,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, v, out| unsafe {
            oxi_aes_gcm_key_new_with_limit(k, n, [1, 0, (1 << 32) + 1][v], out.cast())
        },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_gcm_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_kw_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe { oxi_aes_kw_key_new(k, n, out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_kw_key_free(h.cast()) },
    },
    // Each record key reads its IV value or salt from `KEY`, which is longer.
    Constructor {
        name: "oxi_aes_tls12_open_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe { oxi_aes_tls12_open_key_new(k, n, KEY.as_ptr(), out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_tls12_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_tls12_seal_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe { oxi_aes_tls12_seal_key_new(k, n, KEY.as_ptr(), out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_tls12_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_tls13_open_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe {
            oxi_aes_tls13_open_key_new(k, n, KEY.as_ptr(), 0, out.cast())
        },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_tls13_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_tls13_seal_key_new",
        invalid: 0,
        // SAFETY: `k` is NULL or `n` readable bytes, `out` NULL or writable.
        new: |k, n, _, out| unsafe { oxi_aes_tls13_seal_key_new(k, n, KEY.as_ptr(), out.cast()) },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_tls13_key_free(h.cast()) },
    },
    Constructor {
        name: "oxi_aes_xts_key_new",
        invalid: 3,
        new: |k, n, v, out| {
            // Value 3 is a key whose halves are equal.
            let k = if v == 3 { XTS_EQUAL.as_ptr() } else { k };
            let data_unit_len = [32, 15, (1 << 24) + 1, 32][v];
            // SAFETY: `k` is NULL, `n` readable bytes, or the 64 bytes of
            // `XTS_EQUAL`, which are at least `n`. `out` is NULL or writable.
            unsafe { oxi_aes_xts_key_new(k, n, data_unit_len, out.cast()) }
        },
        // SAFETY: `h` is the live handle `new` wrote, not used again.
        free: |h| unsafe { oxi_aes_xts_key_free(h.cast()) },
    },
];

/// A constructor whose module fails after the setter's last check returns
/// 1, leaves a sentinel in `*out`, and zeroizes the key and releases the
/// allocation: each schedule of the key is zeroized once more than in a
/// construction that succeeds, and the allocation reads as all zero before its release. The
/// error state is permanent, so each constructor runs in a process of its
/// own.
#[test]
fn aes_key_new_final_state_check() {
    let names = CONSTRUCTORS.map(|c| c.name);
    assert_eq!(names.to_vec(), declared(true));
    let test = "aes::fault_tests::aes_key_new_final_state_check";
    let Some(name) = case_in_own_process(test, &names) else {
        return;
    };
    let c = CONSTRUCTORS.iter().find(|c| c.name == name).unwrap();
    init(AlgorithmProfile::Unrestricted);

    // The control: with the module operational the handle is written.
    let sentinel = ptr::dangling_mut::<c_void>();
    let mut out = sentinel;
    let before = schedule_wipes();
    let (key, key_len) = (c.key().as_ptr(), c.key().len());
    assert_eq!((c.new)(key, key_len, 0, &raw mut out), OK);
    assert_ne!(out, sentinel);
    let wiped_by_success = schedule_wipes() - before;
    (c.free)(out);

    let (allocs, freed) = (handle::LIVE_KEY_ALLOCS.get(), WIPED_AND_FREED.get());
    let _ = last_freed_bytes_zero();
    let before = schedule_wipes();
    out = sentinel;
    handle::FAIL_AFTER_KEY_SET.set(true);
    let rc = (c.new)(key, key_len, 0, &raw mut out);
    assert!(
        !handle::FAIL_AFTER_KEY_SET.get(),
        "the setter did not return"
    );
    assert_eq!(state(), State::Error);
    assert_eq!(rc, NOT_OPERATIONAL);
    assert_eq!(out, sentinel, "the handle was written");
    assert_eq!(schedule_wipes() - before, wiped_by_success + c.schedules());
    assert_eq!(WIPED_AND_FREED.get() - freed, 1);
    assert_eq!(last_freed_bytes_zero(), 1);
    assert_eq!(handle::LIVE_KEY_ALLOCS.get(), allocs);
}

/// Runs a constructor with a sentinel in `*out`, with its allocation
/// refused when `refuse` is set, and returns its code. A handle it writes is
/// freed. Requires that `*out` is written only with code 0, and that memory
/// was asked for exactly when `allocates` says so.
fn construct(
    c: &Constructor,
    (key, key_len, value): (*const u8, usize, usize),
    refuse: bool,
    allocates: bool,
) -> c_int {
    let sentinel = ptr::dangling_mut::<c_void>();
    let mut out = sentinel;
    if refuse {
        counting::refuse_after(0);
    }
    counting::arm();
    let rc = (c.new)(key, key_len, value, &raw mut out);
    let asked = counting::disarm().requests;
    assert_eq!(asked, usize::from(allocates), "{}: allocations", c.name);
    if refuse {
        assert_eq!(counting::was_refused(), allocates, "{}", c.name);
    }
    assert_eq!(out != sentinel, rc == OK, "{}: *out", c.name);
    if rc == OK {
        (c.free)(out);
    }
    rc
}

/// The same call with a NULL `out`, the allocation refused.
fn construct_without_out(c: &Constructor) -> c_int {
    counting::refuse_after(0);
    let rc = (c.new)(c.key().as_ptr(), c.key().len(), 0, null_mut());
    assert!(!counting::was_refused(), "{}: allocated", c.name);
    rc
}

/// The bytes of input and of output an operation may use.
const IN_LEN: usize = 0x1_0000;
const OUT_LEN: usize = 256;

/// The handles and buffers the operations run on. They live until the
/// process ends. `sealed_*`, `kw_*` and `kwp_*` are valid inputs to the
/// operations that check one.
#[derive(Clone, Copy)]
struct Fixture {
    gcm: *mut OxiAesGcmKey,
    ccm: *mut OxiAesCcmKey,
    cbc: *mut OxiAesCbcKey,
    ctr: *mut OxiAesCtrKey,
    kw: *mut OxiAesKwKey,
    cmac: *mut OxiAesCmacKey,
    /// A key with a data unit of 33 bytes.
    xts: *mut OxiAesXtsKey,
    sealers: RecordKeys,
    openers: RecordKeys,
    drbg: *mut OxiDrbg,
    /// `IN_LEN` zero bytes.
    zeros: *const u8,
    /// `OUT_LEN` bytes, followed by the two outputs of fixed size.
    out: *mut u8,
    iv_out: *mut u8,
    tag_out: *mut u8,
    /// The count a query writes, or `written`, which is a `usize` and so no
    /// longer than this.
    word: *mut u64,
    gcm_sealed: [*const u8; 3],
    ccm_sealed: [*const u8; 2],
    mac: *const u8,
    kw_wrapped: [*const u8; 2],
    kwp_wrapped: [*const u8; 2],
    /// The first record of a TLS 1.3 and of a TLS 1.2 key, of 32 zero bytes.
    records: [(*const u8, usize); 2],
}

/// A TLS 1.3 and a TLS 1.2 record key handle built for one direction.
#[derive(Clone, Copy)]
struct RecordKeys {
    tls13: *mut OxiAesTls13Key,
    tls12: *mut OxiAesTls12Key,
}

impl RecordKeys {
    const NULL: Self = Self {
        tls13: null_mut(),
        tls12: null_mut(),
    };

    fn new(direction: RecordUse) -> Self {
        let (k, mut keys) = (KEY.as_ptr(), Self::NULL);
        let (tls13, tls12) = (&raw mut keys.tls13, &raw mut keys.tls12);
        // SAFETY: `k` points to the 32 bytes of `KEY`, which are more than an
        // IV value or a salt, and each handle is written to a local.
        let codes = unsafe {
            match direction {
                RecordUse::Seal => [
                    oxi_aes_tls13_seal_key_new(k, 32, k, tls13),
                    oxi_aes_tls12_seal_key_new(k, 32, k, tls12),
                ],
                RecordUse::Open => [
                    oxi_aes_tls13_open_key_new(k, 32, k, 0, tls13),
                    oxi_aes_tls12_open_key_new(k, 32, k, tls12),
                ],
            }
        };
        assert_eq!(codes, [OK; 2]);
        keys
    }

    fn hold(self, on: c_int) {
        // SAFETY: both handles are NULL or live until the process ends, and
        // one thread uses them, which is in no other call here.
        unsafe {
            set_tls13_hold(self.tls13, on);
            set_tls12_hold(self.tls12, on);
        }
    }

    fn preset(self, sequence: u64) {
        // SAFETY: both handles are live until the process ends, and one
        // thread uses them.
        unsafe {
            set_tls13_sequence(self.tls13, sequence);
            set_tls12_sequence(self.tls12, sequence);
        }
    }
}

/// The seal of each version, of `len` bytes at `content`, into the first
/// `cap` bytes at `out`.
fn record_seals(
    f: Fixture,
    keys: RecordKeys,
    (content, len): (*const u8, usize),
    cap: usize,
) -> [Call; 2] {
    // SAFETY: the handles and buffers of a fixture live until the process
    // ends, and one thread uses them. Every caller passes a `content` that is
    // NULL or has `len` bytes, and a `cap` of at most `OUT_LEN`.
    [
        call("oxi_aes_tls13_seal", move || unsafe {
            oxi_aes_tls13_seal(keys.tls13, 23, content, len, 0, f.out, cap, f.word.cast())
        }),
        call("oxi_aes_tls12_seal", move || unsafe {
            oxi_aes_tls12_seal(keys.tls12, 23, content, len, f.out, cap, f.word.cast())
        }),
    ]
}

/// The open of each version, of its record of `records`, into the first
/// `cap` bytes at `out`.
fn record_opens(
    f: Fixture,
    keys: RecordKeys,
    records: [(*const u8, usize); 2],
    cap: usize,
) -> [Call; 2] {
    let [(r13, n13), (r12, n12)] = records;
    let ty = f.tag_out;
    // SAFETY: as for `record_seals`; every caller passes records that are
    // NULL or have the length beside them.
    [
        call("oxi_aes_tls13_open", move || unsafe {
            oxi_aes_tls13_open(keys.tls13, r13, n13, f.out, cap, ty, f.word.cast())
        }),
        call("oxi_aes_tls12_open", move || unsafe {
            oxi_aes_tls12_open(keys.tls12, r12, n12, f.out, cap, ty, f.word.cast())
        }),
    ]
}

fn record_counts(f: Fixture, keys: RecordKeys) -> [Call; 2] {
    // SAFETY: as for `record_seals`; `word` is a `u64`.
    [
        call("oxi_aes_tls13_key_records_left", move || unsafe {
            oxi_aes_tls13_key_records_left(keys.tls13, f.word)
        }),
        call("oxi_aes_tls12_key_records_left", move || unsafe {
            oxi_aes_tls12_key_records_left(keys.tls12, f.word)
        }),
    ]
}

fn leaked(len: usize) -> *mut u8 {
    Vec::leak(vec![0u8; len]).as_mut_ptr()
}

/// A leaked copy of the first `len` bytes at `from`.
fn kept(from: *const u8, len: usize) -> *const u8 {
    let to = leaked(len);
    // SAFETY: every caller passes `len` bytes that an operation has written to
    // a buffer of the fixture, and `to` is a fresh allocation of `len` bytes.
    unsafe { ptr::copy_nonoverlapping(from, to, len) };
    to
}

impl Fixture {
    /// Builds every handle from a key each profile permits: 32 bytes, and 64
    /// for XTS.
    /// With `sealed`, makes the valid inputs too.
    fn new(sealed: bool) -> Self {
        let out = leaked(OUT_LEN + 12 + 16);
        let mut fx = Self {
            gcm: null_mut(),
            ccm: null_mut(),
            cbc: null_mut(),
            ctr: null_mut(),
            kw: null_mut(),
            cmac: null_mut(),
            xts: null_mut(),
            sealers: RecordKeys::new(RecordUse::Seal),
            openers: RecordKeys::new(RecordUse::Open),
            drbg: null_mut(),
            zeros: leaked(IN_LEN),
            out,
            iv_out: out.wrapping_add(OUT_LEN),
            tag_out: out.wrapping_add(OUT_LEN + 12),
            word: Box::leak(Box::new(0u64)),
            gcm_sealed: [null(); 3],
            ccm_sealed: [null(); 2],
            mac: null(),
            kw_wrapped: [null(); 2],
            kwp_wrapped: [null(); 2],
            records: [(null(), 0); 2],
        };
        let k = KEY.as_ptr();
        // SAFETY: `k` points to the 32 bytes of `KEY`, `XTS_KEY` is 64, and
        // each handle is written to a field of the local `fx`.
        unsafe {
            let rc = oxi_aes_xts_key_new(XTS_KEY.as_ptr(), 64, 33, &raw mut fx.xts);
            assert_eq!(rc, OK);
            assert_eq!(oxi_aes_gcm_key_new(k, 32, &raw mut fx.gcm), OK);
            assert_eq!(oxi_aes_ccm_key_new(k, 32, 16, &raw mut fx.ccm), OK);
            assert_eq!(oxi_aes_cbc_key_new(k, 32, &raw mut fx.cbc), OK);
            assert_eq!(oxi_aes_ctr_key_new(k, 32, &raw mut fx.ctr), OK);
            assert_eq!(oxi_aes_kw_key_new(k, 32, &raw mut fx.kw), OK);
            assert_eq!(oxi_aes_cmac_key_new(k, 32, 16, &raw mut fx.cmac), OK);
            assert_eq!(oxi_hmac_drbg_sha256_new_rbg(&raw mut fx.drbg), OK);
        }
        if sealed {
            fx.seal_inputs();
        }
        fx
    }

    fn seal_inputs(&mut self) {
        let (z, out, word) = (self.zeros, self.out, self.word);
        // SAFETY: `new` has built every handle, and no other thread has one.
        // Each input is at most 32 of the `IN_LEN` bytes at `z`. Each output
        // is at most 40 of the `OUT_LEN` bytes at `out`, or `iv_out`,
        // `tag_out` or `word`, which have at least the size the function
        // writes; none overlaps another. The KWP wraps are given all `OUT_LEN`
        // bytes as their capacity.
        unsafe {
            assert_eq!(oxi_drbg_instantiate(self.drbg, null(), 0), OK);
            let rc = oxi_aes_gcm_seal(
                self.gcm,
                self.drbg,
                z,
                16,
                z,
                32,
                out,
                self.iv_out,
                self.tag_out,
            );
            assert_eq!(rc, OK);
            self.gcm_sealed = [kept(self.iv_out, 12), kept(out, 32), kept(self.tag_out, 16)];
            let rc = oxi_aes_ccm_seal(self.ccm, z, 13, z, 16, z, 32, out, self.tag_out);
            assert_eq!(rc, OK);
            self.ccm_sealed = [kept(out, 32), kept(self.tag_out, 16)];
            assert_eq!(oxi_aes_cmac(self.cmac, z, 32, out), OK);
            self.mac = kept(out, 16);
            for (i, (wrap, _)) in KW.iter().enumerate() {
                assert_eq!(wrap.1(self.kw, z, 32, out), OK);
                self.kw_wrapped[i] = kept(out, 40);
            }
            for (i, (wrap, _)) in KWP.iter().enumerate() {
                assert_eq!(wrap.1(self.kw, z, 20, out, OUT_LEN, word.cast()), OK);
                self.kwp_wrapped[i] = kept(out, 32);
            }
        }
        let keys = RecordKeys::new(RecordUse::Seal);
        for (i, seal) in record_seals(*self, keys, (z, 32), OUT_LEN)
            .iter()
            .enumerate()
        {
            assert_eq!((seal.run)(), OK);
            let len = [54, 61][i];
            self.records[i] = (kept(out, len), len);
        }
    }

    fn fill_outputs(&self) {
        // SAFETY: `out` starts `OUT_LEN + 12 + 16` bytes that `new` leaked,
        // and `word` is a leaked `u64`. Every bit pattern is a `u64`, and no
        // reference to either is live.
        unsafe {
            ptr::write_bytes(self.out, SENTINEL, OUT_LEN + 12 + 16);
            ptr::write_bytes(self.word, SENTINEL, 1);
        }
    }

    fn outputs_untouched(&self) -> bool {
        // SAFETY: `out` starts `OUT_LEN + 12 + 16` initialised bytes that
        // `new` leaked, and nothing writes them while this slice is live.
        let out = unsafe { core::slice::from_raw_parts(self.out, OUT_LEN + 12 + 16) };
        // SAFETY: `word` is an aligned `u64` that `new` leaked.
        let word = unsafe { self.word.read() }.to_ne_bytes();
        out.iter().chain(&word).all(|&b| b == SENTINEL)
    }
}

type KwFn = unsafe extern "C" fn(*const OxiAesKwKey, *const u8, usize, *mut u8) -> c_int;
type PaddedFn =
    unsafe extern "C" fn(*const OxiAesKwKey, *const u8, usize, *mut u8, usize, *mut usize) -> c_int;
type Named<F> = (&'static str, F);

/// Each wrap with its unwrap, in the two cipher directions.
const KW: [(Named<KwFn>, Named<KwFn>); 2] = [
    (
        ("oxi_aes_kw_wrap", oxi_aes_kw_wrap),
        ("oxi_aes_kw_unwrap", oxi_aes_kw_unwrap),
    ),
    (
        ("oxi_aes_kw_wrap_inverse", oxi_aes_kw_wrap_inverse),
        ("oxi_aes_kw_unwrap_inverse", oxi_aes_kw_unwrap_inverse),
    ),
];
const KWP: [(Named<PaddedFn>, Named<PaddedFn>); 2] = [
    (
        ("oxi_aes_kwp_wrap", oxi_aes_kwp_wrap),
        ("oxi_aes_kwp_unwrap", oxi_aes_kwp_unwrap),
    ),
    (
        ("oxi_aes_kwp_wrap_inverse", oxi_aes_kwp_wrap_inverse),
        ("oxi_aes_kwp_unwrap_inverse", oxi_aes_kwp_unwrap_inverse),
    ),
];

type CbcFn =
    unsafe extern "C" fn(*const OxiAesCbcKey, *const u8, *const u8, usize, *mut u8) -> c_int;
const CBC: [Named<CbcFn>; 2] = [
    ("oxi_aes_cbc_encrypt", oxi_aes_cbc_encrypt),
    ("oxi_aes_cbc_decrypt", oxi_aes_cbc_decrypt),
];

type XtsFn =
    unsafe extern "C" fn(*const OxiAesXtsKey, *const u8, *const u8, usize, *mut u8) -> c_int;
const XTS: [Named<XtsFn>; 2] = [
    ("oxi_aes_xts_encrypt", oxi_aes_xts_encrypt),
    ("oxi_aes_xts_decrypt", oxi_aes_xts_decrypt),
];

/// One call of an operation on a [`Fixture`].
struct Call {
    op: &'static str,
    run: Box<dyn Fn() -> c_int>,
}

fn call(op: &'static str, run: impl Fn() -> c_int + 'static) -> Call {
    Call {
        op,
        run: Box::new(run),
    }
}

/// A call of each operation and count query that succeeds, with the
/// allocations it makes for its staged outputs.
fn valid_calls(fx: &Fixture) -> Vec<(usize, Call)> {
    let f = *fx;
    let z = f.zeros;
    // SAFETY: the handles and buffers of a fixture live until the process
    // ends, and one thread uses them. Each input is at most 32 of the `IN_LEN`
    // bytes at `z`, or one of the sealed inputs at its own length. Each output
    // is within the `OUT_LEN` bytes at `out`, or is `iv_out`, `tag_out` or
    // `word`, which have at least the size the function writes. The same holds
    // for the calls the loops below add.
    let mut calls = vec![
        (
            1,
            call("oxi_aes_gcm_seal", move || unsafe {
                oxi_aes_gcm_seal(f.gcm, f.drbg, z, 16, z, 32, f.out, f.iv_out, f.tag_out)
            }),
        ),
        (
            1,
            call("oxi_aes_gcm_open", move || unsafe {
                let [iv, ct, tag] = f.gcm_sealed;
                oxi_aes_gcm_open(f.gcm, iv, z, 16, ct, 32, tag, f.out)
            }),
        ),
        (
            2,
            call("oxi_aes_ccm_seal", move || unsafe {
                oxi_aes_ccm_seal(f.ccm, z, 13, z, 16, z, 32, f.out, f.tag_out)
            }),
        ),
        (
            1,
            call("oxi_aes_ccm_open", move || unsafe {
                let [ct, tag] = f.ccm_sealed;
                oxi_aes_ccm_open(f.ccm, z, 13, z, 16, ct, 32, tag, f.out)
            }),
        ),
        (
            1,
            call("oxi_aes_ctr", move || unsafe {
                oxi_aes_ctr(f.ctr, z, z, 20, f.out)
            }),
        ),
        (
            1,
            call("oxi_aes_cmac", move || unsafe {
                oxi_aes_cmac(f.cmac, z, 32, f.out)
            }),
        ),
        (
            0,
            call("oxi_aes_cmac_verify", move || unsafe {
                oxi_aes_cmac_verify(f.cmac, z, 32, f.mac)
            }),
        ),
        (
            0,
            call("oxi_aes_gcm_key_invocations", move || unsafe {
                oxi_aes_gcm_key_invocations(f.gcm, f.word)
            }),
        ),
        (
            0,
            call("oxi_aes_ccm_key_invocations", move || unsafe {
                oxi_aes_ccm_key_invocations(f.ccm, f.word)
            }),
        ),
    ];
    for (op, cbc) in CBC {
        // SAFETY: as above: 16 and 32 bytes at `z`, 32 at `out`.
        calls.push((1, call(op, move || unsafe { cbc(f.cbc, z, z, 32, f.out) })));
    }
    for (op, xts) in XTS {
        // SAFETY: as above: 16 and 33 bytes at `z`, 33 at `out`.
        calls.push((1, call(op, move || unsafe { xts(f.xts, z, z, 33, f.out) })));
    }
    for (i, (wrap, unwrap)) in KW.into_iter().enumerate() {
        let ct = f.kw_wrapped[i];
        // SAFETY: as above: 32 bytes at `z`, 40 at `out`.
        calls.push((
            1,
            call(wrap.0, move || unsafe { wrap.1(f.kw, z, 32, f.out) }),
        ));
        // SAFETY: as above: the 40 bytes kept at `ct`, 32 at `out`.
        calls.push((
            1,
            call(unwrap.0, move || unsafe { unwrap.1(f.kw, ct, 40, f.out) }),
        ));
    }
    for (i, (wrap, unwrap)) in KWP.into_iter().enumerate() {
        let ct = f.kwp_wrapped[i];
        // SAFETY: as above: 20 bytes at `z`, the `OUT_LEN` at `out`, `word`.
        calls.push((
            1,
            call(wrap.0, move || unsafe {
                wrap.1(f.kw, z, 20, f.out, OUT_LEN, f.word.cast())
            }),
        ));
        // SAFETY: as above: the 32 bytes kept at `ct`, the `OUT_LEN` at `out`,
        // `word`.
        calls.push((
            1,
            call(unwrap.0, move || unsafe {
                unwrap.1(f.kw, ct, 32, f.out, OUT_LEN, f.word.cast())
            }),
        ));
    }
    calls.extend(record_seals(f, f.sealers, (z, 32), OUT_LEN).map(|c| (1, c)));
    calls.extend(record_opens(f, f.openers, f.records, OUT_LEN).map(|c| (1, c)));
    calls.extend(record_counts(f, f.openers).map(|c| (0, c)));
    calls
}

/// A call that step `step` refuses with `code`.
struct Refusal {
    step: usize,
    code: c_int,
    call: Call,
}

/// The refusals of steps 1, 4 and 5 each operation and count query can make
/// in an operational module under the unrestricted profile. Step 2 and the
/// profile check of step 4 need another module state.
fn refusals(fx: &Fixture) -> Vec<Refusal> {
    let mut all = aead_pointer_refusals(fx);
    all.extend(other_pointer_refusals(fx));
    all.extend(drbg_refusals(fx));
    all.extend(length_refusals(fx));
    all.extend(xts_length_refusals(fx));
    all.extend(record_refusals(fx));
    all
}

/// The functions that refuse nothing at step 5: a CCM open reports a length
/// that is not valid as a wrong tag, CTR and CMAC accept every length, and a
/// count query takes none.
const NO_LENGTH_REFUSAL: [&str; 8] = [
    "oxi_aes_ccm_key_invocations",
    "oxi_aes_ccm_open",
    "oxi_aes_cmac",
    "oxi_aes_cmac_verify",
    "oxi_aes_ctr",
    "oxi_aes_gcm_key_invocations",
    "oxi_aes_tls12_key_records_left",
    "oxi_aes_tls13_key_records_left",
];

/// Steps 1, 4 and 5 of the TLS record functions: a NULL handle, one of
/// another mode, a NULL input; a handle in use, one of the other direction,
/// one at its limit; and the content type, each length and the capacity.
fn record_refusals(fx: &Fixture) -> Vec<Refusal> {
    const EXHAUSTED: c_int = R::KeyExhausted as c_int;
    let f = *fx;
    let mut all = Vec::new();
    let mut add = |step: usize, code: c_int, calls: [Call; 2]| {
        all.extend(calls.map(|call| Refusal { step, code, call }));
    };
    let foreign = RecordKeys {
        tls13: f.gcm.cast(),
        tls12: f.gcm.cast(),
    };
    let (sealers, openers) = (f.sealers, f.openers);
    let (content, no_input) = ((f.zeros, 32), (null(), 32));
    for (code, keys) in [(NULL, RecordKeys::NULL), (INVALID, foreign)] {
        add(1, code, record_seals(f, keys, content, OUT_LEN));
        add(1, code, record_opens(f, keys, f.records, OUT_LEN));
        add(1, code, record_counts(f, keys));
    }
    add(1, INVALID, record_seals(f, sealers, no_input, OUT_LEN));
    add(1, NULL, record_opens(f, openers, [no_input; 2], OUT_LEN));

    let busy = |keys: RecordKeys, calls: [Call; 2]| {
        calls.map(|c| {
            call(c.op, move || {
                keys.hold(1);
                let rc = (c.run)();
                keys.hold(0);
                rc
            })
        })
    };
    let calls = record_seals(f, sealers, content, OUT_LEN);
    add(4, BUSY, busy(sealers, calls));
    let calls = record_opens(f, openers, f.records, OUT_LEN);
    add(4, BUSY, busy(openers, calls));
    add(4, BUSY, busy(openers, record_counts(f, openers)));
    add(4, INVALID, record_seals(f, openers, content, OUT_LEN));
    add(4, INVALID, record_opens(f, sealers, f.records, OUT_LEN));
    let spent = [RecordUse::Seal, RecordUse::Open].map(RecordKeys::new);
    spent[0].preset(23_726_566);
    spent[1].preset(u64::MAX);
    add(4, EXHAUSTED, record_seals(f, spent[0], content, OUT_LEN));
    add(4, EXHAUSTED, record_opens(f, spent[1], f.records, OUT_LEN));

    let long = (f.zeros, (1 << 14) + 1);
    add(5, PAYLOAD_LENGTH, record_seals(f, sealers, long, OUT_LEN));
    add(5, TOO_SMALL, record_seals(f, sealers, content, 53));
    // A header whose length field is over the limit of either version.
    let over = leaked(64);
    // SAFETY: `over` starts 64 bytes that were leaked just above.
    unsafe { ptr::write_bytes(over, 0xFF, 5) };
    let over = [(over.cast_const(), 64); 2];
    add(5, PAYLOAD_LENGTH, record_opens(f, openers, over, OUT_LEN));
    for len in [0, 4, 5, 64] {
        let zeros = [(f.zeros, len); 2];
        add(5, LENGTH, record_opens(f, openers, zeros, OUT_LEN));
    }
    add(5, TOO_SMALL, record_opens(f, openers, f.records, 31));
    all.push(Refusal {
        step: 5,
        code: INVALID,
        call: call("oxi_aes_tls13_seal", move || {
            let (k, z, word) = (sealers.tls13, f.zeros, f.word.cast());
            // SAFETY: the handles and buffers of a fixture live until the
            // process ends, one thread uses them, and every length is within
            // its buffer.
            unsafe { oxi_aes_tls13_seal(k, 0, z, 32, 0, f.out, OUT_LEN, word) }
        }),
    });
    all
}

/// Step 1 of GCM and CCM: a NULL handle, a handle of another mode, and an
/// optional pointer that is NULL with a length, or, for a count query, an
/// `out` over the handle.
fn aead_pointer_refusals(fx: &Fixture) -> Vec<Refusal> {
    let f = *fx;
    let z = f.zeros;
    let mut all = Vec::new();
    let mut add = |code: c_int, call: Call| {
        all.push(Refusal {
            step: 1,
            code,
            call,
        });
    };
    for (code, gcm, aad) in [
        (NULL, null_mut(), z),
        (INVALID, f.ccm.cast(), z),
        (INVALID, f.gcm, null()),
    ] {
        // SAFETY: the handles and buffers of a fixture live until the process
        // ends, and one thread uses them. `gcm` is NULL or a live key handle,
        // `aad` is NULL or `z`, and every length is within its buffer.
        add(
            code,
            call("oxi_aes_gcm_seal", move || unsafe {
                oxi_aes_gcm_seal(gcm, f.drbg, aad, 16, z, 32, f.out, f.iv_out, f.tag_out)
            }),
        );
        // SAFETY: as for the seal above.
        add(
            code,
            call("oxi_aes_gcm_open", move || unsafe {
                oxi_aes_gcm_open(gcm, z, aad, 16, z, 32, z, f.out)
            }),
        );
    }
    for (code, ccm, nonce) in [
        (NULL, null_mut(), z),
        (INVALID, f.gcm.cast(), z),
        (INVALID, f.ccm, null()),
    ] {
        // SAFETY: as for GCM: `ccm` is NULL or a live key handle, `nonce` is
        // NULL or `z`, and every length is within its buffer.
        add(
            code,
            call("oxi_aes_ccm_seal", move || unsafe {
                oxi_aes_ccm_seal(ccm, nonce, 13, z, 16, z, 32, f.out, f.tag_out)
            }),
        );
        // SAFETY: as for the seal above.
        add(
            code,
            call("oxi_aes_ccm_open", move || unsafe {
                oxi_aes_ccm_open(ccm, nonce, 13, z, 16, z, 32, z, f.out)
            }),
        );
    }
    for (code, gcm, ccm, over) in [
        (NULL, null_mut(), null_mut(), false),
        (INVALID, f.ccm.cast(), f.gcm.cast(), false),
        (INVALID, f.gcm, f.ccm, true),
    ] {
        // SAFETY: `gcm` is NULL or a live key handle, and `out` is `word` or
        // the start of that handle, whose allocation is longer than 8 bytes.
        add(
            code,
            call("oxi_aes_gcm_key_invocations", move || unsafe {
                let out = if over { gcm.cast() } else { f.word };
                oxi_aes_gcm_key_invocations(gcm, out)
            }),
        );
        // SAFETY: as above, with `ccm`.
        add(
            code,
            call("oxi_aes_ccm_key_invocations", move || unsafe {
                let out = if over { ccm.cast() } else { f.word };
                oxi_aes_ccm_key_invocations(ccm, out)
            }),
        );
    }
    all
}

/// Step 1 of the other modes: a NULL handle, a handle of another mode, and a
/// NULL input with a length.
fn other_pointer_refusals(fx: &Fixture) -> Vec<Refusal> {
    let f = *fx;
    let z = f.zeros;
    let mut all = Vec::new();
    let mut add = |code: c_int, call: Call| {
        all.push(Refusal {
            step: 1,
            code,
            call,
        });
    };
    for (code, foreign, input) in [
        (NULL, true, z),
        (INVALID, true, z),
        (INVALID, false, null()),
    ] {
        let other = if code == NULL {
            null_mut()
        } else {
            f.gcm.cast::<c_void>()
        };
        let cbc_key = if foreign { other.cast() } else { f.cbc };
        for (op, cbc) in CBC {
            // SAFETY: the handles and buffers of a fixture live until the
            // process ends, and one thread uses them. `cbc_key` is NULL or a
            // live key handle, `input` is NULL or `z`, and every length is
            // within its buffer.
            add(
                code,
                call(op, move || unsafe { cbc(cbc_key, z, input, 32, f.out) }),
            );
        }
        let xts_key = if foreign { other.cast() } else { f.xts };
        for (op, xts) in XTS {
            // SAFETY: as for CBC, with `xts_key` and 33 bytes at `out`.
            add(
                code,
                call(op, move || unsafe { xts(xts_key, z, input, 33, f.out) }),
            );
        }
        let ctr_key = if foreign { other.cast() } else { f.ctr };
        // SAFETY: as for CBC, with `ctr_key`.
        add(
            code,
            call("oxi_aes_ctr", move || unsafe {
                oxi_aes_ctr(ctr_key, z, input, 20, f.out)
            }),
        );
        let cmac_key = if foreign { other.cast() } else { f.cmac };
        // SAFETY: as for CBC, with `cmac_key`; a MAC is 16 bytes at `out`.
        add(
            code,
            call("oxi_aes_cmac", move || unsafe {
                oxi_aes_cmac(cmac_key, input, 32, f.out)
            }),
        );
        // SAFETY: as for CBC, with `cmac_key`; the MAC is 16 bytes at `z`.
        add(
            code,
            call("oxi_aes_cmac_verify", move || unsafe {
                oxi_aes_cmac_verify(cmac_key, input, 32, z)
            }),
        );
        let kw_key = if foreign { other.cast() } else { f.kw };
        for (op, kw) in KW.into_iter().flat_map(|(wrap, unwrap)| [wrap, unwrap]) {
            // SAFETY: as for CBC, with `kw_key`; a wrap of 40 bytes is 48 at
            // `out`.
            add(
                code,
                call(op, move || unsafe { kw(kw_key, input, 40, f.out) }),
            );
        }
        for (op, padded) in KWP.into_iter().flat_map(|(wrap, unwrap)| [wrap, unwrap]) {
            // SAFETY: as for CBC, with `kw_key`, the `OUT_LEN` bytes at `out`
            // and `word`.
            add(
                code,
                call(op, move || unsafe {
                    padded(kw_key, input, 32, f.out, OUT_LEN, f.word.cast())
                }),
            );
        }
    }
    all
}

/// Step 4: a DRBG handle in use, and one another process instantiated. The
/// call that meets each releases it.
fn drbg_refusals(fx: &Fixture) -> Vec<Refusal> {
    let f = *fx;
    let z = f.zeros;
    // SAFETY: the handles and buffers of a fixture live until the process ends,
    // one thread uses them, and every length is within its buffer.
    let seal = move || unsafe {
        oxi_aes_gcm_seal(f.gcm, f.drbg, z, 16, z, 32, f.out, f.iv_out, f.tag_out)
    };
    let held = move || {
        // SAFETY: the DRBG handle is live and one thread uses it, as for the
        // seal above, so no call is using it here.
        unsafe { oxi_test_hold_busy(f.drbg, 1) };
        let rc = seal();
        // SAFETY: as above.
        unsafe { oxi_test_hold_busy(f.drbg, 0) };
        rc
    };
    let inherited = move || {
        // SAFETY: the DRBG handle is live until the process ends, and the
        // field is atomic, so a shared reference to it may be held across the
        // seal.
        let pid = unsafe { &(*f.drbg).pid };
        pid.store(current_process().wrapping_add(1), Ordering::SeqCst);
        let rc = seal();
        pid.store(current_process(), Ordering::SeqCst);
        rc
    };
    vec![
        Refusal {
            step: 4,
            code: BUSY,
            call: call("oxi_aes_gcm_seal", held),
        },
        Refusal {
            step: 4,
            code: INVALID,
            call: call("oxi_aes_gcm_seal", inherited),
        },
    ]
}

/// Step 5 of XTS: no input, and one byte on each side of the key's data unit
/// length of 33.
fn xts_length_refusals(fx: &Fixture) -> Vec<Refusal> {
    let f = *fx;
    let mut all = Vec::new();
    for (op, xts) in XTS {
        for len in [0, 32, 34] {
            // SAFETY: the handles and buffers of a fixture live until the
            // process ends, one thread uses them, and the call takes 16 and
            // at most 34 bytes at `zeros` and 34 at `out`.
            let call = call(op, move || unsafe {
                xts(f.xts, f.zeros, f.zeros, len, f.out)
            });
            all.push(Refusal {
                step: 5,
                code: LENGTH,
                call,
            });
        }
    }
    all
}

/// Step 5 of the other modes: each length code of each operation. The lengths
/// no buffer can have are passed over addresses in the upper half of the
/// address space, which no call reads: each is refused before the buffer is
/// used.
fn length_refusals(fx: &Fixture) -> Vec<Refusal> {
    let f = *fx;
    let z = f.zeros;
    let mut all = Vec::new();
    let mut add = |code: c_int, call: Call| {
        all.push(Refusal {
            step: 5,
            code,
            call,
        });
    };
    for (code, nonce_len, len) in [(NONCE_LENGTH, 6, 32), (PAYLOAD_LENGTH, 13, IN_LEN)] {
        // SAFETY: the handles and buffers of a fixture live until the process
        // ends, one thread uses them, and every input is within the `IN_LEN`
        // bytes at `z`. The output of the longer payload is an address range
        // that is not valid for writes: the call is refused for its length
        // before it writes anything.
        add(
            code,
            call("oxi_aes_ccm_seal", move || unsafe {
                oxi_aes_ccm_seal(
                    f.ccm,
                    z,
                    nonce_len,
                    z,
                    16,
                    z,
                    len,
                    if len == 32 { f.out } else { unused(0) },
                    f.tag_out,
                )
            }),
        );
    }
    for (op, cbc) in CBC {
        for (code, len) in [(PAYLOAD_LENGTH, 0), (NOT_ALIGNED, 31)] {
            // SAFETY: as above: 16 and at most 31 bytes at `z`, 31 at `out`.
            add(
                code,
                call(op, move || unsafe { cbc(f.cbc, z, z, len, f.out) }),
            );
        }
    }
    for (op, kw) in KW.into_iter().flat_map(|(wrap, unwrap)| [wrap, unwrap]) {
        // SAFETY: as above: 12 bytes at `z`, at most 20 at `out`.
        add(LENGTH, call(op, move || unsafe { kw(f.kw, z, 12, f.out) }));
    }
    for (wrap, unwrap) in KWP {
        for (code, len, cap) in [(LENGTH, 0, OUT_LEN), (TOO_SMALL, 20, 31)] {
            // SAFETY: as above: at most 20 bytes at `z`, at most the `OUT_LEN`
            // at `out`, and `word`.
            add(
                code,
                call(wrap.0, move || unsafe {
                    wrap.1(f.kw, z, len, f.out, cap, f.word.cast())
                }),
            );
        }
        // SAFETY: as above: 12 bytes at `z`, the `OUT_LEN` at `out`, `word`.
        add(
            LENGTH,
            call(unwrap.0, move || unsafe {
                unwrap.1(f.kw, z, 12, f.out, OUT_LEN, f.word.cast())
            }),
        );
    }
    #[cfg(target_pointer_width = "64")]
    {
        for (code, aad_len, len) in [
            (PAYLOAD_LENGTH, 16, (1 << 36) - 31),
            (AAD_LENGTH, 1 << 61, 32),
        ] {
            let aad = if aad_len == 16 { z } else { unused(2) };
            // SAFETY: the handles, `z`, `iv_out` and `tag_out` are as above.
            // The ranges from `unused` are not valid for reads or writes: the
            // call is refused for a length before it reads or writes any.
            add(
                code,
                call("oxi_aes_gcm_seal", move || unsafe {
                    let (pt, ct) = (unused(0), unused(1));
                    oxi_aes_gcm_seal(
                        f.gcm, f.drbg, aad, aad_len, pt, len, ct, f.iv_out, f.tag_out,
                    )
                }),
            );
            // SAFETY: as for the seal above.
            add(
                code,
                call("oxi_aes_gcm_open", move || unsafe {
                    oxi_aes_gcm_open(f.gcm, z, aad, aad_len, unused(0), len, z, unused(1))
                }),
            );
        }
        for (wrap, unwrap) in KW {
            for (kw, len) in [(wrap, 1 << 57), (unwrap, (1 << 57) + 8)] {
                // SAFETY: as for the GCM seal above: the length is refused
                // before a range from `unused` is read or written.
                add(
                    PAYLOAD_LENGTH,
                    call(kw.0, move || unsafe {
                        kw.1(f.kw, unused(0), len, unused(1))
                    }),
                );
            }
        }
        for (wrap, unwrap) in KWP {
            for (kw, len) in [(wrap, 1 << 32), (unwrap, (1 << 32) + 8)] {
                // SAFETY: as for the GCM seal above: the length is refused
                // before the range from `unused` is read. `out` has `OUT_LEN`
                // bytes.
                add(
                    PAYLOAD_LENGTH,
                    call(kw.0, move || unsafe {
                        kw.1(f.kw, unused(0), len, f.out, OUT_LEN, f.word.cast())
                    }),
                );
            }
        }
    }
    all
}

/// The start of one of three ranges no process maps, each as long as the
/// longest length the tests pass over it: ranges 0 and 1 at a quarter of
/// the upper half of the address space each, and range 2 over the rest.
fn unused(range: usize) -> *mut u8 {
    let quarter = usize::BITS - 3;
    ptr::without_provenance_mut((1 << (usize::BITS - 1)) | (range << quarter))
}

/// Makes each refusal with the allocations of the call counted, and
/// requires its code, no allocation, no slice over an input and outputs left
/// as they were.
fn refused_without_allocating(fx: &Fixture, refusals: &[Refusal]) {
    for r in refusals {
        fx.fill_outputs();
        let formed = SLICES_FORMED.get();
        counting::arm();
        let rc = (r.call.run)();
        let asked = counting::disarm().requests;
        let what = format!("{} at step {}", r.call.op, r.step);
        assert_eq!((rc, asked), (r.code, 0), "{what}: code and allocations");
        assert_eq!(SLICES_FORMED.get(), formed, "{what}: a slice was formed");
        assert!(fx.outputs_untouched(), "{what}: an output was written");
    }
}

/// The invocations of the two AEAD keys, and the records left to the seal and
/// the open key of each TLS version.
fn counts(fx: &Fixture) -> [u64; 6] {
    let mut all = [0; 6];
    let [gcm, ccm, seal13, seal12, open13, open12] = &mut all;
    // SAFETY: every handle is live until the process ends, and each count is
    // written to a local.
    unsafe {
        assert_eq!(oxi_aes_gcm_key_invocations(fx.gcm, gcm), OK);
        assert_eq!(oxi_aes_ccm_key_invocations(fx.ccm, ccm), OK);
        for (keys, left13, left12) in [(fx.sealers, seal13, seal12), (fx.openers, open13, open12)] {
            assert_eq!(oxi_aes_tls13_key_records_left(keys.tls13, left13), OK);
            assert_eq!(oxi_aes_tls12_key_records_left(keys.tls12, left12), OK);
        }
    }
    all
}

fn constructors_without_memory() {
    for c in &CONSTRUCTORS {
        let name = c.name;
        let (k, key_len) = (c.key().as_ptr(), c.key().len());
        let run = |args, refuse, allocates| construct(c, args, refuse, allocates);
        assert_eq!(run((k, key_len, 0), true, true), INTERNAL, "{name}");
        assert_eq!(run((k, key_len, 0), false, true), OK, "{name}: control");
        assert_eq!(construct_without_out(c), NULL, "{name}: NULL out");
        for len in [0, key_len] {
            assert_eq!(run((null(), len, 0), true, false), NULL, "{name}: NULL key");
            assert_eq!(
                run((null(), len, 0), false, false),
                NULL,
                "{name}: NULL key"
            );
        }
        let short = (k, 17, 0);
        assert_eq!(run(short, true, true), INTERNAL, "{name}: key length");
        assert_eq!(run(short, false, true), INVALID, "{name}: key length");
        for value in 1..=c.invalid {
            let args = (k, key_len, value);
            assert_eq!(run(args, true, true), INTERNAL, "{name}: value {value}");
            assert_eq!(run(args, false, true), INVALID, "{name}: value {value}");
        }
    }
    let invalid: Vec<_> = CONSTRUCTORS.iter().map(|c| c.invalid).collect();
    assert_eq!(invalid, [0, 2, 3, 2, 0, 0, 1, 2, 0, 0, 0, 0, 0, 3]);
}

fn operations_without_memory(fx: &Fixture) {
    let valid = valid_calls(fx);
    let mut names: Vec<_> = valid.iter().map(|(_, c)| c.op).collect();
    names.sort_unstable();
    assert_eq!(names, declared(false));
    assert_eq!(valid.iter().filter(|(n, _)| *n > 0).count(), 22);
    for (stages, c) in &valid {
        for skip in 0..*stages {
            fx.fill_outputs();
            let before = counts(fx);
            let formed = SLICES_FORMED.get();
            counting::refuse_after(skip);
            let rc = (c.run)();
            assert!(counting::was_refused(), "{}: too few allocations", c.op);
            assert_eq!(rc, INTERNAL, "{}: allocation {skip} refused", c.op);
            assert_eq!(SLICES_FORMED.get(), formed, "{}: a slice was formed", c.op);
            assert!(fx.outputs_untouched(), "{}: an output was written", c.op);
            assert_eq!(counts(fx), before, "{}: an invocation was spent", c.op);
        }
        // The control: the same call with its allocations allowed.
        fx.fill_outputs();
        // The IV of a GCM seal comes from an HMAC-SHA-256 DRBG.
        let drop_object = || drop(HmacSha256::empty());
        let formed = SLICES_FORMED.get();
        let (rc, asked) = counting::requests_without_seam(drop_object, || (c.run)());
        assert_eq!((rc, asked), (OK, *stages), "{}", c.op);
        let queries = ["_key_invocations", "_key_records_left"];
        let takes_input = !queries.iter().any(|q| c.op.ends_with(q));
        assert_eq!(SLICES_FORMED.get() > formed, takes_input, "{}", c.op);
        let writes = c.op != "oxi_aes_cmac_verify";
        assert_eq!(fx.outputs_untouched(), !writes, "{}", c.op);
    }
}

/// Calls that step 6 refuses for a reason other than memory: a key at its
/// limit, a new DRBG, a tag or integrity check value that does
/// not verify, and a KWP unwrap whose `out_cap` is below its result. A DRBG
/// whose reseed fails is not among them.
fn step_6_refusals(fx: &Fixture) -> Vec<Refusal> {
    const EXHAUSTED: c_int = R::KeyExhausted as c_int;
    const UNINSTANTIATED: c_int = R::Uninstantiated as c_int;
    const TAG: c_int = R::TagMismatch as c_int;
    let f = *fx;
    let z = f.zeros;
    let (mut gcm, mut ccm, mut unseeded) = (null_mut(), null_mut(), null_mut());
    // SAFETY: `KEY` is 32 bytes and each handle is written to a local.
    unsafe {
        let k = KEY.as_ptr();
        let rc = oxi_aes_gcm_key_new_with_count(k, 32, 1 << 32, &raw mut gcm);
        assert_eq!(rc, OK);
        let rc = oxi_aes_ccm_key_new_with_count(k, 32, 16, 1 << 61, &raw mut ccm);
        assert_eq!(rc, OK);
        assert_eq!(oxi_hmac_drbg_sha256_new_rbg(&raw mut unseeded), OK);
    }
    let mut all = Vec::new();
    let mut add = |code, call| {
        all.push(Refusal {
            step: 6,
            code,
            call,
        });
    };
    // SAFETY: the three handles above and those of the fixture live until the
    // process ends, and one thread uses them. Each input is at most 40 of the
    // `IN_LEN` zero bytes at `z`, which are no tag and no wrapped key. Each
    // output is within the `OUT_LEN` bytes at `out`, or is `iv_out`, `tag_out`
    // or `word`. The same holds for the calls the loops below add.
    let seal = move |key, drbg| unsafe {
        oxi_aes_gcm_seal(key, drbg, z, 16, z, 32, f.out, f.iv_out, f.tag_out)
    };
    add(
        EXHAUSTED,
        call("oxi_aes_gcm_seal", move || seal(gcm, f.drbg)),
    );
    add(
        EXHAUSTED,
        call("oxi_aes_gcm_seal", move || seal(gcm, unseeded)),
    );
    add(
        UNINSTANTIATED,
        call("oxi_aes_gcm_seal", move || seal(f.gcm, unseeded)),
    );
    add(
        TAG,
        // SAFETY: as above.
        call("oxi_aes_gcm_open", move || unsafe {
            oxi_aes_gcm_open(f.gcm, z, z, 16, z, 32, z, f.out)
        }),
    );
    add(
        EXHAUSTED,
        // SAFETY: as above.
        call("oxi_aes_ccm_seal", move || unsafe {
            oxi_aes_ccm_seal(ccm, z, 13, z, 16, z, 32, f.out, f.tag_out)
        }),
    );
    for (code, key) in [(EXHAUSTED, ccm), (TAG, f.ccm)] {
        add(
            code,
            // SAFETY: as above.
            call("oxi_aes_ccm_open", move || unsafe {
                oxi_aes_ccm_open(key, z, 13, z, 16, z, 32, z, f.out)
            }),
        );
    }
    for (_, (op, unwrap)) in KW {
        // SAFETY: as above.
        add(TAG, call(op, move || unsafe { unwrap(f.kw, z, 40, f.out) }));
    }
    for (_, (op, unwrap)) in KWP {
        add(
            TAG,
            // SAFETY: as above.
            call(op, move || unsafe {
                unwrap(f.kw, z, 32, f.out, OUT_LEN, f.word.cast())
            }),
        );
    }
    for (i, (_, (op, unwrap))) in KWP.into_iter().enumerate() {
        let ct = f.kwp_wrapped[i];
        add(
            TOO_SMALL,
            // SAFETY: as above, with the 32 bytes kept at `ct` as the input
            // and a capacity of 0 at `out`.
            call(op, move || unsafe {
                unwrap(f.kw, ct, 32, f.out, 0, f.word.cast())
            }),
        );
    }
    // Records whose last byte, of the tag, is changed. Each closes its key.
    let wrong = f.records.map(|(record, len)| {
        let changed = kept(record, len).cast_mut();
        // SAFETY: `changed` starts `len` bytes that `kept` leaked, and `len`
        // is not 0.
        unsafe { *changed.add(len.saturating_sub(1)) ^= 1 };
        (changed.cast_const(), len)
    });
    for call in record_opens(f, RecordKeys::new(RecordUse::Open), wrong, OUT_LEN) {
        add(TAG, call);
    }
    all
}

/// Within step 6, memory that cannot be had is reported before the refusals
/// of [`step_6_refusals`], whichever of a call's allocations is refused, with
/// no slice formed, no invocation spent and no output written.
fn memory_is_the_first_refusal_of_step_6(fx: &Fixture) {
    let valid = valid_calls(fx);
    for Refusal { code, call, .. } in step_6_refusals(fx) {
        let stages = valid.iter().find(|(_, c)| c.op == call.op).unwrap().0;
        assert!(stages > 0, "{}", call.op);
        for skip in 0..stages {
            fx.fill_outputs();
            let (before, formed) = (counts(fx), SLICES_FORMED.get());
            counting::refuse_after(skip);
            let rc = (call.run)();
            // Read first: a refusal still armed would fall on `format!`.
            let refused = counting::was_refused();
            let what = format!("{}: allocation {skip}, before {code}", call.op);
            assert!(refused, "{what}: not made");
            assert_eq!(rc, INTERNAL, "{what}");
            assert_eq!(SLICES_FORMED.get(), formed, "{what}: a slice was formed");
            assert_eq!(counts(fx), before, "{what}: an invocation was spent");
            assert!(fx.outputs_untouched(), "{what}: an output was written");
        }
        // The control: with its memory, the call returns its own code.
        assert_eq!((call.run)(), code, "{}", call.op);
        assert!(fx.outputs_untouched(), "{}: an output", call.op);
    }
}

/// The seed path's draw, replaced so that every DRBG gets the same seed.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the seam's draw signature returns a result"
)]
fn same_draw(out: &mut [u8]) -> Result<(), oxicrypt_module::RbgError> {
    for (i, b) in (0u8..=u8::MAX).cycle().zip(out) {
        *b = i;
    }
    Ok(())
}

/// A GCM seal that cannot have its staging buffer draws no IV. Two DRBGs
/// with the same seed give the same IVs in turn, and the refused seal on one
/// of them leaves them in step. The draw it replaces belongs to the process.
#[test]
fn gcm_seal_without_memory_draws_no_iv() {
    if !in_own_process("aes::fault_tests::gcm_seal_without_memory_draws_no_iv") {
        return;
    }
    init(AlgorithmProfile::Unrestricted);
    oxicrypt_drbg::seam::set_get_entropy(same_draw);
    let (mut gcm, mut drbgs) = (null_mut(), [null_mut(); 2]);
    // SAFETY: `KEY` is 32 bytes, each handle is written to a local, and the
    // personalization is NULL with length 0.
    unsafe {
        assert_eq!(oxi_aes_gcm_key_new(KEY.as_ptr(), 32, &raw mut gcm), OK);
        for d in &mut drbgs {
            assert_eq!(oxi_hmac_drbg_sha256_new_rbg(d), OK);
            assert_eq!(oxi_drbg_instantiate(*d, null(), 0), OK);
        }
    }
    let seal = |drbg| {
        let (pt, mut ct, mut iv, mut tag) = ([0x42; 32], [0; 32], [0; 12], [0; 16]);
        // SAFETY: the handles live until the process ends and one thread uses
        // them, the four buffers have the lengths the function takes, and the
        // associated data is NULL with length 0.
        let rc = unsafe {
            oxi_aes_gcm_seal(
                gcm,
                drbg,
                null(),
                0,
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        (rc, iv)
    };
    let [a, b] = drbgs;
    counting::refuse_after(0);
    assert_eq!(seal(a).0, INTERNAL);
    assert!(counting::was_refused());
    let first = seal(a);
    assert_eq!(first.0, OK);
    assert_eq!(first, seal(b), "the refused seal drew an IV");
    // The control: one seal more on either puts them out of step.
    let second = seal(a);
    assert_ne!(second, first);
    assert_ne!(seal(a), seal(b));
}

/// Requires that the refusals of steps 1, 4 and 5 cover every function the
/// header declares, except those named as having none at that step.
fn refusals_cover_every_operation(refusals: &[Refusal]) {
    let all = declared(false);
    for step in [1, 3, 4, 5] {
        let mut covered: Vec<_> = refusals
            .iter()
            .filter(|r| r.step == step)
            .map(|r| r.call.op)
            .collect();
        covered.sort_unstable();
        covered.dedup();
        let want: Vec<_> = match step {
            1 => all.clone(),
            // No function here refuses anything at step 3: a handle exists
            // only for a key the profile permits.
            3 => vec![],
            // One function takes a DRBG handle, and six a TLS record handle.
            4 => vec![
                "oxi_aes_gcm_seal",
                "oxi_aes_tls12_key_records_left",
                "oxi_aes_tls12_open",
                "oxi_aes_tls12_seal",
                "oxi_aes_tls13_key_records_left",
                "oxi_aes_tls13_open",
                "oxi_aes_tls13_seal",
            ],
            _ => {
                let none = NO_LENGTH_REFUSAL;
                all.iter().copied().filter(|n| !none.contains(n)).collect()
            }
        };
        assert_eq!(covered, want, "step {step}");
    }
}

/// Memory that cannot be had returns 255 with the outputs untouched and no
/// invocation spent, from every constructor and every operation that stages
/// an output. A constructor returns it before its key length, profile, tag or
/// MAC length, data unit length, key halves, count and limit are checked but
/// after its pointers and the module state, and an operation before it forms
/// a slice over an input and before the refusals of [`step_6_refusals`]. A
/// refusal at steps 1 to 5 of an operation allocates nothing and forms no
/// slice. The module state and its profile belong to the process, so the
/// cases run in a process each.
#[test]
fn aes_allocation_failure() {
    assert_eq!(CONSTRUCTORS.map(|c| c.name).to_vec(), declared(true));
    let cases = ["operational", "restricted", "failed"];
    match case_in_own_process("aes::fault_tests::aes_allocation_failure", &cases) {
        None => {}
        Some("operational") => {
            init(AlgorithmProfile::Unrestricted);
            constructors_without_memory();
            let fx = Fixture::new(true);
            operations_without_memory(&fx);
            memory_is_the_first_refusal_of_step_6(&fx);
            let refusals = refusals(&fx);
            refusals_cover_every_operation(&refusals);
            refused_without_allocating(&fx, &refusals);
        }
        Some("restricted") => {
            init(AlgorithmProfile::Cnsa2);
            for c in &CONSTRUCTORS {
                for value in 0..=c.invalid {
                    let args = (c.key().as_ptr(), c.len_128(), value);
                    assert_eq!(construct(c, args, true, true), INTERNAL, "{}", c.name);
                    assert_eq!(construct(c, args, false, true), RESTRICTED, "{}", c.name);
                }
            }
            // The profile check of step 4: HMAC_DRBG with SHA-256.
            let f = Fixture::new(false);
            let z = f.zeros;
            // SAFETY: the handles and buffers of a fixture live until the
            // process ends, one thread uses them, and every length is within
            // its buffer.
            let seal = move || unsafe {
                oxi_aes_gcm_seal(f.gcm, f.drbg, z, 16, z, 32, f.out, f.iv_out, f.tag_out)
            };
            let refusal = Refusal {
                step: 4,
                code: RESTRICTED,
                call: call("oxi_aes_gcm_seal", seal),
            };
            refused_without_allocating(&f, &[refusal]);
        }
        Some(_) => {
            init(AlgorithmProfile::Unrestricted);
            let fx = Fixture::new(true);
            let step_2: Vec<_> = valid_calls(&fx)
                .into_iter()
                .map(|(_, call)| Refusal {
                    step: 2,
                    code: NOT_OPERATIONAL,
                    call,
                })
                .collect();
            assert_eq!(step_2.len(), declared(false).len());
            oxicrypt_module::enter_error_state("the refusals of step 2");
            refused_without_allocating(&fx, &step_2);
            for c in &CONSTRUCTORS {
                let args = (c.key().as_ptr(), c.key().len(), 0);
                for refuse in [true, false] {
                    let rc = construct(c, args, refuse, false);
                    assert_eq!(rc, NOT_OPERATIONAL, "{}", c.name);
                }
            }
        }
    }
}
