//! Drives every `oxi_aes_*` function of `oxicrypt.h` over sequences of calls
//! decoded from the input: on live, NULL, freed-and-replaced and wrong-mode
//! handles, with NULL pointers, lengths on both sides of each limit, ranges
//! that pass the end of the address space, and buffers that overlap each
//! other or a handle.
//!
//! `CONSTRUCTORS`, `FREES` and `OPERATIONS` hold one entry per function,
//! which declares the symbol as well as describing it, so a function joins
//! the target by its entry alone. A new mode also joins `Mode`.
//!
//! The target predicts the exact code of every call from the order of checks
//! the header states, and fails when the call returns another, or one the
//! function's documentation does not name. It also fails when:
//!
//! - a failed call writes to an output, or any call writes to an input or
//!   outside its outputs (AddressSanitizer, built into the library as well,
//!   reports an access outside the buffers passed);
//! - a ciphertext, wrapped key or MAC made earlier in the sequence does not
//!   open to its plaintext, or any other is accepted, one made under another
//!   key or tag length or for another function of the mode included, and a TLS
//!   record sealed under another key or IV value;
//! - the count a GCM or CCM key reports is not what its calls have spent, or
//!   that of a TLS record key not the records it has left, which for a held
//!   key is read when the hold is released;
//! - a TLS record is not sealed under the number the target counts, or is
//!   opened under another, or two seals of one TLS 1.2 handle write the same
//!   explicit bytes;
//! - a free releases a handle of another mode, or a handle not zeroized.
//!
//! A TLS record key is held as another call would hold it, and its number is
//! moved on towards the key's limit, by the library's test functions.
//!
//! The profile is fixed for a process, and the target runs under
//! Unrestricted, so no call returns `AlgorithmRestricted`. The module stays
//! operational: the DRBG handles draw from a fixed seed stream, which also
//! makes a run repeatable, so no call returns `NotOperational` or
//! `EntropyUnavailable`. AddressSanitizer stops the run when memory is
//! short, so no call returns `Internal`. Every call is made on one thread of
//! one process. The codes these conditions give are in the tables below and
//! are not produced here.

#![no_main]

use core::ffi::{c_int, c_void};
use core::ptr;

use libfuzzer_sys::fuzz_target;

#[allow(dead_code)] // the other targets use the rest of it
mod shared;

use shared::{
    ARENA, Arg, BUSY, ENTROPY_UNAVAILABLE, FreeFn, INTERNAL, INVALID_INPUT, Input, NOT_OPERATIONAL,
    NULL_POINTER, NewFn, OK, Place, SENTINEL, UNINSTANTIATED, UNTOUCHED, expect_eq, expect_in,
    freed_bytes_zero, initialise, operational, oxi_drbg_free, oxi_drbg_generate,
    oxi_drbg_instantiate, oxi_test_fail_next_draw_busy, oxi_test_hold_busy, shares_byte,
};

#[cfg(not(target_pointer_width = "64"))]
compile_error!("the lengths past the GCM, CCM, KW and KWP limits need a 64-bit usize");

const ALGORITHM_RESTRICTED: c_int = 6;
const BUFFER_TOO_SMALL: c_int = 11;
const NOT_BLOCK_ALIGNED: c_int = 20;
const TAG_MISMATCH: c_int = 22;
const LENGTH_MISMATCH: c_int = 23;
const INVALID_NONCE_LENGTH: c_int = 24;
const INVALID_PAYLOAD_LENGTH: c_int = 26;
const INVALID_AAD_LENGTH: c_int = 27;
const KEY_EXHAUSTED: c_int = 34;

const MAX_KEYS: usize = 8;
const MAX_RBGS: usize = 4;
const MAX_OPS: usize = 32;

/// The longest range the target puts memory behind. It is above 2^16, the
/// CCM payload limit under a 13-byte nonce, because `oxi_aes_ccm_open` reads
/// a ciphertext past that limit.
const MAX_BACKED: usize = 1 << 17;

/// The bytes of a handle that arguments are placed over when the allocator
/// does not report its size exactly. Every key handle holds a key schedule,
/// and every DRBG handle a DRBG state, longer than this.
const HANDLE_PREFIX: usize = 64;

/// The output of one DRBG generate after which the DRBG reseeds itself
/// before its next: 2^17 bits.
const RESEED_AFTER: usize = 1 << 14;

/// SP 800-38D §8.3.
const GCM_LIMIT: u64 = 1 << 32;
/// SP 800-38C §5.1.
const CCM_LIMIT: u64 = 1 << 61;
/// SP 800-38D §5.2.1.1.
const GCM_MAX_TEXT: usize = (1 << 36) - 32;
const GCM_MAX_AAD: usize = (1 << 61) - 1;
/// SP 800-38F Table 1, in bytes. The KWP plaintext limit is the longest whose
/// ciphertext stays within the table's 2^29 semiblocks.
const KW_MAX_CIPHERTEXT: usize = 1 << 57;
const KW_MAX_PLAINTEXT: usize = KW_MAX_CIPHERTEXT - 8;
const KWP_MAX_CIPHERTEXT: usize = 1 << 32;
const KWP_MAX_PLAINTEXT: usize = KWP_MAX_CIPHERTEXT - 8;
/// SP 800-38E §4: 2^20 blocks.
const XTS_MAX_DATA_UNIT: u64 = 1 << 24;
/// The records one TLS key seals, as the header gives it.
const SEAL_LIMIT: u64 = 23_726_566;
/// The type, version and length bytes of a TLS record.
const RECORD_HEADER: usize = 5;
/// The longest content of a TLS record, with the padding of TLS 1.3.
const MAX_CONTENT: usize = 1 << 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Gcm,
    Ccm,
    Cbc,
    Ctr,
    Kw,
    Cmac,
    Xts,
    Tls13,
    Tls12,
}

/// The calls a key accepts: those of one direction for a TLS record key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Use {
    Any,
    Seal,
    Open,
}

impl Mode {
    /// The invocations or records a new key of the mode may make, 0 for a
    /// mode that counts none.
    fn limit(self, usage: Use) -> u64 {
        match self {
            Mode::Gcm => GCM_LIMIT,
            Mode::Ccm => CCM_LIMIT,
            Mode::Cbc | Mode::Ctr | Mode::Kw | Mode::Cmac | Mode::Xts => 0,
            Mode::Tls13 | Mode::Tls12 if usage == Use::Seal => SEAL_LIMIT,
            Mode::Tls13 | Mode::Tls12 => u64::MAX,
        }
    }

    fn is_record(self) -> bool {
        matches!(self, Mode::Tls13 | Mode::Tls12)
    }

    /// What a record holds after its header besides the content and the
    /// padding: the content type and the tag, or the explicit bytes and the
    /// tag.
    fn record_overhead(self) -> usize {
        if self == Mode::Tls13 { 1 + 16 } else { 8 + 16 }
    }

    /// The bytes an open writes for a record of `len` bytes: the decrypted
    /// body, with the type and the padding in TLS 1.3 as zeros.
    fn opened_len(self, len: usize) -> usize {
        let body = len.saturating_sub(RECORD_HEADER);
        body.saturating_sub(if self == Mode::Tls13 { 16 } else { 8 + 16 })
    }
}

// ── Constructors ─────────────────────────────────────────────────────

/// Takes the key and its length, the IV value of a record key or NULL, the
/// extras and `out`.
type ConstructorCall = unsafe fn(*const u8, usize, *const u8, &[u64], *mut *mut c_void) -> c_int;

/// An argument of a constructor besides the key and `out`.
#[derive(Clone, Copy)]
enum Extra {
    /// A tag or MAC length, one of these.
    Tag(&'static [u64]),
    /// A preloaded count, at most this.
    Used(u64),
    /// An invocation limit, from 1 to this.
    Limit(u64),
    /// A data unit length, from 16 to `XTS_MAX_DATA_UNIT`, most often one of
    /// these.
    DataUnit(&'static [u64]),
    /// The bytes of record body that may fail to verify, any number.
    Skip,
}

impl Extra {
    fn accepts(self, value: u64) -> bool {
        match self {
            Extra::Tag(lengths) => lengths.contains(&value),
            Extra::Used(max) => value <= max,
            Extra::Limit(max) => value != 0 && value <= max,
            Extra::DataUnit(_) => (16..=XTS_MAX_DATA_UNIT).contains(&value),
            Extra::Skip => true,
        }
    }

    fn decode(self, input: &mut Input<'_>, valid: bool) -> u64 {
        let b = u64::from(input.byte());
        // `b % 4` chooses the arm and `b / 4` the value, so that every value
        // of an arm is in reach, the nearest to each limit included.
        let (arm, b) = (b % 4, b / 4);
        let value = match (self, arm) {
            (Extra::Tag(_), 0) if !valid && b % 4 == 0 => (1 << 32) + 16,
            (Extra::Tag(_), 0) if !valid => b % 20,
            (Extra::Tag(_), 1) if !valid => [0, 4, 7, 17][b as usize % 4],
            (Extra::Tag(lengths), _) => lengths[b as usize % lengths.len()],
            (Extra::Used(max) | Extra::Limit(max), 0) => max - u64::from(input.byte()),
            (Extra::Used(max) | Extra::Limit(max), 1) if !valid => max + 1 + b % 4,
            (Extra::Used(_) | Extra::Limit(_), 2) if !valid => 0,
            (Extra::Used(_) | Extra::Limit(_), _) => 1 + b,
            (Extra::DataUnit(_), 0) if !valid => [
                0,
                15,
                XTS_MAX_DATA_UNIT,
                XTS_MAX_DATA_UNIT + 1,
                (1 << 32) + 16,
            ][b as usize % 5],
            (Extra::DataUnit(lengths), _) => lengths[b as usize % lengths.len()],
            // The bodies of short records, and a count no record passes.
            (Extra::Skip, 0) => [17, 18, 33, 34, 1 << 32, u64::MAX][b as usize % 6],
            (Extra::Skip, 1) => 8 * b,
            (Extra::Skip, _) => 0,
        };
        assert!(!valid || self.accepts(value));
        value
    }
}

struct Constructor {
    name: &'static str,
    call: ConstructorCall,
    mode: Mode,
    usage: Use,
    key_lens: &'static [usize],
    /// The length of the IV value, 0 for a mode whose key takes none.
    iv_len: usize,
    extras: &'static [Extra],
}

/// The codes every constructor documents.
const NEW_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    INTERNAL,
    ALGORITHM_RESTRICTED,
];

const AES_KEYS: &[usize] = &[16, 24, 32];
/// Two keys of AES-128 or AES-256.
const XTS_KEYS: &[usize] = &[32, 64];
/// SP 800-52 Rev. 2 §3.3.1.
const TLS_KEYS: &[usize] = &[16, 32];
/// SP 800-38C Appendix A.1, less the lengths under 64 bits.
const CCM_TAGS: Extra = Extra::Tag(&[8, 10, 12, 14, 16]);
/// SP 800-38B Appendix A.2, of 64 bits or more.
const CMAC_TAGS: Extra = Extra::Tag(&[8, 9, 10, 11, 12, 13, 14, 15, 16]);
/// Without and with a partial last block.
const XTS_DATA_UNITS: Extra = Extra::DataUnit(&[16, 17, 31, 32, 33, 48]);

/// One constructor: its name, the C types of its arguments between `key_len`
/// and `out`, and its description.
macro_rules! constructor {
    ($name:ident($($kind:ident $i:literal),*) $mode:ident, $key_lens:expr, $extras:expr) => {{
        unsafe extern "C" {
            fn $name(key: *const u8, key_len: usize, $(_: $kind,)* out: *mut *mut c_void) -> c_int;
        }
        /// # Safety
        ///
        /// The C function's contract.
        unsafe fn call(
            key: *const u8,
            len: usize,
            _iv: *const u8,
            extra: &[u64],
            out: *mut *mut c_void,
        ) -> c_int {
            let _ = extra;
            // SAFETY: the arguments meet the C function's contract by this
            // function's.
            unsafe { $name(key, len, $(extra[$i] as $kind,)* out) }
        }
        Constructor {
            name: stringify!($name),
            call,
            mode: Mode::$mode,
            usage: Use::Any,
            key_lens: $key_lens,
            iv_len: 0,
            extras: $extras,
        }
    }};
}

/// One constructor of a TLS record key, which takes an IV value of
/// `$iv_len` bytes after the key.
macro_rules! record_constructor {
    ($name:ident($($kind:ident $i:literal),*) $mode:ident $usage:ident, $iv_len:literal, $extras:expr) => {{
        unsafe extern "C" {
            fn $name(
                key: *const u8,
                key_len: usize,
                iv: *const u8,
                $(_: $kind,)*
                out: *mut *mut c_void,
            ) -> c_int;
        }
        /// # Safety
        ///
        /// The C function's contract.
        unsafe fn call(
            key: *const u8,
            len: usize,
            iv: *const u8,
            extra: &[u64],
            out: *mut *mut c_void,
        ) -> c_int {
            let _ = extra;
            // SAFETY: the arguments meet the C function's contract by this
            // function's.
            unsafe { $name(key, len, iv, $(extra[$i] as $kind,)* out) }
        }
        Constructor {
            name: stringify!($name),
            call,
            mode: Mode::$mode,
            usage: Use::$usage,
            key_lens: TLS_KEYS,
            iv_len: $iv_len,
            extras: $extras,
        }
    }};
}

const CONSTRUCTORS: &[Constructor] = &[
    constructor!(oxi_aes_gcm_key_new() Gcm, AES_KEYS, &[]),
    constructor!(oxi_aes_gcm_key_new_with_count(u64 0) Gcm, AES_KEYS, &[Extra::Used(GCM_LIMIT)]),
    constructor!(oxi_aes_gcm_key_new_with_limit(u64 0) Gcm, AES_KEYS, &[Extra::Limit(GCM_LIMIT)]),
    constructor!(oxi_aes_ccm_key_new(usize 0) Ccm, AES_KEYS, &[CCM_TAGS]),
    constructor!(
        oxi_aes_ccm_key_new_with_count(usize 0, u64 1) Ccm, AES_KEYS,
        &[CCM_TAGS, Extra::Used(CCM_LIMIT)]
    ),
    constructor!(oxi_aes_cbc_key_new() Cbc, AES_KEYS, &[]),
    constructor!(oxi_aes_ctr_key_new() Ctr, AES_KEYS, &[]),
    constructor!(oxi_aes_kw_key_new() Kw, AES_KEYS, &[]),
    constructor!(oxi_aes_cmac_key_new(usize 0) Cmac, AES_KEYS, &[CMAC_TAGS]),
    constructor!(oxi_aes_xts_key_new(usize 0) Xts, XTS_KEYS, &[XTS_DATA_UNITS]),
    record_constructor!(oxi_aes_tls13_seal_key_new() Tls13 Seal, 12, &[]),
    record_constructor!(oxi_aes_tls13_open_key_new(u64 0) Tls13 Open, 12, &[Extra::Skip]),
    record_constructor!(oxi_aes_tls12_seal_key_new() Tls12 Seal, 4, &[]),
    record_constructor!(oxi_aes_tls12_open_key_new() Tls12 Open, 4, &[]),
];

// ── Free functions ───────────────────────────────────────────────────

struct Free {
    name: &'static str,
    call: FreeFn,
    mode: Mode,
}

macro_rules! free {
    ($name:ident $mode:ident) => {{
        unsafe extern "C" {
            fn $name(h: *mut c_void);
        }
        Free {
            name: stringify!($name),
            call: $name,
            mode: Mode::$mode,
        }
    }};
}

const FREES: &[Free] = &[
    free!(oxi_aes_gcm_key_free Gcm),
    free!(oxi_aes_ccm_key_free Ccm),
    free!(oxi_aes_cbc_key_free Cbc),
    free!(oxi_aes_ctr_key_free Ctr),
    free!(oxi_aes_kw_key_free Kw),
    free!(oxi_aes_cmac_key_free Cmac),
    free!(oxi_aes_xts_key_free Xts),
    free!(oxi_aes_tls13_key_free Tls13),
    free!(oxi_aes_tls12_key_free Tls12),
];

// ── Operations and count queries ─────────────────────────────────────

type OperationCall = unsafe fn(*mut c_void, &[Arg], &[usize]) -> c_int;

/// The length of a pointer argument. `Fixed`, `Word`, `KeyTag` and `Rbg` are
/// the fixed sizes, whose pointer is required: NULL returns `NullPointer`.
/// The rest are functions of the call's length argument at the index given,
/// and NULL is an empty range, except for `Record` and `Room`, whose pointer
/// is required too.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Len {
    Fixed(usize),
    /// One `uint64_t` or `uintptr_t`.
    Word,
    /// The key's tag or MAC length.
    KeyTag,
    /// A DRBG handle.
    Rbg,
    Var(usize),
    /// 8 bytes more than the length argument.
    Longer(usize),
    /// 8 bytes fewer than the length argument.
    Shorter(usize),
    /// A capacity, of which the function writes the count it stores in its
    /// `Word` output.
    Capacity(usize),
    /// A TLS record.
    Record(usize),
    /// The capacity for the record of a seal, or for the decrypted body of an
    /// open.
    Room(usize),
}

impl Len {
    fn required(self) -> bool {
        matches!(
            self,
            Len::Fixed(_) | Len::Word | Len::KeyTag | Len::Rbg | Len::Record(_) | Len::Room(_)
        )
    }

    fn bytes(self, n: &[usize], tag: usize) -> usize {
        match self {
            Len::Fixed(len) => len,
            Len::Word => 8,
            Len::KeyTag => tag,
            Len::Rbg => unreachable!("a DRBG handle's length is its handle_extent"),
            Len::Var(i) | Len::Capacity(i) | Len::Record(i) | Len::Room(i) => n[i],
            Len::Longer(i) => n[i].saturating_add(8),
            Len::Shorter(i) => n[i].saturating_sub(8),
        }
    }
}

/// A pointer argument of an operation, read or written. A DRBG handle counts
/// as written.
#[derive(Clone, Copy)]
enum Param {
    In(Len),
    Out(Len),
}

impl Param {
    fn len(self) -> Len {
        match self {
            Param::In(len) | Param::Out(len) => len,
        }
    }

    fn written(self) -> bool {
        matches!(self, Param::Out(_))
    }
}

/// How a length argument is chosen.
enum Size {
    /// The content type of a TLS record, which is passed as a byte: any of
    /// the 256, most often 0 or one of the types 20 to 23 that TLS uses.
    Type,
    /// Among these values half of the time.
    Among(&'static [usize]),
    /// At or near this function of the lengths before it.
    Near(fn(&[usize]) -> usize),
}

/// What a call that passes every check up to the lengths does to the key's
/// invocation count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Charge {
    None,
    /// Nothing: the function reports the count.
    Query,
    /// One GCM encryption.
    Gcm,
    /// The block-cipher calls of CCM, with this many for each payload block.
    Ccm(u64),
}

/// How the function named undoes an operation.
struct Reverse {
    name: &'static str,
    /// For each input of that function in turn, the argument of this
    /// operation that supplies it.
    inputs: &'static [usize],
    /// The argument of this operation it returns, if it returns one.
    returns: Option<usize>,
}

struct Operation {
    name: &'static str,
    call: OperationCall,
    mode: Mode,
    /// The pointer arguments in the order of the C signature, without the
    /// key.
    params: &'static [Param],
    /// The length arguments in the order of the C signature, with the content
    /// type of a TLS record among them.
    sizes: &'static [Size],
    codes: &'static [c_int],
    /// The check of the lengths, the fifth of the header's steps, without the
    /// XTS one, which is against the key's data unit length, and that of a
    /// TLS record, which [`State::check_open`] makes.
    check: fn(&[usize]) -> c_int,
    charge: Charge,
    /// Whether the function returns `TagMismatch` for an input that its
    /// reverse did not make under the key.
    authenticates: bool,
    reverse: Option<Reverse>,
}

impl Operation {
    /// The keys the function takes: a seal and an open of a TLS record each
    /// take those built for them.
    fn usage(&self) -> Use {
        if !self.mode.is_record() || self.charge == Charge::Query {
            Use::Any
        } else if self.authenticates {
            Use::Open
        } else {
            Use::Seal
        }
    }
}

macro_rules! c_type {
    (ptr) => { *mut u8 };
    (len) => { usize };
    (byte) => { u8 };
}

macro_rules! c_value {
    ($args:ident $n:ident ptr $i:literal) => {
        $args[$i].ptr
    };
    ($args:ident $n:ident len $i:literal) => {
        $n[$i]
    };
    ($args:ident $n:ident byte $i:literal) => {
        $n[$i] as u8
    };
}

/// One operation: its name, its C arguments after the key as indexes into
/// the pointer arguments (`ptr`) and the length arguments (`len`, or `byte`
/// for a content type), and the fields of its `Operation`.
macro_rules! operation {
    ($name:ident($($kind:ident $i:literal),*) { $($field:ident: $value:expr,)* }) => {{
        unsafe extern "C" {
            fn $name(key: *mut c_void, $(_: c_type!($kind)),*) -> c_int;
        }
        /// # Safety
        ///
        /// The C function's contract.
        unsafe fn call(key: *mut c_void, args: &[Arg], n: &[usize]) -> c_int {
            let _ = n;
            // SAFETY: the arguments meet the C function's contract by this
            // function's.
            unsafe { $name(key, $(c_value!(args n $kind $i)),*) }
        }
        Operation { name: stringify!($name), call, $($field: $value,)* }
    }};
}

const QUERY_CODES: &[c_int] = &[OK, NULL_POINTER, INVALID_INPUT, NOT_OPERATIONAL];
const GCM_SEAL_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    ALGORITHM_RESTRICTED,
    BUSY,
    INVALID_PAYLOAD_LENGTH,
    INVALID_AAD_LENGTH,
    INTERNAL,
    KEY_EXHAUSTED,
    UNINSTANTIATED,
    ENTROPY_UNAVAILABLE,
];
const GCM_OPEN_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    INVALID_PAYLOAD_LENGTH,
    INVALID_AAD_LENGTH,
    INTERNAL,
    TAG_MISMATCH,
];
const CCM_SEAL_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    INVALID_NONCE_LENGTH,
    INVALID_PAYLOAD_LENGTH,
    INTERNAL,
    KEY_EXHAUSTED,
];
const CCM_OPEN_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    INTERNAL,
    KEY_EXHAUSTED,
    TAG_MISMATCH,
];
const CBC_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    INVALID_PAYLOAD_LENGTH,
    NOT_BLOCK_ALIGNED,
    INTERNAL,
];
/// The codes of `oxi_aes_ctr` and `oxi_aes_cmac`.
const ANY_LENGTH_CODES: &[c_int] = &[OK, NULL_POINTER, INVALID_INPUT, NOT_OPERATIONAL, INTERNAL];
const XTS_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    LENGTH_MISMATCH,
    INTERNAL,
];
const KW_WRAP_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    LENGTH_MISMATCH,
    INVALID_PAYLOAD_LENGTH,
    INTERNAL,
];
const KW_UNWRAP_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    LENGTH_MISMATCH,
    INVALID_PAYLOAD_LENGTH,
    INTERNAL,
    TAG_MISMATCH,
];
const KWP_WRAP_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    LENGTH_MISMATCH,
    INVALID_PAYLOAD_LENGTH,
    BUFFER_TOO_SMALL,
    INTERNAL,
];
const KWP_UNWRAP_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    LENGTH_MISMATCH,
    INVALID_PAYLOAD_LENGTH,
    INTERNAL,
    TAG_MISMATCH,
    BUFFER_TOO_SMALL,
];
const CMAC_VERIFY_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    TAG_MISMATCH,
];

const RECORD_QUERY_CODES: &[c_int] = &[OK, NULL_POINTER, INVALID_INPUT, NOT_OPERATIONAL, BUSY];
const RECORD_SEAL_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    BUSY,
    KEY_EXHAUSTED,
    INVALID_PAYLOAD_LENGTH,
    BUFFER_TOO_SMALL,
    INTERNAL,
];
const RECORD_OPEN_CODES: &[c_int] = &[
    OK,
    NULL_POINTER,
    INVALID_INPUT,
    NOT_OPERATIONAL,
    BUSY,
    KEY_EXHAUSTED,
    INVALID_PAYLOAD_LENGTH,
    LENGTH_MISMATCH,
    BUFFER_TOO_SMALL,
    INTERNAL,
    TAG_MISMATCH,
];

const GCM_SIZES: &[Size] = &[
    Size::Among(&[0, 1, 16, GCM_MAX_AAD, GCM_MAX_AAD + 1, isize::MAX as usize]),
    Size::Among(&[0, 1, 15, 16, 17, GCM_MAX_TEXT, GCM_MAX_TEXT + 1]),
];
/// The nonce; the associated data, with both sides of the 2^16 − 2^8 bytes
/// at which its length takes 6 bytes to encode; and the payload, with both
/// sides of the limits under a nonce of 13, 12, 11, 10, 9 and 8 bytes.
const CCM_SIZES: &[Size] = &[
    Size::Among(&[0, 6, 7, 7, 8, 9, 10, 11, 12, 13, 13, 14]),
    Size::Among(&[0, 1, 14, 15, (1 << 16) - (1 << 8) - 1, (1 << 16) - (1 << 8)]),
    Size::Among(&[
        0,
        1,
        16,
        17,
        (1 << 16) - 1,
        1 << 16,
        (1 << 24) - 1,
        1 << 24,
        (1 << 32) - 1,
        1 << 32,
        1 << 40,
        1 << 48,
        1 << 56,
    ]),
];
const CBC_SIZES: &[Size] = &[Size::Among(&[0, 15, 16, 17, 32, 48, (1 << 40) + 1])];
const ANY_SIZES: &[Size] = &[Size::Among(&[0, 1, 8, 15, 16, 17, 32])];
/// The data unit lengths of `XTS_DATA_UNITS`, and none.
const XTS_SIZES: &[Size] = &[Size::Among(&[0, 16, 17, 31, 32, 33, 48])];
const KW_WRAP_SIZES: &[Size] = &[Size::Among(&[
    0,
    8,
    15,
    16,
    17,
    24,
    32,
    KW_MAX_PLAINTEXT,
    KW_MAX_PLAINTEXT + 8,
])];
const KW_UNWRAP_SIZES: &[Size] = &[Size::Among(&[
    0,
    16,
    23,
    24,
    25,
    32,
    KW_MAX_CIPHERTEXT,
    KW_MAX_CIPHERTEXT + 8,
])];
const KWP_WRAP_SIZES: &[Size] = &[
    Size::Among(&[0, 1, 7, 8, 9, 16, KWP_MAX_PLAINTEXT, KWP_MAX_PLAINTEXT + 1]),
    Size::Near(kwp_wrapped_len),
];
const KWP_UNWRAP_SIZES: &[Size] = &[
    Size::Among(&[
        0,
        8,
        15,
        16,
        17,
        24,
        KWP_MAX_CIPHERTEXT,
        KWP_MAX_CIPHERTEXT + 8,
    ]),
    Size::Near(|n| n[0].saturating_sub(8)),
];
const CONTENT_SIZE: Size = Size::Among(&[0, 1, 16, 100, MAX_CONTENT, MAX_CONTENT + 1]);
const TLS13_SEAL_SIZES: &[Size] = &[
    Size::Type,
    CONTENT_SIZE,
    Size::Among(&[0, 0, 0, 1, 16, MAX_CONTENT, isize::MAX as usize]),
    Size::Near(|n| sealed_len(Mode::Tls13, n)),
];
const TLS12_SEAL_SIZES: &[Size] = &[
    Size::Type,
    CONTENT_SIZE,
    Size::Near(|n| sealed_len(Mode::Tls12, n)),
];
/// Both sides of a header, of the shortest record of each version, and of
/// the longest.
const TLS13_OPEN_SIZES: &[Size] = &[
    Size::Among(&[0, 4, 5, 21, 22, 23, 38, 64, 16_406, 16_407]),
    Size::Near(|n| Mode::Tls13.opened_len(n[0])),
];
const TLS12_OPEN_SIZES: &[Size] = &[
    Size::Among(&[0, 4, 5, 28, 29, 30, 45, 64, 16_413, 16_414]),
    Size::Near(|n| Mode::Tls12.opened_len(n[0])),
];

/// The length of the record a seal makes of the lengths `n`: the content
/// type, the content, in TLS 1.3 the padding, and the capacity.
fn sealed_len(mode: Mode, n: &[usize]) -> usize {
    let padding = if mode == Mode::Tls13 { n[2] } else { 0 };
    (RECORD_HEADER + mode.record_overhead())
        .saturating_add(n[1])
        .saturating_add(padding)
}

fn check_seal(mode: Mode, n: &[usize]) -> c_int {
    let len = sealed_len(mode, n);
    if mode == Mode::Tls13 && n[0] == 0 {
        INVALID_INPUT
    } else if len > RECORD_HEADER + mode.record_overhead() + MAX_CONTENT {
        INVALID_PAYLOAD_LENGTH
    } else if n[n.len() - 1] < len {
        BUFFER_TOO_SMALL
    } else {
        OK
    }
}

fn no_check(_: &[usize]) -> c_int {
    OK
}

fn check_gcm(n: &[usize]) -> c_int {
    if n[1] > GCM_MAX_TEXT {
        INVALID_PAYLOAD_LENGTH
    } else if n[0] > GCM_MAX_AAD {
        INVALID_AAD_LENGTH
    } else {
        OK
    }
}

fn check_ccm_seal(n: &[usize]) -> c_int {
    let (nonce, payload) = (n[0], n[2]);
    if !(7..=13).contains(&nonce) {
        INVALID_NONCE_LENGTH
    } else if nonce > 7 && payload >= 1 << (8 * (15 - nonce)) {
        INVALID_PAYLOAD_LENGTH
    } else {
        OK
    }
}

fn check_cbc(n: &[usize]) -> c_int {
    if n[0] == 0 {
        INVALID_PAYLOAD_LENGTH
    } else if !n[0].is_multiple_of(16) {
        NOT_BLOCK_ALIGNED
    } else {
        OK
    }
}

/// The check of a KW or KWP length that is a multiple of 8, from `min` to
/// `max` bytes.
fn check_semiblocks(len: usize, min: usize, max: usize) -> c_int {
    if len < min || !len.is_multiple_of(8) {
        LENGTH_MISMATCH
    } else if len > max {
        INVALID_PAYLOAD_LENGTH
    } else {
        OK
    }
}

/// `((pt_len + 7) / 8) * 8 + 8`, as the header gives it.
fn kwp_wrapped_len(n: &[usize]) -> usize {
    (n[0].saturating_add(7) / 8 * 8).saturating_add(8)
}

fn check_kwp_wrap(n: &[usize]) -> c_int {
    if n[0] == 0 {
        LENGTH_MISMATCH
    } else if n[0] > KWP_MAX_PLAINTEXT {
        INVALID_PAYLOAD_LENGTH
    } else if n[1] < kwp_wrapped_len(n) {
        BUFFER_TOO_SMALL
    } else {
        OK
    }
}

/// The block-cipher calls of one CCM operation: the first block and the
/// tag's, the associated data behind its length encoding (SP 800-38C
/// Appendix A.2.2), and `passes` for each payload block.
fn ccm_cost(n: &[usize], passes: u64) -> u64 {
    let (aad, payload) = (n[1] as u64, n[2] as u64);
    let encoding = match aad {
        0 => 0,
        1..0xff00 => 2,
        0xff00..0x1_0000_0000 => 6,
        _ => 10,
    };
    2 + (encoding + aad).div_ceil(16) + passes * payload.div_ceil(16)
}

use Len::{Capacity, Fixed, KeyTag, Longer, Rbg, Room, Shorter, Var, Word};
use Param::{In, Out};

macro_rules! kw_wrap {
    ($name:ident, $reverse:literal) => {
        operation!($name(ptr 0, len 0, ptr 1) {
            mode: Mode::Kw,
            params: &[In(Var(0)), Out(Longer(0))],
            sizes: KW_WRAP_SIZES,
            codes: KW_WRAP_CODES,
            check: |n| check_semiblocks(n[0], 16, KW_MAX_PLAINTEXT),
            charge: Charge::None,
            authenticates: false,
            reverse: Some(Reverse { name: $reverse, inputs: &[1], returns: Some(0) }),
        })
    };
}

macro_rules! kw_unwrap {
    ($name:ident) => {
        operation!($name(ptr 0, len 0, ptr 1) {
            mode: Mode::Kw,
            params: &[In(Var(0)), Out(Shorter(0))],
            sizes: KW_UNWRAP_SIZES,
            codes: KW_UNWRAP_CODES,
            check: |n| check_semiblocks(n[0], 24, KW_MAX_CIPHERTEXT),
            charge: Charge::None,
            authenticates: true,
            reverse: None,
        })
    };
}

macro_rules! kwp_wrap {
    ($name:ident, $reverse:literal) => {
        operation!($name(ptr 0, len 0, ptr 1, len 1, ptr 2) {
            mode: Mode::Kw,
            params: &[In(Var(0)), Out(Capacity(1)), Out(Word)],
            sizes: KWP_WRAP_SIZES,
            codes: KWP_WRAP_CODES,
            check: check_kwp_wrap,
            charge: Charge::None,
            authenticates: false,
            reverse: Some(Reverse { name: $reverse, inputs: &[1], returns: Some(0) }),
        })
    };
}

macro_rules! kwp_unwrap {
    ($name:ident) => {
        operation!($name(ptr 0, len 0, ptr 1, len 1, ptr 2) {
            mode: Mode::Kw,
            params: &[In(Var(0)), Out(Capacity(1)), Out(Word)],
            sizes: KWP_UNWRAP_SIZES,
            codes: KWP_UNWRAP_CODES,
            check: |n| check_semiblocks(n[0], 16, KWP_MAX_CIPHERTEXT),
            charge: Charge::None,
            authenticates: true,
            reverse: None,
        })
    };
}

/// The open of a TLS record, whose lengths [`State::check_open`] checks.
macro_rules! record_open {
    ($name:ident $mode:ident, $sizes:expr) => {
        operation!($name(ptr 0, len 0, ptr 1, len 1, ptr 2, ptr 3) {
            mode: Mode::$mode,
            params: &[In(Len::Record(0)), Out(Room(1)), Out(Fixed(1)), Out(Word)],
            sizes: $sizes,
            codes: RECORD_OPEN_CODES,
            check: no_check,
            charge: Charge::None,
            authenticates: true,
            reverse: None,
        })
    };
}

macro_rules! count_query {
    ($name:ident $mode:ident) => {
        count_query!($name $mode, QUERY_CODES)
    };
    ($name:ident $mode:ident, $codes:expr) => {
        operation!($name(ptr 0) {
            mode: Mode::$mode,
            params: &[Out(Word)],
            sizes: &[],
            codes: $codes,
            check: no_check,
            charge: Charge::Query,
            authenticates: false,
            reverse: None,
        })
    };
}

const OPERATIONS: &[Operation] = &[
    count_query!(oxi_aes_gcm_key_invocations Gcm),
    operation!(oxi_aes_gcm_seal(ptr 0, ptr 1, len 0, ptr 2, len 1, ptr 3, ptr 4, ptr 5) {
        mode: Mode::Gcm,
        params: &[Out(Rbg), In(Var(0)), In(Var(1)), Out(Var(1)), Out(Fixed(12)), Out(Fixed(16))],
        sizes: GCM_SIZES,
        codes: GCM_SEAL_CODES,
        check: check_gcm,
        charge: Charge::Gcm,
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_gcm_open",
            inputs: &[4, 1, 3, 5],
            returns: Some(2),
        }),
    }),
    operation!(oxi_aes_gcm_open(ptr 0, ptr 1, len 0, ptr 2, len 1, ptr 3, ptr 4) {
        mode: Mode::Gcm,
        params: &[In(Fixed(12)), In(Var(0)), In(Var(1)), In(Fixed(16)), Out(Var(1))],
        sizes: GCM_SIZES,
        codes: GCM_OPEN_CODES,
        check: check_gcm,
        charge: Charge::None,
        authenticates: true,
        reverse: None,
    }),
    count_query!(oxi_aes_ccm_key_invocations Ccm),
    operation!(oxi_aes_ccm_seal(ptr 0, len 0, ptr 1, len 1, ptr 2, len 2, ptr 3, ptr 4) {
        mode: Mode::Ccm,
        params: &[In(Var(0)), In(Var(1)), In(Var(2)), Out(Var(2)), Out(KeyTag)],
        sizes: CCM_SIZES,
        codes: CCM_SEAL_CODES,
        check: check_ccm_seal,
        charge: Charge::Ccm(2),
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_ccm_open",
            inputs: &[0, 1, 3, 4],
            returns: Some(2),
        }),
    }),
    // No length check: a nonce or a ciphertext of a length that
    // `oxi_aes_ccm_seal` refuses is read, charged and a `TagMismatch`.
    operation!(oxi_aes_ccm_open(ptr 0, len 0, ptr 1, len 1, ptr 2, len 2, ptr 3, ptr 4) {
        mode: Mode::Ccm,
        params: &[In(Var(0)), In(Var(1)), In(Var(2)), In(KeyTag), Out(Var(2))],
        sizes: CCM_SIZES,
        codes: CCM_OPEN_CODES,
        check: no_check,
        charge: Charge::Ccm(3),
        authenticates: true,
        reverse: None,
    }),
    operation!(oxi_aes_cbc_encrypt(ptr 0, ptr 1, len 0, ptr 2) {
        mode: Mode::Cbc,
        params: &[In(Fixed(16)), In(Var(0)), Out(Var(0))],
        sizes: CBC_SIZES,
        codes: CBC_CODES,
        check: check_cbc,
        charge: Charge::None,
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_cbc_decrypt",
            inputs: &[0, 2],
            returns: Some(1),
        }),
    }),
    operation!(oxi_aes_cbc_decrypt(ptr 0, ptr 1, len 0, ptr 2) {
        mode: Mode::Cbc,
        params: &[In(Fixed(16)), In(Var(0)), Out(Var(0))],
        sizes: CBC_SIZES,
        codes: CBC_CODES,
        check: check_cbc,
        charge: Charge::None,
        authenticates: false,
        reverse: None,
    }),
    operation!(oxi_aes_ctr(ptr 0, ptr 1, len 0, ptr 2) {
        mode: Mode::Ctr,
        params: &[In(Fixed(16)), In(Var(0)), Out(Var(0))],
        sizes: ANY_SIZES,
        codes: ANY_LENGTH_CODES,
        check: no_check,
        charge: Charge::None,
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_ctr",
            inputs: &[0, 2],
            returns: Some(1),
        }),
    }),
    operation!(oxi_aes_xts_encrypt(ptr 0, ptr 1, len 0, ptr 2) {
        mode: Mode::Xts,
        params: &[In(Fixed(16)), In(Var(0)), Out(Var(0))],
        sizes: XTS_SIZES,
        codes: XTS_CODES,
        check: no_check,
        charge: Charge::None,
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_xts_decrypt",
            inputs: &[0, 2],
            returns: Some(1),
        }),
    }),
    operation!(oxi_aes_xts_decrypt(ptr 0, ptr 1, len 0, ptr 2) {
        mode: Mode::Xts,
        params: &[In(Fixed(16)), In(Var(0)), Out(Var(0))],
        sizes: XTS_SIZES,
        codes: XTS_CODES,
        check: no_check,
        charge: Charge::None,
        authenticates: false,
        reverse: None,
    }),
    kw_wrap!(oxi_aes_kw_wrap, "oxi_aes_kw_unwrap"),
    kw_unwrap!(oxi_aes_kw_unwrap),
    kwp_wrap!(oxi_aes_kwp_wrap, "oxi_aes_kwp_unwrap"),
    kwp_unwrap!(oxi_aes_kwp_unwrap),
    kw_wrap!(oxi_aes_kw_wrap_inverse, "oxi_aes_kw_unwrap_inverse"),
    kw_unwrap!(oxi_aes_kw_unwrap_inverse),
    kwp_wrap!(oxi_aes_kwp_wrap_inverse, "oxi_aes_kwp_unwrap_inverse"),
    kwp_unwrap!(oxi_aes_kwp_unwrap_inverse),
    operation!(oxi_aes_cmac(ptr 0, len 0, ptr 1) {
        mode: Mode::Cmac,
        params: &[In(Var(0)), Out(KeyTag)],
        sizes: ANY_SIZES,
        codes: ANY_LENGTH_CODES,
        check: no_check,
        charge: Charge::None,
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_cmac_verify",
            inputs: &[0, 1],
            returns: None,
        }),
    }),
    operation!(oxi_aes_cmac_verify(ptr 0, len 0, ptr 1) {
        mode: Mode::Cmac,
        params: &[In(Var(0)), In(KeyTag)],
        sizes: ANY_SIZES,
        codes: CMAC_VERIFY_CODES,
        check: no_check,
        charge: Charge::None,
        authenticates: true,
        reverse: None,
    }),
    operation!(oxi_aes_tls13_seal(byte 0, ptr 0, len 1, len 2, ptr 1, len 3, ptr 2) {
        mode: Mode::Tls13,
        params: &[In(Var(1)), Out(Room(3)), Out(Word)],
        sizes: TLS13_SEAL_SIZES,
        codes: RECORD_SEAL_CODES,
        check: |n| check_seal(Mode::Tls13, n),
        charge: Charge::None,
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_tls13_open",
            inputs: &[1],
            returns: Some(0),
        }),
    }),
    record_open!(oxi_aes_tls13_open Tls13, TLS13_OPEN_SIZES),
    count_query!(oxi_aes_tls13_key_records_left Tls13, RECORD_QUERY_CODES),
    operation!(oxi_aes_tls12_seal(byte 0, ptr 0, len 1, ptr 1, len 2, ptr 2) {
        mode: Mode::Tls12,
        params: &[In(Var(1)), Out(Room(2)), Out(Word)],
        sizes: TLS12_SEAL_SIZES,
        codes: RECORD_SEAL_CODES,
        check: |n| check_seal(Mode::Tls12, n),
        charge: Charge::None,
        authenticates: false,
        reverse: Some(Reverse {
            name: "oxi_aes_tls12_open",
            inputs: &[1],
            returns: Some(0),
        }),
    }),
    record_open!(oxi_aes_tls12_open Tls12, TLS12_OPEN_SIZES),
    count_query!(oxi_aes_tls12_key_records_left Tls12, RECORD_QUERY_CODES),
];

// ── The hold and the sequence number of a TLS record key ─────────────

unsafe extern "C" {
    fn oxi_test_hold_tls13_key(k: *mut c_void, on: c_int);
    fn oxi_test_hold_tls12_key(k: *mut c_void, on: c_int);
    fn oxi_test_set_tls13_sequence(k: *mut c_void, sequence: u64);
    fn oxi_test_set_tls12_sequence(k: *mut c_void, sequence: u64);
}

// ── The DRBG handles a GCM seal draws from ───────────────────────────

unsafe extern "C" {
    fn oxi_hmac_drbg_sha256_new_rbg(out: *mut *mut c_void) -> c_int;
    fn oxi_hash_drbg_sha256_new_rbg(out: *mut *mut c_void) -> c_int;
    fn oxi_ctr_drbg_aes256_new_rbg(out: *mut *mut c_void) -> c_int;
    fn oxi_test_set_seed_stream(seed: *const u8, len: usize);
}

const NEW_RBGS: &[NewFn] = &[
    oxi_hmac_drbg_sha256_new_rbg,
    oxi_hash_drbg_sha256_new_rbg,
    oxi_ctr_drbg_aes256_new_rbg,
];

/// Restarts the seed stream. An instantiate draws 64 bytes and a reseed 32,
/// so the stream outlasts a reseed of every DRBG handle.
fn restart_seed_stream() {
    let seed: [u8; 256] = core::array::from_fn(|i| i as u8);
    // SAFETY: `seed` is valid for its length.
    unsafe { oxi_test_set_seed_stream(seed.as_ptr(), seed.len()) };
}

struct RbgHandle {
    h: *mut c_void,
    instantiated: bool,
    held: bool,
    /// Whether the next draw from the handle reseeds it first.
    reseeds: bool,
}

/// The extent of a key or DRBG handle.
fn handle_extent(h: *mut c_void) -> usize {
    shared::handle_extent(h, HANDLE_PREFIX)
}

// ── The run ──────────────────────────────────────────────────────────

/// A live key handle, and what the calls on it have done.
struct Key {
    h: *mut c_void,
    mode: Mode,
    bytes: Vec<u8>,
    /// The tag, MAC or data unit length, 0 for a mode without one.
    tag: usize,
    /// What the key's calls have spent. For a TLS record key it is the number
    /// of its next record.
    used: u64,
    limit: u64,
    usage: Use,
    /// The IV value of a TLS record key.
    iv: Vec<u8>,
    held: bool,
    /// Whether a TLS record key serves no more records, whatever its number.
    closed: bool,
    /// The bytes of record body that may still fail to verify.
    skip_left: u64,
    /// The explicit bytes of the records a TLS 1.2 key sealed.
    explicit: Vec<Vec<u8>>,
}

impl Key {
    /// The number of a TLS record key's next record, 0 for any other key.
    fn sequence(&self) -> u64 {
        if self.mode.is_record() { self.used } else { 0 }
    }

    /// What the key's count query writes: the invocations it has made, or the
    /// records it has left.
    fn count(&self) -> u64 {
        if !self.mode.is_record() {
            self.used
        } else if self.closed {
            0
        } else {
            self.limit - self.used
        }
    }

    /// Whether the key opens `record`, a TLS record, as its next.
    fn is_due(&self, record: &Record) -> bool {
        self.matches(record) && self.sequence() == record.sequence && !self.held && self.count() > 0
    }

    /// Whether the key takes the calls that `record` is for, and holds the
    /// same bytes and lengths as the key it was made under.
    fn matches(&self, record: &Record) -> bool {
        let op = &OPERATIONS[record.operation];
        self.mode == op.mode
            && self.usage == op.usage()
            && self.bytes == record.key
            && self.iv == record.iv
            && self.tag == record.tag
    }

    /// The handle `h` that `c` built from these arguments.
    fn new(c: &Constructor, h: *mut c_void, bytes: Vec<u8>, iv: Vec<u8>, extras: &[u64]) -> Self {
        let mut key = Self {
            h,
            mode: c.mode,
            bytes,
            tag: 0,
            used: 0,
            limit: c.mode.limit(c.usage),
            usage: c.usage,
            iv,
            held: false,
            closed: false,
            skip_left: 0,
            explicit: Vec::new(),
        };
        for (e, &value) in c.extras.iter().zip(extras) {
            match e {
                Extra::Tag(_) | Extra::DataUnit(_) => key.tag = value as usize,
                Extra::Used(_) => key.used = value,
                Extra::Limit(_) => key.limit = value,
                Extra::Skip => key.skip_left = value,
            }
        }
        key
    }

    /// A key that opens records of `mode` from the number `sequence` on.
    fn opening(mode: Mode, bytes: Vec<u8>, iv: Vec<u8>, sequence: u64) -> Self {
        let c = CONSTRUCTORS
            .iter()
            .find(|c| c.mode == mode && c.usage == Use::Open)
            .expect("every record mode has a constructor for its open");
        let extras = vec![0; c.extras.len()];
        let mut h = ptr::null_mut();
        // SAFETY: the key and the IV value have the lengths of ones a
        // constructor of this mode accepted, and `h` is valid for a write of
        // one pointer.
        let rc = unsafe {
            (c.call)(
                bytes.as_ptr(),
                bytes.len(),
                iv.as_ptr(),
                &extras,
                &raw mut h,
            )
        };
        expect_eq(c.name, "for a record", rc, OK);
        let mut key = Self::new(c, h, bytes, iv, &extras);
        key.move_on(sequence);
        key
    }

    /// Takes or releases the hold on a TLS record key. The count is read
    /// again on a release, for a number that a refused call took.
    fn hold(&mut self, on: bool) {
        let hold = match self.mode {
            Mode::Tls13 => oxi_test_hold_tls13_key,
            Mode::Tls12 => oxi_test_hold_tls12_key,
            _ => return,
        };
        // SAFETY: the handle is live, of the function's type, and in use by
        // no call.
        unsafe { hold(self.h, c_int::from(on)) };
        self.held = on;
        if !on {
            self.query();
        }
    }

    /// Moves a TLS record key on to the number `sequence`, once its count has
    /// been read, which the move would otherwise hide. A hold is released for
    /// that and taken again.
    fn move_on(&mut self, sequence: u64) {
        assert!(self.used <= sequence && sequence <= self.limit);
        let set = match self.mode {
            Mode::Tls13 => oxi_test_set_tls13_sequence,
            Mode::Tls12 => oxi_test_set_tls12_sequence,
            _ => return,
        };
        let held = self.held;
        if held {
            self.hold(false);
        } else {
            self.query();
        }
        // SAFETY: the handle is live, of the function's type, and one thread
        // uses it.
        unsafe { set(self.h, sequence) };
        self.used = sequence;
        if held {
            self.hold(true);
        }
    }

    /// Compares the count of the key with what its calls have spent, or finds
    /// a held key in use.
    fn query(&self) {
        let query = |op: &&Operation| op.mode == self.mode && op.charge == Charge::Query;
        let Some(op) = OPERATIONS.iter().find(query) else {
            return;
        };
        let args = [Arg::fresh(vec![SENTINEL; 8])];
        // SAFETY: the handle is live and the argument valid for 8 bytes.
        let rc = unsafe { (op.call)(self.h, &args, &[]) };
        let (want, count) = if self.held {
            (BUSY, [SENTINEL; 8])
        } else {
            (OK, self.count().to_ne_bytes())
        };
        expect_eq(op.name, "between calls", rc, want);
        let Place::Fresh(read) = &args[0].place else {
            unreachable!("the argument has memory of its own");
        };
        assert!(
            *read == count,
            "{} between calls is not {}",
            op.name,
            self.count()
        );
    }
}

/// An input that `operation` must open under a key of these bytes.
#[derive(Clone)]
struct Record {
    operation: usize,
    key: Vec<u8>,
    tag: usize,
    inputs: Vec<Vec<u8>>,
    returns: Option<Vec<u8>>,
    /// The IV value, the number and the content type of a TLS record.
    iv: Vec<u8>,
    sequence: u64,
    content_type: u8,
}

struct State {
    arena: Vec<u8>,
    keys: Vec<Key>,
    rbgs: Vec<RbgHandle>,
    records: Vec<Record>,
    /// Whether the next seed draw returns `Busy`.
    busy_draw: bool,
}

/// Input bytes that differ along their length.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(7) ^ seed).collect()
}

fn pick(input: &mut Input<'_>, len: usize) -> usize {
    usize::from(input.byte()) % len
}

/// Moves `off` down, or up from the first bytes, to where `arena + off` is
/// aligned for a pointer or an integer of 8 bytes.
fn aligned(arena: &[u8], off: usize) -> usize {
    let past = (arena.as_ptr().addr() + off) % 8;
    if off >= past {
        off - past
    } else {
        off + 8 - past
    }
}

fn decode_size(input: &mut Input<'_>, size: &Size, n: &[usize]) -> usize {
    let values = match size {
        Size::Type => {
            return match input.byte() % 8 {
                b @ 0..=3 => 23 - usize::from(b),
                4 => 0,
                _ => usize::from(input.byte()),
            };
        }
        Size::Among(values) => values,
        Size::Near(f) => {
            let near = f(n);
            return match input.byte() % 8 {
                0 => near.saturating_sub(1),
                1 => near.saturating_sub(pick(input, 9)),
                2 => near.saturating_add(1),
                3 => near.saturating_add(pick(input, 256)),
                4 => pick(input, 32),
                _ => near,
            };
        }
    };
    match input.byte() % 8 {
        0..=3 => values[pick(input, values.len())],
        4 => usize::from(input.byte()),
        5 => 8 * usize::from(input.byte()),
        6 => 16 * pick(input, 16),
        _ => match input.byte() % 4 {
            0 => (isize::MAX as usize) + 1 + usize::from(input.byte()),
            1 => usize::from(input.u16()),
            _ => usize::from(input.byte()),
        },
    }
}

impl State {
    fn new() -> Self {
        Self {
            arena: (0..ARENA).map(|i| i as u8).collect(),
            keys: Vec::new(),
            rbgs: Vec::new(),
            records: Vec::new(),
            busy_draw: false,
        }
    }

    /// Calls a constructor. With `valid` every argument is one it accepts.
    /// Returns the index of the key it built.
    fn construct(&mut self, input: &mut Input<'_>, c: &Constructor, valid: bool) -> Option<usize> {
        let key_len = match input.byte() {
            b if valid || b % 4 != 3 => c.key_lens[usize::from(b / 4) % c.key_lens.len()],
            _ => match input.byte() % 8 {
                0 => (isize::MAX as usize) + 1 + usize::from(input.byte()),
                1 => c.key_lens[pick(input, c.key_lens.len())] + 1,
                2 => c.key_lens[pick(input, c.key_lens.len())] - 1,
                3 => 0,
                _ => usize::from(input.byte()),
            },
        };
        let extras: Vec<u64> = c.extras.iter().map(|e| e.decode(input, valid)).collect();
        // Three keys of each length, so that several handles hold the same
        // key. Two modes share none: a raw block under one mode could be a
        // tag of another. The first is a prefix of the first of each longer
        // length, and the others differ from it in their last or first byte
        // alone, so a constructor that drops the end of its key makes two
        // keys open the same ciphertexts.
        let variant = input.byte() % 4;
        // An XTS key may be refused for its two halves being equal.
        let equal_halves = c.mode == Mode::Xts && !valid && input.one_in(8);
        let key_material = || {
            let mut bytes = pattern((c.mode as u8) << 4, key_len);
            if equal_halves {
                bytes.copy_within(..key_len / 2, key_len - key_len / 2);
                return bytes;
            }
            let flipped = match variant {
                2 => bytes.last_mut(),
                3 => bytes.first_mut(),
                _ => None,
            };
            if let Some(b) = flipped {
                *b ^= 0x80;
            }
            bytes
        };
        let place = if valid { 0 } else { input.byte() % 16 };
        let key = match place {
            1 => Arg::null(key_len),
            _ if key_len > isize::MAX as usize => Arg::unbacked(8, key_len),
            2 if key_len >= 2 => Arg::unbacked(usize::MAX - key_len + 2, key_len),
            3..=6 => {
                let off = usize::from(input.u16()) % (ARENA - key_len);
                self.arena[off..off + key_len].copy_from_slice(&key_material());
                Arg::arena(&mut self.arena, off, key_len)
            }
            _ => Arg::fresh(key_material()),
        };
        let iv = self.iv_value(input, c.iv_len, valid);
        // An IV value in the arena may lie over the key, so both are read
        // back once both are in place.
        let read_back = |a: &Arg| match a.place {
            Place::Null | Place::Handle | Place::Unbacked => Vec::new(),
            Place::Fresh(_) | Place::Arena(_) => self.contents(a).to_vec(),
        };
        let (key_bytes, iv_bytes) = (read_back(&key), read_back(&iv));

        let mut local = UNTOUCHED;
        let before = self.arena.clone();
        let mut overlap = false;
        let mut in_arena = None;
        let out: *mut *mut c_void = match if valid { 0 } else { input.byte() % 8 } {
            1 => ptr::null_mut(),
            2 | 3 => {
                // Near an arena key or IV value, to overlap it or to lie next
                // to it.
                let read = [key.range(), iv.range()];
                let base = read[pick(input, 2)].or(read[0]).or(read[1]);
                let near = base.map_or(0, |(off, _)| off) + pick(input, 48);
                let off = aligned(&self.arena, near.min(ARENA - 8));
                overlap = read.iter().flatten().any(|&r| shares_byte(r, (off, 8)));
                in_arena = Some(off);
                self.arena[off..off + 8].as_mut_ptr().cast()
            }
            _ => &raw mut local,
        };

        let refused = key.len > isize::MAX as usize
            || matches!(key.place, Place::Unbacked)
            || matches!(iv.place, Place::Unbacked);
        let (key_1, key_2) = key_bytes.split_at(key_bytes.len() / 2);
        let accepted = c.extras.iter().zip(&extras).all(|(e, &v)| e.accepts(v))
            && (c.mode != Mode::Xts || key_1 != key_2);
        let no_iv = c.iv_len > 0 && iv.ptr.is_null();
        let want = if key.ptr.is_null() || no_iv || out.is_null() {
            NULL_POINTER
        } else if refused || overlap || !c.key_lens.contains(&key_len) || !accepted {
            INVALID_INPUT
        } else {
            OK
        };
        // SAFETY: `key` is NULL, valid for `key_len` bytes, or a range above
        // `isize::MAX` or past the end of the address space, which the
        // header's first step refuses; `iv` is NULL, valid for its length, or
        // a range past the end of the address space, refused there too; `out`
        // is NULL or valid for a write of one pointer.
        let rc = unsafe { (c.call)(key.ptr, key_len, iv.ptr, &extras, out) };
        expect_in(c.name, "constructor", rc, NEW_CODES);
        expect_eq(c.name, "constructor", rc, want);

        let mut h = local;
        if let (Some(off), OK) = (in_arena, rc) {
            // SAFETY: `out` is the 8 aligned arena bytes at `off`.
            h = unsafe { out.read() };
            // An address in the arena would make a run unrepeatable.
            self.arena[off..off + 8].copy_from_slice(&before[off..off + 8]);
        }
        assert!(
            self.arena == before,
            "{} wrote outside *out, or wrote it and returned {rc}",
            c.name
        );
        if let Place::Fresh(v) = &key.place {
            assert!(*v == key_bytes, "{} wrote to its key", c.name);
        }
        if let Place::Fresh(v) = &iv.place {
            assert!(*v == iv_bytes, "{} wrote to its IV value", c.name);
        }
        if rc != OK {
            assert_eq!(local, UNTOUCHED, "{} failed and wrote *out", c.name);
            return None;
        }
        assert!(!h.is_null() && h != UNTOUCHED, "{} wrote {h:?}", c.name);

        Some(self.keep(Key::new(c, h, key_bytes, iv_bytes, &extras)))
    }

    /// Adds `key` to the keys, in place of the oldest when there are
    /// `MAX_KEYS`, and returns its index.
    fn keep(&mut self, key: Key) -> usize {
        if self.keys.len() == MAX_KEYS {
            let oldest = self.keys.remove(0);
            free_key(oldest);
        }
        self.keys.push(key);
        self.keys.len() - 1
    }

    /// The IV value argument of a constructor, one of two of its length. With
    /// `valid` it is one the constructor accepts.
    fn iv_value(&mut self, input: &mut Input<'_>, len: usize, valid: bool) -> Arg {
        if len == 0 {
            return Arg::null(0);
        }
        let mut bytes = pattern(0x5c, len);
        // The two differ in the first byte. The number of a TLS 1.3 record is
        // XORed into the last 8, where two IV values could give two numbers
        // one IV.
        if input.one_in(2) {
            bytes[0] ^= 0x80;
        }
        match if valid { 0 } else { input.byte() % 8 } {
            1 => Arg::null(len),
            2 => Arg::unbacked(usize::MAX - len + 2, len),
            3 | 4 => {
                let off = usize::from(input.u16()) % (ARENA - len);
                self.arena[off..off + len].copy_from_slice(&bytes);
                Arg::arena(&mut self.arena, off, len)
            }
            _ => Arg::fresh(bytes),
        }
    }

    /// Changes a TLS record key, which decides the codes of its calls from
    /// the fourth of the header's steps on: takes or releases its hold, or
    /// moves its number on, at most to its limit. A number never goes back,
    /// since a seal key would then make two records under one IV. A key at
    /// its last record is then used for two calls of its own function, so
    /// that the second meets the limit, and one at its limit for one.
    fn record_key(&mut self, input: &mut Input<'_>) {
        let of_mode: Vec<usize> = (0..self.keys.len())
            .filter(|&i| self.keys[i].mode.is_record())
            .collect();
        if of_mode.is_empty() {
            return;
        }
        let key = &mut self.keys[of_mode[pick(input, of_mode.len())]];
        let step = u64::from(input.byte());
        match step % 4 {
            0 | 1 => key.hold(!key.held),
            2 => key.move_on(key.used.saturating_add(step).min(key.limit)),
            _ => {
                if key.held {
                    key.hold(false);
                }
                let left = step / 128;
                key.move_on(key.used.max(key.limit - left));
                let (h, mode, usage) = (key.h, key.mode, key.usage);
                let own = OPERATIONS
                    .iter()
                    .position(|o| o.mode == mode && o.usage() == usage)
                    .expect("a record key has a function of its own");
                for _ in 0..=left {
                    // Opening what the first call sealed adds a key, which
                    // may take the place of this one.
                    let Some(k) = self.keys.iter().position(|k| k.h == h) else {
                        return;
                    };
                    self.call(input, own, Some(k), Vec::new(), false);
                }
            }
        }
    }

    /// Frees NULL, or a key by the function of some mode, and builds another
    /// in place of one it released.
    fn free(&mut self, input: &mut Input<'_>) {
        let f = &FREES[pick(input, FREES.len())];
        if self.keys.is_empty() || input.one_in(8) {
            // SAFETY: NULL is a documented argument.
            let freed = unsafe { freed_bytes_zero(f.call, ptr::null_mut()) };
            assert_eq!(freed, -1, "{} released an allocation for NULL", f.name);
            return;
        }
        let i = pick(input, self.keys.len());
        if input.one_in(4) && f.mode != self.keys[i].mode {
            // SAFETY: the handle is live, and the function frees none of
            // another mode.
            let freed = unsafe { freed_bytes_zero(f.call, self.keys[i].h) };
            assert_eq!(
                freed, -1,
                "{} released a {:?} handle",
                f.name, self.keys[i].mode
            );
            return;
        }
        let key = self.keys.swap_remove(i);
        free_key(key);
        let c = &CONSTRUCTORS[pick(input, CONSTRUCTORS.len())];
        self.construct(input, c, true);
    }

    /// Builds a DRBG handle, and instantiates it unless `bare`.
    fn new_rbg(&mut self, input: &mut Input<'_>, bare: bool) -> usize {
        let mut h = ptr::null_mut();
        // SAFETY: `h` is valid for a write of one pointer.
        let rc = unsafe { NEW_RBGS[pick(input, NEW_RBGS.len())](&raw mut h) };
        assert_eq!(rc, OK, "a _new_rbg constructor failed");
        if self.rbgs.len() == MAX_RBGS {
            free_rbg(&self.rbgs.remove(0));
        }
        self.rbgs.push(RbgHandle {
            h,
            instantiated: false,
            held: false,
            reseeds: false,
        });
        let i = self.rbgs.len() - 1;
        if !bare {
            self.instantiate(i);
        }
        i
    }

    fn instantiate(&mut self, i: usize) {
        restart_seed_stream();
        let r = &mut self.rbgs[i];
        // SAFETY: `r.h` is a live `_new_rbg` handle, and NULL with a length
        // of 0 is a documented personalization string.
        let rc = unsafe { oxi_drbg_instantiate(r.h, ptr::null(), 0) };
        let busy = r.held || self.busy_draw;
        expect_eq(
            "oxi_drbg_instantiate",
            "seal DRBG",
            rc,
            if busy { BUSY } else { OK },
        );
        if !r.held {
            r.instantiated = !self.busy_draw;
            r.reseeds = false;
            self.busy_draw = false;
        }
    }

    /// Changes the DRBG handles, whose state decides the codes of a GCM seal
    /// from the fourth of the header's steps on.
    fn rbg(&mut self, input: &mut Input<'_>) {
        let action = input.byte() % 8;
        if action < 2 || self.rbgs.is_empty() {
            self.new_rbg(input, action == 0);
            return;
        }
        let i = pick(input, self.rbgs.len());
        match action {
            2 => self.instantiate(i),
            3 => free_rbg(&self.rbgs.swap_remove(i)),
            4 | 5 => {
                let r = &mut self.rbgs[i];
                r.held = !r.held;
                // SAFETY: `r.h` is a live `_new_rbg` handle that no call is
                // using.
                unsafe { oxi_test_hold_busy(r.h, c_int::from(r.held)) };
            }
            // Makes a reseed due on the next draw, and with 7 makes that
            // reseed, or an instantiate before it, find the source busy.
            _ => {
                restart_seed_stream();
                let mut out = vec![0; RESEED_AFTER];
                let want = self.draw(i);
                // SAFETY: the handle is live, NULL with a length of 0 is a
                // documented additional input, and `out` is valid for its
                // length.
                let rc = unsafe {
                    oxi_drbg_generate(self.rbgs[i].h, ptr::null(), 0, out.as_mut_ptr(), out.len())
                };
                expect_eq("oxi_drbg_generate", "seal DRBG", rc, want);
                self.rbgs[i].reseeds |= rc == OK;
                if action == 7 {
                    // SAFETY: arms a counter in the library; no pointer is
                    // passed.
                    unsafe { oxi_test_fail_next_draw_busy(0) };
                    self.busy_draw = true;
                }
            }
        }
    }

    /// The code of a draw from DRBG handle `i`, with its effect on the
    /// handle.
    fn draw(&mut self, i: usize) -> c_int {
        let r = &mut self.rbgs[i];
        if r.held {
            BUSY
        } else if !r.instantiated {
            UNINSTANTIATED
        } else if r.reseeds && self.busy_draw {
            self.busy_draw = false;
            BUSY
        } else {
            r.reseeds = false;
            OK
        }
    }

    /// The bytes an argument's range holds.
    fn contents<'a>(&'a self, a: &'a Arg) -> &'a [u8] {
        match &a.place {
            Place::Fresh(v) => v,
            Place::Arena(off) => &self.arena[*off..*off + a.len],
            Place::Null | Place::Handle | Place::Unbacked => {
                assert_eq!(a.len, 0, "a range with no memory of its own was accepted");
                &[]
            }
        }
    }

    /// A key for an operation of `mode` that takes keys of `usage`: with
    /// `wild`, sometimes NULL or a key of any mode. One time in four, and more
    /// with `wild`, a TLS record key may be one the function refuses, of the
    /// other direction, held or with no record left.
    fn pick_key(
        &mut self,
        input: &mut Input<'_>,
        mode: Mode,
        usage: Use,
        wild: bool,
    ) -> Option<usize> {
        let mut any = usage == Use::Any || input.one_in(4);
        if wild {
            match input.byte() % 8 {
                0 => return None,
                1 | 2 if !self.keys.is_empty() => return Some(pick(input, self.keys.len())),
                3..=5 => any = true,
                _ => {}
            }
        }
        let of_mode: Vec<usize> = (0..self.keys.len())
            .filter(|&i| {
                let k = &self.keys[i];
                k.mode == mode && (any || (k.usage == usage && !k.held && k.count() > 0))
            })
            .collect();
        if !of_mode.is_empty() {
            return Some(of_mode[pick(input, of_mode.len())]);
        }
        self.build_key(input, mode, usage)
    }

    /// Builds a key of `mode` for `usage` by one of its constructors.
    fn build_key(&mut self, input: &mut Input<'_>, mode: Mode, usage: Use) -> Option<usize> {
        let builders: Vec<&Constructor> = CONSTRUCTORS
            .iter()
            .filter(|c| c.mode == mode && (usage == Use::Any || c.usage == usage))
            .collect();
        let c = builders[pick(input, builders.len())];
        self.construct(input, c, true)
    }

    /// A range of `len` bytes for argument `i` of a call on `handles`,
    /// holding `contents`, or the sentinel for an output. With `wild` it may
    /// be one the function refuses.
    fn place(
        &mut self,
        input: &mut Input<'_>,
        (i, param): (usize, Param),
        len: usize,
        contents: Option<Vec<u8>>,
        handles: &[*mut c_void],
        wild: bool,
    ) -> Arg {
        let word = param.len() == Word;
        let choice = if wild {
            input.byte() % 16
        } else {
            3 + input.byte() % 8
        };
        match choice {
            0 => Arg::null(len),
            1 | 14 if !handles.is_empty() => {
                let h = handles[pick(input, handles.len())];
                let extent = handle_extent(h);
                // In the last 8 bytes half of the time.
                let mut off = if input.one_in(2) {
                    usize::from(input.u16()) % extent
                } else {
                    extent - 1 - pick(input, 8)
                };
                if word {
                    off -= off % 8;
                }
                Arg::in_handle(h, off, len)
            }
            // The range passes the end of the address space by a byte.
            2 if len >= 2 && !word => Arg::unbacked(usize::MAX - len + 2, len),
            _ if len > MAX_BACKED => {
                // Every range has its own 2^61 bytes, far above any
                // allocation, or they all have the same.
                let region = if choice == 3 { 1 } else { i + 1 };
                Arg::unbacked(region << 61, len)
            }
            8.. if len <= ARENA => {
                let mut off = usize::from(input.u16()) % (ARENA - len + 1);
                if word {
                    off = aligned(&self.arena, off);
                }
                if let Some(contents) = contents {
                    self.arena[off..off + len].copy_from_slice(&contents);
                }
                Arg::arena(&mut self.arena, off, len)
            }
            _ => Arg::fresh(contents.unwrap_or_else(|| vec![SENTINEL; len])),
        }
    }

    /// Chooses an operation or a count query, a key and, half of the time, the
    /// inputs that an earlier call made for it, and makes the call.
    fn operate(&mut self, input: &mut Input<'_>) {
        let index = pick(input, OPERATIONS.len());
        let op = &OPERATIONS[index];
        // An exhausted input reads as zeros, which leave this off.
        let wild = input.byte() % 4 == 3;

        // Half of the time, what an earlier call made for this function.
        let mut replay = Vec::new();
        let mut key = None;
        if input.one_in(2) {
            let made: Vec<&Record> = self
                .records
                .iter()
                .filter(|r| r.operation == index)
                .collect();
            if !made.is_empty() {
                let r = made[pick(input, made.len())].clone();
                // A TLS record goes half of the time to a key it is the next
                // record of, and otherwise to one that must refuse it, unless
                // the first that matches has come to its number.
                key = if op.usage() == Use::Open && input.one_in(2) {
                    Some(self.opener(op, &r))
                } else {
                    self.keys.iter().position(|k| k.matches(&r))
                };
                if key.is_some() {
                    replay.clone_from(&r.inputs);
                }
            }
        }
        if key.is_none() {
            key = self.pick_key(input, op.mode, op.usage(), wild);
        }
        self.call(input, index, key, replay, wild);
    }

    /// Makes one call of the operation at `index` on `key`, or on NULL, and
    /// undoes it when it succeeds. Its inputs are those of `replay`, one of
    /// them changed in a bit some of the time, or new ones when it is empty.
    fn call(
        &mut self,
        input: &mut Input<'_>,
        index: usize,
        key: Option<usize>,
        mut replay: Vec<Vec<u8>>,
        wild: bool,
    ) {
        let op = &OPERATIONS[index];
        let tag = match key {
            Some(k) if self.keys[k].mode == op.mode => self.keys[k].tag,
            // Refused for its handle, whatever the tag.
            _ => 16,
        };
        let mut handles: Vec<*mut c_void> = key.iter().map(|&k| self.keys[k].h).collect();

        let ins = || op.params.iter().filter(|p| !p.written());
        let mut n: Vec<usize> = Vec::new();
        for (i, size) in op.sizes.iter().enumerate() {
            let replayed = ins()
                .zip(&replay)
                .find(|(p, _)| [Var(i), Len::Record(i)].contains(&p.len()))
                .map(|(_, bytes)| bytes.len());
            n.push(match replayed {
                Some(len) => len,
                None => decode_size(input, size, &n),
            });
        }
        if !replay.is_empty() && input.byte() % 4 == 3 {
            let bytes = &mut replay[usize::from(input.byte()) % ins().count()];
            if !bytes.is_empty() {
                let at = usize::from(input.u16()) % bytes.len();
                bytes[at] ^= 1 << (input.byte() % 8);
            }
        }

        let mut replay = replay.into_iter();
        let mut rbg = None;
        let mut args = Vec::new();
        for (i, &param) in op.params.iter().enumerate() {
            if param.len() == Rbg {
                let h = match input.byte() % 8 {
                    0 if wild => ptr::null_mut(),
                    // The key handle, which the function refuses as an
                    // overlap before it reads a DRBG handle.
                    1 if wild && !handles.is_empty() => handles[0],
                    _ => {
                        let r = if self.rbgs.is_empty() {
                            self.new_rbg(input, false)
                        } else {
                            pick(input, self.rbgs.len())
                        };
                        rbg = Some(r);
                        handles.push(self.rbgs[r].h);
                        self.rbgs[r].h
                    }
                };
                let len = if h.is_null() { 0 } else { handle_extent(h) };
                args.push(Arg::in_handle(h, 0, len));
                continue;
            }
            let len = param.len().bytes(&n, tag);
            let contents = if param.written() {
                None
            } else {
                Some(match replay.next() {
                    Some(bytes) => bytes,
                    None if len > MAX_BACKED => Vec::new(),
                    None => {
                        let mut bytes = pattern(input.byte(), len);
                        // The length field of a record that no seal made is
                        // most often right, so that its tag is checked.
                        if matches!(param.len(), Len::Record(_))
                            && len >= RECORD_HEADER
                            && !input.one_in(4)
                        {
                            let field = (len - RECORD_HEADER) as u16;
                            bytes[3..5].copy_from_slice(&field.to_be_bytes());
                        }
                        bytes
                    }
                })
            };
            args.push(self.place(input, (i, param), len, contents, &handles, wild));
        }

        if let (Some(record), Some(key)) = (self.perform(op, key, rbg, &args, &n), key) {
            self.undo(input, record, key);
        }
    }

    /// Records what a successful call made and opens it on the same handle,
    /// `key`, or a TLS record on a key for its open. What an authenticating
    /// function opens is then offered, half of the time, to another such
    /// function of the mode on the same handle, and otherwise to the same
    /// function under another key or tag length; a TLS record always to keys
    /// that differ in the key and in the IV value.
    fn undo(&mut self, input: &mut Input<'_>, record: Record, key: usize) {
        let op = &OPERATIONS[record.operation];
        self.records.push(record.clone());
        if op.usage() == Use::Open {
            let opener = self.opener(op, &record);
            self.open(op, opener, &record);
            // The same record again, which is no longer the next one.
            if input.one_in(4) {
                self.open(op, opener, &record);
            }
            self.offer_to_others(input, op, &record);
            return;
        }
        self.open(op, key, &record);
        if op.authenticates {
            let others: Vec<&Operation> = OPERATIONS
                .iter()
                .filter(|o| o.mode == op.mode && o.authenticates && o.name != op.name)
                .collect();
            if !others.is_empty() && input.one_in(2) {
                self.open(others[pick(input, others.len())], key, &record);
            } else if let Some(k) = self.other_key(input, op.mode, &record) {
                if op.mode == Mode::Cmac && self.keys[k].bytes == record.key {
                    self.record_mac(op, k, &record.inputs[0]);
                }
                self.open(op, k, &record);
            }
        }
    }

    /// The index of a key that opens `record`, a TLS record, as its next: one
    /// that has come to its number, or a new one moved on to it. So a record
    /// sealed under any number but the one the target counts is refused.
    fn opener(&mut self, op: &Operation, record: &Record) -> usize {
        if let Some(due) = self.keys.iter().position(|k| k.is_due(record)) {
            return due;
        }
        let (key, iv) = (record.key.clone(), record.iv.clone());
        self.keep(Key::opening(op.mode, key, iv, record.sequence))
    }

    /// Offers `record`, a TLS record, at its own number to an open key that
    /// differs from the one it was made under in one bit of the key, and then
    /// to one that differs in one bit of the IV value. Each must refuse it,
    /// and is freed at once: a TLS 1.3 key whose IV value is close to another
    /// can share an IV with it under another number.
    fn offer_to_others(&mut self, input: &mut Input<'_>, op: &Operation, record: &Record) {
        for of_iv in [false, true] {
            let (mut key, mut iv) = (record.key.clone(), record.iv.clone());
            let changed = if of_iv { &mut iv } else { &mut key };
            let at = pick(input, changed.len());
            changed[at] ^= 1 << (input.byte() % 8);
            self.keys
                .push(Key::opening(op.mode, key, iv, record.sequence));
            self.open(op, self.keys.len() - 1, record);
            free_key(self.keys.pop().expect("the key was added above"));
        }
    }

    /// Records the MAC that `key` makes of `message`, for `verify` to open
    /// one made under the same key bytes. A shorter MAC under them,
    /// zero-filled to the length of this key's, is this MAC when the bytes
    /// it lacks are zero, and is then to be accepted. Under other key bytes
    /// nothing is recorded: the library's answer would be taken for the
    /// truth about a handle that holds the wrong key.
    fn record_mac(&mut self, verify: &Operation, key: usize, message: &[u8]) {
        let make = OPERATIONS
            .iter()
            .find(|o| o.reverse.as_ref().is_some_and(|r| r.name == verify.name))
            .expect("a MAC function has a verification");
        let args = [
            Arg::fresh(message.to_vec()),
            Arg::fresh(vec![SENTINEL; self.keys[key].tag]),
        ];
        let made = self.perform(make, Some(key), None, &args, &[message.len()]);
        self.records.extend(made);
    }

    /// A key of `mode` whose bytes differ from those `record` was made under,
    /// or whose tag, MAC or data unit length does, or half of the time a new
    /// key.
    fn other_key(&mut self, input: &mut Input<'_>, mode: Mode, record: &Record) -> Option<usize> {
        let others: Vec<usize> = (0..self.keys.len())
            .filter(|&i| {
                let k = &self.keys[i];
                k.mode == mode && (k.bytes != record.key || k.tag != record.tag)
            })
            .collect();
        if others.is_empty() || input.one_in(2) {
            self.build_key(input, mode, Use::Any)
        } else {
            Some(others[pick(input, others.len())])
        }
    }

    /// Calls `op` on the inputs of `record`, in buffers of their own. The
    /// authenticating functions of a mode all take the same inputs, except
    /// that a tag is cut or zero-filled to the tag length of the key.
    /// [`State::perform`] requires the plaintext back when `record` was made
    /// for `op` and this key, and the input refused otherwise.
    fn open(&mut self, op: &Operation, key: usize, record: &Record) {
        let mut n = vec![record.returns.as_ref().map_or(0, Vec::len); op.sizes.len()];
        let mut inputs = record.inputs.iter();
        let mut args = Vec::new();
        for param in op.params {
            args.push(if param.written() {
                if let Room(i) = param.len() {
                    n[i] = op.mode.opened_len(n[0]);
                }
                let len = param.len().bytes(&n, 0);
                Arg::fresh(vec![SENTINEL; len])
            } else {
                let mut bytes = inputs.next().expect("a record holds every input").clone();
                match param.len() {
                    Var(i) | Len::Record(i) => n[i] = bytes.len(),
                    KeyTag => bytes.resize(self.keys[key].tag, 0),
                    _ => {}
                }
                Arg::fresh(bytes)
            });
        }
        self.perform(op, Some(key), None, &args, &n);
    }

    /// The code of the lengths of a TLS record, the fifth of the header's
    /// steps for an open, or `None` when it passes them or has no memory
    /// behind it, which no refusal then keeps the function from reading.
    fn check_open(&self, mode: Mode, record: &Arg, capacity: usize) -> Option<c_int> {
        if matches!(record.place, Place::Unbacked) {
            return None;
        }
        let bytes = self.contents(record);
        let Some(&[_, _, _, high, low]) = bytes.first_chunk::<RECORD_HEADER>() else {
            return Some(LENGTH_MISMATCH);
        };
        let field = usize::from(u16::from_be_bytes([high, low]));
        if field > mode.record_overhead() + MAX_CONTENT {
            Some(INVALID_PAYLOAD_LENGTH)
        } else if field < mode.record_overhead() || field != bytes.len() - RECORD_HEADER {
            Some(LENGTH_MISMATCH)
        } else if capacity < mode.opened_len(bytes.len()) {
            Some(BUFFER_TOO_SMALL)
        } else {
            None
        }
    }

    /// The code of the header's steps 1, 4 and 5 for a call, or `None` when
    /// it passes them. Step 2 refuses nothing while the module is
    /// operational, and step 3 is a constructor's.
    fn refusal(
        &self,
        op: &Operation,
        key: Option<usize>,
        rbg: Option<usize>,
        args: &[Arg],
        n: &[usize],
    ) -> Option<c_int> {
        let params = || op.params.iter().zip(args);
        let Some(key) = key.map(|k| &self.keys[k]) else {
            return Some(NULL_POINTER);
        };
        if params().any(|(p, a)| p.len().required() && a.ptr.is_null()) {
            return Some(NULL_POINTER);
        }
        if key.mode != op.mode {
            return Some(INVALID_INPUT);
        }
        let malformed = |a: &Arg| {
            (a.ptr.is_null() && a.len > 0)
                || a.len > isize::MAX as usize
                || a.ptr.addr().checked_add(a.len).is_none()
        };
        // A length that no pointer goes with, the padding of a TLS 1.3
        // record, has the same bound.
        if args.iter().any(malformed) || n.iter().any(|&len| len > isize::MAX as usize) {
            return Some(INVALID_INPUT);
        }
        let mut ranges = vec![((key.h.addr(), handle_extent(key.h)), true)];
        ranges.extend(params().map(|(p, a)| ((a.ptr.addr(), a.len), p.written())));
        for (i, (a, a_written)) in ranges.iter().enumerate() {
            for (b, b_written) in &ranges[i + 1..] {
                if (*a_written || *b_written) && shares_byte(*a, *b) {
                    return Some(INVALID_INPUT);
                }
            }
        }
        if key.held || rbg.is_some_and(|r| self.rbgs[r].held) {
            return Some(BUSY);
        }
        if op.usage() != Use::Any {
            if op.usage() != key.usage {
                return Some(INVALID_INPUT);
            }
            if key.count() == 0 {
                return Some(KEY_EXHAUSTED);
            }
        }
        if op.usage() == Use::Open {
            return self.check_open(op.mode, &args[0], n[1]);
        }
        if op.mode == Mode::Xts && n[0] != key.tag {
            return Some(LENGTH_MISMATCH);
        }
        Some((op.check)(n)).filter(|&rc| rc != OK)
    }

    /// The record of a call with these inputs, when an earlier call made
    /// them. A CMAC is a prefix of the longer CMACs of its message. A TLS
    /// record is opened only under its own number.
    fn record(&self, op: &Operation, key: &Key, inputs: &[Vec<u8>]) -> Option<&Record> {
        let cmac = op.mode == Mode::Cmac;
        self.records.iter().find(|r| {
            let ins = op.params.iter().filter(|p| !p.written());
            OPERATIONS[r.operation].name == op.name
                && r.key == key.bytes
                && r.iv == key.iv
                && r.sequence == key.sequence()
                && (r.tag == key.tag || cmac)
                && ins.zip(&r.inputs).zip(inputs).all(|((p, made), given)| {
                    made == given || (cmac && p.len() == KeyTag && made.starts_with(given))
                })
        })
    }

    /// Makes a call and checks everything the header states of its result.
    /// Returns the record of a success that another function undoes.
    fn perform(
        &mut self,
        op: &Operation,
        key: Option<usize>,
        rbg: Option<usize>,
        args: &[Arg],
        n: &[usize],
    ) -> Option<Record> {
        let refusal = self.refusal(op, key, rbg, args, n);
        // A range with no memory behind it is passed only to a call that one
        // of these checks refuses, since the function makes them before it
        // reads a buffer: `span` and `disjoint` (NULL, too long, past the end
        // of the address space, overlapping), the hold on the DRBG handle,
        // and the mode's length check (`check_gcm_lengths`,
        // `check_ccm_lengths` in a seal, `check_cbc_len`,
        // `check_kw_plaintext_len`, `check_kw_ciphertext_len`,
        // `kwp_wrapped_len` and its comparison with `out_cap`,
        // `check_kwp_ciphertext_len`, `check_xts_len`, `sealed_record_len`),
        // or a TLS record key's hold, direction or limit. `opened_record_len`
        // reads the record's header, so no refusal of its lengths counts
        // here. `oxi_aes_ccm_open`, `oxi_aes_ctr` and the CMAC functions have
        // no length check, so they get one only with a refusal of the first
        // kind.
        if refusal.is_none() && args.iter().any(|a| matches!(a.place, Place::Unbacked)) {
            return None;
        }

        let mut inputs: Vec<Vec<u8>> = Vec::new();
        let mut made: Option<Record> = None;
        let sequence = key.map_or(0, |k| self.keys[k].sequence());
        let want = match (refusal, key) {
            (Some(rc), _) => rc,
            (None, None) => unreachable!("a NULL key is refused"),
            (None, Some(k)) => {
                for (p, a) in op.params.iter().zip(args) {
                    if !p.written() {
                        inputs.push(self.contents(a).to_vec());
                    }
                }
                let cost = match op.charge {
                    Charge::None | Charge::Query => 0,
                    Charge::Gcm => 1,
                    Charge::Ccm(passes) => ccm_cost(n, passes),
                };
                if cost > 0 && self.keys[k].used + cost > self.keys[k].limit {
                    KEY_EXHAUSTED
                } else {
                    self.keys[k].used += cost;
                    made = self.record(op, &self.keys[k], &inputs).cloned();
                    let returned = made.as_ref().and_then(|r| r.returns.as_ref());
                    let returned = returned.map_or(0, Vec::len);
                    if op.usage() != Use::Any {
                        let key = &mut self.keys[k];
                        if op.usage() == Use::Seal || made.is_some() {
                            key.used += 1;
                            key.skip_left = 0;
                        } else {
                            let body = (n[0] - RECORD_HEADER) as u64;
                            match key.skip_left.checked_sub(body) {
                                Some(left) => key.skip_left = left,
                                None => key.closed = true,
                            }
                        }
                    }
                    let fits = op.params.iter().all(|p| match p.len() {
                        Capacity(i) => returned <= n[i],
                        _ => true,
                    });
                    if let Some(r) = rbg {
                        self.draw(r)
                    } else if op.authenticates && made.is_none() {
                        TAG_MISMATCH
                    } else if op.authenticates && !fits {
                        BUFFER_TOO_SMALL
                    } else {
                        OK
                    }
                }
            }
        };

        let before = self.arena.clone();
        let fresh: Vec<Option<Vec<u8>>> = op
            .params
            .iter()
            .zip(args)
            .map(|(p, a)| match &a.place {
                Place::Fresh(v) if !p.written() => Some(v.clone()),
                _ => None,
            })
            .collect();
        let h = key.map_or(ptr::null_mut(), |k| self.keys[k].h);
        // SAFETY: `h` is NULL or a live key handle, and so is the DRBG
        // handle of its type, except that it may be the key handle, which
        // the header's first step refuses. Every other range is valid for
        // its length, or one that `refusal` found the function refuses
        // before it reads or writes the range.
        let rc = unsafe { (op.call)(h, args, n) };
        let on = key.map_or_else(
            || "NULL".to_owned(),
            |k| format!("{:?} key, lengths {n:?}", self.keys[k].mode),
        );
        expect_in(op.name, &on, rc, op.codes);
        expect_eq(op.name, &on, rc, want);

        let word = op
            .params
            .iter()
            .zip(args)
            .find(|(p, _)| p.len() == Word)
            .filter(|_| rc == OK)
            .map(|(_, a)| {
                let bytes = self.contents(a).try_into().expect("a word has 8 bytes");
                u64::from_ne_bytes(bytes)
            });
        // The bytes of argument `i` a successful call may have written.
        let written = |i: usize| match op.params[i] {
            Out(Rbg) | In(_) => 0,
            Out(Room(_)) if op.usage() == Use::Open => op.mode.opened_len(n[0]),
            Out(Room(_)) => sealed_len(op.mode, n),
            Out(Capacity(_)) => word.expect("a capacity comes with a word") as usize,
            Out(_) => args[i].len,
        };
        if let Some(word) = word {
            let returned = made.as_ref().and_then(|r| r.returns.as_ref());
            let want = match (op.charge, key, returned) {
                (Charge::Query, Some(k), _) => self.keys[k].count(),
                (_, _, Some(returned)) => returned.len() as u64,
                _ if op.usage() == Use::Seal => sealed_len(op.mode, n) as u64,
                _ => kwp_wrapped_len(n) as u64,
            };
            assert_eq!(word, want, "{} ({on}) wrote the count {word}", op.name);
        }

        let mut inside = self.arena == before;
        if !inside && rc == OK {
            let ranges: Vec<(usize, usize)> = (0..args.len())
                .filter_map(|i| args[i].range().map(|(off, _)| (off, off + written(i))))
                .collect();
            inside = (0..ARENA)
                .filter(|&i| self.arena[i] != before[i])
                .all(|i| ranges.iter().any(|&(from, to)| from <= i && i < to));
        }
        assert!(
            inside,
            "{} ({on}) returned {rc} and wrote outside its outputs",
            op.name
        );
        for (i, a) in args.iter().enumerate() {
            let Place::Fresh(now) = &a.place else {
                continue;
            };
            if let Some(was) = &fresh[i] {
                assert!(now == was, "{} ({on}) wrote to its input {i}", op.name);
            } else {
                let from = if rc == OK { written(i) } else { 0 };
                assert!(
                    now[from..].iter().all(|&b| b == SENTINEL),
                    "{} ({on}) returned {rc} and wrote to argument {i} from byte {from}",
                    op.name
                );
            }
        }

        if op.usage() == Use::Seal && rc == OK {
            let sealed = self.contents(&args[1])[..written(1)].to_vec();
            let key = &mut self.keys[key.expect("a NULL key seals nothing")];
            check_sealed(op, &on, key, &sealed, n[0] as u8, sequence);
        }

        // A count query follows every call on a key that counts, so that a
        // charge is compared with the call that made it.
        if let Some(k) = key
            && op.charge != Charge::Query
        {
            self.keys[k].query();
        }
        if rc != OK {
            return None;
        }

        if let Some(Record {
            returns: Some(want),
            content_type,
            ..
        }) = &made
        {
            let i = op
                .params
                .iter()
                .position(|p| p.written())
                .expect("a function that returns a plaintext has an output");
            let mut want = want.clone();
            if op.usage() == Use::Open {
                // Zeros follow the content where the type and the padding of
                // a TLS 1.3 record were.
                want.resize(written(i), 0);
                assert_eq!(
                    self.contents(&args[i + 1]),
                    [*content_type],
                    "{} ({on}) returned another content type",
                    op.name
                );
            }
            assert!(
                self.contents(&args[i])[..written(i)] == want[..],
                "{} ({on}) did not return the plaintext",
                op.name
            );
        }
        let reverse = op.reverse.as_ref()?;
        let key = &self.keys[key?];
        // The inputs still hold what the call read: no output overlaps one.
        let bytes = |&i: &usize| {
            let all = self.contents(&args[i]);
            let len = if op.params[i].written() {
                written(i)
            } else {
                all.len()
            };
            all[..len].to_vec()
        };
        Some(Record {
            operation: OPERATIONS
                .iter()
                .position(|o| o.name == reverse.name)
                .expect("a reverse is in the table"),
            key: key.bytes.clone(),
            tag: key.tag,
            inputs: reverse.inputs.iter().map(bytes).collect(),
            returns: reverse.returns.as_ref().map(bytes),
            iv: key.iv.clone(),
            sequence,
            content_type: match op.usage() {
                Use::Seal => n[0] as u8,
                Use::Any | Use::Open => 0,
            },
        })
    }

    fn finish(&mut self) {
        for key in self.keys.drain(..) {
            free_key(key);
        }
        for rbg in self.rbgs.drain(..) {
            free_rbg(&rbg);
        }
        // Moves an armed draw failure out of reach of the next input.
        // SAFETY: arms a counter in the library; no pointer is passed.
        unsafe { oxi_test_fail_next_draw_busy(c_int::MAX) };
        assert!(operational(), "the module left its operational state");
    }
}

/// Checks the bytes of a record that `op` sealed under the number `sequence`
/// of `key` and that no key hides: the header, and in TLS 1.2 the 8 explicit
/// bytes, which no earlier record of the handle may have.
fn check_sealed(
    op: &Operation,
    on: &str,
    key: &mut Key,
    record: &[u8],
    content_type: u8,
    sequence: u64,
) {
    let [high, low] = ((record.len() - RECORD_HEADER) as u16).to_be_bytes();
    // RFC 8446 §5.2: the type of a TLS 1.3 record is encrypted, and its
    // header says 23, application data.
    let header_type = match op.mode {
        Mode::Tls13 => 23,
        _ => content_type,
    };
    assert_eq!(
        record[..RECORD_HEADER],
        [header_type, 3, 3, high, low],
        "{} ({on}) made another header",
        op.name
    );
    if op.mode == Mode::Tls12 {
        let explicit = record[RECORD_HEADER..][..8].to_vec();
        assert!(
            !key.explicit.contains(&explicit),
            "{} ({on}) made two records with the explicit bytes {explicit:?}",
            op.name
        );
        assert_eq!(
            explicit,
            sequence.to_be_bytes(),
            "{} ({on}) wrote another number into its record",
            op.name
        );
        key.explicit.push(explicit);
    }
}

fn free_key(mut key: Key) {
    let f = FREES
        .iter()
        .find(|f| f.mode == key.mode)
        .expect("every mode has a free function");
    if key.held {
        key.hold(false);
    }
    // SAFETY: the handle is live, of the function's mode and in use by no
    // call, and its owner has been taken from the state, so it is freed once.
    let freed = unsafe { freed_bytes_zero(f.call, key.h) };
    assert_eq!(freed, 1, "{} did not zeroize all of the handle", f.name);
}

fn free_rbg(rbg: &RbgHandle) {
    // SAFETY: the handle is live and in use by no call, and its owner has
    // been taken from the state, so it is freed once.
    unsafe {
        oxi_test_hold_busy(rbg.h, 0);
        oxi_drbg_free(rbg.h);
    }
}

fuzz_target!(
    init: initialise(),
    |data: &[u8]| {
        let mut input = Input { data };
        let mut state = State::new();
        for _ in 0..MAX_OPS {
            if input.is_empty() {
                break;
            }
            match input.byte() % 8 {
                0 => {
                    let c = &CONSTRUCTORS[pick(&mut input, CONSTRUCTORS.len())];
                    state.construct(&mut input, c, false);
                }
                1 => state.free(&mut input),
                2 if input.one_in(2) => state.record_key(&mut input),
                2 => state.rbg(&mut input),
                _ => state.operate(&mut input),
            }
        }
        state.finish();
    }
);
