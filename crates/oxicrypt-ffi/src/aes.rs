//! C ABI for the AES modes: one opaque key handle type per mode, each built
//! once from its key bytes and holding that mode's Rust key, so the key's
//! profile gate, its fixed tag, MAC or data unit length and its invocation
//! count apply to every call on the handle. A key is 16, 24 or 32 bytes, and
//! an XTS key, which is two AES keys, 32 or 64.
//!
//! The protection of TLS 1.3 and TLS 1.2 records with AES-GCM counts as two
//! modes here, each with its handle type. Their keys are 16 or 32 bytes.
//!
//! # Lifecycle
//!
//! ```c
//! OxiAesGcmKey *key = NULL;
//! OxiDrbg *drbg = NULL;
//! if (oxi_aes_gcm_key_new(key_bytes, 32, &key) != 0) { /* handle error */ }
//! if (oxi_hmac_drbg_sha256_new_rbg(&drbg) != 0
//!     || oxi_drbg_instantiate(drbg, NULL, 0) != 0) { /* handle error */ }
//! uint8_t iv[12], tag[16];
//! oxi_aes_gcm_seal(key, drbg, aad, aad_len, pt, pt_len, ct, iv, tag);
//! oxi_aes_gcm_open(key, iv, aad, aad_len, ct, pt_len, tag, pt_out);
//! oxi_drbg_free(drbg);
//! oxi_aes_gcm_key_free(key);
//! ```
//!
//! Every `_key_free` accepts NULL as a no-op. Freeing a handle twice, or
//! while another thread uses it, is undefined behaviour.
//!
//! # Handles
//!
//! A handle is an allocation of this crate whose first field is an
//! [`OxiKeyHeader`]: a kind naming the mode and a fixed magic, both written
//! by this crate at construction. Only the Rust key built inside the
//! allocation is module code. Every symbol reads the header through a
//! `*const OxiKeyHeader` before it forms a reference of the handle's type,
//! and returns `InvalidInput = 5` when the kind is not the symbol's mode or
//! the magic is wrong, so a handle of one mode passed to a symbol of another
//! is refused at run time as the distinct C types refuse it at compile time.
//! A `_key_free` given a handle of another mode frees nothing, and the
//! handle stays live to be freed by its own mode's `_key_free`. Freeing a
//! handle drops its Rust key, which zeroizes the key schedule, then
//! zeroizes every byte of the allocation.
//!
//! Any number of threads may use one handle at once, except a TLS record
//! handle, which serves one call at a time because each seal and open
//! changes its sequence number. A call takes the handle's hold word, reaches
//! the Rust key only while it has it, and gives it back however it ends.
//!
//! # Check order
//!
//! Every function but the free functions checks in this order and returns
//! the first failure:
//!
//! 1. Its pointers, the NULL ones first. A NULL required pointer returns
//!    `NullPointer = 10`: the key handle, the DRBG handle, the key bytes of
//!    a `_key_new` whatever `key_len` is, and every buffer of fixed size
//!    (an IV, a salt, a counter, a data unit number, a tag, a MAC, `iv_out`,
//!    `tag_out`, `content_type_out`, `written`, and the `out` of a `_key_new`
//!    or a count query, which is a `_key_invocations` or a
//!    `_key_records_left`), and `record`, `record_out` and `content_out` of a
//!    TLS record function, whatever their lengths. Then
//!    `InvalidInput = 5` for a handle whose header names another mode or
//!    whose magic is wrong; a NULL optional pointer, which is every other
//!    pointer, the CCM nonce included, with a non-zero length; a length,
//!    `padding_len` included, above `isize::MAX`; a range that ends past the
//!    top of the address
//!    space; and a writable range that shares a byte with any other range.
//!    The key handle and the DRBG handle count as writable ranges, since a
//!    call updates the key's count and the DRBG's hold, so an input that
//!    shares a byte with either, and a DRBG handle that is the key handle,
//!    are refused too. In-place operation is therefore refused.
//! 2. The module state: `NotOperational = 1`. A `_key_invocations` has no
//!    later step but the state check before its copy.
//! 3. The profile: `AlgorithmRestricted = 6`. A `_key_new` checks the key
//!    length before it, `InvalidInput = 5`. A handle exists only for a key
//!    the profile permits, and the profile does not change in a process, so
//!    only a `_key_new` returns a code here.
//! 4. The handle that serves one call at a time:
//!    - The DRBG handle of `oxi_aes_gcm_seal`, taken as `oxi_drbg_generate`
//!      takes it: a DRBG the profile does not permit returns
//!      `AlgorithmRestricted = 6`, a handle inherited from another process
//!      `InvalidInput = 5`, and a handle in use `Busy = 32`.
//!    - A TLS record handle: one inherited from another process returns
//!      `InvalidInput = 5`, and one in use `Busy = 32`. Then, on a seal or an
//!      open, one built for the other direction returns `InvalidInput = 5`,
//!      and one whose key is closed or at its limit `KeyExhausted = 34`,
//!      before any byte of a record is read.
//! 5. The lengths and the other arguments. The first five entries use the
//!    function of `oxicrypt-aes` that the mode's Rust function calls:
//!    - GCM: `InvalidPayloadLength = 26` for a text above 2^36 − 32 bytes,
//!      then `InvalidAadLength = 27` for associated data above 2^61 − 1
//!      bytes.
//!    - `oxi_aes_ccm_seal`: `InvalidNonceLength = 24` for a nonce outside 7
//!      to 13 bytes, then `InvalidPayloadLength = 26` for a payload its
//!      length field cannot represent. `oxi_aes_ccm_open` refuses nothing
//!      here.
//!    - CBC: `InvalidPayloadLength = 26` for an empty input, then
//!      `NotBlockAligned = 20`.
//!    - KW and KWP: `LengthMismatch = 23` for an input that is too short
//!      or, KWP wrap apart, not a multiple of 8, then
//!      `InvalidPayloadLength = 26` for one that is too long. A KWP wrap
//!      then returns `BufferTooSmall = 11` for an `out_cap` below the
//!      wrapped length.
//!    - XTS: `LengthMismatch = 23` for an input whose length is not the
//!      key's data unit length.
//!    - A TLS record: `InvalidInput = 5` for a TLS 1.3 content type of 0,
//!      `InvalidPayloadLength = 26` for content and padding, or a record,
//!      over its limit, `LengthMismatch = 23` for a record whose length field
//!      is under the minimum or disagrees with `record_len`, then
//!      `BufferTooSmall = 11`. An open reads the 5-byte header here.
//!    - A `_key_new`: `InvalidInput = 5` for a tag length, MAC length,
//!      data unit length, count or limit outside its range, and for an XTS
//!      key whose two halves are equal.
//! 6. The operation itself: `Internal = 255` when no memory can be had for
//!    the staged output, `KeyExhausted = 34`, the DRBG's own codes on a GCM
//!    seal (`Uninstantiated = 8` for a handle with no current instantiation,
//!    `Busy = 32` for a reseed whose entropy draw is busy, `EntropyUnavailable = 33` for
//!    one whose draw fails), and the result.
//!    A reseed that returns `Busy` costs one invocation, since the count is
//!    reserved before the IV is drawn. `oxi_aes_kwp_unwrap` and its inverse
//!    compare `out_cap` with the unwrapped length only here, once the key
//!    has verified. A TLS record seal has its memory before it takes a
//!    sequence number, so `Internal = 255` leaves the key as it was.
//!
//! No operation allocates before step 6. An operation that stages its output
//! allocates for it first in step 6, before it forms a slice over an input
//! or the associated data, so a call that cannot have that memory has formed
//! none. A `_key_new` allocates the handle between steps 2 and 3 and builds
//! the key in it, so `Internal = 255` comes before its key-length code and
//! the codes of steps 3 and 5. It reads the module state again before it
//! writes `*out`: a module that has failed by then has the key zeroized and
//! the allocation released, `*out` left as it was, and `NotOperational = 1`
//! returned.
//!
//! # Outputs
//!
//! Each operation writes its result into a staging buffer of this crate and
//! copies it to the caller's memory through raw pointers only once the
//! operation has succeeded. The module state is re-checked before each
//! copy: a module that enters its error state between the copies of one
//! call zeroes every output it has already copied, leaves the later ones
//! unwritten and returns `NotOperational = 1`. On any failure, a tag or ICV
//! that does not verify included, nothing of the call's output survives in
//! the caller's buffers. This crate's staging buffer, outside the module
//! boundary, is zeroized when the call returns.
//!
//! A seal of a TLS record whose copy is refused has spent a sequence number
//! on a record the caller does not have. Its Rust key is zeroized and left
//! empty, so the handle is closed and seals nothing more, under that number
//! or another.

pub(crate) use self::handle::{KEY_MAGIC, OxiKeyHeader, distinct};
use self::handle::{ModeKey, handle_key, handle_span, key_free, key_new, key_new_with_iv};
use crate::error::OxiResult as R;
use crate::hash::Staging;
use crate::rbg::{DrbgKind, OxiDrbg, current_process, with_held, write_out};
use core::cell::UnsafeCell;
use core::ffi::c_int;
use core::sync::atomic::{AtomicU64, Ordering};
use oxicrypt_aes::ccm::check_ccm_lengths;
use oxicrypt_aes::kw::{
    check_kw_ciphertext_len, check_kw_plaintext_len, check_kwp_ciphertext_len, kwp_wrapped_len,
};
use oxicrypt_aes::modes::{check_cbc_len, check_gcm_lengths};
use oxicrypt_aes::xts::check_xts_len;
use oxicrypt_aes::{
    CbcKey, CcmKey, CtrKey, GcmKey, KwKey, ModeError, Tls12RecordKey, Tls13RecordKey, XtsKey,
    cbc_decrypt, cbc_encrypt, ccm_decrypt, ccm_encrypt, ctr, gcm_decrypt, gcm_encrypt, kw_unwrap,
    kw_unwrap_inverse, kw_wrap, kw_wrap_inverse, kwp_unwrap, kwp_unwrap_inverse, kwp_wrap,
    kwp_wrap_inverse, xts_decrypt, xts_encrypt,
};
use oxicrypt_cmac::{CmacKey, cmac, cmac_verify};
use oxicrypt_module::{Error, require_operational};

/// Opaque AES-GCM key handle: a key of 16, 24 or 32 bytes and its count of
/// encryptions. Built by the `oxi_aes_gcm_key_new` functions, released by
/// [`oxi_aes_gcm_key_free`], and refused with `InvalidInput = 5` by the
/// symbols of every other mode, which read the allocation's leading
/// `OxiKeyHeader` (a mode kind and a magic this crate writes at
/// construction) before any typed access.
///
/// Any number of threads may call the mode's functions with the same handle
/// at the same time: every function takes the handle shared, and the only
/// state a call changes through it is the GCM invocation count, which is
/// atomic. [`oxi_aes_gcm_key_free`] alone requires that no other thread is
/// using the handle.
pub struct OxiAesGcmKey {
    _opaque: [u8; 0],
}

/// Opaque AES-CCM key handle: a key of 16, 24 or 32 bytes, its tag length
/// and its count of block-cipher invocations. Built by the
/// `oxi_aes_ccm_key_new` functions, released by [`oxi_aes_ccm_key_free`],
/// and refused with `InvalidInput = 5` by the symbols of every other mode,
/// which read the allocation's leading `OxiKeyHeader` (a mode kind and a
/// magic this crate writes at construction) before any typed access.
///
/// Any number of threads may call the mode's functions with the same handle
/// at the same time: every function takes the handle shared, and the only
/// state a call changes through it is the CCM invocation count, which is
/// atomic. [`oxi_aes_ccm_key_free`] alone requires that no other thread is
/// using the handle.
pub struct OxiAesCcmKey {
    _opaque: [u8; 0],
}

/// Opaque AES-CBC key handle: a key of 16, 24 or 32 bytes. Built by
/// [`oxi_aes_cbc_key_new`], released by [`oxi_aes_cbc_key_free`], and
/// refused with `InvalidInput = 5` by the symbols of every other mode,
/// which read the allocation's leading `OxiKeyHeader` (a mode kind and a
/// magic this crate writes at construction) before any typed access.
///
/// Any number of threads may call the mode's functions with the same handle
/// at the same time: every function takes the handle shared, and no call
/// changes any state through it. [`oxi_aes_cbc_key_free`] alone requires
/// that no other thread is using the handle.
pub struct OxiAesCbcKey {
    _opaque: [u8; 0],
}

/// Opaque AES-CTR key handle: a key of 16, 24 or 32 bytes. Built by
/// [`oxi_aes_ctr_key_new`], released by [`oxi_aes_ctr_key_free`], and
/// refused with `InvalidInput = 5` by the symbols of every other mode,
/// which read the allocation's leading `OxiKeyHeader` (a mode kind and a
/// magic this crate writes at construction) before any typed access.
///
/// Any number of threads may call the mode's functions with the same handle
/// at the same time: every function takes the handle shared, and no call
/// changes any state through it. [`oxi_aes_ctr_key_free`] alone requires
/// that no other thread is using the handle.
pub struct OxiAesCtrKey {
    _opaque: [u8; 0],
}

/// Opaque AES key-wrap key handle: a key of 16, 24 or 32 bytes for KW and
/// KWP, in both the forward and the inverse-cipher variants. Built by
/// [`oxi_aes_kw_key_new`], released by [`oxi_aes_kw_key_free`], and refused
/// with `InvalidInput = 5` by the symbols of every other mode, which read
/// the allocation's leading `OxiKeyHeader` (a mode kind and a magic this
/// crate writes at construction) before any typed access.
///
/// Any number of threads may call the mode's functions with the same handle
/// at the same time: every function takes the handle shared, and no call
/// changes any state through it. [`oxi_aes_kw_key_free`] alone requires
/// that no other thread is using the handle.
pub struct OxiAesKwKey {
    _opaque: [u8; 0],
}

/// Opaque CMAC key handle: a key of 16, 24 or 32 bytes and its MAC length.
/// Built by [`oxi_aes_cmac_key_new`], released by [`oxi_aes_cmac_key_free`],
/// and refused with `InvalidInput = 5` by the symbols of every other mode,
/// which read the allocation's leading `OxiKeyHeader` (a mode kind and a
/// magic this crate writes at construction) before any typed access.
///
/// Any number of threads may call the mode's functions with the same handle
/// at the same time: every function takes the handle shared, and no call
/// changes any state through it. [`oxi_aes_cmac_key_free`] alone requires
/// that no other thread is using the handle.
pub struct OxiAesCmacKey {
    _opaque: [u8; 0],
}

/// Opaque AES-XTS key handle: a key of 32 or 64 bytes, Key1 then Key2, and
/// its data unit length. Built by [`oxi_aes_xts_key_new`], released by
/// [`oxi_aes_xts_key_free`], and refused with `InvalidInput = 5` by the
/// symbols of every other mode, which read the allocation's leading
/// `OxiKeyHeader` (a mode kind and a magic this crate writes at
/// construction) before any typed access.
///
/// Any number of threads may call the mode's functions with the same handle
/// at the same time: every function takes the handle shared, and no call
/// changes any state through it. [`oxi_aes_xts_key_free`] alone requires
/// that no other thread is using the handle.
pub struct OxiAesXtsKey {
    _opaque: [u8; 0],
}

/// Opaque handle of an AES-GCM key for the records of one direction of a TLS
/// 1.3 connection (RFC 8446 §5.2): a traffic key of 16 or 32 bytes, its
/// 12-byte IV value and a sequence number, which starts at 0 and which no
/// function sets. Each record is sealed or opened under the IV of RFC 8446
/// §5.3, which the module makes from the IV value and the sequence number.
/// Built by [`oxi_aes_tls13_seal_key_new`] or [`oxi_aes_tls13_open_key_new`],
/// which fix its direction, and released by [`oxi_aes_tls13_key_free`].
///
/// These handle types begin with a header that names the type, and their
/// functions refuse this handle with `InvalidInput = 5`: `OxiAesGcmKey`,
/// `OxiAesCcmKey`, `OxiAesCbcKey`, `OxiAesCtrKey`, `OxiAesKwKey`,
/// `OxiAesCmacKey`, `OxiAesXtsKey`, `OxiAesTls12Key`, `OxiHash`, `OxiHmac`
/// and `OxiShake`. Their free functions free nothing when given it. No other
/// handle type is checked: a function takes for it only a handle from that
/// type's own constructors, and this handle in its place is undefined
/// behaviour.
///
/// The handle serves one call at a time, since each seal and open changes
/// the sequence number. A call that finds another in progress returns
/// `Busy = 32` and changes nothing. [`oxi_aes_tls13_key_free`] requires that
/// no other thread is using the handle.
///
/// # When a key ends
///
/// A seal key seals 23,726,566 records, the whole number below 2^24.5 (RFC
/// 8446 §5.5), and an open key opens 2^64 − 1. A key at its limit returns
/// `KeyExhausted = 34` for every later seal or open, and so does a closed
/// key. These close a key:
///
/// - a seal that fails after it has taken its sequence number;
/// - an open whose tag does not verify, unless the key was built with a
///   `skip_bytes` above 0 and is still skipping;
/// - an open of a record that verifies and holds no content type.
///
/// [`oxi_aes_tls13_key_records_left`] gives 0 for a key that has ended.
///
/// # What the calling TLS implementation does
///
/// The module does what this header states and no more. The caller:
///
/// - gives every constructor key material that was newly established and that
///   no constructor of a seal key has had before. The same key bytes are
///   never set to seal a second time, in this handle or in another, because
///   the sequence number would start again at 0 and repeat every IV. They are
///   never set in a seal key and in an [`OxiAesGcmKey`] either. The module
///   cannot see this and does not check it;
/// - uses a key for one direction of one connection;
/// - never saves, restores or carries a record key to another process. After
///   the end of the process it runs a new handshake. A key used in a process
///   other than the one that built it, such as a forked child, is refused.
///   The check compares process ids: the system may give the id of a process
///   that has ended to a descendant of it, and two living processes in
///   different process-id namespaces can have one id;
/// - ends the connection when a seal or an open fails, and sends the alert
///   on that first failure: `bad_record_mac` for `TagMismatch = 22`, and
///   `unexpected_message` for a record with no content type. The one
///   exception is a `TagMismatch = 22` from a key that is still skipping,
///   which [`oxi_aes_tls13_key_records_left`] shows by giving a number above
///   0: the caller drops that record and continues;
/// - rekeys when a key returns `KeyExhausted = 34` at its limit, and sets the
///   new keys in new record keys (RFC 8446 §4.6.3), or ends the connection;
/// - decides which content types its connection state allows, refuses empty
///   handshake and alert records and a protected `change_cipher_spec`, drops
///   the unprotected `change_cipher_spec` of the compatibility mode before it
///   calls [`oxi_aes_tls13_open`], parses alerts, and sends every alert.
pub struct OxiAesTls13Key {
    _opaque: [u8; 0],
}

/// Opaque handle of an AES-GCM key for the records of one direction of a TLS
/// 1.2 connection (RFC 5288 §3): a write key of 16 or 32 bytes, its 4-byte
/// salt and a sequence number, which starts at 0 and which no function sets.
/// A seal uses the salt and the sequence number as the IV, and writes the
/// number into the record as its 8 explicit bytes (RFC 9325 §7.2.1). Built by
/// [`oxi_aes_tls12_seal_key_new`] or [`oxi_aes_tls12_open_key_new`], which
/// fix its direction, and released by [`oxi_aes_tls12_key_free`].
///
/// These handle types begin with a header that names the type, and their
/// functions refuse this handle with `InvalidInput = 5`: `OxiAesGcmKey`,
/// `OxiAesCcmKey`, `OxiAesCbcKey`, `OxiAesCtrKey`, `OxiAesKwKey`,
/// `OxiAesCmacKey`, `OxiAesXtsKey`, `OxiAesTls13Key`, `OxiHash`, `OxiHmac`
/// and `OxiShake`. Their free functions free nothing when given it. No other
/// handle type is checked: a function takes for it only a handle from that
/// type's own constructors, and this handle in its place is undefined
/// behaviour.
///
/// The handle serves one call at a time, since each seal and open changes
/// the sequence number. A call that finds another in progress returns
/// `Busy = 32` and changes nothing. [`oxi_aes_tls12_key_free`] requires that
/// no other thread is using the handle.
///
/// # When a key ends
///
/// A seal key seals 23,726,566 records, the whole number below 2^24.5 (RFC
/// 9325 §4.4), and an open key opens 2^64 − 1. A key at its limit returns
/// `KeyExhausted = 34` for every later seal or open, and so does a closed
/// key. These close a key:
///
/// - a seal that fails after it has taken its sequence number;
/// - an open whose tag does not verify. No constructor makes a key that
///   tolerates one: TLS 1.2 has no case in which a receiver continues after a
///   record fails.
///
/// [`oxi_aes_tls12_key_records_left`] gives 0 for a key that has ended.
///
/// # What the calling TLS implementation does
///
/// The module does what this header states and no more. The caller:
///
/// - gives every constructor key material that was newly established and that
///   no constructor of a seal key has had before. The same key bytes are
///   never set to seal a second time, in this handle or in another, because
///   the sequence number would start again at 0 and repeat every IV. They are
///   never set in a seal key and in an [`OxiAesGcmKey`] either. The module
///   cannot see this and does not check it;
/// - uses a key for one direction of one connection;
/// - never saves, restores or carries a record key to another process. After
///   the end of the process it runs a new handshake. A key used in a process
///   other than the one that built it, such as a forked child, is refused.
///   The check compares process ids: the system may give the id of a process
///   that has ended to a descendant of it, and two living processes in
///   different process-id namespaces can have one id;
/// - ends the connection when a seal or an open fails, and sends the alert
///   on that first failure, `bad_record_mac` for `TagMismatch = 22`;
/// - runs a new handshake when a key returns `KeyExhausted = 34` at its
///   limit, and sets the new keys in new record keys, or ends the connection.
///   TLS 1.2 has no key update;
/// - decides which content types and versions its connection state allows,
///   refuses empty handshake and alert records, parses alerts, and sends
///   every alert. A seal writes any content type it is given. An open returns
///   the type byte as it was received and does not return the version bytes.
pub struct OxiAesTls12Key {
    _opaque: [u8; 0],
}

/// The key handles: their header, their allocation, and the functions that
/// build, check and free them. A mode function reaches a handle's Rust key
/// only through [`handle::handle_key`], once the header has matched.
mod handle {
    use super::{
        Null, OxiAesCbcKey, OxiAesCcmKey, OxiAesCmacKey, OxiAesCtrKey, OxiAesGcmKey, OxiAesKwKey,
        OxiAesTls12Key, OxiAesTls13Key, OxiAesXtsKey, R, Span, Tls12Slot, Tls13Slot, admitted,
        input, span,
    };
    use crate::rbg::wipe_and_free;
    use core::ptr::addr_of_mut;
    use oxicrypt_aes::{CbcKey, CcmKey, CtrKey, GcmKey, KwKey, XtsKey};
    use oxicrypt_cmac::CmacKey;
    use oxicrypt_module::{Error, require_operational_for_output};
    use std::alloc::{Layout, alloc};

    /// The first field of every key handle, and of every hash, HMAC and SHAKE
    /// handle, written by this crate at construction and read before any
    /// typed access.
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct OxiKeyHeader {
        pub(crate) kind: u32,
        pub(crate) magic: u32,
    }

    /// The magic every live key handle carries.
    pub(crate) const KEY_MAGIC: u32 = 0x4F58_4B48;

    const _: () = assert!(size_of::<OxiKeyHeader>() == 8);

    /// A key handle's allocation: the header, then the mode's Rust key.
    #[repr(C)]
    struct KeyHandle<K> {
        header: OxiKeyHeader,
        key: K,
    }

    /// What a mode's handle holds after its header, which is its Rust key
    /// type or, for a TLS record key, that key in a slot, with its header
    /// kind and its C handle type. The type's default is the empty key.
    pub(super) trait ModeKey: Default {
        const KIND: u32;
        type Handle;
    }

    /// Whether no two of `kinds` are equal.
    pub(crate) const fn distinct(kinds: &[u32]) -> bool {
        let mut rest = kinds;
        while let [first, tail @ ..] = rest {
            let mut others = tail;
            while let [other, more @ ..] = others {
                if *first == *other {
                    return false;
                }
                others = more;
            }
            rest = tail;
        }
        true
    }

    macro_rules! mode_keys {
        ($($key:ident => $handle:ident, $kind:literal;)*) => {
            $(
                impl ModeKey for $key {
                    const KIND: u32 = $kind;
                    type Handle = $handle;
                }
                const _: () = assert!(core::mem::offset_of!(KeyHandle<$key>, header) == 0);
            )*
            const _: () = assert!(distinct(&[$($kind),*]), "two modes share a header kind");
        };
    }

    mode_keys! {
        GcmKey => OxiAesGcmKey, 1;
        CcmKey => OxiAesCcmKey, 2;
        CbcKey => OxiAesCbcKey, 3;
        CtrKey => OxiAesCtrKey, 4;
        KwKey => OxiAesKwKey, 5;
        CmacKey => OxiAesCmacKey, 6;
        XtsKey => OxiAesXtsKey, 7;
        Tls13Slot => OxiAesTls13Key, 8;
        Tls12Slot => OxiAesTls12Key, 9;
    }

    /// The header a live handle of `K`'s mode carries.
    const fn header_of<K: ModeKey>() -> OxiKeyHeader {
        OxiKeyHeader {
            kind: K::KIND,
            magic: KEY_MAGIC,
        }
    }

    /// The Rust key of a handle, or the code step 1 of the check order gives
    /// the handle: `NullPointer` for NULL, `InvalidInput` for one whose
    /// header is not `K`'s. The reference to the key is formed only after
    /// the header matches. The result goes to [`admitted`] with the call's
    /// ranges before the key is used for anything but its tag or MAC length.
    ///
    /// # Safety
    ///
    /// `key` must be NULL or a live key handle of any mode.
    pub(super) unsafe fn handle_key<'a, K: ModeKey>(key: *const K::Handle) -> Result<&'a K, R> {
        if key.is_null() {
            return Err(R::NullPointer);
        }
        // SAFETY: `key` was checked non-NULL above and is a live handle by
        // contract. Every live handle of every mode is a `KeyHandle` whose
        // 8-byte `OxiKeyHeader` sits at offset 0, as the assertions above
        // pin, so the read stays inside the allocation.
        let header = unsafe { key.cast::<OxiKeyHeader>().read() };
        if header != header_of::<K>() {
            return Err(R::InvalidInput);
        }
        // SAFETY: the header read above names `K`'s mode and carries the
        // magic. Only `key_new_with_iv::<K>` writes it, at offset 0 of a
        // `KeyHandle<K>` allocation, so `key` points to a live one.
        Ok(unsafe { &(*key.cast::<KeyHandle<K>>()).key })
    }

    /// The memory of a key handle the call takes. It counts as writable,
    /// since a GCM or CCM call updates the key's count through it, and a TLS
    /// record call its hold word and its key, so no caller range may share a
    /// byte with it.
    pub(super) fn handle_span<K: ModeKey>(h: *const K::Handle) -> Span {
        Span {
            start: h.addr(),
            len: size_of::<KeyHandle<K>>(),
            writable: true,
        }
    }

    #[cfg(test)]
    thread_local! {
        /// In a unit test, whether the next constructor on this thread to
        /// set its key enters the module's error state between the setter's
        /// return and its own last reading of that state. Reaching that
        /// point clears it.
        pub(super) static FAIL_AFTER_KEY_SET: core::cell::Cell<bool> =
            const { core::cell::Cell::new(false) };

        /// In a unit test, the key handle allocations this thread has made
        /// and not yet released.
        pub(super) static LIVE_KEY_ALLOCS: core::cell::Cell<isize> =
            const { core::cell::Cell::new(0) };
    }

    /// [`key_new_with_iv`] for a mode whose constructor reads the key bytes
    /// alone.
    ///
    /// # Safety
    ///
    /// As for [`key_new_with_iv`].
    pub(super) unsafe fn key_new<K: ModeKey>(
        key: *const u8,
        key_len: usize,
        out: *mut *mut K::Handle,
        set: impl FnOnce(&mut K, &[u8]) -> Result<(), Error>,
    ) -> Result<(), R> {
        let no_iv = span(core::ptr::null::<u8>(), 0, false, Null::Optional);
        // SAFETY: the contract is this function's own.
        unsafe { key_new_with_iv(key, key_len, no_iv, out, set) }
    }

    /// After steps 1 and 2 of the check order, which take `iv` as a range the
    /// constructor reads beside the key bytes, allocates a `KeyHandle<K>`,
    /// writes its header and an empty key into it, has `set` check the
    /// arguments and set the key where it lies in the allocation, reads the
    /// module state again, and writes the handle to `out`. The key is
    /// expanded in the allocation and is not moved afterwards. On an error
    /// the key is dropped, the allocation is zeroed and released, and `*out`
    /// is not written.
    ///
    /// # Safety
    ///
    /// `out` must be NULL or valid for a write of one pointer. A non-NULL
    /// `key` must be valid for reads of `key_len` bytes.
    pub(super) unsafe fn key_new_with_iv<K: ModeKey>(
        key: *const u8,
        key_len: usize,
        iv: Result<Span, R>,
        out: *mut *mut K::Handle,
        set: impl FnOnce(&mut K, &[u8]) -> Result<(), Error>,
    ) -> Result<(), R> {
        admitted(
            Ok(()),
            [
                span(key, key_len, false, Null::Required),
                iv,
                span(out, size_of::<*mut K::Handle>(), true, Null::Required),
            ],
        )?;
        let layout = Layout::new::<KeyHandle<K>>();
        // SAFETY: `KeyHandle<K>` holds an 8-byte header, so the layout's
        // size is not zero.
        let raw = unsafe { alloc(layout) };
        if raw.is_null() {
            return Err(R::Internal);
        }
        #[cfg(test)]
        LIVE_KEY_ALLOCS.set(LIVE_KEY_ALLOCS.get().saturating_add(1));
        #[allow(
            clippy::cast_ptr_alignment,
            reason = "the allocation was made with the layout of `KeyHandle<K>`"
        )]
        let handle = raw.cast::<KeyHandle<K>>();
        // SAFETY: `handle` is the fresh non-NULL allocation made above with
        // the size and alignment of `KeyHandle<K>`, so both field pointers
        // are in bounds, aligned and valid for a write, and the two writes
        // initialise the whole `KeyHandle<K>` before a reference to its key
        // is formed.
        // `key` passed `admitted` above, so it is non-NULL and shares no
        // byte with `out`; it is valid for `key_len` bytes by contract, and
        // the allocation is fresh, so it shares no byte with `key` either.
        let keyed = unsafe {
            addr_of_mut!((*handle).header).write(header_of::<K>());
            addr_of_mut!((*handle).key).write(K::default());
            set(&mut (*handle).key, input(key, key_len))
        };
        #[cfg(test)]
        if FAIL_AFTER_KEY_SET.replace(false) {
            oxicrypt_module::enter_error_state("a failure after a key is set");
        }
        if let Err(e) = keyed.and_then(|()| require_operational_for_output()) {
            // SAFETY: both fields were written above, so `handle` is a live
            // `KeyHandle<K>` in the allocation made with that layout above;
            // no other thread has seen it, and it is released once.
            unsafe { wipe_and_free(handle) };
            #[cfg(test)]
            LIVE_KEY_ALLOCS.set(LIVE_KEY_ALLOCS.get().saturating_sub(1));
            return Err(R::from(e));
        }
        // SAFETY: `out` was checked non-NULL and disjoint from `key` above,
        // and is valid for a write of one pointer by contract.
        unsafe { *out = handle.cast::<K::Handle>() };
        Ok(())
    }

    /// Frees a handle of `K`'s mode. NULL, or a handle of another mode,
    /// frees nothing, and a handle of another mode stays live.
    ///
    /// # Safety
    ///
    /// `key` must be NULL or a live key handle that no other thread is
    /// using.
    pub(super) unsafe fn key_free<K: ModeKey>(key: *mut K::Handle) {
        if key.is_null() {
            return;
        }
        // SAFETY: `key` was checked non-NULL above and is a live handle by
        // contract, which begins with an 8-byte `OxiKeyHeader` at offset 0
        // whatever its mode.
        if unsafe { key.cast::<OxiKeyHeader>().read() } != header_of::<K>() {
            return;
        }
        // SAFETY: the header names `K`'s mode, so `key` is the
        // `KeyHandle<K>` allocation its constructor made with the layout of
        // `KeyHandle<K>`; no other thread uses it, by contract, and this
        // call releases it once.
        unsafe { wipe_and_free(key.cast::<KeyHandle<K>>()) };
        #[cfg(test)]
        LIVE_KEY_ALLOCS.set(LIVE_KEY_ALLOCS.get().saturating_sub(1));
    }
}

/// One caller range that [`span`] has accepted.
#[derive(Clone, Copy)]
pub(crate) struct Span {
    start: usize,
    len: usize,
    writable: bool,
}

/// What a function's contract says of a NULL pointer in one parameter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Null {
    /// NULL returns `NullPointer = 10`, whatever the length: an AES
    /// function's handle, key bytes or buffer of fixed size.
    Required,
    /// NULL is an empty range with a length of 0 and returns
    /// `InvalidInput = 5` with any other: every other pointer of an AES
    /// function.
    Optional,
    /// NULL is an empty range with a length of 0 and returns
    /// `NullPointer = 10` with any other: every pointer of the
    /// key-derivation, TLS and post-quantum functions.
    RequiredWithLength,
}

/// Checks one pointer and length pair on its own: the pointer against
/// `null`, and the range's length and end.
pub(crate) fn span<T>(ptr: *const T, len: usize, writable: bool, null: Null) -> Result<Span, R> {
    if ptr.is_null() {
        match null {
            Null::Required => return Err(R::NullPointer),
            Null::RequiredWithLength if len > 0 => return Err(R::NullPointer),
            Null::Optional if len > 0 => return Err(R::InvalidInput),
            Null::Optional | Null::RequiredWithLength => {}
        }
    }
    if len > isize::MAX.unsigned_abs() || ptr.addr().checked_add(len).is_none() {
        return Err(R::InvalidInput);
    }
    Ok(Span {
        start: ptr.addr(),
        len,
        writable,
    })
}

/// Whether two address ranges, each a start address and a length, share a
/// byte. An empty range shares no byte. The ranges meet exactly when the
/// later start lies within the earlier range, which this compares as a
/// distance so that no end address is computed and none can overflow.
pub(crate) fn shares_byte(a: (usize, usize), b: (usize, usize)) -> bool {
    let ((a_start, a_len), (b_start, b_len)) = (a, b);
    let earlier_len = if a_start <= b_start { a_len } else { b_len };
    a_len > 0 && b_len > 0 && a_start.abs_diff(b_start) < earlier_len
}

/// Checks that no writable range shares a byte with any other range.
pub(crate) fn disjoint(spans: &[Span]) -> Result<(), R> {
    for (i, a) in spans.iter().enumerate() {
        for b in spans.iter().skip(i.saturating_add(1)) {
            if (a.writable || b.writable) && shares_byte((a.start, a.len), (b.start, b.len)) {
                return Err(R::InvalidInput);
            }
        }
    }
    Ok(())
}

/// Step 1 of the check order, on one call's `handle`, as [`handle_key`]
/// gives it, and its `ranges`, the handle's own among them: `NullPointer`
/// when any of them is refused with it, then `InvalidInput` for any other
/// refusal or an overlap. Returns what `handle` holds.
pub(crate) fn accepted<T, const N: usize>(
    handle: Result<T, R>,
    ranges: [Result<Span, R>; N],
) -> Result<T, R> {
    let null = |e: &R| *e == R::NullPointer;
    if handle.as_ref().is_err_and(null) || ranges.iter().any(|r| r.as_ref().is_err_and(null)) {
        return Err(R::NullPointer);
    }
    let held = handle?;
    let mut spans = [Span {
        start: 0,
        len: 0,
        writable: false,
    }; N];
    for (span, range) in spans.iter_mut().zip(ranges) {
        *span = range?;
    }
    disjoint(&spans)?;
    Ok(held)
}

/// Steps 1 and 2 of the check order: [`accepted`], then the module state.
/// Returns the handle's key.
fn admitted<T, const N: usize>(handle: Result<T, R>, ranges: [Result<Span, R>; N]) -> Result<T, R> {
    let key = accepted(handle, ranges)?;
    require_operational().map_err(R::from)?;
    Ok(key)
}

#[cfg(test)]
thread_local! {
    /// In a unit test, the slices [`input`] has formed on this thread over
    /// memory of the caller.
    static SLICES_FORMED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Borrows a caller input that passed [`span`] and [`disjoint`].
///
/// # Safety
///
/// A non-NULL `ptr` must be valid for reads of `len` bytes for `'a`, and no
/// writable range of the call may overlap it.
pub(crate) unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    #[cfg(test)]
    SLICES_FORMED.set(SLICES_FORMED.get().saturating_add(1));
    // SAFETY: `span` accepted the pair, so `ptr` is non-NULL for a non-zero
    // length and `len` is at most `isize::MAX`; `ptr` is valid for `len`
    // bytes by contract.
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

/// A fixed-size caller input that passed [`span`] and [`disjoint`].
///
/// # Safety
///
/// `ptr` must be non-NULL and valid for reads of `N` bytes.
unsafe fn input_array<const N: usize>(ptr: *const u8) -> [u8; N] {
    // SAFETY: `ptr` is valid for reads of `N` bytes by contract; an array of
    // bytes has no alignment requirement beyond 1.
    unsafe { ptr.cast::<[u8; N]>().read() }
}

/// The staging buffer of `len` zero bytes for an operation's output,
/// zeroized when dropped. An operation calls it before [`input`], so a call
/// whose buffer cannot be allocated forms no slice over the caller's memory.
fn staged(len: usize) -> Result<Staging<Vec<u8>>, R> {
    Staging::of(len)
}

/// The C status of a shim result.
pub(crate) fn code(r: Result<(), R>) -> c_int {
    match r {
        Ok(()) => R::Ok as c_int,
        Err(e) => e as c_int,
    }
}

/// Copies each staged output to its caller buffer, in order, through
/// [`write_out`]. When a copy is refused, every buffer already written is
/// zeroed through [`crate::zero_out`], which runs in every module state, so
/// no part of the call's output survives the failure.
///
/// # Safety
///
/// Each destination must be valid for writes of its source's length and
/// must overlap no source and no other destination.
pub(crate) unsafe fn write_all(outputs: &[(*mut u8, &[u8])]) -> Result<(), R> {
    for (copied, &(dst, src)) in outputs.iter().enumerate() {
        #[cfg(all(test, feature = "fault-injection"))]
        record_tests::reach_copy(copied);
        // SAFETY: `dst` is valid for `src.len()` bytes and overlaps no
        // source, by contract.
        if let Err(e) = unsafe { write_out(dst, src) } {
            for &(done, done_src) in outputs.iter().take(copied) {
                // SAFETY: `done` is valid for writes of `done_src.len()`
                // bytes, by contract, as for its copy above.
                unsafe { crate::zero_out(done, done_src.len()) };
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Writes a count read from a handle to `out`, after steps 1 and 2 of the
/// check order.
///
/// # Safety
///
/// `key` must be NULL or a live key handle; `out` must be NULL or valid for
/// writes of 8 bytes.
unsafe fn key_invocations<K: ModeKey>(
    key: *const K::Handle,
    out: *mut u64,
    count: impl FnOnce(&K) -> u64,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<K>(key) };
    let k = admitted(
        k,
        [
            Ok(handle_span::<K>(key)),
            span(out, size_of::<u64>(), true, Null::Required),
        ],
    )?;
    let n = count(k).to_ne_bytes();
    // SAFETY: `admitted` found `out` non-NULL and disjoint from the handle,
    // and it is valid for 8 bytes by contract; it is written bytewise, so
    // its alignment does not matter.
    unsafe { write_out(out.cast::<u8>(), &n) }
}

// ── GCM ──────────────────────────────────────────────────────────────

/// Construct an AES-GCM key handle from `key_len` bytes of key material,
/// with a count of 0 and a limit of 2^32 encryptions (SP 800-38D §8.3).
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_gcm_key_free`]. A NULL `key` or `out` returns
/// `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
/// `key` returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
/// Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
/// a key size the active profile does not permit `AlgorithmRestricted = 6`.
/// The module state is read again before the handle is written: when the
/// module has failed, the key is zeroized and released and
/// `NotOperational = 1` is returned. On any failure `*out` is unchanged.
/// The buffer contract of every `oxi_aes_*` function, this one included, is
/// stated at the top of this header.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_gcm_key_new(
    key: *const u8,
    key_len: usize,
    out: *mut *mut OxiAesGcmKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe { key_new(key, key_len, out, GcmKey::set_key) })
}

/// Construct an AES-GCM key handle as [`oxi_aes_gcm_key_new`] does, with
/// its count preloaded to `used`: the encryptions earlier instances of the
/// same key bytes performed, as read from [`oxi_aes_gcm_key_invocations`].
///
/// The codes are those of [`oxi_aes_gcm_key_new`], in its order:
/// `NullPointer = 10` for a NULL `key`, whatever `key_len` is, or `out`;
/// `InvalidInput = 5`; `NotOperational = 1`; `Internal = 255` for a failed
/// allocation; `InvalidInput = 5` for the `key_len`; and
/// `AlgorithmRestricted = 6`. After them a `used` above 2^32 returns
/// `InvalidInput = 5`, and a module that fails while the key is built
/// `NotOperational = 1`. A `used` of 2^32 builds a key that is already
/// exhausted. On any failure `*out` is unchanged. The operator sums the
/// counts of every instance of one key and establishes a new key before the
/// sum reaches 2^32; the module sees one instance only.
///
/// # Safety
///
/// As for [`oxi_aes_gcm_key_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_gcm_key_new_with_count(
    key: *const u8,
    key_len: usize,
    used: u64,
    out: *mut *mut OxiAesGcmKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe {
        key_new(key, key_len, out, |k: &mut GcmKey, bytes| {
            k.set_key_with_count(bytes, used)
        })
    })
}

/// Construct an AES-GCM key handle as [`oxi_aes_gcm_key_new`] does, with
/// a count of 0 and a limit of `limit` encryptions: this instance's share
/// of the 2^32 permitted under the key bytes.
///
/// The codes are those of [`oxi_aes_gcm_key_new`], in its order:
/// `NullPointer = 10` for a NULL `key`, whatever `key_len` is, or `out`;
/// `InvalidInput = 5`; `NotOperational = 1`; `Internal = 255` for a failed
/// allocation; `InvalidInput = 5` for the `key_len`; and
/// `AlgorithmRestricted = 6`. After them a `limit` of 0 or above 2^32
/// returns `InvalidInput = 5`, and a module that fails while the key is
/// built `NotOperational = 1`. On any failure `*out` is unchanged. The
/// operator keeps the sum of the shares of one key at or below 2^32; the
/// module does not see the other instances.
///
/// # Safety
///
/// As for [`oxi_aes_gcm_key_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_gcm_key_new_with_limit(
    key: *const u8,
    key_len: usize,
    limit: u64,
    out: *mut *mut OxiAesGcmKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe {
        key_new(key, key_len, out, |k: &mut GcmKey, bytes| {
            k.set_key_with_limit(bytes, limit)
        })
    })
}

/// Write to `*out` the number of encryptions reserved under the handle,
/// including any preloaded by [`oxi_aes_gcm_key_new_with_count`].
///
/// A NULL `key` or `out` returns `NullPointer = 10`. A handle of another
/// mode, or an `out` that overlaps the handle, returns `InvalidInput = 5`.
/// A module that is not operational returns `NotOperational = 1`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle; `out` must be NULL or valid for
/// a write of one `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_gcm_key_invocations(
    key: *const OxiAesGcmKey,
    out: *mut u64,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_invocations`'s contract by this
    // function's.
    code(unsafe { key_invocations(key, out, GcmKey::invocations) })
}

/// Free an AES-GCM key handle, zeroizing its key schedule. NULL frees
/// nothing. A handle of another mode frees nothing and stays live, to be
/// freed by its own mode's `_key_free`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle that no other thread is using.
/// An AES-GCM handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_gcm_key_free(key: *mut OxiAesGcmKey) {
    // SAFETY: `key` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<GcmKey>(key) };
}

/// AES-GCM authenticated encryption (SP 800-38D §7.1) under a 96-bit IV the
/// module draws from the caller's DRBG handle (SP 800-38D §8.2.2).
///
/// Buffers: `aad`, `aad_len` bytes; `plaintext`, `pt_len` bytes;
/// `ciphertext`, `pt_len` writable bytes; `iv_out`, 12 writable bytes;
/// `tag_out`, 16 writable bytes. `aad`, `plaintext` and `ciphertext` may be
/// NULL with a length of 0. A NULL `key`, `drbg`, `iv_out` or `tag_out`
/// returns `NullPointer = 10`. No range may overlap a writable range or
/// either handle, and the DRBG handle may not be the key handle: an
/// overlap, in-place encryption included, returns `InvalidInput = 5`, as do
/// a handle of another mode and a NULL pointer with a non-zero length. A
/// module that is not operational returns `NotOperational = 1`.
///
/// The DRBG handle is then taken as `oxi_drbg_generate` takes it, before
/// the lengths are checked and before an invocation is spent: one the
/// active profile does not permit returns `AlgorithmRestricted = 6`, one
/// inherited from another process `InvalidInput = 5`, and one in use
/// `Busy = 32`. Plaintext longer than 2^36 − 32 bytes then returns
/// `InvalidPayloadLength = 26`, and AAD longer than 2^61 − 1 bytes
/// `InvalidAadLength = 27`.
///
/// Staging memory that cannot be had returns `Internal = 255`. A key that
/// has reached its limit returns `KeyExhausted = 34` before any IV is
/// drawn, and stays exhausted. An encryption whose IV draw fails has spent
/// one invocation: a DRBG handle with no current instantiation returns
/// `Uninstantiated = 8`, one whose reseed finds the entropy source busy
/// returns `Busy = 32`, which costs the invocation that a handle in use
/// does not, and one whose reseed fails returns `EntropyUnavailable = 33`
/// with the module in its error state. The module state is read again
/// before each output is written: when the module has failed,
/// `NotOperational = 1` is returned. On success the ciphertext, the IV and
/// the tag are written. On any failure nothing of them survives in the
/// caller's buffers: an output copied before a later copy is refused is
/// zeroed.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, `drbg` NULL or a live handle
/// from a `_new_rbg` function, and every non-NULL buffer valid for its
/// stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_gcm_seal(
    key: *const OxiAesGcmKey,
    drbg: *mut OxiDrbg,
    aad: *const u8,
    aad_len: usize,
    plaintext: *const u8,
    pt_len: usize,
    ciphertext: *mut u8,
    iv_out: *mut u8,
    tag_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `gcm_seal`'s contract, which is this
    // function's.
    code(unsafe {
        gcm_seal(
            key, drbg, aad, aad_len, plaintext, pt_len, ciphertext, iv_out, tag_out,
        )
    })
}

/// [`oxi_aes_gcm_seal`] as a shim result.
///
/// # Safety
///
/// As for [`oxi_aes_gcm_seal`].
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
unsafe fn gcm_seal(
    key: *const OxiAesGcmKey,
    drbg: *mut OxiDrbg,
    aad: *const u8,
    aad_len: usize,
    plaintext: *const u8,
    pt_len: usize,
    ciphertext: *mut u8,
    iv_out: *mut u8,
    tag_out: *mut u8,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<GcmKey>(key) };
    let k = admitted(
        k,
        [
            Ok(handle_span::<GcmKey>(key)),
            span(drbg, size_of::<OxiDrbg>(), true, Null::Required),
            span(aad, aad_len, false, Null::Optional),
            span(plaintext, pt_len, false, Null::Optional),
            span(ciphertext, pt_len, true, Null::Optional),
            span(iv_out, 12, true, Null::Required),
            span(tag_out, 16, true, Null::Required),
        ],
    )?;
    let seal = |rbg: &mut DrbgKind| {
        check_gcm_lengths(aad_len, pt_len).map_err(R::from)?;
        let mut ct = staged(pt_len)?;
        // SAFETY: `aad` and `plaintext` passed `admitted` above, so each is
        // non-NULL or empty and shares no byte with an output or a handle;
        // each is valid for its length by contract.
        let (aad, pt) = unsafe { (input(aad, aad_len), input(plaintext, pt_len)) };
        let sealed = gcm_encrypt(k, rbg, aad, pt, &mut ct).map_err(R::from)?;
        Ok::<_, R>((ct, sealed))
    };
    // SAFETY: `admitted` found `drbg` non-NULL and sharing no byte with the
    // key handle or any range, and it is a live `_new_rbg` handle by
    // contract.
    let (ct, sealed) = unsafe { with_held(drbg, seal) }??;
    // SAFETY: `admitted` found `iv_out` and `tag_out` non-NULL, `ciphertext`
    // non-NULL or empty, and each disjoint from every other range. They are
    // valid for 12, 16 and `pt_len` bytes by contract, and overlap none of
    // this crate's staging buffers.
    unsafe {
        write_all(&[
            (ciphertext, ct.as_slice()),
            (iv_out, sealed.iv.as_slice()),
            (tag_out, sealed.tag.as_slice()),
        ])
    }
}

/// AES-GCM authenticated decryption (SP 800-38D §7.2).
///
/// Buffers: `iv`, 12 bytes; `aad`, `aad_len` bytes; `ciphertext`, `ct_len`
/// bytes; `tag`, 16 bytes; `plaintext`, `ct_len` writable bytes. `aad`,
/// `ciphertext` and `plaintext` may be NULL with a length of 0. A NULL
/// `key`, `iv` or `tag` returns `NullPointer = 10`. No range may overlap
/// `plaintext` or the handle: an overlap returns `InvalidInput = 5`, as do
/// a handle of another mode and a NULL pointer with a non-zero length. A
/// module that is not operational returns `NotOperational = 1`.
///
/// Ciphertext longer than 2^36 − 32 bytes then returns
/// `InvalidPayloadLength = 26`, and AAD longer than 2^61 − 1 bytes
/// `InvalidAadLength = 27`. Staging memory that cannot be had returns
/// `Internal = 255`, and a tag that does not verify `TagMismatch = 22`. The
/// module state is read again after the comparison: when the module has
/// failed, `NotOperational = 1` is returned in place of 0 and of 22.
/// Decryption does not count against the key's limit. The plaintext is
/// written only on success; on any failure nothing is.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_gcm_open(
    key: *const OxiAesGcmKey,
    iv: *const u8,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *const u8,
    ct_len: usize,
    tag: *const u8,
    plaintext: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `gcm_open`'s contract, which is this
    // function's.
    code(unsafe { gcm_open(key, iv, aad, aad_len, ciphertext, ct_len, tag, plaintext) })
}

/// [`oxi_aes_gcm_open`] as a shim result.
///
/// # Safety
///
/// As for [`oxi_aes_gcm_open`].
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
unsafe fn gcm_open(
    key: *const OxiAesGcmKey,
    iv: *const u8,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *const u8,
    ct_len: usize,
    tag: *const u8,
    plaintext: *mut u8,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<GcmKey>(key) };
    let k = admitted(
        k,
        [
            Ok(handle_span::<GcmKey>(key)),
            span(iv, 12, false, Null::Required),
            span(aad, aad_len, false, Null::Optional),
            span(ciphertext, ct_len, false, Null::Optional),
            span(tag, 16, false, Null::Required),
            span(plaintext, ct_len, true, Null::Optional),
        ],
    )?;
    check_gcm_lengths(aad_len, ct_len).map_err(R::from)?;
    let mut pt = staged(ct_len)?;
    // SAFETY: `iv`, `aad`, `ciphertext` and `tag` passed `admitted` above,
    // so each is non-NULL or empty (`iv` and `tag` are non-NULL) and shares
    // no byte with `plaintext` or the handle; each is valid for its length
    // by contract.
    let (iv, aad, ct, tag) = unsafe {
        (
            input(iv, 12),
            input(aad, aad_len),
            input(ciphertext, ct_len),
            input_array::<16>(tag),
        )
    };
    gcm_decrypt(k, iv, aad, ct, &tag, &mut pt).map_err(R::from)?;
    // SAFETY: `plaintext` was checked by `admitted` above, is valid for
    // `ct_len` bytes by contract, and does not overlap this crate's staging
    // buffer.
    unsafe { write_out(plaintext, &pt) }
}

// ── CCM ──────────────────────────────────────────────────────────────

/// Construct an AES-CCM key handle from `key_len` bytes of key material
/// with a tag length of `tag_len` bytes, fixed for the key (SP 800-38C
/// §5.3), and an invocation count of 0.
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_ccm_key_free`]. A NULL `key` or `out` returns
/// `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
/// `key` returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
/// Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, a
/// key size the active profile does not permit `AlgorithmRestricted = 6`,
/// and a `tag_len` other than 8, 10, 12, 14 or 16 `InvalidInput = 5`. The
/// module state is read again before the handle is written: when the module
/// has failed, the key is zeroized and released and `NotOperational = 1` is
/// returned. On any failure `*out` is unchanged.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ccm_key_new(
    key: *const u8,
    key_len: usize,
    tag_len: usize,
    out: *mut *mut OxiAesCcmKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe {
        key_new(key, key_len, out, |k: &mut CcmKey, bytes| {
            k.set_key(bytes, tag_len)
        })
    })
}

/// Construct an AES-CCM key handle as [`oxi_aes_ccm_key_new`] does, with
/// its count preloaded to `used`: the block-cipher invocations earlier
/// instances of the same key bytes performed, as read from
/// [`oxi_aes_ccm_key_invocations`].
///
/// The codes are those of [`oxi_aes_ccm_key_new`], in its order:
/// `NullPointer = 10` for a NULL `key`, whatever `key_len` is, or `out`;
/// `InvalidInput = 5`; `NotOperational = 1`; `Internal = 255` for a failed
/// allocation; `InvalidInput = 5` for the `key_len`;
/// `AlgorithmRestricted = 6`; and `InvalidInput = 5` for the `tag_len`.
/// After them a `used` above 2^61 returns `InvalidInput = 5`, and a module
/// that fails while the key is built `NotOperational = 1`. On any failure
/// `*out` is unchanged.
///
/// # Safety
///
/// As for [`oxi_aes_ccm_key_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ccm_key_new_with_count(
    key: *const u8,
    key_len: usize,
    tag_len: usize,
    used: u64,
    out: *mut *mut OxiAesCcmKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe {
        key_new(key, key_len, out, |k: &mut CcmKey, bytes| {
            k.set_key_with_count(bytes, tag_len, used)
        })
    })
}

/// Write to `*out` the number of block-cipher invocations reserved under the
/// handle, including any preloaded by [`oxi_aes_ccm_key_new_with_count`].
///
/// A NULL `key` or `out` returns `NullPointer = 10`. A handle of another
/// mode, or an `out` that overlaps the handle, returns `InvalidInput = 5`.
/// A module that is not operational returns `NotOperational = 1`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle; `out` must be NULL or valid for
/// a write of one `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ccm_key_invocations(
    key: *const OxiAesCcmKey,
    out: *mut u64,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_invocations`'s contract by this
    // function's.
    code(unsafe { key_invocations(key, out, CcmKey::invocations) })
}

/// Free an AES-CCM key handle, zeroizing its key schedule. NULL frees
/// nothing. A handle of another mode frees nothing and stays live, to be
/// freed by its own mode's `_key_free`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle that no other thread is using.
/// An AES-CCM handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ccm_key_free(key: *mut OxiAesCcmKey) {
    // SAFETY: `key` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<CcmKey>(key) };
}

/// AES-CCM authenticated encryption (SP 800-38C §6.1) under a caller's
/// nonce, which must be unique under the key.
///
/// Buffers: `nonce`, `nonce_len` bytes, 7 to 13; `aad`, `aad_len` bytes;
/// `pt`, `pt_len` bytes; `ct`, `pt_len` writable bytes; `tag`, the key's
/// tag length in writable bytes. `nonce`, `aad`, `pt` and `ct` may be NULL
/// with a length of 0. A NULL `key` or `tag` returns `NullPointer = 10`. No
/// range may overlap a writable range or the handle: an overlap, in-place
/// encryption included, returns `InvalidInput = 5`, as do a handle of
/// another mode, a NULL pointer with a non-zero length and a length above
/// `isize::MAX`. The module's own limit on `aad_len`, 2^64 − 2^16 − 1
/// bytes, is above that, so no AAD length has a code of its own. A module
/// that is not operational returns `NotOperational = 1`.
///
/// A nonce length outside 7 to 13 then returns `InvalidNonceLength = 24`,
/// and a payload the nonce's length field cannot represent
/// `InvalidPayloadLength = 26`, neither charging the key's count. Staging
/// memory that cannot be had returns `Internal = 255`, and an encryption
/// that would take the key's count past 2^61 block-cipher invocations
/// `KeyExhausted = 34`. The module state is read again before each output is
/// written: when the module has failed, `NotOperational = 1` is returned.
/// The ciphertext and tag are written only on success.
/// On any failure nothing of them survives in the caller's buffers: a
/// ciphertext copied before the tag's copy is refused is zeroed.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ccm_seal(
    key: *const OxiAesCcmKey,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    ct: *mut u8,
    tag: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `ccm_seal`'s contract, which is this
    // function's.
    code(unsafe { ccm_seal(key, nonce, nonce_len, aad, aad_len, pt, pt_len, ct, tag) })
}

/// [`oxi_aes_ccm_seal`] as a shim result.
///
/// # Safety
///
/// As for [`oxi_aes_ccm_seal`].
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
unsafe fn ccm_seal(
    key: *const OxiAesCcmKey,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    ct: *mut u8,
    tag: *mut u8,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<CcmKey>(key) };
    let tag_len = k.map_or(0, CcmKey::tag_len);
    let k = admitted(
        k,
        [
            Ok(handle_span::<CcmKey>(key)),
            span(nonce, nonce_len, false, Null::Optional),
            span(aad, aad_len, false, Null::Optional),
            span(pt, pt_len, false, Null::Optional),
            span(ct, pt_len, true, Null::Optional),
            span(tag, tag_len, true, Null::Required),
        ],
    )?;
    check_ccm_lengths(nonce_len, pt_len).map_err(R::from)?;
    let mut staged_ct = staged(pt_len)?;
    let mut staged_tag = staged(tag_len)?;
    // SAFETY: `nonce`, `aad` and `pt` passed `admitted` above, so each is
    // non-NULL or empty and shares no byte with an output or the handle;
    // each is valid for its length by contract.
    let (nonce, aad, pt) = unsafe {
        (
            input(nonce, nonce_len),
            input(aad, aad_len),
            input(pt, pt_len),
        )
    };
    ccm_encrypt(k, nonce, aad, pt, &mut staged_ct, &mut staged_tag).map_err(R::from)?;
    // SAFETY: `ct` and `tag` were checked by `admitted` above and are
    // disjoint from each other and every range; they are valid for `pt_len`
    // bytes and the key's tag length by contract, and overlap neither
    // staging buffer of this crate.
    unsafe { write_all(&[(ct, staged_ct.as_slice()), (tag, staged_tag.as_slice())]) }
}

/// AES-CCM authenticated decryption (SP 800-38C §6.2).
///
/// Buffers: `nonce`, `nonce_len` bytes; `aad`, `aad_len` bytes; `ct`,
/// `ct_len` bytes, the ciphertext without its tag; `tag`, the key's tag
/// length in bytes; `pt`, `ct_len` writable bytes. `nonce`, `aad`, `ct` and
/// `pt` may be NULL with a length of 0. A NULL `key` or `tag` returns
/// `NullPointer = 10`. No range may overlap `pt` or the handle: an overlap
/// returns `InvalidInput = 5`, as do a handle of another mode, a NULL
/// pointer with a non-zero length and a length above `isize::MAX`. A module
/// that is not operational returns `NotOperational = 1`.
///
/// Staging memory that cannot be had returns `Internal = 255`, and a
/// decryption that would take the key's count past 2^61
/// `KeyExhausted = 34`. Every invalid input returns `TagMismatch = 22`: a
/// nonce length outside 7 to 13, a payload length the nonce's length field
/// cannot represent, and a tag that does not verify. Each is counted as a
/// wrong tag over the same lengths is, and does the same block-cipher work.
/// The module state is read again after the comparison: when the module has
/// failed, `NotOperational = 1` is returned in place of 0 and of 22. The
/// tag is verified before any plaintext exists outside the module, and `pt`
/// is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ccm_open(
    key: *const OxiAesCcmKey,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ct: *const u8,
    ct_len: usize,
    tag: *const u8,
    pt: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `ccm_open`'s contract, which is this
    // function's.
    code(unsafe { ccm_open(key, nonce, nonce_len, aad, aad_len, ct, ct_len, tag, pt) })
}

/// [`oxi_aes_ccm_open`] as a shim result.
///
/// # Safety
///
/// As for [`oxi_aes_ccm_open`].
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
unsafe fn ccm_open(
    key: *const OxiAesCcmKey,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ct: *const u8,
    ct_len: usize,
    tag: *const u8,
    pt: *mut u8,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<CcmKey>(key) };
    let tag_len = k.map_or(0, CcmKey::tag_len);
    let k = admitted(
        k,
        [
            Ok(handle_span::<CcmKey>(key)),
            span(nonce, nonce_len, false, Null::Optional),
            span(aad, aad_len, false, Null::Optional),
            span(ct, ct_len, false, Null::Optional),
            span(tag, tag_len, false, Null::Required),
            span(pt, ct_len, true, Null::Optional),
        ],
    )?;
    let mut staged_pt = staged(ct_len)?;
    // SAFETY: `nonce`, `aad`, `ct` and `tag` passed `admitted` above, so
    // each is non-NULL or empty and shares no byte with `pt` or the handle;
    // each is valid for its length by contract.
    let (nonce, aad, ct, tag) = unsafe {
        (
            input(nonce, nonce_len),
            input(aad, aad_len),
            input(ct, ct_len),
            input(tag, tag_len),
        )
    };
    ccm_decrypt(k, nonce, aad, ct, tag, &mut staged_pt).map_err(R::from)?;
    // SAFETY: `pt` was checked by `admitted` above, is valid for `ct_len`
    // bytes by contract, and does not overlap this crate's staging buffer.
    unsafe { write_out(pt, &staged_pt) }
}

// ── CBC, CTR and XTS ─────────────────────────────────────────────────

/// A CBC, CTR or XTS operation: a 16-byte IV, counter block or data unit
/// number, an input and an output of the input's length.
type BlockMode<K> = fn(&K, &[u8; 16], &[u8], &mut [u8]) -> Result<(), ModeError>;

/// The length check of step 5 for a CBC or XTS operation. CTR accepts every
/// length and has none.
type LenCheck<K> = fn(&K, usize) -> Result<(), ModeError>;

/// CBC's length check, which depends on nothing in the key.
const CBC_LEN: LenCheck<CbcKey> = |_, len| check_cbc_len(len);

/// XTS's length check, against the data unit length of the key.
const XTS_LEN: LenCheck<XtsKey> = |key, len| check_xts_len(key.data_unit_len(), len);

/// Runs a CBC, CTR or XTS operation through the check order and the staged
/// output.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
unsafe fn block_mode<K: ModeKey>(
    key: *const K::Handle,
    iv: *const u8,
    input_ptr: *const u8,
    len: usize,
    out: *mut u8,
    check_len: Option<LenCheck<K>>,
    op: BlockMode<K>,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<K>(key) };
    let k = admitted(
        k,
        [
            Ok(handle_span::<K>(key)),
            span(iv, 16, false, Null::Required),
            span(input_ptr, len, false, Null::Optional),
            span(out, len, true, Null::Optional),
        ],
    )?;
    if let Some(check) = check_len {
        check(k, len).map_err(R::from)?;
    }
    let mut staged_out = staged(len)?;
    // SAFETY: `admitted` found `iv` non-NULL, `input_ptr` non-NULL or empty,
    // and neither sharing a byte with `out` or the handle; each is valid for
    // its length by contract.
    let (iv, data) = unsafe { (input_array::<16>(iv), input(input_ptr, len)) };
    op(k, &iv, data, &mut staged_out).map_err(R::from)?;
    // SAFETY: `out` was checked by `admitted` above, is valid for `len`
    // bytes by contract, and does not overlap this crate's staging buffer.
    unsafe { write_out(out, &staged_out) }
}

/// Construct an AES-CBC key handle from `key_len` bytes of key material.
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_cbc_key_free`]. A NULL `key` or `out` returns
/// `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
/// `key` returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
/// Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
/// a key size the active profile does not permit `AlgorithmRestricted = 6`.
/// The module state is read again before the handle is written: when the
/// module has failed, the key is zeroized and released and
/// `NotOperational = 1` is returned. On any failure `*out` is unchanged.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cbc_key_new(
    key: *const u8,
    key_len: usize,
    out: *mut *mut OxiAesCbcKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe { key_new(key, key_len, out, CbcKey::set_key) })
}

/// Free an AES-CBC key handle, zeroizing its key schedule. NULL frees
/// nothing. A handle of another mode frees nothing and stays live, to be
/// freed by its own mode's `_key_free`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle that no other thread is using.
/// An AES-CBC handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cbc_key_free(key: *mut OxiAesCbcKey) {
    // SAFETY: `key` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<CbcKey>(key) };
}

/// AES-CBC encryption (SP 800-38A §6.2), confidentiality only.
///
/// Buffers: `iv`, 16 bytes, which must be unpredictable (SP 800-38A
/// Appendix C); `in`, `len` bytes, a positive multiple of 16; `out`, `len`
/// writable bytes. A NULL `key` or `iv` returns `NullPointer = 10`. No range
/// may overlap `out` or the handle: an overlap, in-place encryption
/// included, returns `InvalidInput = 5`, as do a handle of another mode and
/// a NULL `in` or `out` with a non-zero `len`. A module that is not
/// operational returns `NotOperational = 1`.
///
/// A `len` of 0 then returns `InvalidPayloadLength = 26`, and one that is
/// not a multiple of 16 `NotBlockAligned = 20`. Staging memory that cannot
/// be had returns `Internal = 255`. The module state is read again before
/// `out` is written: when the module has failed, `NotOperational = 1` is
/// returned. `out` is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cbc_encrypt(
    key: *const OxiAesCbcKey,
    iv: *const u8,
    r#in: *const u8,
    len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `block_mode`'s contract, which is this
    // function's.
    code(unsafe { block_mode(key, iv, r#in, len, out, Some(CBC_LEN), cbc_encrypt) })
}

/// AES-CBC decryption (SP 800-38A §6.2).
///
/// The buffers and codes of [`oxi_aes_cbc_encrypt`], with `in` the
/// ciphertext and `out` the plaintext: `NullPointer = 10` for a NULL `key`
/// or `iv`, `InvalidInput = 5`, `NotOperational = 1`,
/// `InvalidPayloadLength = 26` for a `len` of 0, `NotBlockAligned = 20` for
/// one that is not a multiple of 16, `Internal = 255`, and
/// `NotOperational = 1` when the module has failed before `out` is written.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cbc_decrypt(
    key: *const OxiAesCbcKey,
    iv: *const u8,
    r#in: *const u8,
    len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `block_mode`'s contract, which is this
    // function's.
    code(unsafe { block_mode(key, iv, r#in, len, out, Some(CBC_LEN), cbc_decrypt) })
}

/// Construct an AES-CTR key handle from `key_len` bytes of key material.
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_ctr_key_free`]. A NULL `key` or `out` returns
/// `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
/// `key` returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
/// Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
/// a key size the active profile does not permit `AlgorithmRestricted = 6`.
/// The module state is read again before the handle is written: when the
/// module has failed, the key is zeroized and released and
/// `NotOperational = 1` is returned. On any failure `*out` is unchanged.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ctr_key_new(
    key: *const u8,
    key_len: usize,
    out: *mut *mut OxiAesCtrKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe { key_new(key, key_len, out, CtrKey::set_key) })
}

/// Free an AES-CTR key handle, zeroizing its key schedule. NULL frees
/// nothing. A handle of another mode frees nothing and stays live, to be
/// freed by its own mode's `_key_free`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle that no other thread is using.
/// An AES-CTR handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ctr_key_free(key: *mut OxiAesCtrKey) {
    // SAFETY: `key` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<CtrKey>(key) };
}

/// AES-CTR (SP 800-38A §6.5): XORs `in` with the keystream from the
/// 16-byte initial counter block `counter`, which the module increments as
/// one 128-bit big-endian integer. Encryption and decryption are the same
/// operation.
///
/// Buffers: `counter`, 16 bytes; `in`, `len` bytes, any length; `out`, `len`
/// writable bytes. `in` and `out` may be NULL with a `len` of 0. A NULL
/// `key` or `counter` returns `NullPointer = 10`. No range may overlap `out`
/// or the handle: an overlap, in-place operation included, returns
/// `InvalidInput = 5`, as do a handle of another mode and a NULL `in` or
/// `out` with a non-zero `len`. A module that is not operational returns
/// `NotOperational = 1`, and staging memory that cannot be had
/// `Internal = 255`. The module state is read again before `out` is
/// written: when the module has failed, `NotOperational = 1` is returned.
/// No counter block may repeat under one key (SP 800-38A
/// Appendix B); that is the caller's duty. `out` is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_ctr(
    key: *const OxiAesCtrKey,
    counter: *const u8,
    r#in: *const u8,
    len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `block_mode`'s contract, which is this
    // function's.
    code(unsafe { block_mode(key, counter, r#in, len, out, None, ctr) })
}

/// Construct an AES-XTS key handle (SP 800-38E, IEEE Std 1619) from
/// `key_len` bytes of key material, Key1 then Key2, with a data unit length
/// of `data_unit_len` bytes, fixed for the key.
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_xts_key_free`]. A NULL `key` or `out` returns
/// `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
/// `key` returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
/// Then a `key_len` other than 32 (XTS-AES-128) or 64 (XTS-AES-256) returns
/// `InvalidInput = 5`, a key size the active profile does not permit
/// `AlgorithmRestricted = 6`, and a `data_unit_len` outside 16 to
/// 16,777,216 bytes, or a Key1 equal to Key2, `InvalidInput = 5`. The module
/// state is read again before the handle is written: when the module has
/// failed, the key is zeroized and released and `NotOperational = 1` is
/// returned. On any failure `*out` is unchanged.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_xts_key_new(
    key: *const u8,
    key_len: usize,
    data_unit_len: usize,
    out: *mut *mut OxiAesXtsKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe {
        key_new(key, key_len, out, |k: &mut XtsKey, bytes| {
            k.set_key(bytes, data_unit_len)
        })
    })
}

/// Free an AES-XTS key handle, zeroizing both key schedules. NULL frees
/// nothing. A handle of another mode frees nothing and stays live, to be
/// freed by its own mode's `_key_free`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle that no other thread is using.
/// An AES-XTS handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_xts_key_free(key: *mut OxiAesXtsKey) {
    // SAFETY: `key` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<XtsKey>(key) };
}

/// AES-XTS encryption of one data unit (SP 800-38E, IEEE Std 1619 §5.3),
/// for storage confidentiality only: it authenticates nothing.
///
/// Buffers: `data_unit`, 16 bytes, the data unit's number as a
/// little-endian integer; `in`, `len` bytes, the data unit; `out`, `len`
/// writable bytes. A NULL `key` or `data_unit` returns `NullPointer = 10`.
/// No range may overlap `out` or the handle: an overlap, in-place encryption
/// included, returns `InvalidInput = 5`, as do a handle of another mode and
/// a NULL `in` or `out` with a non-zero `len`. A module that is not
/// operational returns `NotOperational = 1`.
///
/// A `len` other than the key's data unit length then returns
/// `LengthMismatch = 23`. Staging memory that cannot be had returns
/// `Internal = 255`. The module state is read again before `out` is
/// written: when the module has failed, `NotOperational = 1` is returned.
/// `out` is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_xts_encrypt(
    key: *const OxiAesXtsKey,
    data_unit: *const u8,
    r#in: *const u8,
    len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `block_mode`'s contract, which is this
    // function's.
    code(unsafe {
        block_mode(
            key,
            data_unit,
            r#in,
            len,
            out,
            Some(XTS_LEN),
            |k, number, input, output| xts_encrypt(k, u128::from_le_bytes(*number), input, output),
        )
    })
}

/// AES-XTS decryption of one data unit (SP 800-38E, IEEE Std 1619 §5.4).
/// An altered ciphertext decrypts to a different plaintext and no error.
///
/// The buffers and codes of [`oxi_aes_xts_encrypt`], with `in` the
/// ciphertext and `out` the plaintext: `NullPointer = 10` for a NULL `key`
/// or `data_unit`, `InvalidInput = 5`, `NotOperational = 1`,
/// `LengthMismatch = 23` for a `len` other than the key's data unit length,
/// `Internal = 255`, and `NotOperational = 1` when the module has failed
/// before `out` is written.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_xts_decrypt(
    key: *const OxiAesXtsKey,
    data_unit: *const u8,
    r#in: *const u8,
    len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `block_mode`'s contract, which is this
    // function's.
    code(unsafe {
        block_mode(
            key,
            data_unit,
            r#in,
            len,
            out,
            Some(XTS_LEN),
            |k, number, input, output| xts_decrypt(k, u128::from_le_bytes(*number), input, output),
        )
    })
}

// ── KW and KWP ───────────────────────────────────────────────────────

/// A KW operation: its output is the input's length plus or minus 8.
type KwOp = fn(&KwKey, &[u8], &mut [u8]) -> Result<(), ModeError>;

/// A KWP operation, returning the length it wrote.
type KwpOp = fn(&KwKey, &[u8], &mut [u8]) -> Result<usize, ModeError>;

/// Whether a KW operation wraps (output 8 bytes longer) or unwraps (8
/// bytes shorter).
#[derive(Clone, Copy)]
enum Direction {
    Wrap,
    Unwrap,
}

/// Runs a KW wrap or unwrap through the check order. The output is staged
/// in a buffer of this crate and copied to `out` only on success, so a failed
/// unwrap leaves `out` as it was (SP 800-38F §6.2 Algorithm 4 step 3).
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
unsafe fn kw(
    key: *const OxiAesKwKey,
    data: *const u8,
    len: usize,
    out: *mut u8,
    direction: Direction,
    op: KwOp,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<KwKey>(key) };
    // A `len` at which the sum saturates is above `isize::MAX`, which `span`
    // refuses.
    let out_len = match direction {
        Direction::Wrap => len.saturating_add(8),
        Direction::Unwrap => len.saturating_sub(8),
    };
    let k = admitted(
        k,
        [
            Ok(handle_span::<KwKey>(key)),
            span(data, len, false, Null::Optional),
            span(out, out_len, true, Null::Optional),
        ],
    )?;
    match direction {
        Direction::Wrap => check_kw_plaintext_len(len),
        Direction::Unwrap => check_kw_ciphertext_len(len),
    }
    .map_err(R::from)?;
    let mut staged_out = staged(out_len)?;
    // SAFETY: `data` passed `admitted` above, so it is non-NULL or empty and
    // shares no byte with `out` or the handle; it is valid for `len` bytes
    // by contract.
    let data = unsafe { input(data, len) };
    op(k, data, &mut staged_out).map_err(R::from)?;
    // SAFETY: `out` was checked by `admitted` above, is valid for `out_len`
    // bytes by contract, and does not overlap this crate's staging buffer.
    unsafe { write_out(out, &staged_out) }
}

/// Runs a KWP wrap or unwrap through the check order. The output is staged
/// in a buffer of this crate; `out` and `written` are written only on success, so a
/// failed unwrap leaves both as they were (SP 800-38F §6.3 Algorithm 6
/// steps 4, 7 and 8), and an `out_cap` below the result returns
/// `BufferTooSmall` with nothing written. A refused copy of `written`
/// zeroes `out`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, every non-NULL buffer valid for
/// its stated length, and `written` NULL or valid for a write of one
/// `uintptr_t`.
#[allow(
    clippy::too_many_arguments,
    reason = "the C signature's parameters, the direction and the operation"
)]
unsafe fn kwp(
    key: *const OxiAesKwKey,
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_cap: usize,
    written: *mut usize,
    direction: Direction,
    op: KwpOp,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<KwKey>(key) };
    let k = admitted(
        k,
        [
            Ok(handle_span::<KwKey>(key)),
            span(data, len, false, Null::Optional),
            span(out, out_cap, true, Null::Optional),
            span(written, size_of::<usize>(), true, Null::Required),
        ],
    )?;
    let staged_len = match direction {
        Direction::Wrap => {
            let wrapped = kwp_wrapped_len(len).map_err(R::from)?;
            if wrapped > out_cap {
                return Err(R::BufferTooSmall);
            }
            wrapped
        }
        Direction::Unwrap => {
            check_kwp_ciphertext_len(len).map_err(R::from)?;
            len.saturating_sub(8)
        }
    };
    let mut staged_out = staged(staged_len)?;
    // SAFETY: `data` passed `admitted` above, so it is non-NULL or empty and
    // shares no byte with an output or the handle; it is valid for `len`
    // bytes by contract.
    let data = unsafe { input(data, len) };
    let n = op(k, data, &mut staged_out).map_err(R::from)?;
    let result = staged_out.get(..n).ok_or(R::Internal)?;
    if n > out_cap {
        return Err(R::BufferTooSmall);
    }
    let n_bytes = n.to_ne_bytes();
    // SAFETY: `admitted` found `written` non-NULL, `out` non-NULL or empty,
    // and both disjoint from every range; `out` is valid for `out_cap >= n`
    // bytes and `written` for one `uintptr_t` by contract, written bytewise
    // so its alignment does not matter, and neither overlaps this crate's
    // staging buffer or `n_bytes`.
    unsafe { write_all(&[(out, result), (written.cast::<u8>(), n_bytes.as_slice())]) }
}

/// Construct an AES key-wrap key handle from `key_len` bytes of key
/// material, for KW and KWP (SP 800-38F) in both the forward and the
/// inverse-cipher variants.
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_kw_key_free`]. A NULL `key` or `out` returns
/// `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
/// `key` returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
/// Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, and
/// a key size the active profile does not permit `AlgorithmRestricted = 6`.
/// The module state is read again before the handle is written: when the
/// module has failed, the key is zeroized and released and
/// `NotOperational = 1` is returned. On any failure `*out` is unchanged.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kw_key_new(
    key: *const u8,
    key_len: usize,
    out: *mut *mut OxiAesKwKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe { key_new(key, key_len, out, KwKey::set_key) })
}

/// Free an AES key-wrap key handle, zeroizing its key schedule. NULL frees
/// nothing. A handle of another mode frees nothing and stays live, to be
/// freed by its own mode's `_key_free`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle that no other thread is using.
/// An AES key-wrap handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kw_key_free(key: *mut OxiAesKwKey) {
    // SAFETY: `key` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<KwKey>(key) };
}

/// AES-KW wrap (SP 800-38F §6.2 Algorithm 3, KW-AE).
///
/// Buffers: `pt`, `pt_len` bytes, a multiple of 8 of at least 16 and fewer
/// than 2^54 semiblocks; `out`, `pt_len + 8` writable bytes. A NULL `key`
/// returns `NullPointer = 10`. No range may overlap `out` or the handle: an
/// overlap, in-place wrapping included, returns `InvalidInput = 5`, as do a
/// handle of another mode, a NULL `pt` with a non-zero `pt_len` and a NULL
/// `out`. A module that is not operational returns `NotOperational = 1`. A
/// `pt_len` below 16 or not a multiple of 8 then returns
/// `LengthMismatch = 23`, one of 2^54 semiblocks or more
/// `InvalidPayloadLength = 26`, and staging memory that cannot be had
/// `Internal = 255`. The module state is read again before `out` is
/// written: when the module has failed, `NotOperational = 1` is returned.
/// `out` is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kw_wrap(
    key: *const OxiAesKwKey,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `kw`'s contract, which is this function's.
    code(unsafe { kw(key, pt, pt_len, out, Direction::Wrap, kw_wrap) })
}

/// AES-KW unwrap (SP 800-38F §6.2 Algorithm 4, KW-AD).
///
/// Buffers: `ct`, `ct_len` bytes, a multiple of 8 of at least 24; `out`,
/// `ct_len - 8` writable bytes. A NULL `key` returns `NullPointer = 10`. No
/// range may overlap `out` or the handle: an overlap returns
/// `InvalidInput = 5`, as do a handle of another mode and a NULL pointer
/// with a non-zero length. A module that is not operational returns
/// `NotOperational = 1`. A `ct_len` below 24 or not a multiple of 8 then
/// returns `LengthMismatch = 23`, one of more than 2^54 semiblocks
/// `InvalidPayloadLength = 26`, staging memory that cannot be had
/// `Internal = 255`, and an integrity check value that does not verify
/// `TagMismatch = 22`. The module state is read again after the comparison:
/// when the module has failed, `NotOperational = 1` is returned in place of
/// 0 and of 22. On any failure nothing is written to `out`: the unwrapped
/// key is copied out only once it has verified.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kw_unwrap(
    key: *const OxiAesKwKey,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `kw`'s contract, which is this function's.
    code(unsafe { kw(key, ct, ct_len, out, Direction::Unwrap, kw_unwrap) })
}

/// AES-KWP wrap (SP 800-38F §6.3 Algorithm 5, KWP-AE).
///
/// Buffers: `pt`, `pt_len` bytes, 1 to 2^32 − 8; `out`, `out_cap` writable
/// bytes, at least the wrapped length `((pt_len + 7) / 8) * 8 + 8`;
/// `written`, one writable `uintptr_t`, set to the wrapped length on
/// success. A NULL `key` or `written` returns `NullPointer = 10`. No range
/// may overlap `out`, `written` or the handle: an overlap returns
/// `InvalidInput = 5`, as do a handle of another mode and a NULL `pt` or
/// `out` with a non-zero length. A module that is not operational returns
/// `NotOperational = 1`. A `pt_len` of 0 then returns
/// `LengthMismatch = 23`, one above 2^32 − 8 `InvalidPayloadLength = 26`, an
/// `out_cap` below the wrapped length `BufferTooSmall = 11`, and staging
/// memory that cannot be had `Internal = 255`. The module state is read
/// again before each output is written: when the module has failed,
/// `NotOperational = 1` is returned. `out` and `written` are written only on
/// success. On any failure nothing of them survives in the
/// caller's buffers: an `out` copied before the copy of `written` is refused
/// is zeroed.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, every non-NULL buffer valid for
/// its stated length, and `written` NULL or valid for a write of one
/// `uintptr_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kwp_wrap(
    key: *const OxiAesKwKey,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    written: *mut usize,
) -> c_int {
    // SAFETY: every pointer meets `kwp`'s contract, which is this
    // function's.
    code(unsafe {
        kwp(
            key,
            pt,
            pt_len,
            out,
            out_cap,
            written,
            Direction::Wrap,
            kwp_wrap,
        )
    })
}

/// AES-KWP unwrap (SP 800-38F §6.3 Algorithm 6, KWP-AD).
///
/// Buffers: `ct`, `ct_len` bytes, a multiple of 8 from 16 to 2^32; `out`,
/// `out_cap` writable bytes, at least the unwrapped length; `written`, one
/// writable `uintptr_t`, set to the unwrapped length on success. A NULL
/// `key` or `written` returns `NullPointer = 10`. No range may overlap
/// `out`, `written` or the handle: an overlap returns `InvalidInput = 5`, as
/// do a handle of another mode and a NULL `ct` or `out` with a non-zero
/// length. A module that is not operational returns `NotOperational = 1`. A
/// `ct_len` below 16 or not a multiple of 8 then returns
/// `LengthMismatch = 23`, and one above 2^32 `InvalidPayloadLength = 26`,
/// before any cipher call. Staging memory that cannot be had returns
/// `Internal = 255`, an integrity check value or padding that does not
/// verify `TagMismatch = 22`, and an `out_cap` below the unwrapped length
/// `BufferTooSmall = 11`. `out_cap` is compared with the unwrapped length
/// only after verification, so 22 takes precedence over 11. The module
/// state is read again after the comparison: when the module has failed,
/// `NotOperational = 1` is returned in place of 0, of 22 and of 11. The
/// unwrapped key is copied out only once it has verified,
/// and on any failure nothing of `out` or `written` survives in the
/// caller's buffers: an `out` copied before the copy of `written` is
/// refused is zeroed.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, every non-NULL buffer valid for
/// its stated length, and `written` NULL or valid for a write of one
/// `uintptr_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kwp_unwrap(
    key: *const OxiAesKwKey,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
    out_cap: usize,
    written: *mut usize,
) -> c_int {
    // SAFETY: every pointer meets `kwp`'s contract, which is this
    // function's.
    code(unsafe {
        kwp(
            key,
            ct,
            ct_len,
            out,
            out_cap,
            written,
            Direction::Unwrap,
            kwp_unwrap,
        )
    })
}

/// AES-KW wrap with the inverse cipher as the designated cipher function
/// (SP 800-38F §5.1 and §6.2, KW-AE).
///
/// The buffers and codes of [`oxi_aes_kw_wrap`]: `NullPointer = 10` for a
/// NULL `key`, `InvalidInput = 5`, `NotOperational = 1`,
/// `LengthMismatch = 23`, `InvalidPayloadLength = 26`, `Internal = 255`, and
/// `NotOperational = 1` when the module has failed before `out` is written.
///
/// # Safety
///
/// As for [`oxi_aes_kw_wrap`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kw_wrap_inverse(
    key: *const OxiAesKwKey,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `kw`'s contract, which is this function's.
    code(unsafe { kw(key, pt, pt_len, out, Direction::Wrap, kw_wrap_inverse) })
}

/// AES-KW unwrap with the forward cipher, the inverse of
/// [`oxi_aes_kw_wrap_inverse`] (SP 800-38F §5.1 and §6.2, KW-AD).
///
/// The buffers and codes of [`oxi_aes_kw_unwrap`]: `NullPointer = 10` for a
/// NULL `key`, `InvalidInput = 5`, `NotOperational = 1`,
/// `LengthMismatch = 23`, `InvalidPayloadLength = 26`, `Internal = 255` and
/// `TagMismatch = 22`. The module state is read again after the comparison:
/// when the module has failed, `NotOperational = 1` is returned in place of
/// 0 and of 22. On any failure nothing is written to `out`.
///
/// # Safety
///
/// As for [`oxi_aes_kw_unwrap`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kw_unwrap_inverse(
    key: *const OxiAesKwKey,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `kw`'s contract, which is this function's.
    code(unsafe { kw(key, ct, ct_len, out, Direction::Unwrap, kw_unwrap_inverse) })
}

/// AES-KWP wrap with the inverse cipher as the designated cipher function
/// (SP 800-38F §5.1 and §6.3, KWP-AE).
///
/// The buffers and codes of [`oxi_aes_kwp_wrap`]: `NullPointer = 10` for a
/// NULL `key` or `written`, `InvalidInput = 5`, `NotOperational = 1`,
/// `LengthMismatch = 23`, `InvalidPayloadLength = 26`,
/// `BufferTooSmall = 11`, `Internal = 255`, and `NotOperational = 1` when
/// the module has failed before an output is written.
///
/// # Safety
///
/// As for [`oxi_aes_kwp_wrap`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kwp_wrap_inverse(
    key: *const OxiAesKwKey,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    written: *mut usize,
) -> c_int {
    // SAFETY: every pointer meets `kwp`'s contract, which is this
    // function's.
    code(unsafe {
        kwp(
            key,
            pt,
            pt_len,
            out,
            out_cap,
            written,
            Direction::Wrap,
            kwp_wrap_inverse,
        )
    })
}

/// AES-KWP unwrap with the forward cipher, the inverse of
/// [`oxi_aes_kwp_wrap_inverse`] (SP 800-38F §5.1 and §6.3, KWP-AD).
///
/// The buffers and codes of [`oxi_aes_kwp_unwrap`]: `NullPointer = 10` for
/// a NULL `key` or `written`, `InvalidInput = 5`, `NotOperational = 1`,
/// `LengthMismatch = 23`, `InvalidPayloadLength = 26`, `Internal = 255`,
/// `TagMismatch = 22`, and `BufferTooSmall = 11` only once the key has
/// verified. The module state is read again after the comparison: when the
/// module has failed, `NotOperational = 1` is returned in place of 0, of 22
/// and of 11. On any failure nothing of `out` or `written` survives in the
/// caller's buffers.
///
/// # Safety
///
/// As for [`oxi_aes_kwp_unwrap`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_kwp_unwrap_inverse(
    key: *const OxiAesKwKey,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
    out_cap: usize,
    written: *mut usize,
) -> c_int {
    // SAFETY: every pointer meets `kwp`'s contract, which is this
    // function's.
    code(unsafe {
        kwp(
            key,
            ct,
            ct_len,
            out,
            out_cap,
            written,
            Direction::Unwrap,
            kwp_unwrap_inverse,
        )
    })
}

// ── CMAC ─────────────────────────────────────────────────────────────

/// Construct a CMAC key handle (SP 800-38B) from `key_len` bytes of key
/// material with a MAC length of `mac_len` bytes, fixed for the key.
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_cmac_key_free`]. A NULL `key` or `out` returns
/// `NullPointer = 10`, whatever `key_len` is, and an `out` that overlaps
/// `key` returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`, and a failed allocation `Internal = 255`.
/// Then a `key_len` other than 16, 24 or 32 returns `InvalidInput = 5`, a
/// key size the active profile does not permit `AlgorithmRestricted = 6`,
/// and a `mac_len` outside 8 to 16 `InvalidInput = 5`. The module state is
/// read again before the handle is written: when the module has failed, the
/// key is zeroized and released and `NotOperational = 1` is returned. On any
/// failure `*out` is unchanged. SP 800-38B Appendix B recommends at most
/// 2^48 messages under one key.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes; `out` must be
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cmac_key_new(
    key: *const u8,
    key_len: usize,
    mac_len: usize,
    out: *mut *mut OxiAesCmacKey,
) -> c_int {
    // SAFETY: `key` and `out` meet `key_new`'s contract by this function's.
    code(unsafe {
        key_new(key, key_len, out, |k: &mut CmacKey, bytes| {
            k.set_key(bytes, mac_len)
        })
    })
}

/// Free a CMAC key handle, zeroizing its key schedule and subkeys. NULL
/// frees nothing. A handle of another mode frees nothing and stays live, to
/// be freed by its own mode's `_key_free`.
///
/// # Safety
///
/// `key` must be NULL or a live key handle that no other thread is using.
/// A CMAC handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cmac_key_free(key: *mut OxiAesCmacKey) {
    // SAFETY: `key` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<CmacKey>(key) };
}

/// Compute the CMAC (SP 800-38B §6.2) of `msg` into `mac`.
///
/// Buffers: `msg`, `msg_len` bytes, NULL with a length of 0 allowed; `mac`,
/// the key's MAC length in writable bytes. A NULL `key` or `mac` returns
/// `NullPointer = 10`. No range may overlap `mac` or the handle: an overlap
/// returns `InvalidInput = 5`, as do a handle of another mode and a NULL
/// `msg` with a non-zero `msg_len`. A module that is not operational returns
/// `NotOperational = 1`, and staging memory that cannot be had
/// `Internal = 255`. The module state is read again before `mac` is
/// written: when the module has failed, `NotOperational = 1` is returned.
/// `mac` is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cmac(
    key: *const OxiAesCmacKey,
    msg: *const u8,
    msg_len: usize,
    mac: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `cmac_compute`'s contract, which is this
    // function's.
    code(unsafe { cmac_compute(key, msg, msg_len, mac) })
}

/// [`oxi_aes_cmac`] as a shim result.
///
/// # Safety
///
/// As for [`oxi_aes_cmac`].
unsafe fn cmac_compute(
    key: *const OxiAesCmacKey,
    msg: *const u8,
    msg_len: usize,
    mac: *mut u8,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<CmacKey>(key) };
    let mac_len = k.map_or(0, CmacKey::mac_len);
    let k = admitted(
        k,
        [
            Ok(handle_span::<CmacKey>(key)),
            span(msg, msg_len, false, Null::Optional),
            span(mac, mac_len, true, Null::Required),
        ],
    )?;
    let mut staged_mac = staged(mac_len)?;
    // SAFETY: `msg` passed `admitted` above, so it is non-NULL or empty and
    // shares no byte with `mac` or the handle; it is valid for `msg_len`
    // bytes by contract.
    let msg = unsafe { input(msg, msg_len) };
    cmac(k, msg, &mut staged_mac).map_err(R::from)?;
    // SAFETY: `mac` was checked by `admitted` above, is valid for the key's
    // MAC length by contract, and does not overlap this crate's staging
    // buffer.
    unsafe { write_out(mac, &staged_mac) }
}

/// Verify `mac` as the CMAC of `msg` (SP 800-38B §6.3), comparing every
/// byte of the key's MAC length without an early exit.
///
/// Buffers: `msg`, `msg_len` bytes, NULL with a length of 0 allowed; `mac`,
/// the key's MAC length in bytes. A NULL `key` or `mac` returns
/// `NullPointer = 10`. No range may overlap the handle: an overlap returns
/// `InvalidInput = 5`, as do a handle of another mode and a NULL `msg` with
/// a non-zero `msg_len`. A module that is not operational returns
/// `NotOperational = 1`. A MAC that does not verify returns
/// `TagMismatch = 22`. The module state is read again after the comparison:
/// when the module has failed, `NotOperational = 1` is returned in place of
/// 0 and of 22.
/// Nothing is written.
///
/// # Safety
///
/// `key` must be NULL or a live key handle, and every non-NULL buffer valid
/// for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_cmac_verify(
    key: *const OxiAesCmacKey,
    msg: *const u8,
    msg_len: usize,
    mac: *const u8,
) -> c_int {
    // SAFETY: every pointer meets `cmac_check`'s contract, which is this
    // function's.
    code(unsafe { cmac_check(key, msg, msg_len, mac) })
}

/// [`oxi_aes_cmac_verify`] as a shim result.
///
/// # Safety
///
/// As for [`oxi_aes_cmac_verify`].
unsafe fn cmac_check(
    key: *const OxiAesCmacKey,
    msg: *const u8,
    msg_len: usize,
    mac: *const u8,
) -> Result<(), R> {
    // SAFETY: `key` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let k = unsafe { handle_key::<CmacKey>(key) };
    let mac_len = k.map_or(0, CmacKey::mac_len);
    let k = admitted(
        k,
        [
            Ok(handle_span::<CmacKey>(key)),
            span(msg, msg_len, false, Null::Optional),
            span(mac, mac_len, false, Null::Required),
        ],
    )?;
    // SAFETY: `msg` and `mac` passed `admitted` above, so each is non-NULL
    // or empty and shares no byte with the handle; each is valid for its
    // length by contract.
    let (msg, mac) = unsafe { (input(msg, msg_len), input(mac, mac_len)) };
    cmac_verify(k, msg, mac).map_err(R::from)
}

// ── TLS records ──────────────────────────────────────────────────────

/// The header of a record: its type, version and length field (RFC 8446
/// §5.1, RFC 5246 §6.2.3).
const RECORD_HEADER_LEN: usize = 5;

/// The most bytes of content and padding in a record (RFC 8446 §5.4, RFC
/// 5246 §6.2.1).
const MAX_RECORD_CONTENT_LEN: usize = 1 << 14;

/// The Rust record key of a TLS version, and what the version adds to the
/// content of a record.
trait RecordKey: Default {
    /// The bytes of a decrypted body that hold the content type: 1 in TLS
    /// 1.3 (RFC 8446 §5.2), where a type of 0 would read as padding, and 0
    /// in TLS 1.2.
    const TYPE_LEN: usize;
    /// The bytes after the header that are not ciphertext: the tag, and in
    /// TLS 1.2 the explicit part of the IV (RFC 5288 §3).
    const OVERHEAD: usize;
    /// The least and the greatest length field of a record.
    const LEAST_FIELD: usize = Self::TYPE_LEN + Self::OVERHEAD;
    const GREATEST_FIELD: usize = MAX_RECORD_CONTENT_LEN + Self::LEAST_FIELD;
    /// The bytes of a sealed record that are neither content nor padding.
    const ADDED: usize = RECORD_HEADER_LEN + Self::LEAST_FIELD;

    /// The type's `seal`. Its key is of a version without padding when
    /// `TYPE_LEN` is 0, and `padding` is then 0.
    fn seal_record(
        &mut self,
        content_type: u8,
        content: &[u8],
        padding: usize,
        record: &mut [u8],
    ) -> Result<usize, ModeError>;

    /// The type's `open`.
    fn open_record(&mut self, record: &[u8], content: &mut [u8]) -> Result<(u8, usize), ModeError>;

    /// The type's `records_left`.
    fn left(&self) -> u64;
}

impl RecordKey for Tls13RecordKey {
    const TYPE_LEN: usize = 1;
    const OVERHEAD: usize = 16;

    fn seal_record(
        &mut self,
        content_type: u8,
        content: &[u8],
        padding: usize,
        record: &mut [u8],
    ) -> Result<usize, ModeError> {
        self.seal(content_type, content, padding, record)
    }

    fn open_record(&mut self, record: &[u8], content: &mut [u8]) -> Result<(u8, usize), ModeError> {
        self.open(record, content)
    }

    fn left(&self) -> u64 {
        self.records_left()
    }
}

impl RecordKey for Tls12RecordKey {
    const TYPE_LEN: usize = 0;
    const OVERHEAD: usize = 24;

    fn seal_record(
        &mut self,
        content_type: u8,
        content: &[u8],
        _padding: usize,
        record: &mut [u8],
    ) -> Result<usize, ModeError> {
        self.seal(content_type, content, record)
    }

    fn open_record(&mut self, record: &[u8], content: &mut [u8]) -> Result<(u8, usize), ModeError> {
        self.open(record, content)
    }

    fn left(&self) -> u64 {
        self.records_left()
    }
}

/// What a record handle was built to do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordUse {
    Seal,
    Open,
}

/// What a record handle holds after its header: the Rust key, and what a
/// call reads before it has the key to itself.
struct RecordSlot<T> {
    /// 0 while no call holds the handle, otherwise the id of the process
    /// whose call holds it.
    holder: AtomicU64,
    /// The process that built the handle. Its constructor sets this and
    /// `direction`, with the key, and no call changes either.
    process: u64,
    direction: RecordUse,
    key: UnsafeCell<T>,
}

impl<T: Default> Default for RecordSlot<T> {
    fn default() -> Self {
        Self {
            holder: AtomicU64::new(0),
            process: 0,
            direction: RecordUse::Open,
            key: UnsafeCell::new(T::default()),
        }
    }
}

type Tls13Slot = RecordSlot<Tls13RecordKey>;
type Tls12Slot = RecordSlot<Tls12RecordKey>;

/// A record handle's constructor, by [`key_new_with_iv`]: `set` sets the key
/// for `direction` from the key bytes and the `N` bytes at `iv`, which it
/// reads where the caller has them, so that no copy of them is left here.
///
/// # Safety
///
/// As for [`key_new_with_iv`]; `iv` must be NULL or valid for reads of `N`
/// bytes.
unsafe fn record_key_new<T: RecordKey, const N: usize>(
    (key, key_len): (*const u8, usize),
    iv: *const u8,
    out: *mut *mut <RecordSlot<T> as ModeKey>::Handle,
    direction: RecordUse,
    set: impl FnOnce(&mut T, &[u8], &[u8; N]) -> Result<(), Error>,
) -> Result<(), R>
where
    RecordSlot<T>: ModeKey,
{
    let iv_span = span(iv, N, false, Null::Required);
    // SAFETY: `key` and `out` meet the contract by this function's. The
    // closure runs once `iv_span` is accepted, so `iv` is then non-NULL and
    // shares no byte with `out`; it is valid for `N` bytes by contract, and
    // an array of bytes has no alignment requirement beyond 1.
    unsafe {
        key_new_with_iv(
            key,
            key_len,
            iv_span,
            out,
            |slot: &mut RecordSlot<T>, key| {
                slot.process = current_process();
                slot.direction = direction;
                set(slot.key.get_mut(), key, &*iv.cast::<[u8; N]>())
            },
        )
    }
}

/// A hold on a record handle, released when dropped.
struct RecordHold<'a, T> {
    slot: &'a RecordSlot<T>,
}

impl<T: RecordKey> RecordHold<'_, T> {
    /// The key. The reference lives no longer than this hold.
    fn key(&mut self) -> &mut T {
        // SAFETY: this hold was taken by a successful compare-and-exchange
        // of the hold word from 0, so no other reference to the key exists
        // until it is dropped, and the returned borrow is tied to
        // `&mut self`.
        unsafe { &mut *self.slot.key.get() }
    }

    /// The rest of step 4 of the check order, for a seal or an open:
    /// `InvalidInput` for a handle of the other direction, then
    /// `KeyExhausted` when its key serves no more records.
    fn key_for(&mut self, direction: RecordUse) -> Result<&mut T, R> {
        if self.slot.direction != direction {
            return Err(R::InvalidInput);
        }
        let key = self.key();
        if key.left() == 0 {
            return Err(R::KeyExhausted);
        }
        Ok(key)
    }
}

impl<T> Drop for RecordHold<'_, T> {
    fn drop(&mut self) {
        self.slot.holder.store(0, Ordering::Release);
    }
}

/// The start of step 4 of the check order: `InvalidInput` for a handle
/// another process built, then the hold, or `Busy`.
fn hold_record<T>(slot: &RecordSlot<T>) -> Result<RecordHold<'_, T>, R> {
    let current = current_process();
    if slot.process != current {
        return Err(R::InvalidInput);
    }
    slot.holder
        .compare_exchange(0, current, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| R::Busy)?;
    let hold = RecordHold { slot };
    #[cfg(all(test, feature = "fault-injection"))]
    record_tests::reach_hold();
    Ok(hold)
}

/// Step 1 of the check order for a length that no pointer goes with.
fn length(len: usize) -> Result<Span, R> {
    if len > isize::MAX.unsigned_abs() {
        return Err(R::InvalidInput);
    }
    span(core::ptr::null::<u8>(), 0, false, Null::Optional)
}

/// Step 5 of the check order for a seal: the length of the record it makes.
/// `T`'s `seal` makes the same checks before it takes a sequence number.
fn sealed_record_len<T: RecordKey>(
    content_type: u8,
    content_len: usize,
    padding_len: usize,
    record_cap: usize,
) -> Result<usize, R> {
    if T::TYPE_LEN > 0 && content_type == 0 {
        return Err(R::InvalidInput);
    }
    let len = content_len
        .checked_add(padding_len)
        .filter(|len| *len <= MAX_RECORD_CONTENT_LEN)
        .ok_or(R::InvalidPayloadLength)?
        .saturating_add(T::ADDED);
    if record_cap < len {
        return Err(R::BufferTooSmall);
    }
    Ok(len)
}

/// Step 5 of the check order for an open: the length of the record's
/// decrypted body. `T`'s `open` makes the same checks before its cipher
/// runs.
///
/// # Safety
///
/// `record` must be non-NULL and valid for reads of `record_len` bytes.
unsafe fn opened_record_len<T: RecordKey>(
    record: *const u8,
    record_len: usize,
    content_cap: usize,
) -> Result<usize, R> {
    let body_len = record_len
        .checked_sub(RECORD_HEADER_LEN)
        .ok_or(R::LengthMismatch)?;
    // SAFETY: `record` is non-NULL and valid for `record_len` bytes by
    // contract, which the subtraction above found to be at least the
    // header's.
    let [_, _, _, high, low] = unsafe { input_array::<RECORD_HEADER_LEN>(record) };
    let field = usize::from(u16::from_be_bytes([high, low]));
    if field > T::GREATEST_FIELD {
        return Err(R::InvalidPayloadLength);
    }
    if field < T::LEAST_FIELD || field != body_len {
        return Err(R::LengthMismatch);
    }
    let len = field.saturating_sub(T::OVERHEAD);
    if content_cap < len {
        return Err(R::BufferTooSmall);
    }
    Ok(len)
}

/// A seal of either version, on a handle, a content, a padding length, and
/// an output with its capacity.
///
/// # Safety
///
/// `handle` must be NULL or a live key handle, `content` NULL or valid for
/// reads of its length, `record_out` NULL or valid for writes of its
/// capacity, and `written` NULL or valid for a write of one `usize`.
unsafe fn record_seal<T: RecordKey>(
    handle: *mut <RecordSlot<T> as ModeKey>::Handle,
    content_type: u8,
    (content, content_len): (*const u8, usize),
    padding_len: usize,
    (record_out, record_cap): (*mut u8, usize),
    written: *mut usize,
) -> Result<(), R>
where
    RecordSlot<T>: ModeKey,
{
    // SAFETY: `handle` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let slot = unsafe { handle_key::<RecordSlot<T>>(handle) };
    let slot = admitted(
        slot,
        [
            Ok(handle_span::<RecordSlot<T>>(handle)),
            span(content, content_len, false, Null::Optional),
            length(padding_len),
            span(record_out, record_cap, true, Null::Required),
            span(written, size_of::<usize>(), true, Null::Required),
        ],
    )?;
    let mut hold = hold_record(slot)?;
    let key = hold.key_for(RecordUse::Seal)?;
    let len = sealed_record_len::<T>(content_type, content_len, padding_len, record_cap)?;
    let mut record = staged(len)?;
    // SAFETY: `content` passed `admitted` above, so it is non-NULL or empty
    // and shares no byte with an output or the handle; it is valid for its
    // length by contract.
    let content = unsafe { input(content, content_len) };
    let sealed = key
        .seal_record(content_type, content, padding_len, &mut record)
        .map_err(R::from)?
        .to_ne_bytes();
    // SAFETY: `admitted` found `record_out` and `written` non-NULL, and each
    // disjoint from every other range. They are valid for `record_cap` bytes,
    // which `len` does not pass, and for a `usize`, by contract, and overlap
    // none of this crate's memory.
    let copied =
        unsafe { write_all(&[(record_out, record.as_slice()), (written.cast(), &sealed)]) };
    if copied.is_err() {
        // The caller does not have the record its number was spent on, so
        // the peer would refuse every later one.
        *key = T::default();
    }
    copied
}

/// An open of either version, on a handle, a record, an output with its
/// capacity, and the outputs of the content type and the content length.
///
/// The whole decrypted body is copied, zeros after the content included, so
/// that the number of bytes copied does not depend on the padding.
///
/// # Safety
///
/// `handle` must be NULL or a live key handle, `record` NULL or valid for
/// reads of its length, `content_out` NULL or valid for writes of its
/// capacity, `content_type_out` NULL or valid for a write of one byte, and
/// `written` NULL or valid for a write of one `usize`.
unsafe fn record_open<T: RecordKey>(
    handle: *mut <RecordSlot<T> as ModeKey>::Handle,
    (record, record_len): (*const u8, usize),
    (content_out, content_cap): (*mut u8, usize),
    content_type_out: *mut u8,
    written: *mut usize,
) -> Result<(), R>
where
    RecordSlot<T>: ModeKey,
{
    // SAFETY: `handle` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let slot = unsafe { handle_key::<RecordSlot<T>>(handle) };
    let slot = admitted(
        slot,
        [
            Ok(handle_span::<RecordSlot<T>>(handle)),
            span(record, record_len, false, Null::Required),
            span(content_out, content_cap, true, Null::Required),
            span(content_type_out, 1, true, Null::Required),
            span(written, size_of::<usize>(), true, Null::Required),
        ],
    )?;
    let mut hold = hold_record(slot)?;
    let key = hold.key_for(RecordUse::Open)?;
    // SAFETY: `admitted` found `record` non-NULL, and it is valid for
    // `record_len` bytes by contract.
    let len = unsafe { opened_record_len::<T>(record, record_len, content_cap) }?;
    let mut content = staged(len)?;
    // SAFETY: `record` passed `admitted` above, so it is non-NULL and shares
    // no byte with an output or the handle; it is valid for its length by
    // contract.
    let record = unsafe { input(record, record_len) };
    let (content_type, content_len) = key.open_record(record, &mut content).map_err(R::from)?;
    // SAFETY: `admitted` found the three outputs non-NULL, and each disjoint
    // from every other range. They are valid for `content_cap` bytes, which
    // `len` does not pass, for one byte and for a `usize`, by contract, and
    // overlap none of this crate's memory.
    unsafe {
        write_all(&[
            (content_out, content.as_slice()),
            (content_type_out, &[content_type]),
            (written.cast(), &content_len.to_ne_bytes()),
        ])
    }
}

/// The count query of either version.
///
/// # Safety
///
/// `handle` must be NULL or a live key handle, and `out` NULL or valid for
/// writes of 8 bytes.
unsafe fn record_records_left<T: RecordKey>(
    handle: *mut <RecordSlot<T> as ModeKey>::Handle,
    out: *mut u64,
) -> Result<(), R>
where
    RecordSlot<T>: ModeKey,
{
    // SAFETY: `handle` is NULL or a live handle by contract, as `handle_key`
    // requires.
    let slot = unsafe { handle_key::<RecordSlot<T>>(handle) };
    let slot = admitted(
        slot,
        [
            Ok(handle_span::<RecordSlot<T>>(handle)),
            span(out, size_of::<u64>(), true, Null::Required),
        ],
    )?;
    let mut hold = hold_record(slot)?;
    let left = hold.key().left().to_ne_bytes();
    // SAFETY: `admitted` found `out` non-NULL and disjoint from the handle,
    // and it is valid for 8 bytes by contract; it is written bytewise, so
    // its alignment does not matter.
    unsafe { write_out(out.cast::<u8>(), &left) }
}

/// Takes (`on` non-zero) or releases the hold on a record handle, as a call
/// in progress on another thread of this process would.
///
/// # Safety
///
/// `handle` must be NULL or a live key handle that no call is using: a
/// release during a call would let a second call in beside it.
#[cfg(feature = "fault-injection")]
unsafe fn set_record_hold<T: RecordKey>(handle: *mut <RecordSlot<T> as ModeKey>::Handle, on: c_int)
where
    RecordSlot<T>: ModeKey,
{
    // SAFETY: `handle` is NULL or a live handle by contract.
    if let Ok(slot) = unsafe { handle_key::<RecordSlot<T>>(handle) } {
        let holder = if on != 0 { current_process() } else { 0 };
        slot.holder.store(holder, Ordering::SeqCst);
    }
}

/// [`set_record_hold`] for a TLS 1.3 handle.
///
/// # Safety
///
/// As for [`set_record_hold`].
#[cfg(feature = "fault-injection")]
pub(crate) unsafe fn set_tls13_hold(handle: *mut OxiAesTls13Key, on: c_int) {
    // SAFETY: the contract is this function's own.
    unsafe { set_record_hold::<Tls13RecordKey>(handle, on) };
}

/// [`set_record_hold`] for a TLS 1.2 handle.
///
/// # Safety
///
/// As for [`set_record_hold`].
#[cfg(feature = "fault-injection")]
pub(crate) unsafe fn set_tls12_hold(handle: *mut OxiAesTls12Key, on: c_int) {
    // SAFETY: the contract is this function's own.
    unsafe { set_record_hold::<Tls12RecordKey>(handle, on) };
}

/// Sets the sequence number of a TLS 1.3 handle's key.
///
/// # Safety
///
/// `handle` must be NULL or a live key handle that no other thread is using.
#[cfg(feature = "fault-injection")]
pub(crate) unsafe fn set_tls13_sequence(handle: *mut OxiAesTls13Key, sequence: u64) {
    // SAFETY: `handle` is NULL or a live handle by contract.
    if let Ok(slot) = unsafe { handle_key::<Tls13Slot>(handle) } {
        // SAFETY: no other thread uses the handle, by contract, so no other
        // reference to its key exists.
        unsafe { &mut *slot.key.get() }.preset_sequence(sequence);
    }
}

/// Sets the sequence number of a TLS 1.2 handle's key.
///
/// # Safety
///
/// As for [`set_tls13_sequence`].
#[cfg(feature = "fault-injection")]
pub(crate) unsafe fn set_tls12_sequence(handle: *mut OxiAesTls12Key, sequence: u64) {
    // SAFETY: `handle` is NULL or a live handle by contract.
    if let Ok(slot) = unsafe { handle_key::<Tls12Slot>(handle) } {
        // SAFETY: no other thread uses the handle, by contract, so no other
        // reference to its key exists.
        unsafe { &mut *slot.key.get() }.preset_sequence(sequence);
    }
}

/// Construct a handle that seals the records of one direction of a TLS 1.3
/// connection with AES-GCM, from a traffic key of `key_len` bytes, 16 or 32,
/// and the 12 bytes of its IV value at `iv` (RFC 8446 §7.3), with a sequence
/// number of 0.
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_tls13_key_free`]. A NULL `key`, whatever `key_len` is, `iv` or
/// `out` returns `NullPointer = 10`. A `key_len` above `SIZE_MAX / 2`, a
/// range that runs past the top of the address space, or an `out` that
/// overlaps `key` or `iv` returns `InvalidInput = 5`. A module that is not
/// operational returns `NotOperational = 1`, and a failed allocation
/// `Internal = 255`. Then a `key_len` other than 16 or 32 returns
/// `InvalidInput = 5`, and a key size at which the active profile does not
/// permit AES-GCM under TLS 1.3 `AlgorithmRestricted = 6`. The module state
/// is read again before the handle is written: when the module has failed,
/// the key is zeroized and released and `NotOperational = 1` is returned. A
/// module that fails after the first check can return that code in place of a
/// later one. On any failure `*out` is unchanged.
///
/// The key material must be new, and no seal key may have had it before. The
/// documentation of [`OxiAesTls13Key`] states this and what else the calling
/// TLS implementation does.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes, `iv` NULL or
/// valid for reads of 12 bytes, and `out` NULL or valid for a write of one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls13_seal_key_new(
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    out: *mut *mut OxiAesTls13Key,
) -> c_int {
    let set = Tls13RecordKey::set_seal_key;
    // SAFETY: the pointers meet `record_key_new`'s contract by this
    // function's.
    code(unsafe { record_key_new((key, key_len), iv, out, RecordUse::Seal, set) })
}

/// Construct a handle that opens the records of one direction of a TLS 1.3
/// connection, from the peer's traffic key and IV value, as
/// [`oxi_aes_tls13_seal_key_new`] does for sealing.
///
/// `skip_bytes` is 0 for every key but that of a server that rejects early
/// data and has to skip the client's early records (RFC 8446 §4.2.10). Until
/// its first record opens, a key with a `skip_bytes` above 0 tolerates
/// records whose tag does not verify: [`oxi_aes_tls13_open`] refuses each as
/// it refuses any wrong tag, leaves the sequence number at 0 and adds the
/// length of the record's body, the bytes after its 5-byte header, to a
/// count. The record that takes the count past `skip_bytes` closes the key.
/// The caller derives `skip_bytes` from its `max_early_data_size`. The first
/// record that opens ends the tolerance for good. Any other key closes at the
/// first tag that does not verify.
///
/// The codes are those of [`oxi_aes_tls13_seal_key_new`], in its order:
/// `NullPointer = 10` for a NULL `key`, whatever `key_len` is, `iv` or `out`;
/// `InvalidInput = 5` for the other faults of the pointers and `key_len`;
/// `NotOperational = 1`; `Internal = 255` for a failed allocation;
/// `InvalidInput = 5` for a `key_len` other than 16 or 32;
/// `AlgorithmRestricted = 6`; and `NotOperational = 1` for a module that
/// fails while the key is built, which can take the place of either of the
/// two before it. No `skip_bytes` is refused. On any failure `*out` is
/// unchanged.
///
/// # Safety
///
/// As for [`oxi_aes_tls13_seal_key_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls13_open_key_new(
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    skip_bytes: u64,
    out: *mut *mut OxiAesTls13Key,
) -> c_int {
    let set = |k: &mut Tls13RecordKey, key: &[u8], iv: &[u8; 12]| {
        k.set_open_key_skipping(key, iv, skip_bytes)
    };
    // SAFETY: the pointers meet `record_key_new`'s contract by this
    // function's.
    code(unsafe { record_key_new((key, key_len), iv, out, RecordUse::Open, set) })
}

/// Seal one TLS 1.3 record (RFC 8446 §5.2): `content_len` bytes of `content`,
/// of type `content_type`, and `padding_len` zero bytes, under the key's next
/// sequence number.
///
/// Buffers: `content`, `content_len` bytes, which may be NULL with a length
/// of 0; `record_out`, `record_cap` writable bytes; `written`, one writable
/// `uintptr_t`. The record is `5 + content_len + 1 + padding_len + 16` bytes,
/// header and tag included, `record_cap` is at least that, and `*written`
/// receives it. Bytes of `record_out` past the record are not written.
///
/// A NULL `k`, `record_out` or `written` returns `NullPointer = 10`. A handle
/// of another type, a NULL `content` with a non-zero length, a length above
/// `SIZE_MAX / 2`, a range that runs past the top of the address space, or an
/// overlap of an output or the handle with any other range, in-place
/// operation included, returns `InvalidInput = 5`. A module that is not
/// operational returns `NotOperational = 1`.
///
/// A handle built by another process returns `InvalidInput = 5`, one in use
/// by another call `Busy = 32`, one built to open `InvalidInput = 5`, and one
/// whose key is closed or has sealed 23,726,566 records `KeyExhausted = 34`.
/// A `content_type` of 0 then returns `InvalidInput = 5`, content and padding
/// that are together over 2^14 bytes `InvalidPayloadLength = 26`, and a
/// `record_cap` shorter than the record `BufferTooSmall = 11`. Staging memory
/// that cannot be had returns `Internal = 255`. Every refusal so far leaves
/// the key as it was.
///
/// The call then takes its sequence number. The module state is read again
/// before each output is written: when the module has failed,
/// `NotOperational = 1` is returned and the key is closed, so the number is
/// not used again. On any failure nothing of the record survives in the
/// caller's buffers: a record copied before a later copy is refused is
/// zeroed. A module that fails after its first check can also return 1 before
/// the number is taken, in place of a later code; the key is then as it was.
///
/// # Safety
///
/// `k` must be NULL or a live key handle, and every non-NULL buffer valid for
/// its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls13_seal(
    k: *mut OxiAesTls13Key,
    content_type: u8,
    content: *const u8,
    content_len: usize,
    padding_len: usize,
    record_out: *mut u8,
    record_cap: usize,
    written: *mut usize,
) -> c_int {
    let (content, out) = ((content, content_len), (record_out, record_cap));
    // SAFETY: every pointer meets `record_seal`'s contract by this
    // function's.
    code(unsafe {
        record_seal::<Tls13RecordKey>(k, content_type, content, padding_len, out, written)
    })
}

/// Open one TLS 1.3 record (RFC 8446 §5.2) as the key's next.
///
/// Buffers: `record`, `record_len` bytes, one whole record with its 5-byte
/// header; `content_out`, `content_cap` writable bytes; `content_type_out`,
/// one writable byte; `written`, one writable `uintptr_t`.
///
/// `content_out` has room for the decrypted body, which is the content, one
/// byte of content type and the padding: `record_len - 21` bytes. The caller
/// provides that much for every record, since the length of the padding is
/// not known until the record is open. On success the content is at the start
/// of `content_out`, the rest of the decrypted body's length is zero and the
/// bytes past it are not written, `*content_type_out` is the content type,
/// and `*written` is the length of the content without its type and padding.
///
/// A NULL `k`, `record`, `content_out`, `content_type_out` or `written`
/// returns `NullPointer = 10`, whatever the lengths. A handle of another
/// type, a length above `SIZE_MAX / 2`, a range that runs past the top of the
/// address space, or an overlap of an output or the handle with any other
/// range, in-place operation included, returns `InvalidInput = 5`. A module
/// that is not operational returns `NotOperational = 1`.
///
/// A handle built by another process returns `InvalidInput = 5`, one in use
/// by another call `Busy = 32`, one built to seal `InvalidInput = 5`, and one
/// whose key is closed or has opened 2^64 − 1 records `KeyExhausted = 34`,
/// before any byte of the record is read. A length field over 2^14 + 17 then
/// returns `InvalidPayloadLength = 26`; a record shorter than its header, or
/// whose length field is under 17 or is not `record_len - 5`,
/// `LengthMismatch = 23`; and a `content_cap` shorter than the decrypted body
/// `BufferTooSmall = 11`. Staging memory that cannot be had returns
/// `Internal = 255`. Every refusal so far leaves the key as it was.
///
/// A tag that does not verify returns `TagMismatch = 22` and closes the key,
/// unless the key is skipping early data ([`oxi_aes_tls13_open_key_new`]). A
/// record that verifies and holds no content type returns `InvalidInput = 5`
/// and closes the key. The module state is read again after the record is
/// open and before each output is written: when the module has failed,
/// `NotOperational = 1` is returned in place of 0 and of either refusal. On
/// any failure nothing of the content survives in the caller's buffers: an
/// output copied before a later copy is refused is zeroed.
///
/// A module that fails after its first check can also return 1 before the tag
/// is checked or while the content is decrypted, in place of a later code; the
/// key is then as it was. Once the operation has run, what the record brought
/// about stays: the sequence number has advanced, the key is closed, or it may
/// skip fewer bytes. The failure is permanent, so no later call shows it.
///
/// # Safety
///
/// `k` must be NULL or a live key handle, and every non-NULL buffer valid for
/// its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls13_open(
    k: *mut OxiAesTls13Key,
    record: *const u8,
    record_len: usize,
    content_out: *mut u8,
    content_cap: usize,
    content_type_out: *mut u8,
    written: *mut usize,
) -> c_int {
    let (record, out) = ((record, record_len), (content_out, content_cap));
    // SAFETY: every pointer meets `record_open`'s contract by this
    // function's.
    code(unsafe { record_open::<Tls13RecordKey>(k, record, out, content_type_out, written) })
}

/// Write to `*out` the records the key can still seal or open: 0 when it is
/// closed or at its limit.
///
/// A NULL `k` or `out` returns `NullPointer = 10`. A handle of another type,
/// or an `out` that overlaps the handle or runs past the top of the address
/// space, returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`. A handle built by another process returns
/// `InvalidInput = 5`, and one in use by another call `Busy = 32`. The module
/// state is read again before the count is written: when the module has
/// failed, `NotOperational = 1` is returned. On any failure `*out` is
/// unchanged.
///
/// # Safety
///
/// `k` must be NULL or a live key handle, and `out` NULL or valid for a write
/// of one `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls13_key_records_left(
    k: *mut OxiAesTls13Key,
    out: *mut u64,
) -> c_int {
    // SAFETY: `k` and `out` meet `record_records_left`'s contract by this
    // function's.
    code(unsafe { record_records_left::<Tls13RecordKey>(k, out) })
}

/// Free a TLS 1.3 record key handle, zeroizing its key schedule and its IV
/// value. NULL frees nothing. A handle of a type that [`OxiAesTls13Key`]
/// lists frees nothing and stays live, to be freed by its own type's free
/// function. No other type is checked for.
///
/// # Safety
///
/// `k` must be NULL or a live key handle that no other thread is using. A
/// TLS 1.3 handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls13_key_free(k: *mut OxiAesTls13Key) {
    // SAFETY: `k` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<Tls13Slot>(k) };
}

/// Construct a handle that seals the records of one direction of a TLS 1.2
/// connection with AES-GCM, from a write key of `key_len` bytes, 16 or 32,
/// and its 4-byte salt at `salt`, with a sequence number of 0. `key` is
/// `client_write_key` or `server_write_key`, and `salt` is `client_write_IV`
/// or `server_write_IV` (RFC 5288 §3).
///
/// On success the handle is written to `*out`; release it with
/// [`oxi_aes_tls12_key_free`]. A NULL `key`, whatever `key_len` is, `salt` or
/// `out` returns `NullPointer = 10`. A `key_len` above `SIZE_MAX / 2`, a
/// range that runs past the top of the address space, or an `out` that
/// overlaps `key` or `salt` returns `InvalidInput = 5`. A module that is not
/// operational returns `NotOperational = 1`, and a failed allocation
/// `Internal = 255`. Then a `key_len` other than 16 or 32 returns
/// `InvalidInput = 5`, and a key size at which the active profile does not
/// permit AES-GCM under TLS 1.2 `AlgorithmRestricted = 6`. The module state
/// is read again before the handle is written: when the module has failed,
/// the key is zeroized and released and `NotOperational = 1` is returned. A
/// module that fails after the first check can return that code in place of a
/// later one. On any failure `*out` is unchanged.
///
/// The key material must be new, and no seal key may have had it before. The
/// documentation of [`OxiAesTls12Key`] states this and what else the calling
/// TLS implementation does.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `key_len` bytes, `salt` NULL or
/// valid for reads of 4 bytes, and `out` NULL or valid for a write of one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls12_seal_key_new(
    key: *const u8,
    key_len: usize,
    salt: *const u8,
    out: *mut *mut OxiAesTls12Key,
) -> c_int {
    let set = Tls12RecordKey::set_seal_key;
    // SAFETY: the pointers meet `record_key_new`'s contract by this
    // function's.
    code(unsafe { record_key_new((key, key_len), salt, out, RecordUse::Seal, set) })
}

/// Construct a handle that opens the records of one direction of a TLS 1.2
/// connection, from the peer's write key and its salt, as
/// [`oxi_aes_tls12_seal_key_new`] does for sealing. The first record whose
/// tag does not verify closes the key.
///
/// The codes are those of [`oxi_aes_tls12_seal_key_new`], in its order:
/// `NullPointer = 10` for a NULL `key`, whatever `key_len` is, `salt` or
/// `out`; `InvalidInput = 5` for the other faults of the pointers and
/// `key_len`; `NotOperational = 1`; `Internal = 255` for a failed allocation;
/// `InvalidInput = 5` for a `key_len` other than 16 or 32;
/// `AlgorithmRestricted = 6`; and `NotOperational = 1` for a module that
/// fails while the key is built, which can take the place of either of the
/// two before it. On any failure `*out` is unchanged.
///
/// # Safety
///
/// As for [`oxi_aes_tls12_seal_key_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls12_open_key_new(
    key: *const u8,
    key_len: usize,
    salt: *const u8,
    out: *mut *mut OxiAesTls12Key,
) -> c_int {
    let set = Tls12RecordKey::set_open_key;
    // SAFETY: the pointers meet `record_key_new`'s contract by this
    // function's.
    code(unsafe { record_key_new((key, key_len), salt, out, RecordUse::Open, set) })
}

/// Seal one TLS 1.2 record (RFC 5246 §6.2.3.3, RFC 5288 §3): `content_len`
/// bytes of `content`, of type `content_type`, which is any byte, under the
/// key's next sequence number. That number is written into the record as its
/// 8 explicit bytes.
///
/// Buffers: `content`, `content_len` bytes, which may be NULL with a length
/// of 0; `record_out`, `record_cap` writable bytes; `written`, one writable
/// `uintptr_t`. The record is `5 + 8 + content_len + 16` bytes, header and
/// tag included, `record_cap` is at least that, and `*written` receives it.
/// Bytes of `record_out` past the record are not written.
///
/// A NULL `k`, `record_out` or `written` returns `NullPointer = 10`. A handle
/// of another type, a NULL `content` with a non-zero length, a length above
/// `SIZE_MAX / 2`, a range that runs past the top of the address space, or an
/// overlap of an output or the handle with any other range, in-place
/// operation included, returns `InvalidInput = 5`. A module that is not
/// operational returns `NotOperational = 1`.
///
/// A handle built by another process returns `InvalidInput = 5`, one in use
/// by another call `Busy = 32`, one built to open `InvalidInput = 5`, and one
/// whose key is closed or has sealed 23,726,566 records `KeyExhausted = 34`.
/// Content over 2^14 bytes then returns `InvalidPayloadLength = 26`, and a
/// `record_cap` shorter than the record `BufferTooSmall = 11`. Staging memory
/// that cannot be had returns `Internal = 255`. Every refusal so far leaves
/// the key as it was.
///
/// The call then takes its sequence number. The module state is read again
/// before each output is written: when the module has failed,
/// `NotOperational = 1` is returned and the key is closed, so the number is
/// not used again. On any failure nothing of the record survives in the
/// caller's buffers: a record copied before a later copy is refused is
/// zeroed. A module that fails after its first check can also return 1 before
/// the number is taken, in place of a later code; the key is then as it was.
///
/// # Safety
///
/// `k` must be NULL or a live key handle, and every non-NULL buffer valid for
/// its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls12_seal(
    k: *mut OxiAesTls12Key,
    content_type: u8,
    content: *const u8,
    content_len: usize,
    record_out: *mut u8,
    record_cap: usize,
    written: *mut usize,
) -> c_int {
    let (content, out) = ((content, content_len), (record_out, record_cap));
    // SAFETY: every pointer meets `record_seal`'s contract by this
    // function's.
    code(unsafe { record_seal::<Tls12RecordKey>(k, content_type, content, 0, out, written) })
}

/// Open one TLS 1.2 record (RFC 5246 §6.2.3.3, RFC 5288 §3) as the key's
/// next. The tag covers the key's own sequence number, so a record that is
/// replayed or out of order does not verify, nor does the one after a record
/// that was lost.
///
/// Buffers: `record`, `record_len` bytes, one whole record with its 5-byte
/// header; `content_out`, `content_cap` writable bytes, at least the length
/// of the content, `record_len - 29`; `content_type_out`, one writable byte;
/// `written`, one writable `uintptr_t`. On success the content is at the
/// start of `content_out` and the bytes past it are not written,
/// `*content_type_out` is the type byte of the header, and `*written` is the
/// length of the content.
///
/// A NULL `k`, `record`, `content_out`, `content_type_out` or `written`
/// returns `NullPointer = 10`, whatever the lengths. A handle of another
/// type, a length above `SIZE_MAX / 2`, a range that runs past the top of the
/// address space, or an overlap of an output or the handle with any other
/// range, in-place operation included, returns `InvalidInput = 5`. A module
/// that is not operational returns `NotOperational = 1`.
///
/// A handle built by another process returns `InvalidInput = 5`, one in use
/// by another call `Busy = 32`, one built to seal `InvalidInput = 5`, and one
/// whose key is closed or has opened 2^64 − 1 records `KeyExhausted = 34`,
/// before any byte of the record is read. A length field over 2^14 + 24 then
/// returns `InvalidPayloadLength = 26`; a record shorter than its header, or
/// whose length field is under 24 or is not `record_len - 5`,
/// `LengthMismatch = 23`; and a `content_cap` shorter than the content
/// `BufferTooSmall = 11`. Staging memory that cannot be had returns
/// `Internal = 255`. Every refusal so far leaves the key as it was.
///
/// A tag that does not verify returns `TagMismatch = 22` and closes the key.
/// The module state is read again after the record is open and before each
/// output is written: when the module has failed, `NotOperational = 1` is
/// returned in place of 0 and of 22. On any failure nothing of the content
/// survives in the caller's buffers: an output copied before a later copy is
/// refused is zeroed.
///
/// A module that fails after its first check can also return 1 before the tag
/// is checked or while the content is decrypted, in place of a later code; the
/// key is then as it was. Once the operation has run, what the record brought
/// about stays: the sequence number has advanced, or the key is closed. The
/// failure is permanent, so no later call shows it.
///
/// # Safety
///
/// `k` must be NULL or a live key handle, and every non-NULL buffer valid for
/// its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls12_open(
    k: *mut OxiAesTls12Key,
    record: *const u8,
    record_len: usize,
    content_out: *mut u8,
    content_cap: usize,
    content_type_out: *mut u8,
    written: *mut usize,
) -> c_int {
    let (record, out) = ((record, record_len), (content_out, content_cap));
    // SAFETY: every pointer meets `record_open`'s contract by this
    // function's.
    code(unsafe { record_open::<Tls12RecordKey>(k, record, out, content_type_out, written) })
}

/// Write to `*out` the records the key can still seal or open: 0 when it is
/// closed or at its limit.
///
/// A NULL `k` or `out` returns `NullPointer = 10`. A handle of another type,
/// or an `out` that overlaps the handle or runs past the top of the address
/// space, returns `InvalidInput = 5`. A module that is not operational
/// returns `NotOperational = 1`. A handle built by another process returns
/// `InvalidInput = 5`, and one in use by another call `Busy = 32`. The module
/// state is read again before the count is written: when the module has
/// failed, `NotOperational = 1` is returned. On any failure `*out` is
/// unchanged.
///
/// # Safety
///
/// `k` must be NULL or a live key handle, and `out` NULL or valid for a write
/// of one `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls12_key_records_left(
    k: *mut OxiAesTls12Key,
    out: *mut u64,
) -> c_int {
    // SAFETY: `k` and `out` meet `record_records_left`'s contract by this
    // function's.
    code(unsafe { record_records_left::<Tls12RecordKey>(k, out) })
}

/// Free a TLS 1.2 record key handle, zeroizing its key schedule and its
/// salt. NULL frees nothing. A handle of a type that [`OxiAesTls12Key`]
/// lists frees nothing and stays live, to be freed by its own type's free
/// function. No other type is checked for.
///
/// # Safety
///
/// `k` must be NULL or a live key handle that no other thread is using. A
/// TLS 1.2 handle is dangling once the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_aes_tls12_key_free(k: *mut OxiAesTls12Key) {
    // SAFETY: `k` is NULL or a live handle no other thread uses, by
    // contract, as `key_free` requires.
    unsafe { key_free::<Tls12Slot>(k) };
}

#[cfg(all(test, feature = "fault-injection"))]
mod fault_tests;

#[cfg(all(test, feature = "fault-injection"))]
mod record_tests;

/// Kani proofs of `span`, `shares_byte` and `write_all`, run by
/// `cargo kani -p oxicrypt-ffi`.
#[cfg(kani)]
mod proofs {
    use super::{Null, R, shares_byte, span, write_all};
    use core::ptr::without_provenance;

    /// `shares_byte` reports an overlap exactly when some address lies in
    /// both ranges.
    ///
    /// Bound: the ranges `span` accepts, which are the ones its callers pass.
    #[kani::proof]
    fn shares_byte_is_exactly_a_common_byte() {
        let (a, a_len, b, b_len): (usize, usize, usize, usize) = kani::any();
        kani::assume(span(without_provenance::<u8>(a), a_len, false, Null::Optional).is_ok());
        kani::assume(span(without_provenance::<u8>(b), b_len, false, Null::Optional).is_ok());
        let common = a_len > 0 && b_len > 0 && a.max(b) < (a + a_len).min(b + b_len);
        assert_eq!(shares_byte((a, a_len), (b, b_len)), common);
    }

    /// `span` accepts a range, unchanged, exactly when its end is an address
    /// a `usize` holds, it is no longer than `isize::MAX` and it is not a
    /// NULL its kind refuses, and refuses the rest with the documented code:
    /// a NULL required pointer whatever its length, and a NULL pointer of
    /// another kind only with a length.
    ///
    /// Bound: none. The address and the length are any `usize` of the 64-bit
    /// target the proof runs on, and the NULL kind is any of the three.
    #[kani::proof]
    fn span_accepts_no_range_that_wraps() {
        let (addr, len, writable, kind): (usize, usize, bool, u8) = kani::any();
        let null = match kind {
            0 => Null::Required,
            1 => Null::Optional,
            _ => Null::RequiredWithLength,
        };
        let end = addr as u128 + len as u128;
        let too_long = len > isize::MAX.unsigned_abs() || end > usize::MAX as u128;
        let refused_null = addr == 0 && (len > 0 || null == Null::Required);
        let ten = refused_null && null != Null::Optional;
        match span(without_provenance::<u8>(addr), len, writable, null) {
            Ok(s) => {
                assert!(!too_long && !refused_null);
                assert!(s.start == addr && s.len == len && s.writable == writable);
            }
            Err(R::NullPointer) => assert!(ten),
            Err(e) => assert!(e == R::InvalidInput && !ten && (too_long || refused_null)),
        }
    }

    /// `write_all` re-checks the module state once for each buffer. When every
    /// check passes it copies every source and returns `Ok`. When one is
    /// refused it makes no further check, the buffers before the refused one
    /// are zero, that one and the later ones are as they were, and
    /// `NotOperational` is returned. The stub records which check it refused,
    /// and that decides what each buffer must hold. The guard byte on each
    /// side of a destination shows that nothing outside it is written.
    ///
    /// Bound: three buffers of up to 16 bytes each, every length and every
    /// content among them, and any outcome of each re-check. Three is the
    /// most outputs a function of this file writes, so the refusal at the
    /// first, at one between and at the last copy are all covered. A longer
    /// buffer goes through the same copy and the same byte loop.
    ///
    /// Each destination is an array of its own, and not a row of one nested
    /// array: Kani 0.68 reports a false failure for a copy of symbolic length
    /// into such a row.
    #[kani::proof]
    #[kani::stub(
        oxicrypt_module::require_operational_for_output,
        crate::rbg::proofs::operational_or_not
    )]
    #[kani::unwind(19)]
    fn write_all_refused_leaves_zero_or_untouched() {
        let (a, b, c): ([u8; 16], [u8; 16], [u8; 16]) = kani::any();
        let (a_len, b_len, c_len): (usize, usize, usize) = kani::any();
        kani::assume(a_len <= 16 && b_len <= 16 && c_len <= 16);
        let (a_old, b_old, c_old): ([u8; 18], [u8; 18], [u8; 18]) = kani::any();
        let (mut a_out, mut b_out, mut c_out) = (a_old, b_old, c_old);
        let outputs = [
            (a_out.as_mut_ptr().wrapping_add(1), &a[..a_len]),
            (b_out.as_mut_ptr().wrapping_add(1), &b[..b_len]),
            (c_out.as_mut_ptr().wrapping_add(1), &c[..c_len]),
        ];
        // SAFETY: each destination starts one byte into an 18-byte array of
        // its own, so it has 17 bytes, at least the 16 its source can have,
        // and shares none with a source or with another destination.
        let result = unsafe { write_all(&outputs) };
        let a_is = Outcome::of(&a[..a_len], &a_old, &a_out);
        let b_is = Outcome::of(&b[..b_len], &b_old, &b_out);
        let c_is = Outcome::of(&c[..c_len], &c_old, &c_out);
        let (checks, refused_at) = crate::rbg::proofs::state_checks();
        match refused_at {
            None => {
                assert!(result == Ok(()) && checks == 3);
                assert!(a_is.copied && b_is.copied && c_is.copied);
            }
            Some(at) => {
                assert!(result == Err(R::NotOperational) && checks == at + 1);
                assert!(if at > 0 { a_is.zero } else { a_is.same });
                assert!(if at > 1 { b_is.zero } else { b_is.same });
                assert!(c_is.same);
            }
        }
    }

    /// What a destination holds after `write_all`: its source, zeros, or
    /// what it held before. An empty one holds all three.
    struct Outcome {
        copied: bool,
        zero: bool,
        same: bool,
    }

    impl Outcome {
        /// Compares the `src.len()` bytes from index 1 of `new`, and asserts
        /// that every other byte is as it was in `old`.
        fn of(src: &[u8], old: &[u8; 18], new: &[u8; 18]) -> Self {
            let mut outcome = Outcome {
                copied: true,
                zero: true,
                same: true,
            };
            for k in 0..18 {
                if k >= 1 && k <= src.len() {
                    outcome.copied &= new[k] == src[k - 1];
                    outcome.zero &= new[k] == 0;
                    outcome.same &= new[k] == old[k];
                } else {
                    assert!(new[k] == old[k]);
                }
            }
            outcome
        }
    }
}

// A `SAFETY` comment of this module calls a handle live when a constructor has
// written it and no free has released it. No test here starts a thread or hands
// a handle to one, so a live handle is used only by the thread that made it, as
// every free requires.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::hash::STAGING_WIPED;
    use crate::kdf::counting;
    use crate::rbg::{
        WRITES_BEFORE_REFUSAL, oxi_drbg_free, oxi_drbg_instantiate, oxi_hmac_drbg_sha256_new_rbg,
    };
    use core::ptr;
    use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests, state};

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    const KEY: [u8; 32] = [0x0b; 32];
    /// An XTS key whose first 32 bytes, and first 48, also have two halves
    /// that differ.
    static XTS_KEY: [u8; 64] = {
        let mut key = [0x0b; 64];
        key[16] = 0x0c;
        key[32] = 0x0d;
        key
    };
    const OK: c_int = R::Ok as c_int;
    const INVALID: c_int = R::InvalidInput as c_int;

    /// Checks `shares_byte` in both argument orders, since the result must
    /// not depend on which range comes first.
    fn shares(a: (usize, usize), b: (usize, usize)) -> bool {
        let forward = shares_byte(a, b);
        assert_eq!(forward, shares_byte(b, a), "{a:?} and {b:?}");
        forward
    }

    #[test]
    fn adjacent_and_separated_ranges_share_no_byte() {
        assert!(!shares((0, 4), (4, 4)));
        assert!(!shares((100, 1), (101, 1)));
        assert!(!shares((100, 1), (102, 4)));
        assert!(!shares((0, 4), (10, 4)));
    }

    #[test]
    fn a_one_byte_overlap_is_shared() {
        assert!(shares((0, 5), (4, 4)));
        assert!(shares((100, 1), (100, 1)));
    }

    #[test]
    fn a_contained_range_is_shared() {
        assert!(shares((0, 16), (4, 4)));
        assert!(shares((0, 16), (15, 1)));
        assert!(shares((8, 8), (8, 8)));
    }

    #[test]
    fn an_empty_range_shares_no_byte() {
        assert!(!shares((4, 0), (0, 16)));
        assert!(!shares((0, 0), (0, 16)));
        assert!(!shares((16, 0), (0, 16)));
        assert!(!shares((4, 0), (4, 0)));
    }

    #[test]
    fn ranges_at_the_top_of_the_address_space() {
        let max = usize::MAX;
        assert!(shares((max - 1, 1), (max - 1, 1)));
        assert!(shares((max, 1), (max, 1)));
        assert!(shares((0, max), (max - 1, 1)));
        assert!(!shares((0, max), (max, 1)));
        assert!(!shares((max - 2, 1), (max - 1, 1)));
        assert!(!shares((max - 10, 2), (max - 4, 3)));
        assert!(!shares((max, 0), (0, max)));
    }

    #[test]
    fn span_refuses_a_range_past_the_end_of_the_address_space() {
        let top = ptr::without_provenance::<u8>(usize::MAX - 1);
        let low = ptr::without_provenance::<u8>(1);
        let too_long = isize::MAX.unsigned_abs() + 1;
        for null in [Null::Required, Null::Optional, Null::RequiredWithLength] {
            let check = |p: *const u8, len: usize| span(p, len, false, null).err();
            assert_eq!(check(top, 1), None);
            assert_eq!(check(top, 2), Some(R::InvalidInput));
            assert_eq!(check(low, too_long), Some(R::InvalidInput));
        }
    }

    /// A NULL pointer's code depends on its kind: a required one is refused
    /// with 10 at any length, an optional one with 5 and one of the other
    /// families' with 10 when it has a length, and neither of those two
    /// without one.
    #[test]
    fn span_refuses_null_by_kind() {
        let null = |len: usize, kind: Null| span(ptr::null::<u8>(), len, false, kind).err();
        assert_eq!(null(0, Null::Required), Some(R::NullPointer));
        assert_eq!(null(1, Null::Required), Some(R::NullPointer));
        assert_eq!(null(0, Null::Optional), None);
        assert_eq!(null(1, Null::Optional), Some(R::InvalidInput));
        assert_eq!(null(0, Null::RequiredWithLength), None);
        assert_eq!(null(1, Null::RequiredWithLength), Some(R::NullPointer));
    }

    /// A deterministic stand-in for the seed path's draw: each call serves a
    /// different byte pattern. The entropy source's counter reads do not run
    /// under Miri.
    #[cfg(feature = "fault-injection")]
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the seam's draw signature returns a result"
    )]
    fn fixed_draw(out: &mut [u8]) -> Result<(), oxicrypt_module::RbgError> {
        use core::sync::atomic::{AtomicU8, Ordering};
        static CALLS: AtomicU8 = AtomicU8::new(0);
        let mut x = CALLS.fetch_add(1, Ordering::SeqCst);
        for b in out {
            x = x.wrapping_mul(29).wrapping_add(113);
            *b = x;
        }
        Ok(())
    }

    /// Makes the module operational and, with the fault-injection feature,
    /// replaces the seed path's draw with [`fixed_draw`]. Initialisation is
    /// process-global and idempotent here, and no test of this module depends
    /// on which draw it gets, so tests sharing a process each call it.
    fn setup() {
        #[cfg(feature = "fault-injection")]
        oxicrypt_drbg::seam::set_get_entropy(fixed_draw);
        match initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Ok(()) | Err(Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
    }

    /// Runs `body` in a process of its own, because the module state is
    /// process-global and entering the error state is one-way.
    fn isolated(name: &str, body: impl FnOnce()) {
        if crate::test_process::in_own_process(name) {
            body();
        }
    }

    fn gcm_key() -> *mut OxiAesGcmKey {
        let mut h = ptr::null_mut();
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `h` is a writable local.
            unsafe { oxi_aes_gcm_key_new(KEY.as_ptr(), 32, &raw mut h) },
            OK
        );
        h
    }

    fn ccm_key() -> *mut OxiAesCcmKey {
        let mut h = ptr::null_mut();
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `h` is a writable local.
            unsafe { oxi_aes_ccm_key_new(KEY.as_ptr(), 32, 16, &raw mut h) },
            OK
        );
        h
    }

    fn cbc_key() -> *mut OxiAesCbcKey {
        let mut h = ptr::null_mut();
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `h` is a writable local.
            unsafe { oxi_aes_cbc_key_new(KEY.as_ptr(), 32, &raw mut h) },
            OK
        );
        h
    }

    fn kw_key() -> *mut OxiAesKwKey {
        let mut h = ptr::null_mut();
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `h` is a writable local.
            unsafe { oxi_aes_kw_key_new(KEY.as_ptr(), 32, &raw mut h) },
            OK
        );
        h
    }

    fn cmac_key() -> *mut OxiAesCmacKey {
        let mut h = ptr::null_mut();
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `h` is a writable local.
            unsafe { oxi_aes_cmac_key_new(KEY.as_ptr(), 32, 16, &raw mut h) },
            OK
        );
        h
    }

    /// An XTS handle with a data unit of 20 bytes.
    fn xts_key() -> *mut OxiAesXtsKey {
        let mut h = ptr::null_mut();
        assert_eq!(
            // SAFETY: `XTS_KEY` is 64 bytes and `h` is a writable local.
            unsafe { oxi_aes_xts_key_new(XTS_KEY.as_ptr(), 64, 20, &raw mut h) },
            OK
        );
        h
    }

    fn drbg() -> *mut OxiDrbg {
        let mut d = ptr::null_mut();
        // SAFETY: `d` is a writable local, and holds a live handle once the
        // first assertion passes. The personalization is NULL with length 0.
        unsafe {
            assert_eq!(oxi_hmac_drbg_sha256_new_rbg(&raw mut d), OK);
            assert_eq!(oxi_drbg_instantiate(d, ptr::null(), 0), OK);
        }
        d
    }

    fn seal(key: *const OxiAesGcmKey, d: *mut OxiDrbg, pt: &[u8], ct: &mut [u8]) -> c_int {
        let (mut iv, mut tag) = ([0u8; 12], [0u8; 16]);
        assert_eq!(pt.len(), ct.len());
        // SAFETY: every caller passes live handles that no other thread uses.
        // `pt` and `ct` have the length given, and `iv` and `tag` the 12 and
        // 16 bytes the function writes. The associated data is NULL with
        // length 0.
        unsafe {
            oxi_aes_gcm_seal(
                key,
                d,
                ptr::null(),
                0,
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        }
    }

    fn ccm_open(key: *const OxiAesCcmKey, nonce: &[u8], ct: &[u8], tag: &[u8]) -> (c_int, bool) {
        let mut pt = [0xA5_u8; 20];
        assert!(ct.len() <= pt.len() && tag.len() == 16);
        // SAFETY: every caller passes a live handle of a key with a 16-byte
        // tag. `nonce` and `ct` are slices passed with their lengths, `tag`
        // has the key's 16 bytes, and `pt` holds at least `ct.len()`. The
        // associated data is NULL with length 0.
        let rc = unsafe {
            oxi_aes_ccm_open(
                key,
                nonce.as_ptr(),
                nonce.len(),
                ptr::null(),
                0,
                ct.as_ptr(),
                ct.len(),
                tag.as_ptr(),
                pt.as_mut_ptr(),
            )
        };
        (rc, pt == [0xA5_u8; 20])
    }

    /// Each handle's kind is checked: a handle of the matching mode is
    /// accepted, a handle of another mode is refused with 5 before any typed
    /// access, and a free of the wrong kind frees nothing.
    #[test]
    fn key_handle_kind_checked() {
        setup();
        let gcm = gcm_key();
        let ccm = ccm_key();
        let nonce = [0x1c_u8; 13];
        let pt = [0x42_u8; 20];
        let (mut ct, mut tag) = ([0u8; 20], [0u8; 16]);
        // SAFETY: the closure is called with live key handles only, one of
        // them another mode's, whose kind is refused before a typed access.
        // `nonce` is 13 bytes, `pt` and `ct` are 20, and `tag` is 16. The
        // associated data is NULL with length 0.
        let ccm_seal = |key: *const OxiAesCcmKey, ct: &mut [u8; 20], tag: &mut [u8; 16]| unsafe {
            oxi_aes_ccm_seal(
                key,
                nonce.as_ptr(),
                13,
                ptr::null(),
                0,
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(ccm_seal(gcm.cast(), &mut ct, &mut tag), INVALID);
        assert_eq!((ct, tag), ([0u8; 20], [0u8; 16]), "a refused call writes");
        assert_eq!(ccm_seal(ccm, &mut ct, &mut tag), OK);
        assert_eq!(ccm_open(ccm, &nonce, &ct, &tag), (OK, false));

        let mut count = 7u64;
        assert_eq!(
            // SAFETY: `ccm` is a live key handle, whose kind is refused before
            // a typed access, and `count` is a writable local.
            unsafe { oxi_aes_gcm_key_invocations(ccm.cast(), &raw mut count) },
            INVALID
        );
        assert_eq!(count, 7);
        assert_eq!(
            // SAFETY: `ccm` is a live handle and `count` is a writable local.
            unsafe { oxi_aes_ccm_key_invocations(ccm, &raw mut count) },
            OK
        );
        assert!(count > 0);

        let (cbc, kw, cmac) = (cbc_key(), kw_key(), cmac_key());
        let block = [0u8; 16];
        let mut out = [0u8; 16];
        // SAFETY: the closure is called with live key handles only, one of
        // them another mode's, whose kind is refused before a typed access.
        // `block` is the 16-byte IV and the 16-byte input, and `out` is 16.
        let cbc_rc = |key: *const OxiAesCbcKey, out: &mut [u8; 16]| unsafe {
            oxi_aes_cbc_encrypt(key, block.as_ptr(), block.as_ptr(), 16, out.as_mut_ptr())
        };
        assert_eq!(cbc_rc(kw.cast(), &mut out), INVALID);
        assert_eq!(cbc_rc(cbc, &mut out), OK);
        let mut mac = [0u8; 16];
        assert_eq!(
            // SAFETY: `cbc` is a live key handle, whose kind is refused before
            // a typed access; `block` and `mac` are 16 bytes each.
            unsafe { oxi_aes_cmac(cbc.cast(), block.as_ptr(), 16, mac.as_mut_ptr()) },
            INVALID
        );
        assert_eq!(
            // SAFETY: `cmac` is a live handle of a key with a 16-byte MAC;
            // `block` and `mac` are 16 bytes each.
            unsafe { oxi_aes_cmac(cmac, block.as_ptr(), 16, mac.as_mut_ptr()) },
            OK
        );

        // A free of the wrong kind frees nothing: the handle still works.
        // SAFETY: `gcm` is a live key handle, which a free of another kind
        // leaves as it is.
        unsafe { oxi_aes_ccm_key_free(gcm.cast()) };
        let d = drbg();
        assert_eq!(seal(gcm, d, &pt, &mut ct), OK);
        // SAFETY: each handle is live, is freed once by its own kind's
        // function and is not used again. The last call passes NULL, which
        // is ignored.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
            oxi_aes_ccm_key_free(ccm);
            oxi_aes_cbc_key_free(cbc);
            oxi_aes_kw_key_free(kw);
            oxi_aes_cmac_key_free(cmac);
            oxi_aes_gcm_key_free(ptr::null_mut());
        }
    }

    /// Encryption in place is an overlap of the output with the input, and
    /// is refused with 5 with nothing written.
    #[test]
    fn cbc_encrypt_in_place_is_refused() {
        setup();
        let cbc = cbc_key();
        let iv = [0u8; 16];
        let mut buf = [0x33_u8; 32];
        // SAFETY: `cbc` is live, `iv` is 16 bytes and `buf` is 32. The output
        // is the input, which is refused before either is accessed.
        let rc =
            unsafe { oxi_aes_cbc_encrypt(cbc, iv.as_ptr(), buf.as_ptr(), 32, buf.as_mut_ptr()) };
        assert_eq!(rc, INVALID);
        assert_eq!(buf, [0x33; 32]);
        let mut out = [0u8; 32];
        // SAFETY: `cbc` is live, `iv` is 16 bytes, and `buf` and `out` are 32
        // bytes each.
        let rc =
            unsafe { oxi_aes_cbc_encrypt(cbc, iv.as_ptr(), buf.as_ptr(), 32, out.as_mut_ptr()) };
        assert_eq!(rc, OK, "the control: disjoint buffers encrypt");
        // SAFETY: `cbc` is live and is not used again.
        unsafe { oxi_aes_cbc_key_free(cbc) };
    }

    /// A `tag_out` inside `ciphertext` is refused with 5 before the DRBG is
    /// drawn from or the count is spent.
    #[test]
    fn gcm_seal_tag_inside_ciphertext_is_refused() {
        setup();
        let gcm = gcm_key();
        let d = drbg();
        let pt = [0x42_u8; 32];
        let mut ct = [0u8; 32];
        let mut iv = [0u8; 12];
        // SAFETY: `gcm` and `d` are live and used by this thread only; `pt`
        // and `ct` are 32 bytes and `iv` is 12. The closure is called with 16
        // writable bytes of their own as `tag`, or with 16 inside `ct`, which
        // is refused before either is accessed. The associated data is NULL
        // with length 0.
        let seal_with_tag = |ct: &mut [u8; 32], iv: &mut [u8; 12], tag: *mut u8| unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                ptr::null(),
                0,
                pt.as_ptr(),
                32,
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag,
            )
        };
        // SAFETY: offset 8 is inside the 32 bytes of `ct`.
        let inside = unsafe { ct.as_mut_ptr().add(8) };
        assert_eq!(seal_with_tag(&mut ct, &mut iv, inside), INVALID);
        assert_eq!((ct, iv), ([0u8; 32], [0u8; 12]));
        let mut count = 1u64;
        assert_eq!(
            // SAFETY: `gcm` is live and `count` is a writable local.
            unsafe { oxi_aes_gcm_key_invocations(gcm, &raw mut count) },
            OK
        );
        assert_eq!(count, 0, "a refused call spends no invocation");
        let mut tag = [0u8; 16];
        assert_eq!(seal_with_tag(&mut ct, &mut iv, tag.as_mut_ptr()), OK);
        let mut back = [0u8; 32];
        // SAFETY: `gcm` is live; `iv` is 12 bytes, `ct` and `back` are 32 and
        // `tag` is 16; the associated data is NULL with length 0.
        let rc = unsafe {
            oxi_aes_gcm_open(
                gcm,
                iv.as_ptr(),
                ptr::null(),
                0,
                ct.as_ptr(),
                32,
                tag.as_ptr(),
                back.as_mut_ptr(),
            )
        };
        assert_eq!((rc, back), (OK, pt));
        // SAFETY: both handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
        }
    }

    /// A NULL message with a non-zero length returns 5, and with a length of
    /// 0 is an empty input. A NULL MAC or handle returns 10, before the 5 of
    /// a length above `isize::MAX` or of a NULL message with a length.
    #[test]
    fn null_optional_with_length_returns_5_and_null_required_10() {
        setup();
        let cmac = cmac_key();
        let mut mac = [0u8; 16];
        assert_eq!(
            // SAFETY: `cmac` is live and `mac` is the 16 bytes of its MAC; a
            // NULL message is refused for its length before it is read.
            unsafe { oxi_aes_cmac(cmac, ptr::null(), 1, mac.as_mut_ptr()) },
            INVALID
        );
        assert_eq!(
            // SAFETY: `cmac` is live; the NULL MAC is refused before any
            // access.
            unsafe { oxi_aes_cmac(cmac, ptr::null(), 1, ptr::null_mut()) },
            R::NullPointer as c_int
        );
        assert_eq!(
            // SAFETY: `cmac` is live, `mac` is the 16 bytes of its MAC, and a
            // NULL message of length 0 is an empty one.
            unsafe { oxi_aes_cmac(cmac, ptr::null(), 0, mac.as_mut_ptr()) },
            OK
        );
        assert_eq!(
            // SAFETY: `cmac` is live; the NULL MAC is refused before any
            // access.
            unsafe { oxi_aes_cmac(cmac, ptr::null(), 0, ptr::null_mut()) },
            R::NullPointer as c_int
        );
        assert_eq!(
            // SAFETY: the NULL handle is refused before any access; `mac` is
            // 16 writable bytes.
            unsafe { oxi_aes_cmac(ptr::null(), ptr::null(), 0, mac.as_mut_ptr()) },
            R::NullPointer as c_int
        );
        assert_eq!(
            // SAFETY: `cmac` is live; the NULL MAC is refused before the
            // message, whose length is not the length of `mac`, is read.
            unsafe { oxi_aes_cmac(cmac, mac.as_ptr(), usize::MAX, ptr::null_mut()) },
            R::NullPointer as c_int
        );
        let other = [0u8; 1];
        assert_eq!(
            // SAFETY: `cmac` is live and `mac` is the 16 bytes of its MAC; the
            // length, which is not the length of `other`, is refused before
            // the message is read.
            unsafe { oxi_aes_cmac(cmac, other.as_ptr(), usize::MAX, mac.as_mut_ptr()) },
            INVALID,
            "a length above isize::MAX"
        );
        // SAFETY: `cmac` is live and is not used again.
        unsafe { oxi_aes_cmac_key_free(cmac) };
    }

    /// A KW unwrap whose integrity check value does not verify leaves the
    /// sentinel in `out`; a verifying one fills it.
    #[test]
    fn kw_unwrap_failure_writes_nothing() {
        setup();
        let kw = kw_key();
        let secret = [0x5c_u8; 32];
        let mut wrapped = [0u8; 40];
        assert_eq!(
            // SAFETY: `kw` is live, `secret` is 32 bytes and `wrapped` is the
            // 40 bytes of its wrapped form.
            unsafe { oxi_aes_kw_wrap(kw, secret.as_ptr(), 32, wrapped.as_mut_ptr()) },
            OK
        );
        // SAFETY: `kw` is live while the closure is called; `ct` is 40 bytes
        // and `out` is the 32 bytes of its plaintext.
        let unwrap = |ct: &[u8; 40], out: &mut [u8; 32]| unsafe {
            oxi_aes_kw_unwrap(kw, ct.as_ptr(), 40, out.as_mut_ptr())
        };
        let mut bad = wrapped;
        bad[0] ^= 1;
        let mut out = [0xA5_u8; 32];
        assert_eq!(unwrap(&bad, &mut out), R::TagMismatch as c_int);
        assert_eq!(out, [0xA5; 32], "a failed unwrap wrote to out");
        assert_eq!(unwrap(&wrapped, &mut out), OK);
        assert_eq!(out, secret, "the control: a verifying unwrap fills out");
        // SAFETY: `kw` is live and is not used again.
        unsafe { oxi_aes_kw_key_free(kw) };
    }

    /// A KWP unwrap that does not verify leaves `out` and `written` as they
    /// were.
    #[test]
    fn kwp_unwrap_failure_writes_nothing() {
        setup();
        let kw = kw_key();
        let secret = [0x5c_u8; 20];
        let (mut wrapped, mut n) = ([0u8; 32], 0usize);
        // SAFETY: `kw` is live, `secret` is 20 bytes, `wrapped` is the 32 of
        // the capacity given, and `n` is a writable local.
        let rc = unsafe {
            oxi_aes_kwp_wrap(
                kw,
                secret.as_ptr(),
                20,
                wrapped.as_mut_ptr(),
                32,
                &raw mut n,
            )
        };
        assert_eq!((rc, n), (OK, 32));
        let mut bad = wrapped;
        bad[3] ^= 0x80;
        let (mut out, mut written) = ([0xA5_u8; 24], 99usize);
        // SAFETY: `kw` is live, `bad` is 32 bytes, `out` is the 24 of the
        // capacity given, and `written` is a writable local.
        let rc = unsafe {
            oxi_aes_kwp_unwrap(kw, bad.as_ptr(), 32, out.as_mut_ptr(), 24, &raw mut written)
        };
        assert_eq!(rc, R::TagMismatch as c_int);
        assert_eq!((out, written), ([0xA5; 24], 99));
        // SAFETY: as above, with the 32 bytes of `wrapped`.
        let rc = unsafe {
            oxi_aes_kwp_unwrap(
                kw,
                wrapped.as_ptr(),
                32,
                out.as_mut_ptr(),
                24,
                &raw mut written,
            )
        };
        assert_eq!((rc, written), (OK, 20));
        assert_eq!(out[..20], secret);
        // SAFETY: `kw` is live and is not used again.
        unsafe { oxi_aes_kw_key_free(kw) };
    }

    /// The staging buffer of a call is zeroized, whether the call succeeds or
    /// fails with the output in it: a KWP unwrap of a key longer than the
    /// capacity of `out`.
    #[test]
    fn staging_is_zeroized() {
        setup();
        let kw = kw_key();
        let secret = [0x5c_u8; 20];
        let (mut wrapped, mut out, mut n) = ([0u8; 32], [0u8; 19], 0usize);
        let before = STAGING_WIPED.get();
        // SAFETY: `kw` is live, `secret` is 20 bytes, `wrapped` is the 32 of
        // the capacity given, and `n` is a writable local.
        let rc = unsafe {
            oxi_aes_kwp_wrap(
                kw,
                secret.as_ptr(),
                20,
                wrapped.as_mut_ptr(),
                32,
                &raw mut n,
            )
        };
        assert_eq!((rc, STAGING_WIPED.get() - before), (OK, 1));
        // SAFETY: `kw` is live, `wrapped` is 32 bytes, `out` is the 19 of the
        // capacity given, and `n` is a writable local.
        let rc = unsafe {
            oxi_aes_kwp_unwrap(kw, wrapped.as_ptr(), 32, out.as_mut_ptr(), 19, &raw mut n)
        };
        assert_eq!(rc, R::BufferTooSmall as c_int);
        assert_eq!(STAGING_WIPED.get() - before, 2);
        // SAFETY: `kw` is live and is not used again.
        unsafe { oxi_aes_kw_key_free(kw) };
    }

    /// The four functions of the inverse cipher direction round-trip, and
    /// their wrapped forms are not those of the forward direction.
    #[test]
    fn inverse_wraps_round_trip() {
        setup();
        let kw = kw_key();
        let secret = [0x5c_u8; 32];
        let (mut wrapped, mut forward, mut out) = ([0u8; 40], [0u8; 40], [0u8; 32]);
        // SAFETY: `kw` is live, `secret` and `out` are 32 bytes, and `wrapped`
        // and `forward` are the 40 of the wrapped form.
        unsafe {
            let rc = oxi_aes_kw_wrap_inverse(kw, secret.as_ptr(), 32, wrapped.as_mut_ptr());
            assert_eq!(rc, OK);
            let rc = oxi_aes_kw_wrap(kw, secret.as_ptr(), 32, forward.as_mut_ptr());
            assert_eq!(rc, OK);
            let rc = oxi_aes_kw_unwrap_inverse(kw, wrapped.as_ptr(), 40, out.as_mut_ptr());
            assert_eq!(rc, OK);
        }
        assert_eq!(out, secret);
        assert_ne!(wrapped, forward);

        let (mut wrapped, mut forward, mut out) = ([0u8; 32], [0u8; 32], [0u8; 24]);
        let (pt, ct) = (secret.as_ptr(), wrapped.as_mut_ptr());
        let (other, back) = (forward.as_mut_ptr(), out.as_mut_ptr());
        let mut lens = [0usize; 3];
        let [ct_len, other_len, back_len] = &mut lens;
        // SAFETY: `kw` is live; `pt` is 20 of the 32 bytes of `secret`; `ct`
        // and `other` are 32 bytes and `back` is 24, the capacities given;
        // the lengths are written to elements of `lens`.
        unsafe {
            let rc = oxi_aes_kwp_wrap_inverse(kw, pt, 20, ct, 32, ct_len);
            assert_eq!(rc, OK);
            let rc = oxi_aes_kwp_wrap(kw, pt, 20, other, 32, other_len);
            assert_eq!(rc, OK);
            let rc = oxi_aes_kwp_unwrap_inverse(kw, ct, 32, back, 24, back_len);
            assert_eq!(rc, OK);
        }
        assert_eq!(lens, [32, 32, 20]);
        assert_eq!(out[..20], secret[..20]);
        assert_ne!(wrapped, forward);
        // SAFETY: `kw` is live and is not used again.
        unsafe { oxi_aes_kw_key_free(kw) };
    }

    /// An `out_cap` one byte short of the wrapped length returns 11 with
    /// nothing written.
    #[test]
    fn kwp_wrap_out_cap_one_short_returns_11() {
        setup();
        let kw = kw_key();
        let secret = [0x5c_u8; 20];
        let (mut out, mut written) = ([0xA5_u8; 32], 99usize);
        // SAFETY: `kw` is live, `secret` is 20 bytes, `out` is longer than the
        // capacity given, and `written` is a writable local.
        let rc = unsafe {
            oxi_aes_kwp_wrap(
                kw,
                secret.as_ptr(),
                20,
                out.as_mut_ptr(),
                31,
                &raw mut written,
            )
        };
        assert_eq!(rc, R::BufferTooSmall as c_int);
        assert_eq!((out, written), ([0xA5; 32], 99));
        // SAFETY: as above, with a capacity that is the length of `out`.
        let rc = unsafe {
            oxi_aes_kwp_wrap(
                kw,
                secret.as_ptr(),
                20,
                out.as_mut_ptr(),
                32,
                &raw mut written,
            )
        };
        assert_eq!((rc, written), (OK, 32));
        // SAFETY: `kw` is live and is not used again.
        unsafe { oxi_aes_kw_key_free(kw) };
    }

    /// Every validity fault of a CCM decryption's input returns 22 with
    /// nothing written, a NULL nonce of length 0 among them; a NULL nonce
    /// with a non-zero length returns 5.
    #[test]
    fn ccm_open_validity_faults_return_22() {
        setup();
        let ccm = ccm_key();
        let nonce = [0x1c_u8; 14];
        let pt = [0x42_u8; 20];
        let (mut ct, mut tag) = ([0u8; 20], [0u8; 16]);
        // SAFETY: `ccm` is live; the nonce is 13 of the 14 bytes of `nonce`,
        // `pt` and `ct` are 20 bytes, and `tag` is the key's 16. The
        // associated data is NULL with length 0.
        let rc = unsafe {
            oxi_aes_ccm_seal(
                ccm,
                nonce.as_ptr(),
                13,
                ptr::null(),
                0,
                pt.as_ptr(),
                20,
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(rc, OK);
        let mismatch = (R::TagMismatch as c_int, true);
        assert_eq!(ccm_open(ccm, &nonce[..6], &ct, &tag), mismatch);
        assert_eq!(ccm_open(ccm, &nonce[..14], &ct, &tag), mismatch);
        let mut flipped = tag;
        flipped[15] ^= 1;
        assert_eq!(ccm_open(ccm, &nonce[..13], &ct, &flipped), mismatch);
        assert_eq!(ccm_open(ccm, &nonce[..13], &ct, &tag), (OK, false));
        for (nonce_len, want) in [(13, INVALID), (0, MISMATCH)] {
            let mut out = [0xA5_u8; 20];
            // SAFETY: `ccm` is live, `ct` and `out` are 20 bytes and `tag` is
            // 16. The NULL nonce is refused before it is read, or is empty.
            // The associated data is NULL with length 0.
            let rc = unsafe {
                oxi_aes_ccm_open(
                    ccm,
                    ptr::null(),
                    nonce_len,
                    ptr::null(),
                    0,
                    ct.as_ptr(),
                    20,
                    tag.as_ptr(),
                    out.as_mut_ptr(),
                )
            };
            assert_eq!((rc, out), (want, [0xA5; 20]), "NULL nonce, {nonce_len}");
        }
        // SAFETY: `ccm` is live and is not used again.
        unsafe { oxi_aes_ccm_key_free(ccm) };
    }

    /// A key built with a limit of one encryption seals once and then
    /// returns 34 with nothing written; the count reads back.
    ///
    /// That the exhausted call draws nothing from the DRBG is not observed
    /// here: the C interface exposes no DRBG counter, and each handle's
    /// instantiation draws fresh entropy, so no output can be compared
    /// across the call.
    #[test]
    fn gcm_seal_past_limit_returns_34() {
        setup();
        let mut gcm = ptr::null_mut();
        assert_eq!(
            // SAFETY: the key is 16 of the 32 bytes of `KEY`, and `gcm` is a
            // writable local.
            unsafe { oxi_aes_gcm_key_new_with_limit(KEY.as_ptr(), 16, 1, &raw mut gcm) },
            OK
        );
        let mut refused = ptr::null_mut();
        for limit in [0, (1 << 32) + 1] {
            assert_eq!(
                // SAFETY: the key is 16 of the 32 bytes of `KEY`, and
                // `refused` is a writable local.
                unsafe {
                    oxi_aes_gcm_key_new_with_limit(KEY.as_ptr(), 16, limit, &raw mut refused)
                },
                INVALID,
                "limit {limit}"
            );
        }
        assert_eq!(
            // SAFETY: the key is 16 of the 32 bytes of `KEY`, and `refused` is
            // a writable local.
            unsafe {
                oxi_aes_gcm_key_new_with_count(KEY.as_ptr(), 16, (1 << 32) + 1, &raw mut refused)
            },
            INVALID
        );
        assert!(refused.is_null());
        let d = drbg();
        let pt = [0x42_u8; 16];
        let mut ct = [0u8; 16];
        assert_eq!(seal(gcm, d, &pt, &mut ct), OK);
        let (mut second, mut iv, mut tag) = ([0xA5_u8; 16], [0xA5_u8; 12], [0xA5_u8; 16]);
        // SAFETY: `gcm` and `d` are live and used by this thread only; `pt`,
        // `second` and `tag` are 16 bytes and `iv` is 12; the associated data
        // is NULL with length 0.
        let rc = unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                ptr::null(),
                0,
                pt.as_ptr(),
                16,
                second.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(rc, R::KeyExhausted as c_int);
        assert_eq!((second, iv, tag), ([0xA5; 16], [0xA5; 12], [0xA5; 16]));
        let mut count = 0u64;
        assert_eq!(
            // SAFETY: `gcm` is live and `count` is a writable local.
            unsafe { oxi_aes_gcm_key_invocations(gcm, &raw mut count) },
            OK
        );
        assert_eq!(count, 1);
        // SAFETY: both handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
        }
    }

    /// A CCM key whose count is preloaded to its limit returns 34 with
    /// nothing written.
    #[test]
    fn ccm_seal_at_limit_returns_34() {
        setup();
        let mut ccm = ptr::null_mut();
        assert_eq!(
            // SAFETY: the key is 16 of the 32 bytes of `KEY`, and `ccm` is a
            // writable local.
            unsafe { oxi_aes_ccm_key_new_with_count(KEY.as_ptr(), 16, 8, 1 << 61, &raw mut ccm) },
            OK
        );
        let nonce = [0u8; 13];
        let (mut ct, mut tag) = ([0xA5_u8; 4], [0xA5_u8; 8]);
        // SAFETY: `ccm` is live; `nonce` is 13 bytes, of which 4 are also the
        // payload; `ct` is 4 bytes and `tag` is the key's 8. The associated
        // data is NULL with length 0.
        let rc = unsafe {
            oxi_aes_ccm_seal(
                ccm,
                nonce.as_ptr(),
                13,
                ptr::null(),
                0,
                nonce.as_ptr(),
                4,
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(rc, R::KeyExhausted as c_int);
        assert_eq!((ct, tag), ([0xA5; 4], [0xA5; 8]));
        // SAFETY: `ccm` is live and is not used again.
        unsafe { oxi_aes_ccm_key_free(ccm) };
    }

    /// `oxi_aes_cmac_verify` accepts the MAC `oxi_aes_cmac` computed and
    /// refuses it with one bit flipped.
    #[test]
    fn cmac_verify_accepts_and_refuses_one_bit_flip() {
        setup();
        let cmac = cmac_key();
        let msg = b"a message of some length";
        let mut mac = [0u8; 16];
        assert_eq!(
            // SAFETY: `cmac` is live, `msg` is passed with its length, and
            // `mac` is the key's 16 bytes.
            unsafe { oxi_aes_cmac(cmac, msg.as_ptr(), msg.len(), mac.as_mut_ptr()) },
            OK
        );
        // SAFETY: `cmac` is live while the closure is called, `msg` is passed
        // with its length, and `mac` is the key's 16 bytes.
        let verify = |mac: &[u8; 16]| unsafe {
            oxi_aes_cmac_verify(cmac, msg.as_ptr(), msg.len(), mac.as_ptr())
        };
        assert_eq!(verify(&mac), OK);
        let mut flipped = mac;
        flipped[9] ^= 0x04;
        assert_eq!(verify(&flipped), R::TagMismatch as c_int);
        // SAFETY: `cmac` is live and is not used again.
        unsafe { oxi_aes_cmac_key_free(cmac) };
    }

    /// Every key constructor accepts 16, 24 and 32 key bytes, that of XTS 32
    /// and 64, and refuses every other length with 5.
    #[test]
    fn key_lengths_accepted() {
        setup();
        for len in [15, 16, 17, 24, 31, 32, 33] {
            let want = if matches!(len, 16 | 24 | 32) {
                OK
            } else {
                INVALID
            };
            let bytes = [0x11_u8; 33];
            let key = bytes.as_ptr();
            // SAFETY: `len` is at most the 33 bytes of `bytes`, and each
            // handle is written to a local. Each free passes that handle, or
            // the NULL a refused constructor left, once.
            unsafe {
                let mut gcm = ptr::null_mut();
                assert_eq!(
                    oxi_aes_gcm_key_new(key, len, &raw mut gcm),
                    want,
                    "gcm {len}"
                );
                oxi_aes_gcm_key_free(gcm);
                let mut ccm = ptr::null_mut();
                assert_eq!(
                    oxi_aes_ccm_key_new(key, len, 16, &raw mut ccm),
                    want,
                    "ccm {len}"
                );
                oxi_aes_ccm_key_free(ccm);
                let mut cbc = ptr::null_mut();
                assert_eq!(
                    oxi_aes_cbc_key_new(key, len, &raw mut cbc),
                    want,
                    "cbc {len}"
                );
                oxi_aes_cbc_key_free(cbc);
                let mut ctr = ptr::null_mut();
                assert_eq!(
                    oxi_aes_ctr_key_new(key, len, &raw mut ctr),
                    want,
                    "ctr {len}"
                );
                oxi_aes_ctr_key_free(ctr);
                let mut kw = ptr::null_mut();
                assert_eq!(oxi_aes_kw_key_new(key, len, &raw mut kw), want, "kw {len}");
                oxi_aes_kw_key_free(kw);
                let mut cmac = ptr::null_mut();
                assert_eq!(
                    oxi_aes_cmac_key_new(key, len, 16, &raw mut cmac),
                    want,
                    "cmac {len}"
                );
                oxi_aes_cmac_key_free(cmac);
            }
        }
        for len in [0, 16, 24, 31, 32, 33, 48, 63, 64] {
            let want = if matches!(len, 32 | 64) { OK } else { INVALID };
            let mut xts = ptr::null_mut();
            // SAFETY: `len` is at most the 64 bytes of `XTS_KEY` and `xts`
            // is a writable local. The free passes the handle written, or
            // the NULL a refused constructor left, once.
            unsafe {
                assert_eq!(
                    oxi_aes_xts_key_new(XTS_KEY.as_ptr(), len, 16, &raw mut xts),
                    want,
                    "xts {len}"
                );
                oxi_aes_xts_key_free(xts);
            }
        }
    }

    /// A key handle created while the module is operational produces no
    /// output through the C interface once the module has entered the error
    /// state.
    #[test]
    fn handle_refuses_output_after_error() {
        isolated("aes::tests::handle_refuses_output_after_error", || {
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(state(), State::Operational);
            let (ctr_key, cmac) = {
                let mut t = ptr::null_mut();
                assert_eq!(
                    // SAFETY: `KEY` is 32 bytes and `t` is a writable local.
                    unsafe { oxi_aes_ctr_key_new(KEY.as_ptr(), 32, &raw mut t) },
                    OK
                );
                (t, cmac_key())
            };
            oxicrypt_module::enter_error_state("live-handle refusal test");
            let refused = R::NotOperational as c_int;
            let counter = [0u8; 16];
            let pt = [1u8; 16];
            let (mut ct, mut mac) = ([0u8; 16], [0u8; 16]);
            // SAFETY: `ctr_key` is live; `counter`, `pt` and `ct` are 16 bytes
            // each.
            let rc =
                unsafe { oxi_aes_ctr(ctr_key, counter.as_ptr(), pt.as_ptr(), 16, ct.as_mut_ptr()) };
            assert_eq!(rc, refused);
            // SAFETY: `cmac` is live; `pt` and `mac` are 16 bytes each.
            let rc = unsafe { oxi_aes_cmac(cmac, pt.as_ptr(), 16, mac.as_mut_ptr()) };
            assert_eq!(rc, refused);
            assert_eq!((ct, mac), ([0u8; 16], [0u8; 16]));
            // SAFETY: both handles are live and are not used again.
            unsafe {
                oxi_aes_ctr_key_free(ctr_key);
                oxi_aes_cmac_key_free(cmac);
            }
        });
    }

    const NULL: c_int = R::NullPointer as c_int;
    const MISMATCH: c_int = R::TagMismatch as c_int;

    fn gcm_count(key: *const OxiAesGcmKey) -> u64 {
        let mut n = u64::MAX;
        // SAFETY: every caller passes a live handle; `n` is a writable local.
        assert_eq!(unsafe { oxi_aes_gcm_key_invocations(key, &raw mut n) }, OK);
        n
    }

    fn ccm_count(key: *const OxiAesCcmKey) -> u64 {
        let mut n = u64::MAX;
        // SAFETY: every caller passes a live handle; `n` is a writable local.
        assert_eq!(unsafe { oxi_aes_ccm_key_invocations(key, &raw mut n) }, OK);
        n
    }

    /// An input inside the key handle, and a DRBG handle that is the key
    /// handle, are refused with 5 before the DRBG is taken or the count is
    /// spent.
    #[test]
    fn handle_aliasing_refused() {
        setup();
        let gcm = gcm_key();
        let d = drbg();
        let pt = [0x42_u8; 16];
        let aad = [7u8; 1];
        let (mut ct, mut iv, mut tag) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        // SAFETY: `gcm` is live and used by this thread only; `pt`, `ct` and
        // `tag` are 16 bytes and `iv` is 12. The closure is called with 1
        // readable byte and the live `d`, or with the key handle as one of
        // the two, which is refused before either is accessed.
        let mut seal_with = |aad: *const u8, d: *mut OxiDrbg, ct: &mut [u8; 16]| unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                aad,
                1,
                pt.as_ptr(),
                16,
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(
            seal_with(gcm.cast::<u8>(), d, &mut ct),
            INVALID,
            "aad in the key"
        );
        assert_eq!(
            seal_with(aad.as_ptr(), gcm.cast::<OxiDrbg>(), &mut ct),
            INVALID,
            "the key handle as the DRBG"
        );
        assert_eq!(ct, [0u8; 16]);
        assert_eq!(gcm_count(gcm), 0);
        assert_eq!(seal_with(aad.as_ptr(), d, &mut ct), OK, "the control");
        assert_eq!(gcm_count(gcm), 1);
        // SAFETY: both handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
        }
    }

    /// A GCM seal whose second copy is refused, as when the module leaves
    /// the operational state between copies, zeroes the ciphertext it
    /// copied and leaves the IV and the tag unwritten.
    #[test]
    fn gcm_seal_refused_copy_zeroes_earlier_output() {
        setup();
        let gcm = gcm_key();
        let d = drbg();
        let pt = [0x42_u8; 32];
        let (mut ct, mut iv, mut tag) = ([0xA5_u8; 32], [0xA5_u8; 12], [0xA5_u8; 16]);
        // SAFETY: `gcm` and `d` are live and used by this thread only; `pt`
        // and `ct` are 32 bytes, `iv` is 12 and `tag` is 16; the associated
        // data is NULL with length 0.
        let mut seal_all = || unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                ptr::null(),
                0,
                pt.as_ptr(),
                32,
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        WRITES_BEFORE_REFUSAL.set(Some(1));
        assert_eq!(seal_all(), R::NotOperational as c_int);
        assert_eq!(
            WRITES_BEFORE_REFUSAL.get(),
            None,
            "the refusal was not reached"
        );
        assert_eq!(ct, [0u8; 32], "the copied ciphertext survived");
        assert_eq!((iv, tag), ([0xA5; 12], [0xA5; 16]));
        // SAFETY: as above.
        let mut seal_all = || unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                ptr::null(),
                0,
                pt.as_ptr(),
                32,
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(seal_all(), OK, "the control: an unrefused seal");
        assert_ne!(ct, [0u8; 32]);
        assert_ne!((iv, tag), ([0xA5; 12], [0xA5; 16]));
        // SAFETY: both handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
        }
    }

    /// A key construction whose allocation fails returns 255 and leaves
    /// `*out` unchanged.
    #[test]
    fn key_new_alloc_failure_returns_255() {
        setup();
        let sentinel = ptr::dangling_mut::<OxiAesGcmKey>();
        let mut h = sentinel;
        counting::refuse_after(0);
        // SAFETY: `KEY` is 32 bytes and `h` is a writable local.
        let rc = unsafe { oxi_aes_gcm_key_new(KEY.as_ptr(), 32, &raw mut h) };
        assert!(counting::was_refused(), "no allocation was asked for");
        assert_eq!(rc, R::Internal as c_int);
        assert_eq!(h, sentinel, "a failed construction wrote the handle");
        assert_eq!(
            // SAFETY: as above.
            unsafe { oxi_aes_gcm_key_new(KEY.as_ptr(), 32, &raw mut h) },
            OK
        );
        assert_ne!(h, sentinel);
        // SAFETY: `h` is the live handle the second call wrote, and is not
        // used again.
        unsafe { oxi_aes_gcm_key_free(h) };
    }

    /// The longest inputs the GCM and KW functions accept return 255 when
    /// their staging buffer cannot be allocated, with no slice formed over
    /// the input or the associated data. The ranges are in the upper half of
    /// the address space, where a process has no memory, so a slice over one
    /// would be undefined behaviour, which Miri reports.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn longest_inputs_without_memory_form_no_slice() {
        const GCM_TEXT: usize = (1 << 36) - 32;
        const GCM_AAD: usize = (1 << 61) - 1;
        setup();
        let (gcm, kw, d) = (gcm_key(), kw_key(), drbg());
        let text = ptr::without_provenance::<u8>(1 << 63);
        let aad = ptr::without_provenance::<u8>(3 << 62);
        let out = ptr::without_provenance_mut::<u8>(5 << 61);
        let nonce = [0x12_u8; 12];
        let (mut iv, mut tag) = ([0xA5_u8; 12], [0xA5_u8; 16]);
        let refused = |what: &str, call: &mut dyn FnMut() -> c_int| {
            let formed = SLICES_FORMED.get();
            counting::refuse_after(0);
            let rc = call();
            assert!(counting::was_refused(), "{what}: nothing was allocated");
            assert_eq!(rc, R::Internal as c_int, "{what}");
            assert_eq!(SLICES_FORMED.get(), formed, "{what}: a slice was formed");
        };
        // SAFETY: the handles are live and used by this thread only; `iv`
        // and `nonce` are 12 bytes and `tag` is 16. The ranges at `text`,
        // `aad` and `out` are not valid: the allocation each call makes
        // before it uses one is refused.
        refused("gcm seal", &mut || unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                aad,
                GCM_AAD,
                text,
                GCM_TEXT,
                out,
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        });
        assert_eq!((iv, tag), ([0xA5; 12], [0xA5; 16]));
        assert_eq!(gcm_count(gcm), 0, "a refused seal spent an invocation");
        // SAFETY: as above.
        refused("gcm open", &mut || unsafe {
            oxi_aes_gcm_open(
                gcm,
                nonce.as_ptr(),
                aad,
                GCM_AAD,
                text,
                GCM_TEXT,
                tag.as_ptr(),
                out,
            )
        });
        // SAFETY: as above.
        unsafe {
            refused("kw wrap", &mut || {
                oxi_aes_kw_wrap(kw, text, (1 << 57) - 8, out)
            });
            refused("kw unwrap", &mut || {
                oxi_aes_kw_unwrap(kw, text, 1 << 57, out)
            });
            refused("kw wrap, inverse", &mut || {
                oxi_aes_kw_wrap_inverse(kw, text, (1 << 57) - 8, out)
            });
            refused("kw unwrap, inverse", &mut || {
                oxi_aes_kw_unwrap_inverse(kw, text, 1 << 57, out)
            });
        }
        // The control: a seal that has its memory forms a slice.
        let formed = SLICES_FORMED.get();
        assert_eq!(seal(gcm, d, &[0x42; 16], &mut [0; 16]), OK);
        assert_eq!(SLICES_FORMED.get(), formed + 1);
        // SAFETY: the handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_kw_key_free(kw);
            oxi_aes_gcm_key_free(gcm);
        }
    }

    /// A key of a length no mode accepts, and a TLS record key of 24 bytes,
    /// returns 5 from every `_key_new`,
    /// zeroizes and releases the allocation the key was to be built in, and
    /// leaves `*out` unchanged, so no handle is written and none is freed.
    /// The release is counted inside the free path itself, and with the
    /// `fault-injection` feature each released allocation reads as all zero
    /// after it is zeroized. The key is still empty when each setter refuses
    /// the length; the CMAC derivation failure, which comes after key
    /// material has been written, is
    /// `cmac_key_new_derive_failure_wipes_and_releases`. The flag the
    /// `fault-injection` feature reads is process-wide, so the test runs in
    /// a process of its own.
    #[test]
    fn key_new_wrong_length_returns_5_and_releases_its_allocation() {
        if !crate::test_process::in_own_process(
            "aes::tests::key_new_wrong_length_returns_5_and_releases_its_allocation",
        ) {
            return;
        }
        setup();
        let bytes = [0x11_u8; 24];
        let key = bytes.as_ptr();
        let before = handle::LIVE_KEY_ALLOCS.get();
        let freed_before = crate::rbg::WIPED_AND_FREED.get();
        let released = |rc: c_int, name: &str| {
            assert_eq!(rc, INVALID, "{name}");
            #[cfg(feature = "fault-injection")]
            assert_eq!(crate::rbg::last_freed_bytes_zero(), 1, "{name}");
        };
        let mut gcm = ptr::dangling_mut::<OxiAesGcmKey>();
        let mut gcm_count = ptr::dangling_mut::<OxiAesGcmKey>();
        let mut gcm_limit = ptr::dangling_mut::<OxiAesGcmKey>();
        let mut ccm = ptr::dangling_mut::<OxiAesCcmKey>();
        let mut ccm_count = ptr::dangling_mut::<OxiAesCcmKey>();
        let mut cbc = ptr::dangling_mut::<OxiAesCbcKey>();
        let mut ctr = ptr::dangling_mut::<OxiAesCtrKey>();
        let mut kw = ptr::dangling_mut::<OxiAesKwKey>();
        let mut cmac = ptr::dangling_mut::<OxiAesCmacKey>();
        let mut xts = ptr::dangling_mut::<OxiAesXtsKey>();
        let mut tls13 = [ptr::dangling_mut::<OxiAesTls13Key>(); 2];
        let mut tls12 = [ptr::dangling_mut::<OxiAesTls12Key>(); 2];
        // SAFETY: `key` points to the 24 bytes of `bytes`, and each handle
        // would be written to a local.
        unsafe {
            released(oxi_aes_gcm_key_new(key, 17, &raw mut gcm), "gcm");
            released(
                oxi_aes_gcm_key_new_with_count(key, 17, 1, &raw mut gcm_count),
                "gcm with count",
            );
            released(
                oxi_aes_gcm_key_new_with_limit(key, 17, 1, &raw mut gcm_limit),
                "gcm with limit",
            );
            released(oxi_aes_ccm_key_new(key, 17, 16, &raw mut ccm), "ccm");
            released(
                oxi_aes_ccm_key_new_with_count(key, 17, 16, 1, &raw mut ccm_count),
                "ccm with count",
            );
            released(oxi_aes_cbc_key_new(key, 17, &raw mut cbc), "cbc");
            released(oxi_aes_ctr_key_new(key, 17, &raw mut ctr), "ctr");
            released(oxi_aes_kw_key_new(key, 17, &raw mut kw), "kw");
            released(oxi_aes_cmac_key_new(key, 17, 16, &raw mut cmac), "cmac");
            released(oxi_aes_xts_key_new(key, 17, 16, &raw mut xts), "xts");
            // Each reads its IV value or salt from the start of the key.
            for (out, len) in tls13.iter_mut().zip([17, 24]) {
                released(oxi_aes_tls13_seal_key_new(key, len, key, out), "tls13");
                released(oxi_aes_tls13_open_key_new(key, len, key, 0, out), "tls13");
            }
            for (out, len) in tls12.iter_mut().zip([17, 24]) {
                released(oxi_aes_tls12_seal_key_new(key, len, key, out), "tls12");
                released(oxi_aes_tls12_open_key_new(key, len, key, out), "tls12");
            }
        }
        assert_eq!(crate::rbg::WIPED_AND_FREED.get() - freed_before, 18);
        assert_eq!(tls13, [ptr::dangling_mut(); 2]);
        assert_eq!(tls12, [ptr::dangling_mut(); 2]);
        assert_eq!(gcm, ptr::dangling_mut());
        assert_eq!(gcm_count, ptr::dangling_mut());
        assert_eq!(gcm_limit, ptr::dangling_mut());
        assert_eq!(ccm, ptr::dangling_mut());
        assert_eq!(ccm_count, ptr::dangling_mut());
        assert_eq!(cbc, ptr::dangling_mut());
        assert_eq!(ctr, ptr::dangling_mut());
        assert_eq!(kw, ptr::dangling_mut());
        assert_eq!(cmac, ptr::dangling_mut());
        assert_eq!(xts, ptr::dangling_mut());
        assert_eq!(
            handle::LIVE_KEY_ALLOCS.get(),
            before,
            "an allocation leaked"
        );

        // The control: a key the mode accepts holds its allocation until the
        // handle is freed.
        let mut ok = ptr::null_mut();
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `ok` is a writable local.
            unsafe { oxi_aes_gcm_key_new(KEY.as_ptr(), 32, &raw mut ok) },
            OK
        );
        assert_eq!(handle::LIVE_KEY_ALLOCS.get(), before + 1);
        // SAFETY: `ok` is live and is not used again.
        unsafe { oxi_aes_gcm_key_free(ok) };
        assert_eq!(handle::LIVE_KEY_ALLOCS.get(), before);
    }

    /// [`pin_free_wipes`] for a key of one round-key schedule.
    #[cfg(feature = "fault-injection")]
    fn pin_free_wipes_schedule<H>(
        name: &str,
        new: impl FnOnce(*mut *mut H) -> c_int,
        check: impl FnOnce(*mut H),
        free: impl FnOnce(*mut H),
    ) {
        pin_free_wipes(1, name, new, check, free);
    }

    /// Builds a handle through `new`, runs `check` on it and frees it
    /// through `free`, and requires that the free zeroized exactly
    /// `schedules` round-key schedules: it runs the destructor of the key
    /// set in place in the allocation.
    #[cfg(feature = "fault-injection")]
    fn pin_free_wipes<H>(
        schedules: u64,
        name: &str,
        new: impl FnOnce(*mut *mut H) -> c_int,
        check: impl FnOnce(*mut H),
        free: impl FnOnce(*mut H),
    ) {
        use oxicrypt_aes::seam::schedule_wipes;
        let mut h = ptr::null_mut();
        assert_eq!(new(&raw mut h), OK, "{name}");
        assert!(!h.is_null(), "{name}");
        check(h);
        let before = schedule_wipes();
        free(h);
        assert_eq!(
            schedule_wipes().checked_sub(before),
            Some(schedules),
            "{name}: free"
        );
    }

    /// Every kind of key handle, from each of its `_key_new` functions, a TLS
    /// record key from one of its two,
    /// has its round-key schedule, an XTS key both of its schedules, zeroized
    /// once when its `_key_free` runs, and the handles built with a preloaded
    /// count report it. The zeroization counter is process-global, so the
    /// test runs in a process of its own.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn every_key_handle_free_wipes_its_schedule_once() {
        isolated(
            "aes::tests::every_key_handle_free_wipes_its_schedule_once",
            || {
                setup();
                let k = KEY.as_ptr();
                // SAFETY: `pin_free_wipes_schedule` calls the first closure
                // with the address of its own local, which receives the
                // handle of a key of the 32 bytes at `k`, and the last one
                // once, with that live handle, which it does not use again.
                pin_free_wipes_schedule(
                    "gcm",
                    |o| unsafe { oxi_aes_gcm_key_new(k, 32, o) },
                    |h| assert_eq!(gcm_count(h), 0),
                    |h| unsafe { oxi_aes_gcm_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "gcm with count",
                    |o| unsafe { oxi_aes_gcm_key_new_with_count(k, 32, 7, o) },
                    |h| assert_eq!(gcm_count(h), 7),
                    |h| unsafe { oxi_aes_gcm_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "gcm with limit",
                    |o| unsafe { oxi_aes_gcm_key_new_with_limit(k, 32, 3, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_gcm_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "ccm",
                    |o| unsafe { oxi_aes_ccm_key_new(k, 32, 16, o) },
                    |h| assert_eq!(ccm_count(h), 0),
                    |h| unsafe { oxi_aes_ccm_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "ccm with count",
                    |o| unsafe { oxi_aes_ccm_key_new_with_count(k, 32, 16, 9, o) },
                    |h| assert_eq!(ccm_count(h), 9),
                    |h| unsafe { oxi_aes_ccm_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "cbc",
                    |o| unsafe { oxi_aes_cbc_key_new(k, 32, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_cbc_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "ctr",
                    |o| unsafe { oxi_aes_ctr_key_new(k, 32, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_ctr_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "kw",
                    |o| unsafe { oxi_aes_kw_key_new(k, 32, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_kw_key_free(h) },
                );
                // SAFETY: as for the first key.
                pin_free_wipes_schedule(
                    "cmac",
                    |o| unsafe { oxi_aes_cmac_key_new(k, 32, 16, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_cmac_key_free(h) },
                );
                // SAFETY: as for the first key, with the 64 bytes of
                // `XTS_KEY`.
                pin_free_wipes(
                    2,
                    "xts",
                    |o| unsafe { oxi_aes_xts_key_new(XTS_KEY.as_ptr(), 64, 16, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_xts_key_free(h) },
                );
                // SAFETY: as for the first key, with the IV value read from
                // the start of the key. A record key clears itself before its
                // schedule drops, which zeroizes the schedule twice.
                pin_free_wipes(
                    2,
                    "tls13",
                    |o| unsafe { oxi_aes_tls13_seal_key_new(k, 32, k, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_tls13_key_free(h) },
                );
                // SAFETY: as for the TLS 1.3 key, with a salt.
                pin_free_wipes(
                    2,
                    "tls12",
                    |o| unsafe { oxi_aes_tls12_open_key_new(k, 32, k, o) },
                    |_| {},
                    |h| unsafe { oxi_aes_tls12_key_free(h) },
                );
            },
        );
    }

    /// A CMAC derivation that fails after the schedule is expanded, here a
    /// module error injected between the expansion and the subkey
    /// derivation, returns 1 after writing key material: the schedule is
    /// zeroized four times, twice before the expansion (by the CMAC key's
    /// setter and by the AES key's), once when the failure leaves the key
    /// empty and once when the key is dropped. The allocation is zeroized
    /// and released, and `*out` is unchanged. The error state is permanent,
    /// so the test runs in a process of its own.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn cmac_key_new_derive_failure_wipes_and_releases() {
        isolated(
            "aes::tests::cmac_key_new_derive_failure_wipes_and_releases",
            || {
                use oxicrypt_aes::seam::schedule_wipes;
                setup();
                let (allocs, freed, wiped) = (
                    handle::LIVE_KEY_ALLOCS.get(),
                    crate::rbg::WIPED_AND_FREED.get(),
                    schedule_wipes(),
                );
                let mut out = ptr::dangling_mut::<OxiAesCmacKey>();
                oxicrypt_cmac::seam::error_after_next_expansion();
                // SAFETY: `KEY` is 32 bytes and `out` is a writable local.
                let rc = unsafe { oxi_aes_cmac_key_new(KEY.as_ptr(), 32, 16, &raw mut out) };
                assert_eq!(rc, R::NotOperational as c_int);
                assert_eq!(out, ptr::dangling_mut());
                assert_eq!(schedule_wipes() - wiped, 4);
                assert_eq!(crate::rbg::WIPED_AND_FREED.get() - freed, 1);
                assert_eq!(crate::rbg::last_freed_bytes_zero(), 1);
                assert_eq!(handle::LIVE_KEY_ALLOCS.get(), allocs);
            },
        );
    }

    /// Requires a CCM open of `len` bytes to return 22, write nothing and
    /// charge the count the same amount for a nonce of each length of
    /// `malformed`, which the open cannot accept with `len`, as for one of
    /// `well_formed` bytes, for which only the tag is wrong.
    fn pin_charged_as_a_wrong_tag(len: usize, well_formed: usize, malformed: &[usize]) {
        let ccm = ccm_key();
        let nonce = [0x1c_u8; 14];
        let tag = [0u8; 16];
        let ct = vec![0u8; len];
        let mut pt = vec![0xA5_u8; len];
        let mut charge = |nonce_len: usize| {
            assert!(nonce_len <= nonce.len());
            let before = ccm_count(ccm);
            // SAFETY: `ccm` is live; the nonce is within the 14 bytes of
            // `nonce`, `ct` and `pt` are `len` bytes each, and `tag` is the
            // key's 16. The associated data is NULL with length 0.
            let rc = unsafe {
                oxi_aes_ccm_open(
                    ccm,
                    nonce.as_ptr(),
                    nonce_len,
                    ptr::null(),
                    0,
                    ct.as_ptr(),
                    ct.len(),
                    tag.as_ptr(),
                    pt.as_mut_ptr(),
                )
            };
            assert_eq!(rc, MISMATCH, "{nonce_len}");
            ccm_count(ccm).checked_sub(before).unwrap()
        };
        let wrong_tag = charge(well_formed);
        // The payload is formatted into blocks of 16 bytes.
        assert!(wrong_tag > len.div_ceil(16) as u64);
        for &nonce_len in malformed {
            assert_eq!(charge(nonce_len), wrong_tag, "{nonce_len}");
        }
        assert!(pt.iter().all(|&b| b == 0xA5));
        // SAFETY: `ccm` is live and is not used again.
        unsafe { oxi_aes_ccm_key_free(ccm) };
    }

    /// A CCM open whose `ct_len` the nonce's length field cannot represent
    /// returns 22 and charges the count what a wrong tag over the same
    /// length charges under a nonce whose length field can.
    #[test]
    fn ccm_open_unrepresentable_length_returns_22_charged_as_a_wrong_tag() {
        setup();
        pin_charged_as_a_wrong_tag(0x1_0000, 12, &[13]);
    }

    /// A CCM open whose nonce is one byte too short or too long does the
    /// same, over a short ciphertext.
    #[test]
    fn ccm_open_bad_nonce_length_returns_22_charged_as_a_wrong_tag() {
        setup();
        pin_charged_as_a_wrong_tag(20, 13, &[6, 14]);
    }

    /// A handle of another mode is refused with 5 by a symbol of each mode
    /// not covered by `key_handle_kind_checked`, and the symbol's own
    /// handle is accepted.
    #[test]
    fn foreign_kind_refused_by_every_mode() {
        setup();
        let (gcm, ccm, cbc, kw, cmac) = (gcm_key(), ccm_key(), cbc_key(), kw_key(), cmac_key());
        let mut ctr = ptr::null_mut();
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `ctr` is a writable local.
            unsafe { oxi_aes_ctr_key_new(KEY.as_ptr(), 32, &raw mut ctr) },
            OK
        );
        let block = [0x11_u8; 32];
        let mut out = [0u8; 40];
        // SAFETY: the closure is called with live key handles only, one of
        // them another mode's, whose kind is refused before a typed access.
        // The counter block and the input are 16 of the 32 bytes of `block`,
        // and `out` is 40.
        let ctr_rc = |key: *const OxiAesCtrKey, out: &mut [u8; 40]| unsafe {
            oxi_aes_ctr(key, block.as_ptr(), block.as_ptr(), 16, out.as_mut_ptr())
        };
        assert_eq!(ctr_rc(cbc.cast(), &mut out), INVALID, "ctr");
        assert_eq!(ctr_rc(ctr, &mut out), OK);
        let xts = xts_key();
        // SAFETY: as for `ctr_rc`: the data unit number is 16 and the data
        // unit 20 of the 32 bytes of `block`.
        let xts_rc = |key: *const OxiAesXtsKey, out: &mut [u8; 40]| unsafe {
            oxi_aes_xts_encrypt(key, block.as_ptr(), block.as_ptr(), 20, out.as_mut_ptr())
        };
        assert_eq!(xts_rc(ctr.cast(), &mut out), INVALID, "xts");
        assert_eq!(xts_rc(xts, &mut out), OK);
        // SAFETY: as for `xts_rc`.
        let xts_open = |key: *const OxiAesXtsKey, out: &mut [u8; 40]| unsafe {
            oxi_aes_xts_decrypt(key, block.as_ptr(), block.as_ptr(), 20, out.as_mut_ptr())
        };
        assert_eq!(xts_open(ctr.cast(), &mut out), INVALID, "xts decrypt");
        assert_eq!(xts_open(xts, &mut out), OK);
        assert_eq!(ctr_rc(xts.cast(), &mut out), INVALID, "ctr of xts");
        // SAFETY: as for `ctr_rc`: the input is the 32 bytes of `block`, and
        // `out` is the 40 of its wrapped form.
        let kw_rc = |key: *const OxiAesKwKey, out: &mut [u8; 40]| unsafe {
            oxi_aes_kw_wrap(key, block.as_ptr(), 32, out.as_mut_ptr())
        };
        assert_eq!(kw_rc(ctr.cast(), &mut out), INVALID, "kw");
        assert_eq!(kw_rc(kw, &mut out), OK);
        let mut n = 0usize;
        // SAFETY: as for `ctr_rc`: the input is 20 of the 32 bytes of
        // `block`, `out` is the 40 of the capacity given, and `n` is
        // writable.
        let padded_wrap = |key: *const OxiAesKwKey, out: &mut [u8; 40], n: &mut usize| unsafe {
            oxi_aes_kwp_wrap(key, block.as_ptr(), 20, out.as_mut_ptr(), 40, n)
        };
        assert_eq!(padded_wrap(cmac.cast(), &mut out, &mut n), INVALID, "kwp");
        assert_eq!(padded_wrap(kw, &mut out, &mut n), OK);
        let d = drbg();
        let mut ct = [0u8; 16];
        assert_eq!(seal(ccm.cast(), d, &block[..16], &mut ct), INVALID, "gcm");
        assert_eq!(seal(gcm, d, &block[..16], &mut ct), OK);
        let mut pt = [0xA5_u8; 20];
        // SAFETY: as for `ctr_rc`: the nonce, the ciphertext and the tag are
        // 13, 20 and 16 of the 32 bytes of `block`, and `pt` is 20. The
        // associated data is NULL with length 0.
        let ccm_rc = |key: *const OxiAesCcmKey, pt: &mut [u8; 20]| unsafe {
            oxi_aes_ccm_open(
                key,
                block.as_ptr(),
                13,
                ptr::null(),
                0,
                block.as_ptr(),
                20,
                block.as_ptr(),
                pt.as_mut_ptr(),
            )
        };
        assert_eq!(ccm_rc(gcm.cast(), &mut pt), INVALID, "ccm");
        assert_eq!(
            ccm_rc(ccm, &mut pt),
            MISMATCH,
            "the control reaches the tag check"
        );
        // SAFETY: each handle is live, is freed once by its own kind's
        // function and is not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
            oxi_aes_ccm_key_free(ccm);
            oxi_aes_cbc_key_free(cbc);
            oxi_aes_ctr_key_free(ctr);
            oxi_aes_kw_key_free(kw);
            oxi_aes_cmac_key_free(cmac);
            oxi_aes_xts_key_free(xts);
        }
    }

    /// CBC in either direction refuses `out = in + 16` and an `out` over
    /// `iv` with 5 and nothing written; disjoint buffers succeed.
    #[test]
    fn cbc_overlaps_refused() {
        type CbcOp = unsafe extern "C" fn(
            *const OxiAesCbcKey,
            *const u8,
            *const u8,
            usize,
            *mut u8,
        ) -> c_int;
        setup();
        let cbc = cbc_key();
        let ops: [(CbcOp, &str); 2] = [
            (oxi_aes_cbc_encrypt, "encrypt"),
            (oxi_aes_cbc_decrypt, "decrypt"),
        ];
        let iv = [0u8; 16];
        let input = [0x44_u8; 32];
        for (op, name) in ops {
            let mut buf = [0x33_u8; 64];
            let base = buf.as_mut_ptr();
            // SAFETY: `cbc` is live and `iv` is 16 bytes; the input and the
            // output are 32 bytes each inside the 64 of `buf`, and their
            // overlap is refused before either is accessed.
            let rc = unsafe { op(cbc, iv.as_ptr(), base, 32, base.add(16)) };
            assert_eq!(rc, INVALID, "{name}: out = in + 16");
            // SAFETY: as above, with the 16-byte IV and the output inside
            // `buf`; `input` is 32 bytes.
            let rc = unsafe { op(cbc, base, input.as_ptr(), 32, base.add(8)) };
            assert_eq!(rc, INVALID, "{name}: out over iv");
            assert_eq!(buf, [0x33; 64]);
            let mut out = [0u8; 32];
            // SAFETY: `cbc` is live, `iv` is 16 bytes, and `input` and `out`
            // are 32 bytes each.
            let rc = unsafe { op(cbc, iv.as_ptr(), input.as_ptr(), 32, out.as_mut_ptr()) };
            assert_eq!(rc, OK, "{name}: the control");
        }
        // SAFETY: `cbc` is live and is not used again.
        unsafe { oxi_aes_cbc_key_free(cbc) };
    }

    /// A GCM seal refuses with 5 each overlapping output pair named below,
    /// before the count is spent; disjoint buffers succeed.
    #[test]
    fn gcm_seal_output_overlaps_refused() {
        setup();
        let gcm = gcm_key();
        let d = drbg();
        let pt = [0x42_u8; 16];
        let mut buf = [0u8; 64];
        let base = buf.as_mut_ptr();
        let (mut ct, mut iv, mut tag) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        // SAFETY: `gcm` and `d` are live and used by this thread only. The
        // closure is called with ranges of 16, 16, 12 and 16 bytes inside
        // local arrays; those that overlap are refused before any is
        // accessed. The associated data is NULL with length 0.
        let seal_at = |pt: *const u8, ct: *mut u8, iv: *mut u8, tag: *mut u8| unsafe {
            oxi_aes_gcm_seal(gcm, d, ptr::null(), 0, pt, 16, ct, iv, tag)
        };
        // SAFETY: offsets 8 and 10 are inside the 64 bytes of `buf`.
        unsafe {
            let rc = seal_at(pt.as_ptr(), ct.as_mut_ptr(), base, base.add(8));
            assert_eq!(rc, INVALID, "tag_out over iv_out");
            let rc = seal_at(pt.as_ptr(), base, base.add(10), tag.as_mut_ptr());
            assert_eq!(rc, INVALID, "iv_out over ct");
            let rc = seal_at(base, base.add(8), iv.as_mut_ptr(), tag.as_mut_ptr());
            assert_eq!(rc, INVALID, "ct over pt");
        }
        assert_eq!(buf, [0u8; 64]);
        assert_eq!(gcm_count(gcm), 0);
        let rc = seal_at(
            pt.as_ptr(),
            ct.as_mut_ptr(),
            iv.as_mut_ptr(),
            tag.as_mut_ptr(),
        );
        assert_eq!(rc, OK, "the control");
        // SAFETY: both handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
        }
    }

    /// A NULL `aad` with an `aad_len` of 1 on a GCM seal returns 5, and a
    /// NULL `written` on a KWP wrap returns 10.
    #[test]
    fn null_aad_returns_5_and_null_written_10() {
        setup();
        let gcm = gcm_key();
        let d = drbg();
        let pt = [0x42_u8; 16];
        let (mut ct, mut iv, mut tag) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        let aad = [1u8; 1];
        // SAFETY: `gcm` and `d` are live and used by this thread only; `pt`,
        // `ct` and `tag` are 16 bytes and `iv` is 12. The associated data is
        // 1 readable byte, or a NULL refused before it is read.
        let mut seal_aad = |aad: *const u8, ct: &mut [u8; 16]| unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                aad,
                1,
                pt.as_ptr(),
                16,
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(seal_aad(ptr::null(), &mut ct), INVALID);
        assert_eq!(seal_aad(aad.as_ptr(), &mut ct), OK, "the control");
        let kw = kw_key();
        let mut out = [0u8; 32];
        let mut n = 0usize;
        // SAFETY: `kw` is live, `pt` is 16 bytes and `out` is the 32 of the
        // capacity given; `written` is a writable local, or a NULL refused
        // before it is written.
        let wrap = |written: *mut usize, out: &mut [u8; 32]| unsafe {
            oxi_aes_kwp_wrap(kw, pt.as_ptr(), 16, out.as_mut_ptr(), 32, written)
        };
        assert_eq!(wrap(ptr::null_mut(), &mut out), NULL);
        assert_eq!(out, [0u8; 32]);
        assert_eq!(wrap(&raw mut n, &mut out), OK, "the control");
        assert_eq!(n, 24);
        // SAFETY: each handle is live and is not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
            oxi_aes_kw_key_free(kw);
        }
    }

    /// A KW wrap in place, `out` sharing bytes with `pt`, is refused with
    /// 5 with nothing written; disjoint buffers succeed.
    #[test]
    fn kw_wrap_in_place_is_refused() {
        setup();
        let kw = kw_key();
        let mut buf = [0x5c_u8; 48];
        let base = buf.as_mut_ptr();
        // SAFETY: `kw` is live; the 32-byte input and the 40-byte output are
        // inside the 48 bytes of `buf`, and their overlap is refused before
        // either is accessed.
        let rc = unsafe { oxi_aes_kw_wrap(kw, base.add(8), 32, base) };
        assert_eq!(rc, INVALID);
        assert_eq!(buf, [0x5c; 48]);
        let mut out = [0u8; 40];
        // SAFETY: `kw` is live, the input is 32 of the 48 bytes of `buf`, and
        // `out` is the 40 of its wrapped form.
        let rc = unsafe { oxi_aes_kw_wrap(kw, buf.as_ptr(), 32, out.as_mut_ptr()) };
        assert_eq!(rc, OK, "the control");
        // SAFETY: `kw` is live and is not used again.
        unsafe { oxi_aes_kw_key_free(kw) };
    }

    /// A KWP unwrap of a valid wrap with `out_cap` one byte short of the
    /// unwrapped length returns 11 with `out` and `written` untouched.
    #[test]
    fn kwp_unwrap_out_cap_one_short_returns_11() {
        setup();
        let kw = kw_key();
        let secret = [0x5c_u8; 20];
        let (mut wrapped, mut n) = ([0u8; 32], 0usize);
        // SAFETY: `kw` is live, `secret` is 20 bytes, `wrapped` is the 32 of
        // the capacity given, and `n` is a writable local.
        let rc = unsafe {
            oxi_aes_kwp_wrap(
                kw,
                secret.as_ptr(),
                20,
                wrapped.as_mut_ptr(),
                32,
                &raw mut n,
            )
        };
        assert_eq!((rc, n), (OK, 32));
        let (mut out, mut written) = ([0xA5_u8; 24], 99usize);
        // SAFETY: `kw` is live, `wrapped` is 32 bytes, and `written` is a
        // writable local. The closure is called with a capacity below the 24
        // bytes of `out`.
        let mut unwrap = |cap: usize| unsafe {
            oxi_aes_kwp_unwrap(
                kw,
                wrapped.as_ptr(),
                32,
                out.as_mut_ptr(),
                cap,
                &raw mut written,
            )
        };
        assert_eq!(unwrap(19), R::BufferTooSmall as c_int);
        assert_eq!((out, written), ([0xA5; 24], 99));
        // SAFETY: as above, with a capacity of 20.
        let rc = unsafe {
            oxi_aes_kwp_unwrap(
                kw,
                wrapped.as_ptr(),
                32,
                out.as_mut_ptr(),
                20,
                &raw mut written,
            )
        };
        assert_eq!((rc, written), (OK, 20), "the control");
        assert_eq!(out[..20], secret);
        // SAFETY: `kw` is live and is not used again.
        unsafe { oxi_aes_kw_key_free(kw) };
    }

    /// A GCM open whose tag has one bit flipped returns 22 and leaves the
    /// plaintext buffer at its sentinel; the unflipped tag opens.
    #[test]
    fn gcm_open_flipped_tag_writes_nothing() {
        setup();
        let gcm = gcm_key();
        let d = drbg();
        let pt = [0x42_u8; 24];
        let (mut ct, mut iv, mut tag) = ([0u8; 24], [0u8; 12], [0u8; 16]);
        // SAFETY: `gcm` and `d` are live and used by this thread only; `pt`
        // and `ct` are 24 bytes, `iv` is 12 and `tag` is 16; the associated
        // data is NULL with length 0.
        let rc = unsafe {
            oxi_aes_gcm_seal(
                gcm,
                d,
                ptr::null(),
                0,
                pt.as_ptr(),
                24,
                ct.as_mut_ptr(),
                iv.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        assert_eq!(rc, OK);
        let mut back = [0xA5_u8; 24];
        // SAFETY: `gcm` is live while the closure is called; `iv` is 12
        // bytes, `ct` and `back` are 24 and `tag` is 16; the associated data
        // is NULL with length 0.
        let mut open = |tag: &[u8; 16]| unsafe {
            oxi_aes_gcm_open(
                gcm,
                iv.as_ptr(),
                ptr::null(),
                0,
                ct.as_ptr(),
                24,
                tag.as_ptr(),
                back.as_mut_ptr(),
            )
        };
        let mut flipped = tag;
        flipped[0] ^= 0x01;
        assert_eq!(open(&flipped), MISMATCH);
        assert_eq!(open(&tag), OK, "the control");
        let mut refused = [0xA5_u8; 24];
        // SAFETY: as above, with the 24 bytes of `refused`.
        let rc = unsafe {
            oxi_aes_gcm_open(
                gcm,
                iv.as_ptr(),
                ptr::null(),
                0,
                ct.as_ptr(),
                24,
                flipped.as_ptr(),
                refused.as_mut_ptr(),
            )
        };
        assert_eq!((rc, refused), (MISMATCH, [0xA5; 24]));
        assert_eq!(back, pt);
        // SAFETY: both handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(gcm);
        }
    }

    /// A CCM open whose tag does not verify charges the key's count.
    #[test]
    fn ccm_open_failed_decryption_charges_count() {
        setup();
        let ccm = ccm_key();
        let nonce = [0x1c_u8; 13];
        let ct = [0u8; 20];
        let tag = [0u8; 16];
        let before = ccm_count(ccm);
        assert_eq!(before, 0);
        assert_eq!(ccm_open(ccm, &nonce, &ct, &tag), (MISMATCH, true));
        assert!(
            ccm_count(ccm) > before,
            "a failed decryption was not counted"
        );
        // SAFETY: `ccm` is live and is not used again.
        unsafe { oxi_aes_ccm_key_free(ccm) };
    }

    /// A GCM limit of 2^32 is accepted and 2^32 + 1 refused; a count of
    /// 2^32 is accepted as an exhausted key, which seals nothing.
    #[test]
    fn gcm_limit_and_count_boundaries() {
        setup();
        let mut h = ptr::null_mut();
        // SAFETY: `KEY` is 32 bytes and `h` is a writable pointer.
        let new_with_limit = |limit: u64, h: &mut *mut OxiAesGcmKey| unsafe {
            oxi_aes_gcm_key_new_with_limit(KEY.as_ptr(), 32, limit, h)
        };
        assert_eq!(new_with_limit(1 << 32, &mut h), OK);
        // SAFETY: `h` is live and is overwritten before it is used again.
        unsafe { oxi_aes_gcm_key_free(h) };
        h = ptr::null_mut();
        assert_eq!(new_with_limit((1 << 32) + 1, &mut h), INVALID);
        assert!(h.is_null());
        assert_eq!(
            // SAFETY: `KEY` is 32 bytes and `h` is a writable local.
            unsafe { oxi_aes_gcm_key_new_with_count(KEY.as_ptr(), 32, 1 << 32, &raw mut h) },
            OK
        );
        assert_eq!(gcm_count(h), 1 << 32);
        let d = drbg();
        let mut ct = [0xA5_u8; 16];
        assert_eq!(seal(h, d, &[0x42; 16], &mut ct), R::KeyExhausted as c_int);
        assert_eq!(ct, [0xA5; 16]);
        // SAFETY: both handles are live and are not used again.
        unsafe {
            oxi_drbg_free(d);
            oxi_aes_gcm_key_free(h);
        }
    }
}
