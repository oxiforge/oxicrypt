//! C ABI for SHA-2, SHA-3, SHAKE and HMAC: a one-shot function for each
//! algorithm, and three opaque handle types, [`OxiHash`], [`OxiHmac`] and
//! [`OxiShake`], that take a message in parts.
//!
//! # Lifecycle
//!
//! ```c
//! OxiHash *h = NULL;
//! uint8_t digest[32];
//! if (oxi_sha256_new(&h) != 0) { /* handle error */ }
//! if (oxi_hash_update(h, part1, part1_len) != 0
//!     || oxi_hash_update(h, part2, part2_len) != 0
//!     || oxi_hash_finalize(h, digest, sizeof digest) != 0) { /* handle error */ }
//! oxi_hash_free(h);
//! ```
//!
//! A constructor fixes the algorithm of its handle. A handle computes one
//! digest, one MAC or one output string: there is no reset. Every `_free`
//! accepts NULL as a no-op. Freeing a handle twice, or while another call
//! uses it, is undefined behaviour.
//!
//! # Handles
//!
//! A handle is an allocation of this crate that begins with the 8-byte
//! header of the AES key handles: a kind, here the algorithm's `Service`
//! identifier, and a magic that names the handle type. Every function reads
//! the header through a pointer to the header type before it forms a
//! reference of the handle's type, and returns `InvalidInput = 5` for a
//! header that is not its type's. A `_free` given such a handle frees
//! nothing, and the handle stays live. After the header come the hold word,
//! the state word and the Rust object. Only the Rust object is module code.
//!
//! An HMAC key is absorbed into the two hash states where they lie in the
//! allocation, so no keyed state is moved. A handle that becomes finalized
//! has its object zeroized at that moment.
//!
//! # Check order
//!
//! Every function but the three `_free` functions checks in this order and
//! returns the first failure:
//!
//! 1. Its pointers, the NULL ones first. A NULL required pointer returns
//!    `NullPointer = 10` whatever the length: a handle, HMAC key bytes, a
//!    received MAC, every output, one of length 0 included, and the `out` of
//!    a constructor. Then `InvalidInput = 5` for a NULL data pointer with a
//!    non-zero length, a length above `isize::MAX`, a range that ends past
//!    the top of the address space, a handle whose header is not its type's,
//!    and an output or a handle that shares a byte with any other range of
//!    the call. An output counts at its stated capacity. In-place operation
//!    is therefore refused, and the key, the data and the received MAC of a
//!    one-shot verification, which has no output, may overlap.
//! 2. The module state: `NotOperational = 1`.
//! 3. The profile: `AlgorithmRestricted = 6`, from the one-shot functions
//!    and the constructors. A handle exists only for an algorithm the
//!    profile admits, and the profile does not change in a process.
//! 4. A handle that a call of another process held at `fork`:
//!    `InvalidInput = 5`.
//! 5. A handle another call of this process holds: `Busy = 32`.
//! 6. The arguments: `InvalidInput = 5` for an HMAC key under 14 or over
//!    65,536 bytes, a call on a finalized handle, an update after a squeeze,
//!    a received MAC whose length is not the handle's, and a message past its
//!    length bound; `BufferTooSmall = 11` for a capacity below the digest or
//!    MAC length; `OutputTooLong = 12` for a SHAKE request above 65,536 bytes.
//! 7. The operation: `Internal = 255` when no memory can be had for a staged
//!    SHAKE output, then the result, which for a verification is `Ok = 0` or
//!    `TagMismatch = 22`.
//!
//! No operation allocates before step 7. A constructor allocates its handle
//! between steps 2 and 3, so `Internal = 255` comes before its profile and
//! key-length codes. It reads the module state again before it writes
//! `*out`.
//!
//! The module can fail while a call runs. A constructor reads the state
//! again before step 3, and a one-shot HMAC, SHA-224 or SHA-256 function
//! before step 6, so `NotOperational = 1` can also come ahead of the codes
//! of those steps.
//!
//! # Outputs
//!
//! Each result is computed into a staging buffer of this crate, outside the
//! module boundary, and copied to the caller only after the module state is
//! read again. The staging buffer is zeroized on every path. On any failure
//! the caller's output and `*out` are as they were.
//!
//! A verification has no output and stages nothing. The module computes the
//! MAC, compares it with the received one and reads its state again before it
//! gives either answer, so the computed MAC never reaches this crate.

use crate::aes::{KEY_MAGIC, Null, OxiKeyHeader, Span, accepted, code, distinct, input, span};
use crate::ecc::ECDH_MAGIC;
use crate::error::OxiResult as R;
use crate::pq::admit;
use crate::rbg::{current_process, wipe_and_free, write_out};
use core::cell::UnsafeCell;
use core::ffi::c_int;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicU64, Ordering};
use oxicrypt_hmac::{
    BlockHash, Hmac, HmacSha3_224, HmacSha3_256, HmacSha3_384, HmacSha3_512, HmacSha256,
    HmacSha384, HmacSha512,
};
use oxicrypt_module::{
    Error, SelfTestStarted, Service, require_operational, require_operational_for_output,
    require_self_test_started_token,
};
use oxicrypt_sha::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use oxicrypt_sha::{
    Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256, sha3_224_into, sha3_256_into,
    sha3_384_into, sha3_512_into, sha224_into, sha256_into, sha384_into, sha512_224_into,
    sha512_256_into, sha512_into,
};
use oxicrypt_xof::{Shake128, Shake256, shake128_into, shake256_into};
use std::alloc::{Layout, alloc};

/// The longest output one SHAKE call serves, and so the largest staging
/// buffer. Further squeezes of a handle continue its output.
const MAX_SHAKE_REQUEST: usize = 65_536;

/// The longest digest or MAC of the handle types.
const MAX_DIGEST: usize = 64;

/// Opaque hash handle: one of the ten SHA-2 and SHA-3 digests, fixed by the
/// constructor, over a message taken in parts. Built by an `oxi_sha*_new`
/// function, released by [`oxi_hash_free`], and refused with
/// `InvalidInput = 5` by the functions of the HMAC, SHAKE, AES key and ECDH
/// key handles. No other function checks for it.
///
/// Several threads may call [`oxi_hash_update`] and [`oxi_hash_finalize`]
/// with the same handle: one call at a time holds it, and a call that finds
/// it held returns `Busy = 32` and changes nothing. A handle no call held at
/// a `fork` works in the child as in the parent, each continuing the same
/// message. One a thread of the parent held is refused in the child with
/// `InvalidInput = 5`, and the child frees it. A process id reused after the
/// parent exits is not detected, and neither is a child in another process-id
/// namespace that has its parent's id.
pub struct OxiHash {
    _opaque: [u8; 0],
}

/// Opaque HMAC handle: one of seven HMAC functions, fixed by the constructor,
/// keyed, over a message taken in parts. Built by an `oxi_hmac_sha*_new`
/// function, released by [`oxi_hmac_free`], and refused with
/// `InvalidInput = 5` by the functions of the hash, SHAKE, AES key and ECDH
/// key handles. No other function checks for it.
///
/// Threads and `fork` are as for [`OxiHash`].
pub struct OxiHmac {
    _opaque: [u8; 0],
}

/// Opaque SHAKE handle: SHAKE128 or SHAKE256, fixed by the constructor, over
/// a message taken in parts, whose output is read in parts. Built by
/// [`oxi_shake128_new`] or [`oxi_shake256_new`], released by
/// [`oxi_shake_free`], and refused with `InvalidInput = 5` by the functions
/// of the hash, HMAC, AES key and ECDH key handles. No other function checks
/// for it.
///
/// Threads and `fork` are as for [`OxiHash`].
pub struct OxiShake {
    _opaque: [u8; 0],
}

// ── Handle layout ────────────────────────────────────────────────────

/// What a call on a handle finds it in, beside the object itself.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum State {
    /// The object absorbs.
    Live,
    /// An [`OxiShake`] whose output has begun.
    Squeezing,
    /// The object is zeroized, and only the `_free` function accepts the
    /// handle.
    Finalized,
}

/// The start of every handle's allocation, whatever its type.
#[repr(C)]
struct Front {
    header: OxiKeyHeader,
    /// 0 while no call holds the handle, otherwise the id of the process
    /// whose call holds it.
    holder: AtomicU64,
}

/// What the call that holds a handle reaches.
#[repr(C)]
struct Body<F> {
    state: State,
    /// `None` only inside a constructor, before the object is built.
    object: Option<F>,
}

/// A handle's allocation.
#[repr(C)]
struct Handle<F> {
    front: Front,
    body: UnsafeCell<Body<F>>,
}

/// The Rust objects of one handle type.
trait Family {
    /// The C handle type.
    type Handle;
    /// The magic of the type's handles.
    const MAGIC: u32;
    /// The kinds of the type's handles.
    const KINDS: &'static [u32];

    /// The object's `update`.
    fn absorb(&mut self, data: &[u8]);
}

/// The objects whose output is a digest or a MAC.
trait Digests: Family {
    /// The digest or MAC length.
    fn digest_len(&self) -> usize;

    /// Writes the digest or MAC to the start of `out` and leaves the object
    /// zeroized, whether it succeeds or not.
    fn digest_in_place(
        &mut self,
        started: &SelfTestStarted,
        out: &mut [u8; MAX_DIGEST],
    ) -> Result<(), Error>;
}

macro_rules! family {
    ($(#[$doc:meta])* $family:ident: $handle:ident, $magic:literal; $($variant:ident($object:ty),)*) => {
        $(#[$doc])*
        enum $family {
            $($variant($object),)*
        }

        impl Family for $family {
            type Handle = $handle;
            const MAGIC: u32 = $magic;
            const KINDS: &'static [u32] = &[$(Service::$variant as u32),*];

            fn absorb(&mut self, data: &[u8]) {
                match self {
                    $(Self::$variant(object) => object.update(data),)*
                }
            }
        }

        const _: () = assert!(distinct($family::KINDS), "two objects share a header kind");
        const _: () = assert!(core::mem::offset_of!(Handle<$family>, front) == 0);
    };
}

macro_rules! digests {
    ($family:ident: $($variant:ident $len:literal,)*) => {
        impl Digests for $family {
            fn digest_len(&self) -> usize {
                match self {
                    $(Self::$variant(_) => $len,)*
                }
            }

            fn digest_in_place(
                &mut self,
                started: &SelfTestStarted,
                out: &mut [u8; MAX_DIGEST],
            ) -> Result<(), Error> {
                match self {
                    $(Self::$variant(object) => {
                        let (out, _) = out.split_first_chunk_mut().ok_or(Error::InvalidInput)?;
                        object.finalize_in_place(started, out)
                    })*
                }
            }
        }
    };
}

family! {
    /// The object of an [`OxiHash`].
    Digest: OxiHash, 0x4F58_4853;
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha512_224(Sha512_224),
    Sha512_256(Sha512_256),
    Sha3_224(Sha3_224),
    Sha3_256(Sha3_256),
    Sha3_384(Sha3_384),
    Sha3_512(Sha3_512),
}

digests! {
    Digest:
    Sha224 28,
    Sha256 32,
    Sha384 48,
    Sha512 64,
    Sha512_224 28,
    Sha512_256 32,
    Sha3_224 28,
    Sha3_256 32,
    Sha3_384 48,
    Sha3_512 64,
}

family! {
    /// The object of an [`OxiHmac`].
    Mac: OxiHmac, 0x4F58_484D;
    HmacSha256(HmacSha256),
    HmacSha384(HmacSha384),
    HmacSha512(HmacSha512),
    HmacSha3_224(HmacSha3_224),
    HmacSha3_256(HmacSha3_256),
    HmacSha3_384(HmacSha3_384),
    HmacSha3_512(HmacSha3_512),
}

digests! {
    Mac:
    HmacSha256 32,
    HmacSha384 48,
    HmacSha512 64,
    HmacSha3_224 28,
    HmacSha3_256 32,
    HmacSha3_384 48,
    HmacSha3_512 64,
}

impl Mac {
    /// Keys an unkeyed object where it lies.
    fn set_key(&mut self, key: &[u8]) -> Result<(), Error> {
        match self {
            Self::HmacSha256(mac) => mac.set_key(key),
            Self::HmacSha384(mac) => mac.set_key(key),
            Self::HmacSha512(mac) => mac.set_key(key),
            Self::HmacSha3_224(mac) => mac.set_key(key),
            Self::HmacSha3_256(mac) => mac.set_key(key),
            Self::HmacSha3_384(mac) => mac.set_key(key),
            Self::HmacSha3_512(mac) => mac.set_key(key),
        }
    }

    /// Verifies `received`, which is of the object's MAC length, and leaves
    /// the object zeroized, whatever the answer. The object is as it was, and
    /// the answer `InvalidInput`, when `received` is of another length.
    fn verify_in_place(&mut self, received: &[u8]) -> Result<(), R> {
        fn answer<H: BlockHash<B, L>, const B: usize, const L: usize>(
            mac: &mut Hmac<H, B, L>,
            received: &[u8],
        ) -> Result<(), R> {
            let received = received.try_into().map_err(|_| R::InvalidInput)?;
            mac.verify_in_place(received).map_err(R::from)
        }
        match self {
            Self::HmacSha256(mac) => answer(mac, received),
            Self::HmacSha384(mac) => answer(mac, received),
            Self::HmacSha512(mac) => answer(mac, received),
            Self::HmacSha3_224(mac) => answer(mac, received),
            Self::HmacSha3_256(mac) => answer(mac, received),
            Self::HmacSha3_384(mac) => answer(mac, received),
            Self::HmacSha3_512(mac) => answer(mac, received),
        }
    }
}

family! {
    /// The object of an [`OxiShake`].
    Xof: OxiShake, 0x4F58_5846;
    Shake128(Shake128),
    Shake256(Shake256),
}

impl Xof {
    /// Ends the message.
    fn pad(&mut self) {
        match self {
            Self::Shake128(xof) => xof.finalize(),
            Self::Shake256(xof) => xof.finalize(),
        }
    }

    fn squeeze(&mut self, out: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::Shake128(xof) => xof.squeeze(out),
            Self::Shake256(xof) => xof.squeeze(out),
        }
    }
}

const _: () = assert!(
    distinct(&[Digest::MAGIC, Mac::MAGIC, Xof::MAGIC, KEY_MAGIC, ECDH_MAGIC]),
    "two handle types share a magic"
);

/// Whether `header` is one a handle of `F`'s type carries.
fn is_header_of<F: Family>(header: OxiKeyHeader) -> bool {
    header.magic == F::MAGIC && F::KINDS.contains(&header.kind)
}

// ── Test seams ───────────────────────────────────────────────────────

/// A point inside a call at which a unit test can fail the module.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Checkpoint {
    /// In a constructor, after the allocation and before the object is built
    /// or keyed.
    Allocated,
    /// In a constructor, after the object is built or keyed and before the
    /// module state is read again.
    Built,
    /// In an output function, after the result is staged and before the
    /// module state is read again.
    Staged,
}

#[cfg(test)]
thread_local! {
    /// The checkpoint at which the next call of this thread that reaches it
    /// enters the module's error state. Reaching it clears it.
    static FAIL_AT: core::cell::Cell<Option<Checkpoint>> = const { core::cell::Cell::new(None) };

    /// The staging buffers of this thread that dropped and then read as all
    /// zero.
    pub(crate) static STAGING_WIPED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };

    /// The address of the object the last HMAC constructor of this thread
    /// keyed, or 0.
    static KEYED_AT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Marks `at` in a call.
#[cfg(test)]
fn reach(at: Checkpoint) {
    if FAIL_AT.get() == Some(at) {
        FAIL_AT.set(None);
        oxicrypt_module::enter_error_state("simulated fault");
    }
}

// ── Shared bodies ────────────────────────────────────────────────────

/// A staging buffer of this crate, outside the module boundary, zeroized when
/// it drops.
pub(crate) struct Staging<B: AsMut<[u8]>>(pub(crate) B);

impl Staging<Vec<u8>> {
    /// `len` zero bytes, or `Internal` when no memory can be had.
    pub(crate) fn of(len: usize) -> Result<Self, R> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| R::Internal)?;
        bytes.resize(len, 0);
        Ok(Self(bytes))
    }
}

impl core::ops::Deref for Staging<Vec<u8>> {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl core::ops::DerefMut for Staging<Vec<u8>> {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl<B: AsMut<[u8]>> Drop for Staging<B> {
    fn drop(&mut self) {
        let bytes = self.0.as_mut();
        oxicrypt_zeroize::zeroize(bytes);
        #[cfg(test)]
        if bytes.iter().all(|b| *b == 0) {
            STAGING_WIPED.set(STAGING_WIPED.get().saturating_add(1));
        }
    }
}

/// The ranges of a one-shot function without a key.
fn one_shot_spans(
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
    out_len: usize,
) -> [Result<Span, R>; 2] {
    [
        span(data_ptr, data_len, false, Null::Optional),
        span(out, out_len, true, Null::Required),
    ]
}

/// The ranges of a one-shot HMAC function: the key, the data, the output.
fn keyed_spans(
    (key_ptr, key_len): (*const u8, usize),
    (data_ptr, data_len): (*const u8, usize),
    out: *mut u8,
    out_len: usize,
) -> [Result<Span, R>; 3] {
    [
        span(key_ptr, key_len, false, Null::Required),
        span(data_ptr, data_len, false, Null::Optional),
        span(out, out_len, true, Null::Required),
    ]
}

/// The ranges of a one-shot HMAC verification: the key, the data, the
/// received MAC. All three are read, so they may share bytes.
fn verify_spans(
    (key_ptr, key_len): (*const u8, usize),
    (data_ptr, data_len): (*const u8, usize),
    mac: *const u8,
    mac_len: usize,
) -> [Result<Span, R>; 3] {
    [
        span(key_ptr, key_len, false, Null::Required),
        span(data_ptr, data_len, false, Null::Optional),
        span(mac, mac_len, false, Null::Required),
    ]
}

/// The pointer a constructor writes its handle to.
fn slot_span<T>(out: *mut *mut T) -> Result<Span, R> {
    span(out, size_of::<*mut T>(), true, Null::Required)
}

/// The ranges of a constructor without a key.
fn plain_new_spans<T>(out: *mut *mut T) -> [Result<Span, R>; 1] {
    [slot_span(out)]
}

/// The ranges of an HMAC constructor: the key, and then `out`.
fn mac_new_spans(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> [Result<Span, R>; 2] {
    [
        span(key_ptr, key_len, false, Null::Required),
        slot_span(out),
    ]
}

/// The memory of a handle, which counts as writable since every call takes
/// its hold, and then the caller's data.
fn update_spans<F: Family>(
    h: *const F::Handle,
    data_ptr: *const u8,
    data_len: usize,
) -> [Result<Span, R>; 2] {
    [
        span(h, size_of::<Handle<F>>(), true, Null::Required),
        span(data_ptr, data_len, false, Null::Optional),
    ]
}

/// The memory of a handle, as for [`update_spans`], and then the caller's
/// output at its stated capacity.
fn output_spans<F: Family>(
    h: *const F::Handle,
    out: *mut u8,
    out_cap: usize,
) -> [Result<Span, R>; 2] {
    [
        span(h, size_of::<Handle<F>>(), true, Null::Required),
        span(out, out_cap, true, Null::Required),
    ]
}

/// The memory of an HMAC handle, as for [`update_spans`], and then the
/// received MAC at its stated length.
fn received_spans(h: *const OxiHmac, mac: *const u8, mac_len: usize) -> [Result<Span, R>; 2] {
    [
        span(h, size_of::<Handle<Mac>>(), true, Null::Required),
        span(mac, mac_len, false, Null::Required),
    ]
}

/// The handle at `h`, or the code step 1 of the check order gives it:
/// `NullPointer` for NULL, `InvalidInput` for a header that is not `F`'s.
///
/// # Safety
///
/// `h` must be NULL or a live handle that starts with an [`OxiKeyHeader`]:
/// one of this file, an AES key handle or an ECDH key handle.
unsafe fn handle_of<'a, F: Family>(h: *const F::Handle) -> Result<&'a Handle<F>, R> {
    if h.is_null() {
        return Err(R::NullPointer);
    }
    // SAFETY: `h` was checked non-NULL above and is a live handle by
    // contract, which begins with an 8-byte `OxiKeyHeader` at offset 0
    // whatever its type, so the read stays inside the allocation.
    let header = unsafe { h.cast::<OxiKeyHeader>().read() };
    if !is_header_of::<F>(header) {
        return Err(R::InvalidInput);
    }
    // SAFETY: only `new_handle::<F>` writes a header with `F`'s magic, at
    // offset 0 of a `Handle<F>` allocation, so `h` points to a live one.
    // Calls that share it reach its body only through a hold.
    Ok(unsafe { &*h.cast::<Handle<F>>() })
}

/// Step 2 of the check order. Returns the [`SelfTestStarted`] that the
/// in-place finalize functions of the hash and HMAC crates take.
fn operational() -> Result<SelfTestStarted, R> {
    require_operational().map_err(R::from)?;
    require_self_test_started_token().map_err(R::from)
}

/// A hold on a handle, released when dropped.
struct Held<'a, F> {
    handle: &'a Handle<F>,
}

impl<F> Held<'_, F> {
    /// The state and the object. The references live no longer than this
    /// hold.
    fn parts(&mut self) -> Result<(&mut State, &mut F), R> {
        // SAFETY: this hold was taken by a successful compare-and-exchange
        // of the hold word from 0, so no other reference into the body
        // exists until it is dropped, and the returned borrow is tied to
        // `&mut self`.
        let body = unsafe { &mut *self.handle.body.get() };
        let object = body.object.as_mut().ok_or(R::Internal)?;
        Ok((&mut body.state, object))
    }
}

impl<F> Drop for Held<'_, F> {
    fn drop(&mut self) {
        self.handle.front.holder.store(0, Ordering::Release);
    }
}

/// Steps 4 and 5 of the check order: `InvalidInput` for a handle a call of
/// another process held at `fork`, then the hold, or `Busy`.
fn enter<F>(handle: &Handle<F>) -> Result<Held<'_, F>, R> {
    let current = current_process();
    let holder = &handle.front.holder;
    let found = holder.load(Ordering::Acquire);
    if found != 0 && found != current {
        return Err(R::InvalidInput);
    }
    holder
        .compare_exchange(0, current, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| R::Busy)?;
    Ok(Held { handle })
}

/// Takes (`on` non-zero) or releases the hold on a handle of this file, as a
/// call in progress on another thread of this process would.
///
/// # Safety
///
/// `h` must be NULL or a live handle of this file that no call is using: a
/// release during a call would let a second call in beside it.
#[cfg(feature = "fault-injection")]
pub(crate) unsafe fn set_hold<T>(h: *mut T, on: c_int) {
    if h.is_null() {
        return;
    }
    // SAFETY: `h` is a live handle by contract, which begins with a `Front`
    // whatever its type; only its atomic is touched.
    let front = unsafe { &*h.cast::<Front>() };
    let holder = if on != 0 { current_process() } else { 0 };
    front.holder.store(holder, Ordering::SeqCst);
}

/// A one-shot digest function of `N` bytes, over the into form `digest`.
///
/// # Safety
///
/// `data_ptr` must be NULL or valid for reads of `data_len` bytes, and `out`
/// NULL or valid for writes of `N` bytes.
unsafe fn digest_one_shot<const N: usize>(
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
    service: Service,
    digest: fn(&[u8], &mut [u8; N]) -> Result<(), Error>,
) -> Result<(), R> {
    accepted(Ok(()), one_shot_spans(data_ptr, data_len, out, N))?;
    admit(service)?;
    // SAFETY: the pair passed `accepted` above, is valid for reads by
    // contract, and shares no byte with `out`.
    let data = unsafe { input(data_ptr, data_len) };
    let mut staged = Staging([0u8; N]);
    digest(data, &mut staged.0).map_err(R::from)?;
    #[cfg(test)]
    reach(Checkpoint::Staged);
    // SAFETY: `out` was checked non-NULL, is valid for `N` bytes by contract,
    // and does not overlap the staging buffer, which is this call's own.
    unsafe { write_out(out, &staged.0) }
}

/// A one-shot HMAC function, over the constructor `new` of its type.
///
/// # Safety
///
/// `key` and `data`, each a pointer and its length, must be NULL or valid for
/// reads of that length, and `out` NULL or valid for writes of `L` bytes.
unsafe fn mac_one_shot<H: BlockHash<B, L>, const B: usize, const L: usize>(
    key: (*const u8, usize),
    data: (*const u8, usize),
    out: *mut u8,
    new: fn(&[u8]) -> Result<Hmac<H, B, L>, Error>,
) -> Result<(), R> {
    accepted(Ok(()), keyed_spans(key, data, out, L))?;
    admit(H::HMAC_SERVICE)?;
    // SAFETY: both pairs passed `accepted` above, are valid for reads by
    // contract, and share no byte with `out`.
    let (key, data) = unsafe { (input(key.0, key.1), input(data.0, data.1)) };
    let mut mac = new(key).map_err(R::from)?;
    mac.update(data);
    let mut staged = Staging([0u8; L]);
    mac.finalize_into(&mut staged.0).map_err(R::from)?;
    #[cfg(test)]
    reach(Checkpoint::Staged);
    // SAFETY: `out` was checked non-NULL, is valid for `L` bytes by contract,
    // and does not overlap the staging buffer, which is this call's own.
    unsafe { write_out(out, &staged.0) }
}

/// A one-shot HMAC verification, over the constructor `new` of its type. The
/// computed MAC and the comparison are inside the module.
///
/// # Safety
///
/// `key` and `data`, each a pointer and its length, must be NULL or valid for
/// reads of that length, and `received` NULL or valid for reads of `L` bytes.
unsafe fn mac_verify_one_shot<H: BlockHash<B, L>, const B: usize, const L: usize>(
    key: (*const u8, usize),
    data: (*const u8, usize),
    received: *const u8,
    new: fn(&[u8]) -> Result<Hmac<H, B, L>, Error>,
) -> Result<(), R> {
    accepted(Ok(()), verify_spans(key, data, received, L))?;
    admit(H::HMAC_SERVICE)?;
    // SAFETY: the three pairs passed `accepted` above and are valid for reads
    // by contract; the call writes to no range of the caller.
    let (key, data, received) = unsafe {
        (
            input(key.0, key.1),
            input(data.0, data.1),
            input(received, L),
        )
    };
    let received = received.try_into().map_err(|_| R::Internal)?;
    let mut mac = new(key).map_err(R::from)?;
    mac.update(data);
    mac.verify(received).map_err(R::from)
}

/// A one-shot SHAKE function, over the into form `shake`.
///
/// # Safety
///
/// `data_ptr` must be NULL or valid for reads of `data_len` bytes, and `out`
/// NULL or valid for writes of `out_len` bytes.
unsafe fn shake_one_shot(
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
    out_len: usize,
    service: Service,
    shake: fn(&[u8], &mut [u8]) -> Result<(), Error>,
) -> Result<(), R> {
    accepted(Ok(()), one_shot_spans(data_ptr, data_len, out, out_len))?;
    admit(service)?;
    if out_len > MAX_SHAKE_REQUEST {
        return Err(R::OutputTooLong);
    }
    let mut staged = Staging::of(out_len)?;
    // SAFETY: the pair passed `accepted` above, is valid for reads by
    // contract, and shares no byte with `out`.
    let data = unsafe { input(data_ptr, data_len) };
    shake(data, &mut staged.0).map_err(R::from)?;
    #[cfg(test)]
    reach(Checkpoint::Staged);
    // SAFETY: `out` was checked non-NULL, is valid for `out_len` bytes by
    // contract, and does not overlap the staging buffer, which is this
    // call's own allocation.
    unsafe { write_out(out, &staged.0) }
}

/// After steps 1 and 2 of the check order, allocates a `Handle<F>` holding
/// `object`, has `build` make or key the object where it lies in the
/// allocation, reads the module state again, and writes the handle to `out`.
/// On an error the object is dropped, the allocation is zeroized and
/// released, and `*out` is not written.
///
/// # Safety
///
/// `out` must be non-NULL and valid for a write of one pointer.
unsafe fn new_handle<F: Family>(
    out: *mut *mut F::Handle,
    service: Service,
    object: Option<F>,
    build: impl FnOnce(&mut Option<F>) -> Result<(), Error>,
) -> Result<(), R> {
    let layout = Layout::new::<Handle<F>>();
    // SAFETY: `Handle<F>` holds an 8-byte header, so the layout's size is not
    // zero.
    let raw = unsafe { alloc(layout) };
    if raw.is_null() {
        return Err(R::Internal);
    }
    #[allow(
        clippy::cast_ptr_alignment,
        reason = "the allocation was made with the layout of `Handle<F>`"
    )]
    let handle = raw.cast::<Handle<F>>();
    let front = Front {
        header: OxiKeyHeader {
            kind: service as u32,
            magic: F::MAGIC,
        },
        holder: AtomicU64::new(0),
    };
    let body = Body {
        state: State::Live,
        object,
    };
    // SAFETY: `handle` is the fresh non-NULL allocation made above with the
    // size and alignment of `Handle<F>`, so both field pointers are in
    // bounds, aligned and valid for a write, and the two writes initialise
    // the whole `Handle<F>` before a reference to its object is formed.
    let object = unsafe {
        addr_of_mut!((*handle).front).write(front);
        addr_of_mut!((*handle).body).write(UnsafeCell::new(body));
        &mut (*(*handle).body.get()).object
    };
    #[cfg(test)]
    reach(Checkpoint::Allocated);
    let outcome = build(object);
    #[cfg(test)]
    reach(Checkpoint::Built);
    if let Err(e) = outcome.and_then(|()| require_operational_for_output()) {
        // SAFETY: `handle` is a live `Handle<F>` in the allocation made with
        // that layout above; no other thread has seen it, the reference to
        // its object is not used again, and it is released once.
        unsafe { wipe_and_free(handle) };
        return Err(R::from(e));
    }
    // SAFETY: `out` is non-NULL and valid for a write of one pointer, by
    // contract.
    unsafe { *out = handle.cast::<F::Handle>() };
    Ok(())
}

/// A constructor without a key: steps 1 and 2, then the object from `new`,
/// which reads the module state and checks the profile.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
unsafe fn plain_new<F: Family>(
    out: *mut *mut F::Handle,
    service: Service,
    new: fn() -> Result<F, Error>,
) -> Result<(), R> {
    accepted(Ok(()), plain_new_spans(out))?;
    require_operational().map_err(R::from)?;
    let build = |object: &mut Option<F>| {
        *object = Some(new()?);
        Ok(())
    };
    // SAFETY: `out` was checked non-NULL above and is valid for a write of
    // one pointer by contract.
    unsafe { new_handle(out, service, None, build) }
}

/// An HMAC constructor: steps 1 and 2, then the unkeyed object `mac`, keyed
/// inside the allocation by its own `set_key`, which reads the module state
/// and checks the profile and the key length.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
unsafe fn mac_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
    service: Service,
    mac: Mac,
) -> Result<(), R> {
    accepted(Ok(()), mac_new_spans(key_ptr, key_len, out))?;
    require_operational().map_err(R::from)?;
    // SAFETY: the pair passed `accepted` above, is valid for reads by
    // contract, and shares no byte with `out`; the handle's allocation is
    // fresh, so it shares no byte with the key either.
    let key = unsafe { input(key_ptr, key_len) };
    let build = |object: &mut Option<Mac>| match object {
        Some(mac) => {
            #[cfg(test)]
            KEYED_AT.set(core::ptr::from_ref(mac).addr());
            mac.set_key(key)
        }
        None => Err(Error::InvalidInput),
    };
    // SAFETY: `out` was checked non-NULL above and is valid for a write of
    // one pointer by contract.
    unsafe { new_handle(out, service, Some(mac), build) }
}

/// The update function of a handle type.
///
/// # Safety
///
/// `h` must be as [`handle_of`] requires, and `data_ptr` NULL or valid for
/// reads of `data_len` bytes.
unsafe fn update<F: Family>(
    h: *mut F::Handle,
    data_ptr: *const u8,
    data_len: usize,
) -> Result<(), R> {
    // SAFETY: `h` is as `handle_of` requires, by contract.
    let handle = unsafe { handle_of::<F>(h) };
    let handle = accepted(handle, update_spans::<F>(h, data_ptr, data_len))?;
    require_operational().map_err(R::from)?;
    let mut held = enter(handle)?;
    let (state, object) = held.parts()?;
    if *state != State::Live {
        return Err(R::InvalidInput);
    }
    // SAFETY: the pair passed `accepted` above, is valid for reads by
    // contract, and shares no byte with the handle.
    object.absorb(unsafe { input(data_ptr, data_len) });
    Ok(())
}

/// The finalize function of the hash and HMAC handle types.
///
/// # Safety
///
/// `h` must be as [`handle_of`] requires, and `out` NULL or valid for writes
/// of `out_cap` bytes.
unsafe fn finalize<F: Digests>(h: *mut F::Handle, out: *mut u8, out_cap: usize) -> Result<(), R> {
    // SAFETY: `h` is as `handle_of` requires, by contract.
    let handle = unsafe { handle_of::<F>(h) };
    let handle = accepted(handle, output_spans::<F>(h, out, out_cap))?;
    let started = operational()?;
    let mut held = enter(handle)?;
    let (state, object) = held.parts()?;
    if *state != State::Live {
        return Err(R::InvalidInput);
    }
    let mut staged = Staging([0u8; MAX_DIGEST]);
    let len = object.digest_len();
    if out_cap < len {
        return Err(R::BufferTooSmall);
    }
    *state = State::Finalized;
    object
        .digest_in_place(&started, &mut staged.0)
        .map_err(R::from)?;
    let digest = staged.0.get(..len).ok_or(R::Internal)?;
    #[cfg(test)]
    reach(Checkpoint::Staged);
    // SAFETY: `out` was checked non-NULL, is valid for `out_cap` bytes, at
    // least `len`, by contract, and does not overlap the staging buffer,
    // which is this call's own.
    unsafe { write_out(out, digest) }
}

/// [`oxi_hmac_verify`]. The computed MAC and the comparison are inside the
/// module.
///
/// # Safety
///
/// `h` must be as [`handle_of`] requires, and `received` NULL or valid for
/// reads of `received_len` bytes.
unsafe fn verify(h: *mut OxiHmac, received: *const u8, received_len: usize) -> Result<(), R> {
    // SAFETY: `h` is as `handle_of` requires, by contract.
    let handle = unsafe { handle_of::<Mac>(h) };
    let handle = accepted(handle, received_spans(h, received, received_len))?;
    require_operational().map_err(R::from)?;
    let mut held = enter(handle)?;
    let (state, object) = held.parts()?;
    if *state != State::Live || received_len != object.digest_len() {
        return Err(R::InvalidInput);
    }
    // SAFETY: the pair passed `accepted` above, is valid for reads by
    // contract, and shares no byte with the handle.
    let received = unsafe { input(received, received_len) };
    *state = State::Finalized;
    object.verify_in_place(received)
}

/// [`oxi_shake_squeeze`].
///
/// # Safety
///
/// `h` must be as [`handle_of`] requires, and `out` NULL or valid for writes
/// of `out_len` bytes.
unsafe fn squeeze(h: *mut OxiShake, out: *mut u8, out_len: usize) -> Result<(), R> {
    // SAFETY: `h` is as `handle_of` requires, by contract.
    let handle = unsafe { handle_of::<Xof>(h) };
    let handle = accepted(handle, output_spans::<Xof>(h, out, out_len))?;
    require_operational().map_err(R::from)?;
    let mut held = enter(handle)?;
    let (state, object) = held.parts()?;
    if *state == State::Finalized {
        return Err(R::InvalidInput);
    }
    if out_len > MAX_SHAKE_REQUEST {
        return Err(R::OutputTooLong);
    }
    let mut staged = Staging::of(out_len)?;
    if *state == State::Live {
        object.pad();
        *state = State::Squeezing;
    }
    let squeezed = object.squeeze(&mut staged.0).map_err(R::from);
    #[cfg(test)]
    reach(Checkpoint::Staged);
    let released = squeezed.and_then(|()| {
        // SAFETY: `out` was checked non-NULL, is valid for `out_len` bytes by
        // contract, and does not overlap the staging buffer, which is this
        // call's own allocation.
        unsafe { write_out(out, &staged.0) }
    });
    if released.is_err() {
        // An update out of phase zeroizes the state where it lies.
        object.absorb(&[]);
        *state = State::Finalized;
    }
    released
}

/// The free function of a handle type. NULL, or a handle of another type,
/// frees nothing, and a handle of another type stays live.
///
/// # Safety
///
/// `h` must be as [`handle_of`] requires, and no other thread may be using
/// it.
unsafe fn free<F: Family>(h: *mut F::Handle) {
    // SAFETY: `h` is as `handle_of` requires, by contract.
    if unsafe { handle_of::<F>(h) }.is_ok() {
        // SAFETY: the header names `F`'s type, so `h` is the `Handle<F>`
        // allocation `new_handle::<F>` made with the layout of `Handle<F>`;
        // no other thread uses it, by contract, and this call releases it
        // once.
        unsafe { wipe_and_free(h.cast::<Handle<F>>()) };
    }
}

// ── One-shot digests ─────────────────────────────────────────────────

/// Compute the SHA-224 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
/// §6.3).
///
/// Gated on the service `SHA-224`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 28 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the message is absorbed.
/// - `InvalidInput = 5`: the message is longer than 2^61 − 1 bytes.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha224(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha224, sha224_into) })
}

/// Compute the SHA-256 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
/// §6.2).
///
/// Gated on the service `SHA-256`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 32 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the message is absorbed.
/// - `InvalidInput = 5`: the message is longer than 2^61 − 1 bytes.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha256(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha256, sha256_into) })
}

/// Compute the SHA-384 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
/// §6.5).
///
/// Gated on the service `SHA-384`, refused whenever the module is not
/// operational, the error state included. Every profile admits it.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 48 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha384(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha384, sha384_into) })
}

/// Compute the SHA-512 digest of `data_len` bytes at `data_ptr` (FIPS 180-4
/// §6.4).
///
/// Gated on the service `SHA-512`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 64 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha512(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha512, sha512_into) })
}

/// Compute the SHA-512/224 digest of `data_len` bytes at `data_ptr` (FIPS
/// 180-4 §6.6).
///
/// Gated on the service `SHA-512/224`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 28 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha512_224(
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe {
        digest_one_shot(
            data_ptr,
            data_len,
            out,
            Service::Sha512_224,
            sha512_224_into,
        )
    })
}

/// Compute the SHA-512/256 digest of `data_len` bytes at `data_ptr` (FIPS
/// 180-4 §6.7).
///
/// Gated on the service `SHA-512/256`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 32 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha512_256(
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe {
        digest_one_shot(
            data_ptr,
            data_len,
            out,
            Service::Sha512_256,
            sha512_256_into,
        )
    })
}

/// Compute the SHA3-224 digest of `data_len` bytes at `data_ptr` (FIPS 202
/// §6.1).
///
/// Gated on the service `SHA3-224`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 28 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_224(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha3_224, sha3_224_into) })
}

/// Compute the SHA3-256 digest of `data_len` bytes at `data_ptr` (FIPS 202
/// §6.1).
///
/// Gated on the service `SHA3-256`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 32 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_256(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha3_256, sha3_256_into) })
}

/// Compute the SHA3-384 digest of `data_len` bytes at `data_ptr` (FIPS 202
/// §6.1).
///
/// Gated on the service `SHA3-384`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 48 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_384(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha3_384, sha3_384_into) })
}

/// Compute the SHA3-512 digest of `data_len` bytes at `data_ptr` (FIPS 202
/// §6.1).
///
/// Gated on the service `SHA3-512`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, 64 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_512(data_ptr: *const u8, data_len: usize, out: *mut u8) -> c_int {
    // SAFETY: the caller's contract is that of `digest_one_shot`.
    code(unsafe { digest_one_shot(data_ptr, data_len, out, Service::Sha3_512, sha3_512_into) })
}

// ── One-shot HMAC ────────────────────────────────────────────────────

/// Compute HMAC-SHA-256 over `data_len` bytes at `data_ptr` (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA-256`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `out`, 32
/// writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the key or the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set or the message is absorbed.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536, or the
///   message is longer than 2^61 − 65 bytes.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha256(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_one_shot`.
    code(unsafe { mac_one_shot(key, data, out, HmacSha256::new) })
}

/// Compute HMAC-SHA-384 over `data_len` bytes at `data_ptr` (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA-384`, refused whenever the module is not
/// operational, the error state included. Every profile admits it.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `out`, 48
/// writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the key or the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha384(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_one_shot`.
    code(unsafe { mac_one_shot(key, data, out, HmacSha384::new) })
}

/// Compute HMAC-SHA-512 over `data_len` bytes at `data_ptr` (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA-512`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `out`, 64
/// writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the key or the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha512(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_one_shot`.
    code(unsafe { mac_one_shot(key, data, out, HmacSha512::new) })
}

/// Compute HMAC-SHA3-224 over `data_len` bytes at `data_ptr` (FIPS 198-1
/// §4).
///
/// Gated on the service `HMAC-SHA3-224`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `out`, 28
/// writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the key or the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_224(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_one_shot`.
    code(unsafe { mac_one_shot(key, data, out, HmacSha3_224::new) })
}

/// Compute HMAC-SHA3-256 over `data_len` bytes at `data_ptr` (FIPS 198-1
/// §4).
///
/// Gated on the service `HMAC-SHA3-256`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `out`, 32
/// writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the key or the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_256(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_one_shot`.
    code(unsafe { mac_one_shot(key, data, out, HmacSha3_256::new) })
}

/// Compute HMAC-SHA3-384 over `data_len` bytes at `data_ptr` (FIPS 198-1
/// §4).
///
/// Gated on the service `HMAC-SHA3-384`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `out`, 48
/// writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the key or the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_384(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_one_shot`.
    code(unsafe { mac_one_shot(key, data, out, HmacSha3_384::new) })
}

/// Compute HMAC-SHA3-512 over `data_len` bytes at `data_ptr` (FIPS 198-1
/// §4).
///
/// Gated on the service `HMAC-SHA3-512`, refused whenever the module is not
/// operational, the error state included.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `out`, 64
/// writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the key or the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_512(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_one_shot`.
    code(unsafe { mac_one_shot(key, data, out, HmacSha3_512::new) })
}

// ── One-shot HMAC verification ───────────────────────────────────────

/// Verify `mac` as the HMAC-SHA-256 of `data_len` bytes at `data_ptr`
/// (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA-256`, refused whenever the module is not
/// operational, the error state included. The module computes the MAC,
/// compares all 32 bytes with `mac` without an exit at the first difference,
/// and does not return it. To check a truncated MAC, compute the MAC with
/// [`oxi_hmac_sha256`], truncate it and compare with `oxi_secret_eq`.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `mac`, 32
/// readable bytes, the received MAC. The three may overlap. Nothing is
/// written.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set or the message is absorbed.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536, or the
///   message is longer than 2^61 − 65 bytes.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha256_verify(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mac: *const u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_verify_one_shot`.
    code(unsafe { mac_verify_one_shot(key, data, mac, HmacSha256::new) })
}

/// Verify `mac` as the HMAC-SHA-384 of `data_len` bytes at `data_ptr`
/// (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA-384`, refused whenever the module is not
/// operational, the error state included. Every profile admits it. The module
/// computes the MAC, compares all 48 bytes with `mac` without an exit at the
/// first difference, and does not return it. To check a truncated MAC,
/// compute the MAC with [`oxi_hmac_sha384`], truncate it and compare with
/// `oxi_secret_eq`.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `mac`, 48
/// readable bytes, the received MAC. The three may overlap. Nothing is
/// written.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha384_verify(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mac: *const u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_verify_one_shot`.
    code(unsafe { mac_verify_one_shot(key, data, mac, HmacSha384::new) })
}

/// Verify `mac` as the HMAC-SHA-512 of `data_len` bytes at `data_ptr`
/// (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA-512`, refused whenever the module is not
/// operational, the error state included. The module computes the MAC,
/// compares all 64 bytes with `mac` without an exit at the first difference,
/// and does not return it. To check a truncated MAC, compute the MAC with
/// [`oxi_hmac_sha512`], truncate it and compare with `oxi_secret_eq`.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `mac`, 64
/// readable bytes, the received MAC. The three may overlap. Nothing is
/// written.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha512_verify(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mac: *const u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_verify_one_shot`.
    code(unsafe { mac_verify_one_shot(key, data, mac, HmacSha512::new) })
}

/// Verify `mac` as the HMAC-SHA3-224 of `data_len` bytes at `data_ptr`
/// (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA3-224`, refused whenever the module is not
/// operational, the error state included. The module computes the MAC,
/// compares all 28 bytes with `mac` without an exit at the first difference,
/// and does not return it. To check a truncated MAC, compute the MAC with
/// [`oxi_hmac_sha3_224`], truncate it and compare with `oxi_secret_eq`.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `mac`, 28
/// readable bytes, the received MAC. The three may overlap. Nothing is
/// written.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_224_verify(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mac: *const u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_verify_one_shot`.
    code(unsafe { mac_verify_one_shot(key, data, mac, HmacSha3_224::new) })
}

/// Verify `mac` as the HMAC-SHA3-256 of `data_len` bytes at `data_ptr`
/// (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA3-256`, refused whenever the module is not
/// operational, the error state included. The module computes the MAC,
/// compares all 32 bytes with `mac` without an exit at the first difference,
/// and does not return it. To check a truncated MAC, compute the MAC with
/// [`oxi_hmac_sha3_256`], truncate it and compare with `oxi_secret_eq`.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `mac`, 32
/// readable bytes, the received MAC. The three may overlap. Nothing is
/// written.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_256_verify(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mac: *const u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_verify_one_shot`.
    code(unsafe { mac_verify_one_shot(key, data, mac, HmacSha3_256::new) })
}

/// Verify `mac` as the HMAC-SHA3-384 of `data_len` bytes at `data_ptr`
/// (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA3-384`, refused whenever the module is not
/// operational, the error state included. The module computes the MAC,
/// compares all 48 bytes with `mac` without an exit at the first difference,
/// and does not return it. To check a truncated MAC, compute the MAC with
/// [`oxi_hmac_sha3_384`], truncate it and compare with `oxi_secret_eq`.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `mac`, 48
/// readable bytes, the received MAC. The three may overlap. Nothing is
/// written.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_384_verify(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mac: *const u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_verify_one_shot`.
    code(unsafe { mac_verify_one_shot(key, data, mac, HmacSha3_384::new) })
}

/// Verify `mac` as the HMAC-SHA3-512 of `data_len` bytes at `data_ptr`
/// (FIPS 198-1 §4).
///
/// Gated on the service `HMAC-SHA3-512`, refused whenever the module is not
/// operational, the error state included. The module computes the MAC,
/// compares all 64 bytes with `mac` without an exit at the first difference,
/// and does not return it. To check a truncated MAC, compute the MAC with
/// [`oxi_hmac_sha3_512`], truncate it and compare with `oxi_secret_eq`.
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0; `mac`, 64
/// readable bytes, the received MAC. The three may overlap. Nothing is
/// written.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `key_ptr` or `mac` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; or a buffer runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the data under the key.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_512_verify(
    key_ptr: *const u8,
    key_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    mac: *const u8,
) -> c_int {
    let (key, data) = ((key_ptr, key_len), (data_ptr, data_len));
    // SAFETY: the caller's contract is that of `mac_verify_one_shot`.
    code(unsafe { mac_verify_one_shot(key, data, mac, HmacSha3_512::new) })
}

// ── One-shot SHAKE ───────────────────────────────────────────────────

/// Compute `out_len` bytes of SHAKE128 output over `data_len` bytes at
/// `data_ptr` (FIPS 202 §6.2).
///
/// Gated on the service `SHAKE128`, refused whenever the module is not
/// operational, the error state included. For more output than one call
/// serves, use an [`OxiShake`] handle.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, `out_len` writable bytes, 0 to 65,536, never NULL.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL, whatever `out_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `OutputTooLong = 12`: `out_len` exceeds 65,536.
/// - `Internal = 255`: no memory can be had for the staged output.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the output is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_shake128(
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    let service = Service::Shake128;
    // SAFETY: the caller's contract is that of `shake_one_shot`.
    code(unsafe { shake_one_shot(data_ptr, data_len, out, out_len, service, shake128_into) })
}

/// Compute `out_len` bytes of SHAKE256 output over `data_len` bytes at
/// `data_ptr` (FIPS 202 §6.2).
///
/// Gated on the service `SHAKE256`, refused whenever the module is not
/// operational, the error state included. For more output than one call
/// serves, use an [`OxiShake`] handle.
///
/// Buffers: `data_ptr`, `data_len` readable bytes, NULL only with a length
/// of 0; `out`, `out_len` writable bytes, 0 to 65,536, never NULL.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL, whatever `out_len` is.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`; a
///   length exceeds `SIZE_MAX / 2`; a buffer runs past the end of the
///   address space; or `out` shares a byte with the data.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `OutputTooLong = 12`: `out_len` exceeds 65,536.
/// - `Internal = 255`: no memory can be had for the staged output.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the output is copied.
///
/// A refusal leaves `out` untouched.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for the length `Buffers` states.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_shake256(
    data_ptr: *const u8,
    data_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    let service = Service::Shake256;
    // SAFETY: the caller's contract is that of `shake_one_shot`.
    code(unsafe { shake_one_shot(data_ptr, data_len, out, out_len, service, shake256_into) })
}

// ── Hash handles ─────────────────────────────────────────────────────

/// Construct a handle that computes one SHA-224 digest.
///
/// Gated on the service `SHA-224`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha224_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha224::new().map(Digest::Sha224);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha224, new) })
}

/// Construct a handle that computes one SHA-256 digest.
///
/// Gated on the service `SHA-256`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha256_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha256::new().map(Digest::Sha256);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha256, new) })
}

/// Construct a handle that computes one SHA-384 digest.
///
/// Gated on the service `SHA-384`, refused whenever the module is not
/// operational, the error state included. Every profile admits it. The
/// caller owns the handle and releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha384_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha384::new().map(Digest::Sha384);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha384, new) })
}

/// Construct a handle that computes one SHA-512 digest.
///
/// Gated on the service `SHA-512`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha512_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha512::new().map(Digest::Sha512);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha512, new) })
}

/// Construct a handle that computes one SHA-512/224 digest.
///
/// Gated on the service `SHA-512/224`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha512_224_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha512_224::new().map(Digest::Sha512_224);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha512_224, new) })
}

/// Construct a handle that computes one SHA-512/256 digest.
///
/// Gated on the service `SHA-512/256`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha512_256_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha512_256::new().map(Digest::Sha512_256);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha512_256, new) })
}

/// Construct a handle that computes one SHA3-224 digest.
///
/// Gated on the service `SHA3-224`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_224_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha3_224::new_224().map(Digest::Sha3_224);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha3_224, new) })
}

/// Construct a handle that computes one SHA3-256 digest.
///
/// Gated on the service `SHA3-256`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_256_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha3_256::new_256().map(Digest::Sha3_256);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha3_256, new) })
}

/// Construct a handle that computes one SHA3-384 digest.
///
/// Gated on the service `SHA3-384`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_384_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha3_384::new_384().map(Digest::Sha3_384);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha3_384, new) })
}

/// Construct a handle that computes one SHA3-512 digest.
///
/// Gated on the service `SHA3-512`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_hash_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_sha3_512_new(out: *mut *mut OxiHash) -> c_int {
    let new = || Sha3_512::new_512().map(Digest::Sha3_512);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Sha3_512, new) })
}

/// Absorb the next `data_len` bytes of a hash handle's message.
///
/// Refused whenever the module is not operational, the error state included.
/// `Ok = 0` acknowledges the call only. A SHA-224 or SHA-256 message that
/// passes 2^61 − 1 bytes, or another SHA-2 message that passes 2^64 − 1, is
/// refused by [`oxi_hash_finalize`]: the update that passes the bound
/// returns `Ok = 0` and zeroizes the hash state.
///
/// Buffers: `h`, a handle from an `oxi_sha*_new` function; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `h` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; the data runs past the end of the
///   address space; `h` is a handle of another type; or the data shares a
///   byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `InvalidInput = 5`: a thread of the parent process held the handle at
///   `fork`.
/// - `Busy = 32`: another call holds the handle.
/// - `InvalidInput = 5`: the handle is finalized.
///
/// A refusal leaves the handle as it was. An update during which the module
/// fails can return `Ok = 0`: the state is zeroized when the update finds
/// the failure, and otherwise when the handle is freed, and no later call on
/// the handle releases output.
///
/// # Safety
///
/// `h` must be NULL or a live handle; `data_ptr` NULL or valid for reads of
/// `data_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hash_update(
    h: *mut OxiHash,
    data_ptr: *const u8,
    data_len: usize,
) -> c_int {
    // SAFETY: the caller's contract is that of `update`.
    code(unsafe { update::<Digest>(h, data_ptr, data_len) })
}

/// Write the digest of a hash handle's message to `out` and finalize the
/// handle, which then accepts only [`oxi_hash_free`].
///
/// Refused whenever the module is not operational, the error state included.
/// Exactly the digest length is written: 28 bytes for SHA-224, SHA-512/224
/// and SHA3-224, 32 for SHA-256, SHA-512/256 and SHA3-256, 48 for SHA-384
/// and SHA3-384, 64 for SHA-512 and SHA3-512. The bytes of `out` past it are
/// untouched.
///
/// Buffers: `h`, a handle from an `oxi_sha*_new` function; `out`, `out_cap`
/// writable bytes, at least the digest length.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `h` or `out` is NULL, whatever `out_cap` is.
/// - `InvalidInput = 5`: `out_cap` exceeds `SIZE_MAX / 2`; the output runs
///   past the end of the address space; `h` is a handle of another type; or
///   the output shares a byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `InvalidInput = 5`: a thread of the parent process held the handle at
///   `fork`.
/// - `Busy = 32`: another call holds the handle.
/// - `InvalidInput = 5`: the handle is already finalized.
/// - `BufferTooSmall = 11`: `out_cap` is below the digest length.
/// - `InvalidInput = 5`: a SHA-2 message passed its length bound.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the digest is copied.
///
/// A refusal leaves `out` untouched. The refusals up to `BufferTooSmall`
/// leave the handle as it was. The two after it leave the handle finalized
/// and its hash state zeroized, as success does.
///
/// # Safety
///
/// `h` must be NULL or a live handle; `out` NULL or valid for writes of
/// `out_cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hash_finalize(h: *mut OxiHash, out: *mut u8, out_cap: usize) -> c_int {
    // SAFETY: the caller's contract is that of `finalize`.
    code(unsafe { finalize::<Digest>(h, out, out_cap) })
}

/// Free a hash handle. NULL is a no-op, and an HMAC, SHAKE, AES key or ECDH
/// key handle is not freed and stays live. No other type is checked for.
///
/// Works in every module state. The hash state is zeroized, then every byte
/// of the handle, before its memory is released. Freeing a handle another
/// thread is using, or freeing one twice, is undefined behaviour.
///
/// # Safety
///
/// `h` must be NULL or a live handle that no other thread is using.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hash_free(h: *mut OxiHash) {
    // SAFETY: the caller's contract is that of `free`.
    unsafe { free::<Digest>(h) };
}

// ── HMAC handles ─────────────────────────────────────────────────────

/// Construct a handle that computes one HMAC-SHA-256 MAC under a key of
/// `key_len` bytes.
///
/// Gated on the service `HMAC-SHA-256`, refused whenever the module is not
/// operational, the error state included. The key is absorbed into the
/// handle; the caller keeps its own copy and zeroizes it. The caller owns
/// the handle and releases it with [`oxi_hmac_free`].
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
/// writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
///   past the end of the address space; or the pointer at `out` shares a
///   byte with the key.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha256_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> c_int {
    let (service, mac) = (Service::HmacSha256, Mac::HmacSha256(Hmac::empty()));
    // SAFETY: the caller's contract is that of `mac_new`.
    code(unsafe { mac_new(key_ptr, key_len, out, service, mac) })
}

/// Construct a handle that computes one HMAC-SHA-384 MAC under a key of
/// `key_len` bytes.
///
/// Gated on the service `HMAC-SHA-384`, refused whenever the module is not
/// operational, the error state included. Every profile admits it. The key
/// is absorbed into the handle; the caller keeps its own copy and zeroizes
/// it. The caller owns the handle and releases it with [`oxi_hmac_free`].
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
/// writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
///   past the end of the address space; or the pointer at `out` shares a
///   byte with the key.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha384_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> c_int {
    let (service, mac) = (Service::HmacSha384, Mac::HmacSha384(Hmac::empty()));
    // SAFETY: the caller's contract is that of `mac_new`.
    code(unsafe { mac_new(key_ptr, key_len, out, service, mac) })
}

/// Construct a handle that computes one HMAC-SHA-512 MAC under a key of
/// `key_len` bytes.
///
/// Gated on the service `HMAC-SHA-512`, refused whenever the module is not
/// operational, the error state included. The key is absorbed into the
/// handle; the caller keeps its own copy and zeroizes it. The caller owns
/// the handle and releases it with [`oxi_hmac_free`].
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
/// writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
///   past the end of the address space; or the pointer at `out` shares a
///   byte with the key.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha512_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> c_int {
    let (service, mac) = (Service::HmacSha512, Mac::HmacSha512(Hmac::empty()));
    // SAFETY: the caller's contract is that of `mac_new`.
    code(unsafe { mac_new(key_ptr, key_len, out, service, mac) })
}

/// Construct a handle that computes one HMAC-SHA3-224 MAC under a key of
/// `key_len` bytes.
///
/// Gated on the service `HMAC-SHA3-224`, refused whenever the module is not
/// operational, the error state included. The key is absorbed into the
/// handle; the caller keeps its own copy and zeroizes it. The caller owns
/// the handle and releases it with [`oxi_hmac_free`].
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
/// writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
///   past the end of the address space; or the pointer at `out` shares a
///   byte with the key.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_224_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> c_int {
    let (service, mac) = (Service::HmacSha3_224, Mac::HmacSha3_224(Hmac::empty()));
    // SAFETY: the caller's contract is that of `mac_new`.
    code(unsafe { mac_new(key_ptr, key_len, out, service, mac) })
}

/// Construct a handle that computes one HMAC-SHA3-256 MAC under a key of
/// `key_len` bytes.
///
/// Gated on the service `HMAC-SHA3-256`, refused whenever the module is not
/// operational, the error state included. The key is absorbed into the
/// handle; the caller keeps its own copy and zeroizes it. The caller owns
/// the handle and releases it with [`oxi_hmac_free`].
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
/// writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
///   past the end of the address space; or the pointer at `out` shares a
///   byte with the key.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_256_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> c_int {
    let (service, mac) = (Service::HmacSha3_256, Mac::HmacSha3_256(Hmac::empty()));
    // SAFETY: the caller's contract is that of `mac_new`.
    code(unsafe { mac_new(key_ptr, key_len, out, service, mac) })
}

/// Construct a handle that computes one HMAC-SHA3-384 MAC under a key of
/// `key_len` bytes.
///
/// Gated on the service `HMAC-SHA3-384`, refused whenever the module is not
/// operational, the error state included. The key is absorbed into the
/// handle; the caller keeps its own copy and zeroizes it. The caller owns
/// the handle and releases it with [`oxi_hmac_free`].
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
/// writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
///   past the end of the address space; or the pointer at `out` shares a
///   byte with the key.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_384_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> c_int {
    let (service, mac) = (Service::HmacSha3_384, Mac::HmacSha3_384(Hmac::empty()));
    // SAFETY: the caller's contract is that of `mac_new`.
    code(unsafe { mac_new(key_ptr, key_len, out, service, mac) })
}

/// Construct a handle that computes one HMAC-SHA3-512 MAC under a key of
/// `key_len` bytes.
///
/// Gated on the service `HMAC-SHA3-512`, refused whenever the module is not
/// operational, the error state included. The key is absorbed into the
/// handle; the caller keeps its own copy and zeroizes it. The caller owns
/// the handle and releases it with [`oxi_hmac_free`].
///
/// Buffers: `key_ptr`, `key_len` readable bytes, 14 to 65,536; `out`, one
/// writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `key_ptr` or `out` is NULL, whatever `key_len` is.
/// - `InvalidInput = 5`: `key_len` exceeds `SIZE_MAX / 2`; a buffer runs
///   past the end of the address space; or the pointer at `out` shares a
///   byte with the key.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the key is set.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `InvalidInput = 5`: `key_len` is under 14 or over 65,536.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `key_ptr` must be NULL or valid for reads of `key_len` bytes, and `out`
/// NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_sha3_512_new(
    key_ptr: *const u8,
    key_len: usize,
    out: *mut *mut OxiHmac,
) -> c_int {
    let (service, mac) = (Service::HmacSha3_512, Mac::HmacSha3_512(Hmac::empty()));
    // SAFETY: the caller's contract is that of `mac_new`.
    code(unsafe { mac_new(key_ptr, key_len, out, service, mac) })
}

/// Absorb the next `data_len` bytes of an HMAC handle's message.
///
/// Refused whenever the module is not operational, the error state included.
/// `Ok = 0` acknowledges the call only. An HMAC-SHA-256 message that passes
/// 2^61 − 65 bytes, or an HMAC-SHA-384 or HMAC-SHA-512 message that passes
/// 2^64 − 129, is refused by [`oxi_hmac_finalize`] and [`oxi_hmac_verify`]:
/// the update that passes the bound returns `Ok = 0` and zeroizes the keyed
/// state.
///
/// Buffers: `h`, a handle from an `oxi_hmac_sha*_new` function; `data_ptr`,
/// `data_len` readable bytes, NULL only with a length of 0.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `h` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; the data runs past the end of the
///   address space; `h` is a handle of another type; or the data shares a
///   byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `InvalidInput = 5`: a thread of the parent process held the handle at
///   `fork`.
/// - `Busy = 32`: another call holds the handle.
/// - `InvalidInput = 5`: the handle is finalized.
///
/// A refusal leaves the handle as it was. An update during which the module
/// fails can return `Ok = 0`: the state is zeroized when the update finds
/// the failure, and otherwise when the handle is freed, and no later call on
/// the handle releases output.
///
/// # Safety
///
/// `h` must be NULL or a live handle; `data_ptr` NULL or valid for reads of
/// `data_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_update(
    h: *mut OxiHmac,
    data_ptr: *const u8,
    data_len: usize,
) -> c_int {
    // SAFETY: the caller's contract is that of `update`.
    code(unsafe { update::<Mac>(h, data_ptr, data_len) })
}

/// Write the MAC of an HMAC handle's message to `mac_out` and finalize the
/// handle, which then accepts only [`oxi_hmac_free`].
///
/// Refused whenever the module is not operational, the error state included.
/// Exactly the MAC length is written: 28 bytes for HMAC-SHA3-224, 32 for
/// HMAC-SHA-256 and HMAC-SHA3-256, 48 for HMAC-SHA-384 and HMAC-SHA3-384, 64
/// for HMAC-SHA-512 and HMAC-SHA3-512. The bytes of `mac_out` past it are
/// untouched.
///
/// Buffers: `h`, a handle from an `oxi_hmac_sha*_new` function; `mac_out`,
/// `mac_cap` writable bytes, at least the MAC length.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `h` or `mac_out` is NULL, whatever `mac_cap` is.
/// - `InvalidInput = 5`: `mac_cap` exceeds `SIZE_MAX / 2`; the output runs
///   past the end of the address space; `h` is a handle of another type; or
///   the output shares a byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `InvalidInput = 5`: a thread of the parent process held the handle at
///   `fork`.
/// - `Busy = 32`: another call holds the handle.
/// - `InvalidInput = 5`: the handle is already finalized.
/// - `BufferTooSmall = 11`: `mac_cap` is below the MAC length.
/// - `InvalidInput = 5`: an HMAC-SHA-2 message passed its length bound.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is copied.
///
/// A refusal leaves `mac_out` untouched. The refusals up to `BufferTooSmall`
/// leave the handle as it was. The two after it leave the handle finalized
/// and its keyed state zeroized, as success does.
///
/// # Safety
///
/// `h` must be NULL or a live handle; `mac_out` NULL or valid for writes of
/// `mac_cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_finalize(
    h: *mut OxiHmac,
    mac_out: *mut u8,
    mac_cap: usize,
) -> c_int {
    // SAFETY: the caller's contract is that of `finalize`.
    code(unsafe { finalize::<Mac>(h, mac_out, mac_cap) })
}

/// Verify `mac` as the MAC of an HMAC handle's message and finalize the
/// handle, which then accepts only [`oxi_hmac_free`].
///
/// Refused whenever the module is not operational, the error state included.
/// The module computes the MAC, compares all its bytes with `mac` without an
/// exit at the first difference, and does not return it. `mac_len` is the MAC
/// length: 28 bytes for HMAC-SHA3-224, 32 for HMAC-SHA-256 and HMAC-SHA3-256,
/// 48 for HMAC-SHA-384 and HMAC-SHA3-384, 64 for HMAC-SHA-512 and
/// HMAC-SHA3-512. To check a truncated MAC, compute the MAC with
/// [`oxi_hmac_finalize`], truncate it and compare with `oxi_secret_eq`.
///
/// Buffers: `h`, a handle from an `oxi_hmac_sha*_new` function; `mac`,
/// `mac_len` readable bytes, the received MAC.
///
/// Returns `Ok = 0` when the MAC verifies, otherwise the first of, in this
/// order:
/// - `NullPointer = 10`: `h` or `mac` is NULL, whatever `mac_len` is.
/// - `InvalidInput = 5`: `mac_len` exceeds `SIZE_MAX / 2`; the received MAC
///   runs past the end of the address space; `h` is a handle of another type;
///   or the received MAC shares a byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `InvalidInput = 5`: a thread of the parent process held the handle at
///   `fork`.
/// - `Busy = 32`: another call holds the handle.
/// - `InvalidInput = 5`: the handle is already finalized.
/// - `InvalidInput = 5`: `mac_len` is not the handle's MAC length.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the MAC is computed.
/// - `InvalidInput = 5`: an HMAC-SHA-2 message passed its length bound.
/// - `NotOperational = 1`: the module has failed. The module state is read
///   again after the comparison, and this is returned in place of 0 and of
///   22.
/// - `TagMismatch = 22`: `mac` is not the MAC of the message under the
///   handle's key.
///
/// The refusals up to the one for a `mac_len` that is not the MAC length
/// leave the handle as it was. The codes after it leave the handle finalized
/// and its keyed state zeroized, as success does.
///
/// # Safety
///
/// `h` must be NULL or a live handle; `mac` NULL or valid for reads of
/// `mac_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_verify(h: *mut OxiHmac, mac: *const u8, mac_len: usize) -> c_int {
    // SAFETY: the caller's contract is that of `verify`.
    code(unsafe { verify(h, mac, mac_len) })
}

/// Free an HMAC handle. NULL is a no-op, and a hash, SHAKE, AES key or ECDH
/// key handle is not freed and stays live. No other type is checked for.
///
/// Works in every module state. The keyed state is zeroized, then every byte
/// of the handle, before its memory is released. Freeing a handle another
/// thread is using, or freeing one twice, is undefined behaviour.
///
/// # Safety
///
/// `h` must be NULL or a live handle that no other thread is using.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hmac_free(h: *mut OxiHmac) {
    // SAFETY: the caller's contract is that of `free`.
    unsafe { free::<Mac>(h) };
}

// ── SHAKE handles ────────────────────────────────────────────────────

/// Construct a handle that computes one SHAKE128 output string.
///
/// Gated on the service `SHAKE128`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_shake_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_shake128_new(out: *mut *mut OxiShake) -> c_int {
    let new = || Shake128::new().map(Xof::Shake128);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Shake128, new) })
}

/// Construct a handle that computes one SHAKE256 output string.
///
/// Gated on the service `SHAKE256`, refused whenever the module is not
/// operational, the error state included. The caller owns the handle and
/// releases it with [`oxi_shake_free`].
///
/// Buffers: `out`, one writable pointer, which receives the handle.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `out` is NULL.
/// - `InvalidInput = 5`: the pointer at `out` runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory can be had for the handle.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the object is built.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the handle is returned.
///
/// A refusal leaves `*out` untouched.
///
/// # Safety
///
/// `out` must be NULL or valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_shake256_new(out: *mut *mut OxiShake) -> c_int {
    let new = || Shake256::new().map(Xof::Shake256);
    // SAFETY: the caller's contract is that of `plain_new`.
    code(unsafe { plain_new(out, Service::Shake256, new) })
}

/// Absorb the next `data_len` bytes of a SHAKE handle's message. The first
/// [`oxi_shake_squeeze`] ends the message.
///
/// Refused whenever the module is not operational, the error state included.
/// `Ok = 0` acknowledges the call only.
///
/// Buffers: `h`, a handle from [`oxi_shake128_new`] or [`oxi_shake256_new`];
/// `data_ptr`, `data_len` readable bytes, NULL only with a length of 0.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `h` is NULL.
/// - `InvalidInput = 5`: `data_ptr` is NULL with a non-zero `data_len`;
///   `data_len` exceeds `SIZE_MAX / 2`; the data runs past the end of the
///   address space; `h` is a handle of another type; or the data shares a
///   byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `InvalidInput = 5`: a thread of the parent process held the handle at
///   `fork`.
/// - `Busy = 32`: another call holds the handle.
/// - `InvalidInput = 5`: the handle has been squeezed or is finalized.
///
/// A refusal leaves the handle as it was. An update during which the module
/// fails can return `Ok = 0`: the state is zeroized when the update finds
/// the failure, and otherwise when the handle is freed, and no later call on
/// the handle releases output.
///
/// # Safety
///
/// `h` must be NULL or a live handle; `data_ptr` NULL or valid for reads of
/// `data_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_shake_update(
    h: *mut OxiShake,
    data_ptr: *const u8,
    data_len: usize,
) -> c_int {
    // SAFETY: the caller's contract is that of `update`.
    code(unsafe { update::<Xof>(h, data_ptr, data_len) })
}

/// Write the next `out_len` bytes of a SHAKE handle's output string to
/// `out`. The first call, one of length 0 included, ends the message.
///
/// Refused whenever the module is not operational, the error state included.
/// Successive calls return successive bytes, so a longer output is read in
/// several calls.
///
/// Buffers: `h`, a handle from [`oxi_shake128_new`] or [`oxi_shake256_new`];
/// `out`, `out_len` writable bytes, 0 to 65,536, never NULL.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - `NullPointer = 10`: `h` or `out` is NULL, whatever `out_len` is.
/// - `InvalidInput = 5`: `out_len` exceeds `SIZE_MAX / 2`; the output runs
///   past the end of the address space; `h` is a handle of another type; or
///   the output shares a byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `InvalidInput = 5`: a thread of the parent process held the handle at
///   `fork`.
/// - `Busy = 32`: another call holds the handle.
/// - `InvalidInput = 5`: the handle is finalized.
/// - `OutputTooLong = 12`: `out_len` exceeds 65,536.
/// - `Internal = 255`: no memory can be had for the staged output.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the output is copied.
///
/// A refusal leaves `out` untouched. The refusals up to `Internal` leave the
/// handle as it was, still absorbing if it was. The one after it leaves the
/// handle finalized and its state zeroized: only [`oxi_shake_free`] accepts
/// it.
///
/// # Safety
///
/// `h` must be NULL or a live handle; `out` NULL or valid for writes of
/// `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_shake_squeeze(
    h: *mut OxiShake,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: the caller's contract is that of `squeeze`.
    code(unsafe { squeeze(h, out, out_len) })
}

/// Free a SHAKE handle. NULL is a no-op, and a hash, HMAC, AES key or ECDH
/// key handle is not freed and stays live. No other type is checked for.
///
/// Works in every module state. The sponge state is zeroized, then every
/// byte of the handle, before its memory is released. Freeing a handle
/// another thread is using, or freeing one twice, is undefined behaviour.
///
/// # Safety
///
/// `h` must be NULL or a live handle that no other thread is using.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_shake_free(h: *mut OxiShake) {
    // SAFETY: the caller's contract is that of `free`.
    unsafe { free::<Xof>(h) };
}

#[cfg(all(test, feature = "fault-injection"))]
mod fault_tests;
#[cfg(test)]
mod tests;

/// Kani proofs of the pointer and header checks, run by
/// `cargo kani -p oxicrypt-ffi`.
#[cfg(kani)]
pub(crate) mod proofs {
    use super::*;
    use core::ptr::{without_provenance, without_provenance_mut};

    /// One caller range as the contract states it.
    #[derive(Clone, Copy)]
    pub(crate) struct Range {
        pub(crate) addr: usize,
        pub(crate) len: usize,
        pub(crate) writable: bool,
        pub(crate) required: bool,
    }

    impl Range {
        pub(crate) fn any(writable: bool, required: bool) -> Self {
            Self {
                addr: kani::any(),
                len: kani::any(),
                writable,
                required,
            }
        }

        fn valid(self) -> bool {
            let end = self.addr as u128 + self.len as u128;
            let null = self.addr == 0 && (self.required || self.len > 0);
            !null && self.len <= isize::MAX.unsigned_abs() && end <= usize::MAX as u128
        }

        /// Whether some address lies in both ranges.
        fn meets(self, other: Self) -> bool {
            let end = |r: Self| r.addr as u128 + r.len as u128;
            self.len > 0
                && other.len > 0
                && (self.addr.max(other.addr) as u128) < end(self).min(end(other))
        }
    }

    /// `result` is `Ok` exactly when every range is valid and no writable one
    /// meets another, `NullPointer` exactly when a required one is NULL, and
    /// `InvalidInput` otherwise.
    pub(crate) fn is_the_contract(result: Result<(), R>, ranges: &[Range]) {
        let mut valid = true;
        let mut null = false;
        for (i, a) in ranges.iter().enumerate() {
            valid &= a.valid();
            null |= a.required && a.addr == 0;
            for b in &ranges[i + 1..] {
                valid &= !((a.writable || b.writable) && a.meets(*b));
            }
        }
        let expected = if null {
            Err(R::NullPointer)
        } else if valid {
            Ok(())
        } else {
            Err(R::InvalidInput)
        };
        assert!(result == expected);
    }

    /// The pointer checks of the one-shot functions, of the constructors, and
    /// of an update, an output call and a verification on a handle accept
    /// exactly the ranges the contract states.
    ///
    /// Bound: none on the addresses and lengths, which are any `usize` of
    /// the 64-bit target the proof runs on. A handle's length is its type's;
    /// the three types differ in it alone, and `Mac` is the longest. Its
    /// header is not read here: `hash_header_refuses_every_other_header`
    /// covers it. A constructor's `out` is the 8 bytes of a pointer.
    #[kani::proof]
    #[kani::unwind(5)]
    fn hash_span_checks_admit_only_valid_disjoint_ranges() {
        let key = Range::any(false, true);
        let data = Range::any(false, false);
        let out = Range::any(true, true);
        let handle = Range {
            len: size_of::<Handle<Mac>>(),
            ..Range::any(true, true)
        };
        let slot = Range {
            len: 8,
            ..Range::any(true, true)
        };
        let (key_ptr, data_ptr, out_ptr) = (
            without_provenance::<u8>(key.addr),
            without_provenance::<u8>(data.addr),
            without_provenance_mut::<u8>(out.addr),
        );
        let h = without_provenance::<OxiHmac>(handle.addr);
        let slot_ptr = without_provenance_mut::<*mut OxiHmac>(slot.addr);

        let plain = one_shot_spans(data_ptr, data.len, out_ptr, out.len);
        is_the_contract(accepted(Ok(()), plain), &[data, out]);

        let keyed = keyed_spans((key_ptr, key.len), (data_ptr, data.len), out_ptr, out.len);
        is_the_contract(accepted(Ok(()), keyed), &[key, data, out]);

        let plain_new = plain_new_spans(slot_ptr);
        is_the_contract(accepted(Ok(()), plain_new), &[slot]);

        let mac_new = mac_new_spans(key_ptr, key.len, slot_ptr);
        is_the_contract(accepted(Ok(()), mac_new), &[key, slot]);

        let received = Range::any(false, true);
        let received_ptr = without_provenance::<u8>(received.addr);
        let verified = verify_spans(
            (key_ptr, key.len),
            (data_ptr, data.len),
            received_ptr,
            received.len,
        );
        is_the_contract(accepted(Ok(()), verified), &[key, data, received]);

        let on_a_handle = received_spans(h, received_ptr, received.len);
        is_the_contract(accepted(Ok(()), on_a_handle), &[handle, received]);

        let update = update_spans::<Mac>(h, data_ptr, data.len);
        is_the_contract(accepted(Ok(()), update), &[handle, data]);

        let output = output_spans::<Mac>(h, out_ptr, out.len);
        is_the_contract(accepted(Ok(()), output), &[handle, out]);
    }

    /// The header check accepts a header exactly when its magic is the
    /// type's and its kind is one of the type's, ten, seven and two of them.
    ///
    /// Bound: none. The header is any 8-byte value.
    #[kani::proof]
    #[kani::unwind(12)]
    fn hash_header_refuses_every_other_header() {
        let header = OxiKeyHeader {
            kind: kani::any(),
            magic: kani::any(),
        };
        let (kind, magic) = (header.kind, header.magic);
        let digest = matches!(kind, 1..=6 | 10..=13);
        let mac = matches!(kind, 42..=44 | 47..=50);
        let xof = matches!(kind, 20 | 21);
        assert!(is_header_of::<Digest>(header) == (digest && magic == 0x4F58_4853));
        assert!(is_header_of::<Mac>(header) == (mac && magic == 0x4F58_484D));
        assert!(is_header_of::<Xof>(header) == (xof && magic == 0x4F58_5846));
    }
}
