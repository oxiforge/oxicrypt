//! C ABI for ECDH key agreement on P-256 and P-384: a private key held in an
//! opaque handle, which one shared-secret call consumes.
//!
//! # Lifecycle
//!
//! ```c
//! OxiEcdhP256PrivateKey *key = NULL;
//! uint8_t mine[65], peer[65], z[32];
//! if (oxi_ecdh_p256_private_key_new_generate_rbg(drbg, mine, &key) != 0) { /* error */ }
//! /* send `mine`, receive `peer` */
//! int rc = oxi_ecdh_p256_private_key_shared_secret(&key, peer, z);
//! /* `key` is NULL now, whatever `rc` is */
//! ```
//!
//! A key that is not used goes to its `_free` function, which accepts NULL.
//!
//! # Handles
//!
//! A handle is an allocation of this crate that starts with an
//! [`OxiKeyHeader`], as an AES key handle does, with a kind per curve and a
//! magic of its own. Every function reads the header before it forms a
//! reference of the handle's type. A handle of another type that starts with
//! that header, which is every AES key, hash, HMAC and SHAKE handle and the
//! ECDH key of the other curve, is refused and left alone.
//!
//! The Rust constructor returns the key, which is copied into the allocation
//! and wiped where it was. The shared-secret call moves it out of the
//! allocation into the Rust service, which wipes it there. Whether either
//! leaves another copy on the stack is unproven: no test here reads the
//! stack. A handle is released only through [`wipe_and_free`], which
//! zeroizes every byte of the allocation.
//!
//! # Check order
//!
//! Key generation checks, in this order: a NULL pointer; a range that ends
//! past the address space, or two that overlap; the module state; the memory
//! for the handle; the profile, for the curve and then for the DRBG; a DRBG
//! handle inherited from another process, then one in use. The operation
//! comes last.
//!
//! The shared-secret call looks at the key first: a NULL `key` or `*key`,
//! then a handle that is not this curve's. From there on the call owns the
//! handle, and every return wipes it, frees it and leaves `*key` NULL. The
//! other pointers, their ranges, the module state, the profile and the
//! operation follow.

use core::ffi::c_int;
use core::mem::offset_of;
use core::ptr::{NonNull, addr_of_mut, null_mut};

use oxicrypt_ecdh::{EcdhP256PrivateKey, EcdhP384PrivateKey, SharedSecretP256, SharedSecretP384};
use oxicrypt_module::{Error, Service, require_allowed, require_operational};

use crate::aes::{Null, OxiKeyHeader, Span, accepted, code, input, span, write_all};
use crate::error::OxiResult as R;
use crate::pq::{admit, array};
use crate::rbg::{DrbgKind, OxiDrbg, allocate, wipe_and_free, with_held};

/// The magic every live ECDH key handle carries.
pub(crate) const ECDH_MAGIC: u32 = 0x4F58_4543;

/// The private key of one ECDH P-256 key agreement, made by
/// [`oxi_ecdh_p256_private_key_new_generate_rbg`]. One call of
/// [`oxi_ecdh_p256_private_key_shared_secret`] consumes it, and
/// [`oxi_ecdh_p256_private_key_free`] releases one that is not used. No
/// function returns or accepts its bytes. One thread uses it at a time: the
/// handle has no busy flag.
///
/// After `fork` the child has its own copy of a key that was not used, and
/// the library does not detect it. Use the key in one process only, and free
/// the copy in the other.
pub struct OxiEcdhP256PrivateKey {
    _opaque: [u8; 0],
}

/// The private key of one ECDH P-384 key agreement, made by
/// [`oxi_ecdh_p384_private_key_new_generate_rbg`]. One call of
/// [`oxi_ecdh_p384_private_key_shared_secret`] consumes it, and
/// [`oxi_ecdh_p384_private_key_free`] releases one that is not used. No
/// function returns or accepts its bytes. One thread uses it at a time: the
/// handle has no busy flag.
///
/// After `fork` the child has its own copy of a key that was not used, and
/// the library does not detect it. Use the key in one process only, and free
/// the copy in the other.
pub struct OxiEcdhP384PrivateKey {
    _opaque: [u8; 0],
}

/// One curve's Rust key and services, with the kind of its handles and their
/// C type. The key owns nothing but its bytes, which its drop wipes.
trait EcdhKey: Sized {
    type Handle;
    type PublicKey: AsRef<[u8]> + Copy;
    /// `Z`, which wipes itself on drop.
    type Secret;
    const KIND: u32;
    const SERVICE: Service;
    const PUBLIC_KEY_LEN: usize;
    const SECRET_LEN: usize;

    fn generate(rbg: &mut DrbgKind) -> Result<(Self, Self::PublicKey), Error>;
    fn public_key(bytes: &[u8]) -> Result<&Self::PublicKey, R>;
    fn agree(self, peer: &Self::PublicKey) -> Result<Self::Secret, Error>;
    fn bytes(secret: &Self::Secret) -> &[u8];
}

impl EcdhKey for EcdhP256PrivateKey {
    type Handle = OxiEcdhP256PrivateKey;
    type PublicKey = [u8; oxicrypt_ecdh::PUBLIC_KEY_LEN];
    type Secret = SharedSecretP256;
    const KIND: u32 = 1;
    const SERVICE: Service = Service::EcdhP256;
    const PUBLIC_KEY_LEN: usize = oxicrypt_ecdh::PUBLIC_KEY_LEN;
    const SECRET_LEN: usize = oxicrypt_ecdh::SHARED_SECRET_LEN;

    fn generate(rbg: &mut DrbgKind) -> Result<(Self, Self::PublicKey), Error> {
        oxicrypt_ecdh::generate_keypair_p256(rbg)
    }
    fn public_key(bytes: &[u8]) -> Result<&Self::PublicKey, R> {
        array(bytes)
    }
    fn agree(self, peer: &Self::PublicKey) -> Result<Self::Secret, Error> {
        oxicrypt_ecdh::compute_shared_secret_p256(self, peer)
    }
    fn bytes(secret: &Self::Secret) -> &[u8] {
        secret.as_bytes()
    }
}

impl EcdhKey for EcdhP384PrivateKey {
    type Handle = OxiEcdhP384PrivateKey;
    type PublicKey = [u8; oxicrypt_ecdh::P384_PUBLIC_KEY_LEN];
    type Secret = SharedSecretP384;
    const KIND: u32 = 2;
    const SERVICE: Service = Service::EcdhP384;
    const PUBLIC_KEY_LEN: usize = oxicrypt_ecdh::P384_PUBLIC_KEY_LEN;
    const SECRET_LEN: usize = oxicrypt_ecdh::P384_SHARED_SECRET_LEN;

    fn generate(rbg: &mut DrbgKind) -> Result<(Self, Self::PublicKey), Error> {
        oxicrypt_ecdh::generate_keypair_p384(rbg)
    }
    fn public_key(bytes: &[u8]) -> Result<&Self::PublicKey, R> {
        array(bytes)
    }
    fn agree(self, peer: &Self::PublicKey) -> Result<Self::Secret, Error> {
        oxicrypt_ecdh::compute_shared_secret_p384(self, peer)
    }
    fn bytes(secret: &Self::Secret) -> &[u8] {
        secret.as_bytes()
    }
}

const _: () = assert!(
    EcdhP256PrivateKey::KIND != EcdhP384PrivateKey::KIND,
    "the two curves share a header kind"
);

/// A handle's allocation: the header, then the key, which is `None` while
/// the handle is being made and once the shared-secret call has taken it.
#[repr(C)]
struct KeyHandle<K> {
    header: OxiKeyHeader,
    key: Option<K>,
}

const _: () = assert!(
    offset_of!(KeyHandle<EcdhP256PrivateKey>, header) == 0
        && offset_of!(KeyHandle<EcdhP384PrivateKey>, header) == 0
);

/// The header a live handle of `K`'s curve carries.
const fn header_of<K: EcdhKey>() -> OxiKeyHeader {
    OxiKeyHeader {
        kind: K::KIND,
        magic: ECDH_MAGIC,
    }
}

/// A handle the call owns. Dropping it wipes and frees the allocation.
struct Owned<K: EcdhKey>(NonNull<KeyHandle<K>>);

impl<K: EcdhKey> Owned<K> {
    /// A new handle with no key.
    fn new() -> Result<Self, R> {
        let handle = allocate::<KeyHandle<K>>()?;
        // SAFETY: the allocation is fresh and has the layout of
        // `KeyHandle<K>`, which this write initialises.
        unsafe {
            handle.write(KeyHandle {
                header: header_of::<K>(),
                key: None,
            });
        }
        Ok(Self(handle))
    }

    /// Takes the handle at `*key` and leaves NULL there. `NullPointer` for a
    /// NULL `key` or `*key`, and `InvalidInput` for a handle whose header is
    /// not `K`'s, change nothing.
    ///
    /// # Safety
    ///
    /// `key` must be NULL or valid and aligned for a read and a write of one
    /// pointer, which must be NULL or a live handle that starts with an
    /// [`OxiKeyHeader`] and that no other thread is using.
    unsafe fn take(key: *mut *mut K::Handle) -> Result<Self, R> {
        if key.is_null() {
            return Err(R::NullPointer);
        }
        // SAFETY: `key` is non-NULL here, and valid and aligned for the read
        // by contract.
        let handle = NonNull::new(unsafe { *key }).ok_or(R::NullPointer)?;
        // SAFETY: the handle is live and starts with an `OxiKeyHeader` by
        // contract, so the read stays inside its allocation.
        if unsafe { handle.cast::<OxiKeyHeader>().read() } != header_of::<K>() {
            return Err(R::InvalidInput);
        }
        // SAFETY: `key` is valid and aligned for the write by contract.
        unsafe { *key = null_mut() };
        // The header names `K`'s curve and carries the magic, which only
        // `new` writes, at the start of a `KeyHandle<K>` allocation.
        Ok(Self(handle.cast()))
    }

    /// The key's place in the allocation.
    fn key(&mut self) -> &mut Option<K> {
        // SAFETY: `new` and `take` give a live `KeyHandle<K>` that this
        // value alone reaches, and the borrow is tied to `&mut self`.
        unsafe { &mut (*self.0.as_ptr()).key }
    }

    /// The memory of the handle, which the call writes.
    fn span(&self) -> Result<Span, R> {
        span(
            self.0.as_ptr(),
            size_of::<KeyHandle<K>>(),
            true,
            Null::Required,
        )
    }
}

impl<K: EcdhKey> Drop for Owned<K> {
    fn drop(&mut self) {
        // SAFETY: `new` made the allocation with the layout of
        // `KeyHandle<K>`, and `take` accepts only such a one. This value
        // alone reaches it, so it is released once.
        unsafe { wipe_and_free(self.0.as_ptr()) };
    }
}

/// The ranges of key generation: the DRBG handle, the public key, the
/// pointer to the new handle. The call writes all three.
fn generate_spans<K: EcdhKey>(
    drbg: *mut OxiDrbg,
    public_key_out: *mut u8,
    out: *mut *mut K::Handle,
) -> [Result<Span, R>; 3] {
    [
        span(drbg, size_of::<OxiDrbg>(), true, Null::Required),
        span(public_key_out, K::PUBLIC_KEY_LEN, true, Null::Required),
        span(out, size_of::<*mut K::Handle>(), true, Null::Required),
    ]
}

/// The ranges of a shared-secret call: the pointer to the handle, the
/// handle, the peer's public key, `Z`. The call writes all but the public
/// key.
fn shared_secret_spans<K: EcdhKey>(
    key: *mut *mut K::Handle,
    owned: &Owned<K>,
    peer: *const u8,
    shared_secret_out: *mut u8,
) -> [Result<Span, R>; 4] {
    [
        span(key, size_of::<*mut K::Handle>(), true, Null::Required),
        owned.span(),
        span(peer, K::PUBLIC_KEY_LEN, false, Null::Required),
        span(shared_secret_out, K::SECRET_LEN, true, Null::Required),
    ]
}

/// Generates a key pair from the caller's DRBG handle: the public key goes
/// to `public_key_out` and the handle to `out`.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from a `_new_rbg` function,
/// `public_key_out` NULL or valid for writes of the curve's public key, and
/// `out` NULL or valid for a write of one pointer.
unsafe fn generate<K: EcdhKey>(
    drbg: *mut OxiDrbg,
    public_key_out: *mut u8,
    out: *mut *mut K::Handle,
) -> Result<(), R> {
    accepted(Ok(()), generate_spans::<K>(drbg, public_key_out, out))?;
    require_operational().map_err(R::from)?;
    let mut owned = Owned::<K>::new()?;
    require_allowed(K::SERVICE).map_err(R::from)?;
    let place = owned.key();
    let fill = |rbg: &mut DrbgKind| {
        // The key is copied and not moved: the drop of `made` wipes the one
        // here, where a move would leave its bytes.
        let made = K::generate(rbg);
        match &made {
            Ok((key, public_key)) => {
                // SAFETY: `key` is a live `K`, which owns nothing but its
                // bytes, so each of the two copies may be dropped.
                *place = Some(unsafe { core::ptr::read(key) });
                Ok(*public_key)
            }
            Err(e) => Err(R::from(*e)),
        }
    };
    // SAFETY: `drbg` is non-NULL after `accepted` and a live handle by
    // contract.
    let public_key = unsafe { with_held(drbg, fill) }??;
    let handle = owned.0.as_ptr().cast::<K::Handle>();
    // SAFETY: `handle` is a local that lives for this call, and its bytes are
    // initialised.
    let handle_bytes = unsafe {
        core::slice::from_raw_parts(
            core::ptr::from_ref(&handle).cast::<u8>(),
            size_of::<*mut K::Handle>(),
        )
    };
    // SAFETY: `accepted` found both destinations non-NULL and disjoint. Each
    // is valid for its source's length by contract, and neither is memory of
    // this function. The state is read again before each copy, and a refused
    // second copy zeroes the public key.
    unsafe {
        write_all(&[
            (public_key_out, public_key.as_ref()),
            (out.cast::<u8>(), handle_bytes),
        ])
    }?;
    // The caller owns the handle now.
    core::mem::forget(owned);
    Ok(())
}

/// Computes `Z` from the key at `*key` and the peer's public key, writes it
/// to `shared_secret_out`, and destroys the key.
///
/// # Safety
///
/// `key` must be NULL or valid and aligned for a read and a write of one
/// pointer, which is as for [`Owned::take`]. `peer` must be NULL or valid for
/// reads of the curve's public key, and `shared_secret_out` NULL or valid for
/// writes of its shared secret.
unsafe fn shared_secret<K: EcdhKey>(
    key: *mut *mut K::Handle,
    peer: *const u8,
    shared_secret_out: *mut u8,
) -> Result<(), R> {
    // SAFETY: the contract is this function's own.
    let mut owned = unsafe { Owned::<K>::take(key) }?;
    accepted(
        Ok(()),
        shared_secret_spans(key, &owned, peer, shared_secret_out),
    )?;
    admit(K::SERVICE)?;
    // SAFETY: `accepted` found `peer` non-NULL and disjoint from every range
    // the call writes, and it is valid for the read by contract.
    let peer = K::public_key(unsafe { input(peer, K::PUBLIC_KEY_LEN) })?;
    // `Z` stays where the service wrote it, and the drop of `answer` wipes it
    // there: `?` or a conversion of the answer could move it and leave a copy
    // (unproven: no test here reads the stack).
    let answer = owned.key().take().ok_or(R::Internal)?.agree(peer);
    let secret = answer.as_ref().map_err(|e| R::from(*e))?;
    // SAFETY: `accepted` found `shared_secret_out` non-NULL. It is valid for
    // the write by contract, and `answer` is this function's own.
    unsafe { write_all(&[(shared_secret_out, K::bytes(secret))]) }
}

/// Wipes and frees a handle of `K`'s curve. NULL, or a handle of another
/// type, frees nothing.
///
/// # Safety
///
/// `key` must be NULL or a live handle that starts with an [`OxiKeyHeader`]
/// and that no other thread is using.
unsafe fn free<K: EcdhKey>(mut key: *mut K::Handle) {
    // SAFETY: `key` is a local, and what it holds is as the contract of
    // `take` requires. The handle is freed when the result drops.
    drop(unsafe { Owned::<K>::take(addr_of_mut!(key)) });
}

// ── ECDH P-256 ───────────────────────────────────────────────────

/// Generate a P-256 key pair for one key agreement (SP 800-56A Rev. 3
/// §5.6.1.2.2), from an instantiated DRBG handle.
///
/// On success, writes the public key `0x04 || X || Y`, 65 bytes, to
/// `public_key_out` and the private key's handle to `*out`. The key is
/// consumed by [`oxi_ecdh_p256_private_key_shared_secret`] or released with
/// [`oxi_ecdh_p256_private_key_free`]. The public key passed full validation
/// and the pair a pairwise consistency test (FIPS 140-3 IG 10.3.A).
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: a pointer is NULL.
/// - `InvalidInput = 5`: a range runs past the end of the address space, or
///   two of the DRBG handle, the 65 bytes and `*out` overlap.
/// - `NotOperational = 1`: the module is not operational.
/// - `Internal = 255`: no memory for the handle.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ECDH on
///   P-256, or does not admit the DRBG.
/// - `InvalidInput = 5`: the DRBG handle is inherited from another process.
/// - `Busy = 32`: the DRBG handle is in use.
/// - `Uninstantiated = 8`: the DRBG has no current instantiation.
///   `Busy = 32`: its reseed finds the entropy source busy. The module stays
///   operational. `EntropyUnavailable = 33`: its reseed fails. The module is
///   in its error state.
/// - `RbgOutputRejected = 35`: the sampler rejected 64 draws.
/// - `ConditionalTestFailed = 3`: the new pair failed its validation or its
///   pairwise consistency test. The module is in its error state.
/// - `NotOperational = 1`: the module failed during the call.
/// - `Ok = 0`.
///
/// On an error the pair is wiped and `*out` is not written.
/// `public_key_out` is not written either, unless the module failed after
/// that write, which zeroes it.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from a `_new_rbg` function,
/// `public_key_out` NULL or valid for writes of 65 bytes, and `out` NULL or
/// valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p256_private_key_new_generate_rbg(
    drbg: *mut OxiDrbg,
    public_key_out: *mut u8,
    out: *mut *mut OxiEcdhP256PrivateKey,
) -> c_int {
    // SAFETY: the contract is this function's own.
    code(unsafe { generate::<EcdhP256PrivateKey>(drbg, public_key_out, out) })
}

/// Compute the P-256 shared secret `Z` (SP 800-56A Rev. 3 §5.7.1.2) from the
/// private key at `*key` and the peer's public key, and destroy the key.
///
/// `peer_public_key` is `0x04 || X || Y`, 65 bytes, and undergoes full
/// validation (SP 800-56A Rev. 3 §5.6.2.3.3). On success, writes `Z`, the
/// 32-byte big-endian x-coordinate, to `shared_secret_out`.
///
/// Before any other use of `Z`, the caller MUST derive keys from it with a
/// key-derivation method SP 800-56C Rev. 2 approves, such as
/// `oxi_hkdf_sha256` or the TLS key-derivation functions, and then zeroize
/// it.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `key` or `*key` is NULL.
/// - `InvalidInput = 5`: `*key` is a handle of another type. It is left
///   alone, and `*key` keeps it.
///
/// From here on the key is the call's: whatever it returns, the handle is
/// wiped and freed and `*key` is NULL.
/// - `NullPointer = 10`: another pointer is NULL.
/// - `InvalidInput = 5`: a range runs past the end of the address space, or
///   one of `*key`, the handle and the 32 bytes overlaps another range.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ECDH on
///   P-256.
/// - `NotOperational = 1`: the module failed during the call, whatever the
///   answer was.
/// - `InvalidInput = 5`: the peer's public key fails validation, or the
///   shared point is the identity.
/// - `Ok = 0`.
///
/// On an error `shared_secret_out` is not written, but if it overlaps `*key`
/// or the handle, the bytes it shares with them change when `*key` becomes
/// NULL and the handle is wiped and freed.
///
/// # Safety
///
/// `key` must be NULL or valid and aligned for a read and a write of one
/// pointer. `*key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE
/// handle that no other thread is using. `peer_public_key` must be NULL or
/// valid for reads of 65 bytes, and `shared_secret_out` NULL or valid for
/// writes of 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p256_private_key_shared_secret(
    key: *mut *mut OxiEcdhP256PrivateKey,
    peer_public_key: *const u8,
    shared_secret_out: *mut u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    code(unsafe { shared_secret::<EcdhP256PrivateKey>(key, peer_public_key, shared_secret_out) })
}

/// Free a P-256 private key that was not used. NULL is a no-op.
///
/// Every byte of the handle is zeroized before its memory is released. A
/// handle of another type is not freed and stays live.
///
/// # Safety
///
/// `key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE handle
/// that no other thread is using.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p256_private_key_free(key: *mut OxiEcdhP256PrivateKey) {
    // SAFETY: the contract is this function's own.
    unsafe { free::<EcdhP256PrivateKey>(key) };
}

// ── ECDH P-384 ───────────────────────────────────────────────────

/// Generate a P-384 key pair for one key agreement (SP 800-56A Rev. 3
/// §5.6.1.2.2), from an instantiated DRBG handle.
///
/// On success, writes the public key `0x04 || X || Y`, 97 bytes, to
/// `public_key_out` and the private key's handle to `*out`. The key is
/// consumed by [`oxi_ecdh_p384_private_key_shared_secret`] or released with
/// [`oxi_ecdh_p384_private_key_free`]. The public key passed full validation
/// and the pair a pairwise consistency test (FIPS 140-3 IG 10.3.A).
///
/// Returns the codes of [`oxi_ecdh_p256_private_key_new_generate_rbg`] in
/// the same order, with P-384 as the curve and 97 as the length, and
/// `RbgTooWeak = 31` after the check that the DRBG handle is not in use: the
/// DRBG has less than 192 bits of security strength.
///
/// On an error the pair is wiped and `*out` is not written.
/// `public_key_out` is not written either, unless the module failed after
/// that write, which zeroes it.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from a `_new_rbg` function,
/// `public_key_out` NULL or valid for writes of 97 bytes, and `out` NULL or
/// valid for a write of one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p384_private_key_new_generate_rbg(
    drbg: *mut OxiDrbg,
    public_key_out: *mut u8,
    out: *mut *mut OxiEcdhP384PrivateKey,
) -> c_int {
    // SAFETY: the contract is this function's own.
    code(unsafe { generate::<EcdhP384PrivateKey>(drbg, public_key_out, out) })
}

/// Compute the P-384 shared secret `Z` (SP 800-56A Rev. 3 §5.7.1.2) from the
/// private key at `*key` and the peer's public key, and destroy the key.
///
/// `peer_public_key` is `0x04 || X || Y`, 97 bytes, and undergoes full
/// validation (SP 800-56A Rev. 3 §5.6.2.3.3). On success, writes `Z`, the
/// 48-byte big-endian x-coordinate, to `shared_secret_out`.
///
/// Before any other use of `Z`, the caller MUST derive keys from it with a
/// key-derivation method SP 800-56C Rev. 2 approves, such as
/// `oxi_hkdf_sha384` or the TLS key-derivation functions, and then zeroize
/// it.
///
/// Returns the codes of [`oxi_ecdh_p256_private_key_shared_secret`] in the
/// same order, with P-384 as the curve and 97 and 48 as the lengths. Once
/// `*key` is found to be a P-384 ECDH key, whatever the call returns, the
/// handle is wiped and freed and `*key` is NULL. On an error
/// `shared_secret_out` is not written, but if it overlaps `*key` or the
/// handle, the bytes it shares with them change when `*key` becomes NULL and
/// the handle is wiped and freed.
///
/// # Safety
///
/// `key` must be NULL or valid and aligned for a read and a write of one
/// pointer. `*key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE
/// handle that no other thread is using. `peer_public_key` must be NULL or
/// valid for reads of 97 bytes, and `shared_secret_out` NULL or valid for
/// writes of 48 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p384_private_key_shared_secret(
    key: *mut *mut OxiEcdhP384PrivateKey,
    peer_public_key: *const u8,
    shared_secret_out: *mut u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    code(unsafe { shared_secret::<EcdhP384PrivateKey>(key, peer_public_key, shared_secret_out) })
}

/// Free a P-384 private key that was not used. NULL is a no-op.
///
/// Every byte of the handle is zeroized before its memory is released. A
/// handle of another type is not freed and stays live.
///
/// # Safety
///
/// `key` must be NULL or a live ECDH, AES key, hash, HMAC or SHAKE handle
/// that no other thread is using.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p384_private_key_free(key: *mut OxiEcdhP384PrivateKey) {
    // SAFETY: the contract is this function's own.
    unsafe { free::<EcdhP384PrivateKey>(key) };
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::hash::proofs::{Range, is_the_contract};
    use core::ptr::{null_mut, without_provenance, without_provenance_mut};

    fn spans_are_the_contract<K: EcdhKey>(public_key_len: usize, secret_len: usize) {
        let any = |len, writable| Range {
            len,
            ..Range::any(writable, true)
        };
        let public_key = any(public_key_len, true);
        let slot = any(8, true);
        let slot_ptr = without_provenance_mut::<*mut K::Handle>(slot.addr);

        let drbg = any(size_of::<OxiDrbg>(), true);
        let generated = generate_spans::<K>(
            without_provenance_mut(drbg.addr),
            without_provenance_mut(public_key.addr),
            slot_ptr,
        );
        is_the_contract(accepted(Ok(()), generated), &[drbg, public_key, slot]);

        let handle = any(size_of::<KeyHandle<K>>(), true);
        kani::assume(handle.addr != 0);
        let owned = Owned::<K>(NonNull::new(without_provenance_mut(handle.addr)).unwrap());
        let (peer, secret) = (any(public_key_len, false), any(secret_len, true));
        let shared = shared_secret_spans(
            slot_ptr,
            &owned,
            without_provenance(peer.addr),
            without_provenance_mut(secret.addr),
        );
        is_the_contract(accepted(Ok(()), shared), &[slot, handle, peer, secret]);
        // It owns no allocation.
        core::mem::forget(owned);
    }

    /// The pointer checks of key generation and of the shared-secret call
    /// accept exactly the ranges the contract states, on both curves.
    ///
    /// Bound: none on the addresses, which are any `usize` of the 64-bit
    /// target the proof runs on. The lengths are those of the types and of
    /// the curve. The address of a handle is not 0: `Owned::take` refuses
    /// that one before, as `ecdh_handle_check_refuses_every_other_header`
    /// shows.
    #[kani::proof]
    #[kani::unwind(5)]
    fn ecc_span_checks_admit_only_valid_disjoint_ranges() {
        spans_are_the_contract::<EcdhP256PrivateKey>(65, 32);
        spans_are_the_contract::<EcdhP384PrivateKey>(97, 48);
    }

    fn takes_its_own_header_alone<K: EcdhKey>(kind: u32) {
        // SAFETY: `take` refuses a NULL `key`.
        let refused = unsafe { Owned::<K>::take(null_mut()) };
        assert!(matches!(refused, Err(R::NullPointer)));
        core::mem::forget(refused);
        let mut key = null_mut();
        // SAFETY: `key` is a live local that holds NULL.
        let refused = unsafe { Owned::<K>::take(&raw mut key) };
        assert!(matches!(refused, Err(R::NullPointer)));
        core::mem::forget(refused);

        let mut header = OxiKeyHeader {
            kind: kani::any(),
            magic: kani::any(),
        };
        let own = header.kind == kind && header.magic == 0x4F58_4543;
        let before = (header.kind, header.magic);
        let handle = (&raw mut header).cast::<K::Handle>();
        key = handle;
        // SAFETY: `key` is a live local and points to a live header, which
        // is all that `take` reads of a handle.
        let taken = unsafe { Owned::<K>::take(&raw mut key) };
        match &taken {
            Ok(owned) => {
                assert!(own && key.is_null());
                assert!(owned.0.as_ptr().cast() == handle);
            }
            Err(e) => assert!(!own && *e == R::InvalidInput && key == handle),
        }
        // It owns no allocation.
        core::mem::forget(taken);
        assert!(own || (header.kind, header.magic) == before);
    }

    /// `Owned::take` accepts a handle exactly when its header has the magic
    /// of the ECDH keys and the kind of the curve, and then leaves NULL in
    /// the caller's pointer. A refusal leaves the pointer and the header as
    /// they were.
    ///
    /// Bound: none. The header is any 8-byte value.
    #[kani::proof]
    fn ecdh_handle_check_refuses_every_other_header() {
        takes_its_own_header_alone::<EcdhP256PrivateKey>(1);
        takes_its_own_header_alone::<EcdhP384PrivateKey>(2);
    }
}

#[cfg(test)]
mod ecdh_tests;
#[cfg(test)]
mod tests;

/// The answers of `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify` in an
/// operational module.
#[cfg(test)]
#[test]
fn verify_codes() {
    tests::verify_codes();
}

/// The six retired ECDH and ECDSA functions of `lib.rs` refuse every call
/// that passes their pointer and state checks, under each profile.
#[cfg(test)]
#[test]
fn deprecated_functions_refuse() {
    tests::deprecated_functions_refuse();
}
