//! The digest, HMAC and SHAKE services: one-shot methods of [`Module`], and
//! handles that take a message in parts.

use core::ffi::c_int;
use core::ptr::{self, NonNull};

use crate::error::{Error, Site};
use crate::module::{Module, check};
use crate::ops::{input, owned, status_or_wipe};
use crate::sys;
use crate::{
    SHA3_224_LEN, SHA3_256_LEN, SHA3_384_LEN, SHA3_512_LEN, SHA224_LEN, SHA256_LEN, SHA384_LEN,
    SHA512_224_LEN, SHA512_256_LEN, SHA512_LEN,
};

macro_rules! digests {
    ($($digest:ident, $digest_into:ident, $c_fn:path, $len:ident, $name:literal, $standard:literal;)*) => {
        impl Module {$(
            #[doc = concat!($name, " of `data` (", $standard, "), returned by value.")]
            #[doc = ""]
            #[doc = concat!("It is for public input; for a secret use [`Module::", stringify!($digest_into), "`]: a returned array is copied and not zeroized.")]
            #[doc = ""]
            #[doc = "# Errors"]
            #[doc = ""]
            #[doc = concat!("Those of [`Module::", stringify!($digest_into), "`].")]
            pub fn $digest(self, data: &[u8]) -> Result<[u8; $len], Error> {
                let mut out = [0u8; $len];
                self.$digest_into(data, &mut out)?;
                Ok(out)
            }

            #[doc = concat!($name, " of `data` (", $standard, "), written into `out`, which is zeroed on every error.")]
            #[doc = ""]
            #[doc = "# Errors"]
            #[doc = ""]
            #[doc = "In the order they are checked:"]
            #[doc = ""]
            #[doc = "1. [`Error::NotOperational`] unless the module is operational, the error state included;"]
            #[doc = concat!("2. [`Error::AlgorithmRestricted`] when the active profile does not admit ", $name, ";")]
            #[doc = "3. [`Error::NotOperational`] when the module is found not operational before the message is absorbed;"]
            #[doc = "4. [`Error::InvalidInput`] for a message longer than the function's length bound, 2^61 − 1 bytes for SHA-224 and SHA-256 and out of a slice's reach for the others;"]
            #[doc = "5. [`Error::NotOperational`] when the module is found not operational after the digest is computed."]
            pub fn $digest_into(self, data: &[u8], out: &mut [u8; $len]) -> Result<(), Error> {
                // SAFETY: U1; U2 for `data`; U3, `out` is the digest's length
                // in writable bytes.
                let code = unsafe { $c_fn(input(data), data.len(), out.as_mut_ptr()) };
                status_or_wipe(code, Site::Other, out)
            }
        )*}
    };
}

digests! {
    sha224, sha224_into, sys::oxi_sha224, SHA224_LEN, "SHA-224", "FIPS 180-4";
    sha256, sha256_into, sys::oxi_sha256, SHA256_LEN, "SHA-256", "FIPS 180-4";
    sha384, sha384_into, sys::oxi_sha384, SHA384_LEN, "SHA-384", "FIPS 180-4";
    sha512, sha512_into, sys::oxi_sha512, SHA512_LEN, "SHA-512", "FIPS 180-4";
    sha512_224, sha512_224_into, sys::oxi_sha512_224, SHA512_224_LEN, "SHA-512/224", "FIPS 180-4";
    sha512_256, sha512_256_into, sys::oxi_sha512_256, SHA512_256_LEN, "SHA-512/256", "FIPS 180-4";
    sha3_224, sha3_224_into, sys::oxi_sha3_224, SHA3_224_LEN, "SHA3-224", "FIPS 202";
    sha3_256, sha3_256_into, sys::oxi_sha3_256, SHA3_256_LEN, "SHA3-256", "FIPS 202";
    sha3_384, sha3_384_into, sys::oxi_sha3_384, SHA3_384_LEN, "SHA3-384", "FIPS 202";
    sha3_512, sha3_512_into, sys::oxi_sha3_512, SHA3_512_LEN, "SHA3-512", "FIPS 202";
}

macro_rules! macs {
    ($($mac:ident, $verify:ident, $c_fn:path, $c_verify:path, $len:ident, $name:literal;)*) => {
        impl Module {$(
            #[doc = concat!($name, " of `data` under `key` (FIPS 198-1), written into `mac_out`, which is zeroed on every error.")]
            #[doc = ""]
            #[doc = "The MAC is not truncated."]
            #[doc = concat!("To check a received MAC, use [`Module::", stringify!($verify), "`].")]
            #[doc = "A caller that compares MACs itself, as for a truncated one, uses [`Module::secret_eq`]."]
            #[doc = ""]
            #[doc = "# Errors"]
            #[doc = ""]
            #[doc = "In the order they are checked:"]
            #[doc = ""]
            #[doc = "1. [`Error::NotOperational`] unless the module is operational, the error state included;"]
            #[doc = concat!("2. [`Error::AlgorithmRestricted`] when the active profile does not admit ", $name, ";")]
            #[doc = "3. [`Error::NotOperational`] when the module is found not operational before the key is set or the message is absorbed;"]
            #[doc = "4. [`Error::InvalidInput`] for a key shorter than 14 bytes or longer than 65,536, and for a message longer than the function's length bound, 2^61 − 65 bytes for HMAC-SHA-256 and out of a slice's reach for the others;"]
            #[doc = "5. [`Error::NotOperational`] when the module is found not operational after the MAC is computed."]
            pub fn $mac(self, key: &[u8], data: &[u8], mac_out: &mut [u8; $len]) -> Result<(), Error> {
                // SAFETY: U1; U2 for `key`, passed by its own pointer, which
                // is not NULL for an empty slice either, and for `data`; U3,
                // `mac_out` is the MAC's length in writable bytes.
                let code = unsafe {
                    $c_fn(
                        key.as_ptr(),
                        key.len(),
                        input(data),
                        data.len(),
                        mac_out.as_mut_ptr(),
                    )
                };
                status_or_wipe(code, Site::Other, mac_out)
            }

            #[doc = concat!("Verifies `mac` as the ", $name, " of `data` under `key` (FIPS 198-1).")]
            #[doc = ""]
            #[doc = "The library compares the whole MAC without an exit at the first difference, and does not return the one it computed. For a truncated MAC, compute the MAC, truncate it and compare with [`Module::secret_eq`]."]
            #[doc = ""]
            #[doc = "# Errors"]
            #[doc = ""]
            #[doc = "In the order they are checked:"]
            #[doc = ""]
            #[doc = "1. [`Error::NotOperational`] unless the module is operational, the error state included;"]
            #[doc = concat!("2. [`Error::AlgorithmRestricted`] when the active profile does not admit ", $name, ";")]
            #[doc = "3. [`Error::NotOperational`] when the module is found not operational before the key is set or the message is absorbed;"]
            #[doc = "4. [`Error::InvalidInput`] for a key shorter than 14 bytes or longer than 65,536, and for a message longer than the function's length bound, 2^61 − 65 bytes for HMAC-SHA-256 and out of a slice's reach for the others;"]
            #[doc = "5. [`Error::NotOperational`] when the module is found not operational after the comparison, whatever that gave;"]
            #[doc = "6. [`Error::TagMismatch`] for a `mac` that is not the MAC of `data` under `key`."]
            pub fn $verify(self, key: &[u8], data: &[u8], mac: &[u8; $len]) -> Result<(), Error> {
                // SAFETY: U1; U2 for `key`, passed by its own pointer, which
                // is not NULL for an empty slice either, for `data`, and for
                // `mac`, an array of the length the function reads.
                let code = unsafe {
                    $c_verify(
                        key.as_ptr(),
                        key.len(),
                        input(data),
                        data.len(),
                        mac.as_ptr(),
                    )
                };
                check(code)
            }
        )*}
    };
}

macs! {
    hmac_sha256, hmac_sha256_verify, sys::oxi_hmac_sha256, sys::oxi_hmac_sha256_verify, SHA256_LEN, "HMAC-SHA-256";
    hmac_sha384, hmac_sha384_verify, sys::oxi_hmac_sha384, sys::oxi_hmac_sha384_verify, SHA384_LEN, "HMAC-SHA-384";
    hmac_sha512, hmac_sha512_verify, sys::oxi_hmac_sha512, sys::oxi_hmac_sha512_verify, SHA512_LEN, "HMAC-SHA-512";
    hmac_sha3_224, hmac_sha3_224_verify, sys::oxi_hmac_sha3_224, sys::oxi_hmac_sha3_224_verify, SHA3_224_LEN, "HMAC-SHA3-224";
    hmac_sha3_256, hmac_sha3_256_verify, sys::oxi_hmac_sha3_256, sys::oxi_hmac_sha3_256_verify, SHA3_256_LEN, "HMAC-SHA3-256";
    hmac_sha3_384, hmac_sha3_384_verify, sys::oxi_hmac_sha3_384, sys::oxi_hmac_sha3_384_verify, SHA3_384_LEN, "HMAC-SHA3-384";
    hmac_sha3_512, hmac_sha3_512_verify, sys::oxi_hmac_sha3_512, sys::oxi_hmac_sha3_512_verify, SHA3_512_LEN, "HMAC-SHA3-512";
}

macro_rules! xofs {
    ($($xof:ident, $c_fn:path, $name:literal;)*) => {
        impl Module {$(
            #[doc = concat!("The first `out.len()` bytes of the ", $name, " output for `data` (FIPS 202), written into `out`, which is zeroed on every error.")]
            #[doc = ""]
            #[doc = "Every request goes to the library as one call. For more than 65,536 bytes squeeze a [`Shake`] in parts."]
            #[doc = ""]
            #[doc = "# Errors"]
            #[doc = ""]
            #[doc = "In the order they are checked:"]
            #[doc = ""]
            #[doc = "1. [`Error::NotOperational`] unless the module is operational, the error state included;"]
            #[doc = concat!("2. [`Error::AlgorithmRestricted`] when the active profile does not admit ", $name, ";")]
            #[doc = "3. [`Error::OutputTooLong`] for an `out` longer than 65,536 bytes;"]
            #[doc = "4. [`Error::Internal`] when the library cannot allocate its staging buffer;"]
            #[doc = "5. [`Error::NotOperational`] when the module is found not operational after the output is computed."]
            pub fn $xof(self, data: &[u8], out: &mut [u8]) -> Result<(), Error> {
                // SAFETY: U1; U2 for `data`; U9, `out` has `out.len()`
                // writable bytes, and that is the length passed.
                let code = unsafe { $c_fn(input(data), data.len(), out.as_mut_ptr(), out.len()) };
                status_or_wipe(code, Site::Other, out)
            }
        )*}
    };
}

xofs! {
    shake128, sys::oxi_shake128, "SHAKE128";
    shake256, sys::oxi_shake256, "SHAKE256";
}

/// The digest a [`struct@Hash`] computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashKind {
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA-512/224.
    Sha512_224,
    /// SHA-512/256.
    Sha512_256,
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
}

/// The hash function under an [`Hmac`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HmacKind {
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-384.
    Sha384,
    /// HMAC-SHA-512.
    Sha512,
    /// HMAC-SHA3-224.
    Sha3_224,
    /// HMAC-SHA3-256.
    Sha3_256,
    /// HMAC-SHA3-384.
    Sha3_384,
    /// HMAC-SHA3-512.
    Sha3_512,
}

/// The extendable-output function a [`Shake`] computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShakeKind {
    /// SHAKE128.
    Shake128,
    /// SHAKE256.
    Shake256,
}

impl Module {
    /// Starts a digest of a message that arrives in parts.
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::Internal`] when the library cannot allocate the handle;
    /// 3. [`Error::NotOperational`] when the module is found not operational
    ///    before the digest is started;
    /// 4. [`Error::AlgorithmRestricted`] when the active profile does not
    ///    admit the digest;
    /// 5. [`Error::NotOperational`] when the module is found not operational
    ///    after the handle is built.
    pub fn hash(self, kind: HashKind) -> Result<Hash, Error> {
        let (new, digest_len): (unsafe extern "C" fn(*mut *mut sys::OxiHash) -> c_int, _) =
            match kind {
                HashKind::Sha224 => (sys::oxi_sha224_new, SHA224_LEN),
                HashKind::Sha256 => (sys::oxi_sha256_new, SHA256_LEN),
                HashKind::Sha384 => (sys::oxi_sha384_new, SHA384_LEN),
                HashKind::Sha512 => (sys::oxi_sha512_new, SHA512_LEN),
                HashKind::Sha512_224 => (sys::oxi_sha512_224_new, SHA512_224_LEN),
                HashKind::Sha512_256 => (sys::oxi_sha512_256_new, SHA512_256_LEN),
                HashKind::Sha3_224 => (sys::oxi_sha3_224_new, SHA3_224_LEN),
                HashKind::Sha3_256 => (sys::oxi_sha3_256_new, SHA3_256_LEN),
                HashKind::Sha3_384 => (sys::oxi_sha3_384_new, SHA3_384_LEN),
                HashKind::Sha3_512 => (sys::oxi_sha3_512_new, SHA3_512_LEN),
            };
        let mut handle = ptr::null_mut();
        // SAFETY: U1, `new` is an `OxiHash` constructor of `sys`; `handle`
        // points to a live local.
        let code = unsafe { new(&raw mut handle) };
        Ok(Hash {
            ptr: owned(code, handle)?,
            digest_len,
        })
    }

    /// Starts a MAC under `key` of a message that arrives in parts.
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::Internal`] when the library cannot allocate the handle;
    /// 3. [`Error::NotOperational`] when the module is found not operational
    ///    before the key is set;
    /// 4. [`Error::AlgorithmRestricted`] when the active profile does not
    ///    admit HMAC with the hash function;
    /// 5. [`Error::InvalidInput`] for a key shorter than 14 bytes or longer
    ///    than 65,536;
    /// 6. [`Error::NotOperational`] when the module is found not operational
    ///    after the handle is built.
    pub fn hmac(self, kind: HmacKind, key: &[u8]) -> Result<Hmac, Error> {
        type New = unsafe extern "C" fn(*const u8, usize, *mut *mut sys::OxiHmac) -> c_int;
        let (new, mac_len): (New, _) = match kind {
            HmacKind::Sha256 => (sys::oxi_hmac_sha256_new, SHA256_LEN),
            HmacKind::Sha384 => (sys::oxi_hmac_sha384_new, SHA384_LEN),
            HmacKind::Sha512 => (sys::oxi_hmac_sha512_new, SHA512_LEN),
            HmacKind::Sha3_224 => (sys::oxi_hmac_sha3_224_new, SHA3_224_LEN),
            HmacKind::Sha3_256 => (sys::oxi_hmac_sha3_256_new, SHA3_256_LEN),
            HmacKind::Sha3_384 => (sys::oxi_hmac_sha3_384_new, SHA3_384_LEN),
            HmacKind::Sha3_512 => (sys::oxi_hmac_sha3_512_new, SHA3_512_LEN),
        };
        let mut handle = ptr::null_mut();
        // SAFETY: U1, `new` is an `OxiHmac` constructor of `sys`; U2 for
        // `key`, passed by its own pointer, which is not NULL for an empty
        // slice either; `handle` points to a live local.
        let code = unsafe { new(key.as_ptr(), key.len(), &raw mut handle) };
        Ok(Hmac {
            ptr: owned(code, handle)?,
            mac_len,
        })
    }

    /// Starts a SHAKE output over a message that arrives in parts.
    ///
    /// # Errors
    ///
    /// Those of [`Module::hash`], for the extendable-output function.
    pub fn shake(self, kind: ShakeKind) -> Result<Shake, Error> {
        let new = match kind {
            ShakeKind::Shake128 => sys::oxi_shake128_new,
            ShakeKind::Shake256 => sys::oxi_shake256_new,
        };
        let mut handle = ptr::null_mut();
        // SAFETY: U1, `new` is an `OxiShake` constructor of `sys`; `handle`
        // points to a live local.
        let code = unsafe { new(&raw mut handle) };
        Ok(Shake {
            ptr: owned(code, handle)?,
        })
    }
}

/// A digest in progress, held by the library, started by [`Module::hash`].
///
/// Freed when dropped; the library zeroizes the state. It
/// implements neither `Clone` nor `Copy`, and `Debug` prints no state. It can
/// move to another thread.
///
/// ```no_run
/// use oxicrypt::{HashKind, Module, SHA384_LEN};
///
/// fn digest(m: Module, parts: &[&[u8]]) -> Result<[u8; SHA384_LEN], oxicrypt::Error> {
///     let mut hash = m.hash(HashKind::Sha384)?;
///     for part in parts {
///         hash.update(part)?;
///     }
///     let mut out = [0; SHA384_LEN];
///     hash.finalize(&mut out)?;
///     Ok(out)
/// }
/// ```
///
/// [`finalize`](Self::finalize) consumes the value, so a later call does not
/// compile:
/// ```compile_fail,E0382
/// fn again(mut h: oxicrypt::Hash, out: &mut [u8]) {
///     let _ = h.finalize(out);
///     let _ = h.update(b"more");
/// }
/// ```
/// while the calls in order do:
/// ```
/// fn in_order(mut h: oxicrypt::Hash, out: &mut [u8]) {
///     let _ = h.update(b"more");
///     let _ = h.finalize(out);
/// }
/// ```
/// Nor does a copy of the state:
/// ```compile_fail,E0599
/// fn copied(h: oxicrypt::Hash) -> oxicrypt::Hash {
///     h.clone()
/// }
/// ```
/// while passing the value on does:
/// ```
/// fn moved(h: oxicrypt::Hash) -> oxicrypt::Hash {
///     h
/// }
/// ```
/// to another thread too:
/// ```
/// fn sent<T: Send>() {}
/// sent::<oxicrypt::Hash>();
/// ```
pub struct Hash {
    ptr: NonNull<sys::OxiHash>,
    digest_len: usize,
}

/// A MAC in progress, held by the library with its keyed state, started by
/// [`Module::hmac`].
///
/// Freed when dropped; the library zeroizes the state. It
/// implements neither `Clone` nor `Copy`, and `Debug` prints no state. It can
/// move to another thread.
///
/// [`finalize`](Self::finalize) and [`verify`](Self::verify) consume the
/// value, so a later call does not compile:
/// ```compile_fail,E0382
/// fn again(mut h: oxicrypt::Hmac, mac_out: &mut [u8]) {
///     let _ = h.finalize(mac_out);
///     let _ = h.update(b"more");
/// }
/// ```
/// ```compile_fail,E0382
/// fn again(h: oxicrypt::Hmac, mac: &[u8]) {
///     let _ = h.verify(mac);
///     let _ = h.verify(mac);
/// }
/// ```
/// while the calls in order do:
/// ```
/// fn in_order(mut h: oxicrypt::Hmac, mac_out: &mut [u8]) {
///     let _ = h.update(b"more");
///     let _ = h.finalize(mac_out);
/// }
/// fn checked(mut h: oxicrypt::Hmac, mac: &[u8]) {
///     let _ = h.update(b"more");
///     let _ = h.verify(mac);
/// }
/// ```
/// Nor does a copy of the keyed state:
/// ```compile_fail,E0599
/// fn copied(h: oxicrypt::Hmac) -> oxicrypt::Hmac {
///     h.clone()
/// }
/// ```
/// while passing the value on does:
/// ```
/// fn moved(h: oxicrypt::Hmac) -> oxicrypt::Hmac {
///     h
/// }
/// ```
/// to another thread too:
/// ```
/// fn sent<T: Send>() {}
/// sent::<oxicrypt::Hmac>();
/// ```
pub struct Hmac {
    ptr: NonNull<sys::OxiHmac>,
    mac_len: usize,
}

/// A SHAKE computation in progress, held by the library, started by
/// [`Module::shake`].
///
/// Freed when dropped; the library zeroizes the state. It
/// implements neither `Clone` nor `Copy`, and `Debug` prints no state. It can
/// move to another thread.
///
/// A copy of the state does not compile:
/// ```compile_fail,E0599
/// fn copied(s: oxicrypt::Shake) -> oxicrypt::Shake {
///     s.clone()
/// }
/// ```
/// while passing the value on does:
/// ```
/// fn moved(s: oxicrypt::Shake) -> oxicrypt::Shake {
///     s
/// }
/// ```
/// to another thread too:
/// ```
/// fn sent<T: Send>() {}
/// sent::<oxicrypt::Shake>();
/// ```
pub struct Shake {
    ptr: NonNull<sys::OxiShake>,
}

macro_rules! handle {
    ($name:ident, $free:path) => {
        // SAFETY: U7, the library-side state is changed only through
        // `&mut self` or `self`, so moving the handle to another thread
        // moves its sole user.
        unsafe impl Send for $name {}

        impl Drop for $name {
            fn drop(&mut self) {
                // SAFETY: U4, `ptr` came from a successful constructor of
                // this handle type, is private to this type and is freed only
                // here.
                unsafe { $free(self.ptr.as_ptr()) };
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    };
}

handle!(Hash, sys::oxi_hash_free);
handle!(Hmac, sys::oxi_hmac_free);
handle!(Shake, sys::oxi_shake_free);

impl Hash {
    /// Appends `data` to the message.
    ///
    /// A message past the digest's length bound, 2^61 − 1 bytes for SHA-224
    /// and SHA-256 and 2^64 − 1 for the other SHA-2 digests, is refused by
    /// [`finalize`](Self::finalize) and not here.
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::InvalidInput`] in a child process, for a handle that a
    ///    call held in the parent when it forked.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U2 for `data`.
        check(unsafe { sys::oxi_hash_update(self.ptr.as_ptr(), input(data), data.len()) })
    }

    /// Writes the digest into the first [`digest_len`](Self::digest_len)
    /// bytes of `out` and leaves the rest as it was. `out` is zeroed whole
    /// on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::InvalidInput`] in a child process, for a handle that a
    ///    call held in the parent when it forked;
    /// 3. [`Error::BufferTooSmall`] for an `out` shorter than the digest;
    /// 4. [`Error::InvalidInput`] for a message past the digest's length
    ///    bound;
    /// 5. [`Error::NotOperational`] when the module is found not operational
    ///    after the digest is computed.
    pub fn finalize(self, out: &mut [u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U9, `out` has `out.len()` writable
        // bytes, and that is the capacity passed.
        let code =
            unsafe { sys::oxi_hash_finalize(self.ptr.as_ptr(), out.as_mut_ptr(), out.len()) };
        status_or_wipe(code, Site::Other, out)
    }

    /// The length [`finalize`](Self::finalize) writes, in bytes.
    #[must_use]
    pub fn digest_len(&self) -> usize {
        self.digest_len
    }
}

impl Hmac {
    /// Appends `data` to the message.
    ///
    /// A message past the length bound, 2^61 − 65 bytes for HMAC-SHA-256 and
    /// 2^64 − 129 for HMAC-SHA-384 and HMAC-SHA-512, is refused by
    /// [`finalize`](Self::finalize) and [`verify`](Self::verify), and not
    /// here.
    ///
    /// # Errors
    ///
    /// Those of [`Hash::update`], in its order.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U2 for `data`.
        check(unsafe { sys::oxi_hmac_update(self.ptr.as_ptr(), input(data), data.len()) })
    }

    /// Writes the MAC, untruncated, into the first
    /// [`mac_len`](Self::mac_len) bytes of `mac_out` and leaves the rest as
    /// it was. `mac_out` is zeroed whole on every error.
    ///
    /// To check a received MAC, use [`verify`](Self::verify). A caller that
    /// compares MACs itself, as for a truncated one, uses
    /// [`Module::secret_eq`].
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::InvalidInput`] in a child process, for a handle that a
    ///    call held in the parent when it forked;
    /// 3. [`Error::BufferTooSmall`] for a `mac_out` shorter than the MAC;
    /// 4. [`Error::InvalidInput`] for a message past the length bound;
    /// 5. [`Error::NotOperational`] when the module is found not operational
    ///    after the MAC is computed.
    pub fn finalize(self, mac_out: &mut [u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U9, `mac_out` has `mac_out.len()`
        // writable bytes, and that is the capacity passed.
        let code = unsafe {
            sys::oxi_hmac_finalize(self.ptr.as_ptr(), mac_out.as_mut_ptr(), mac_out.len())
        };
        status_or_wipe(code, Site::Other, mac_out)
    }

    /// Verifies `mac` as the MAC of the message.
    ///
    /// The library compares the whole MAC without an exit at the first
    /// difference, and does not return the one it computed. For a truncated
    /// MAC, call [`finalize`](Self::finalize), truncate its output and compare
    /// with [`Module::secret_eq`].
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::InvalidInput`] in a child process, for a handle that a
    ///    call held in the parent when it forked;
    /// 3. [`Error::InvalidInput`] for a `mac` that is not
    ///    [`mac_len`](Self::mac_len) bytes long;
    /// 4. [`Error::NotOperational`] when the module is found not operational
    ///    before the MAC is computed;
    /// 5. [`Error::InvalidInput`] for a message past the length bound;
    /// 6. [`Error::NotOperational`] when the module is found not operational
    ///    after the comparison, whatever that gave;
    /// 7. [`Error::TagMismatch`] for a `mac` that is not the MAC of the
    ///    message under the key.
    pub fn verify(self, mac: &[u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U2 for `mac`, passed by its own
        // pointer, which is not NULL for an empty slice either.
        check(unsafe { sys::oxi_hmac_verify(self.ptr.as_ptr(), mac.as_ptr(), mac.len()) })
    }

    /// The length [`finalize`](Self::finalize) writes and
    /// [`verify`](Self::verify) accepts, in bytes.
    #[must_use]
    pub fn mac_len(&self) -> usize {
        self.mac_len
    }
}

impl Shake {
    /// Appends `data` to the message.
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::InvalidInput`] in a child process, for a handle that a
    ///    call held in the parent when it forked;
    /// 3. [`Error::InvalidInput`] after the first
    ///    [`squeeze`](Self::squeeze), which ended the message.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U2 for `data`.
        check(unsafe { sys::oxi_shake_update(self.ptr.as_ptr(), input(data), data.len()) })
    }

    /// Writes the next `out.len()` bytes of the output string into `out`,
    /// which is zeroed on every error.
    ///
    /// The first call ends the message, one with an empty `out` included.
    /// Successive calls return successive bytes, whatever the lengths. Every
    /// request goes to the library as one call.
    ///
    /// # Errors
    ///
    /// In the order they are checked:
    ///
    /// 1. [`Error::NotOperational`] unless the module is operational, the
    ///    error state included;
    /// 2. [`Error::InvalidInput`] in a child process, for a handle that a
    ///    call held in the parent when it forked;
    /// 3. [`Error::OutputTooLong`] for an `out` longer than 65,536 bytes,
    ///    which leaves the output position where it was and a message that
    ///    has not ended open;
    /// 4. [`Error::Internal`] when the library cannot allocate its staging
    ///    buffer, with the same effect;
    /// 5. [`Error::NotOperational`] when the module is found not operational
    ///    after the output is computed.
    pub fn squeeze(&mut self, out: &mut [u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U9, `out` has `out.len()` writable
        // bytes, and that is the length passed.
        let code =
            unsafe { sys::oxi_shake_squeeze(self.ptr.as_ptr(), out.as_mut_ptr(), out.len()) };
        status_or_wipe(code, Site::Other, out)
    }
}
