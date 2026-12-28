//! The wrapped services, apart from the digest, HMAC and SHAKE services of
//! `hash.rs` and the TLS record keys of `tls_record.rs`.

use core::ffi::{CStr, c_char, c_int};
use core::ptr::{self, NonNull};

use crate::error::{Error, Site, status};
use crate::module::{Module, check, is_operational};
use crate::secret::{
    EcdhP256SharedSecret, EcdhP384SharedSecret, HkdfSha256Prk, HkdfSha384Prk, MlDsa44SecretKey,
    MlDsa44Seed, MlDsa65SecretKey, MlDsa65Seed, MlDsa87SecretKey, MlDsa87Seed,
    MlKem512DecapsulationKey, MlKem512Seed, MlKem768DecapsulationKey, MlKem768Seed,
    MlKem1024DecapsulationKey, MlKem1024Seed, Okm, Plaintext, SharedSecret, Tls12MasterSecret,
    wipe,
};
use crate::sys;
use crate::{
    AES_GCM_IV_LEN, AES_GCM_TAG_LEN, HKDF_SHA256_MAX_OKM_LEN, HKDF_SHA384_MAX_OKM_LEN,
    HKDF_SHA512_MAX_OKM_LEN, KDF_MAX_OUT_LEN, MlDsa44PublicKey, MlDsa44Signature, MlDsa65PublicKey,
    MlDsa65Signature, MlDsa87PublicKey, MlDsa87Signature, MlKem512Ciphertext,
    MlKem512EncapsulationKey, MlKem768Ciphertext, MlKem768EncapsulationKey, MlKem1024Ciphertext,
    MlKem1024EncapsulationKey, TLS12_KEY_BLOCK_MAX_LEN, TLS13_SHA256_MAX_OKM_LEN,
    TLS13_SHA384_MAX_OKM_LEN,
};

/// `Ok(())` for status 0. On any other status, zeroes `out`, which the
/// library may have written, and returns the mapped error.
pub(crate) fn status_or_wipe(code: c_int, site: Site, out: &mut [u8]) -> Result<(), Error> {
    let result = status(code, site);
    if result.is_err() {
        wipe(out);
    }
    result
}

/// The error of an AES request refused without calling its C function:
/// `reason` on an operational module, else [`Error::NotOperational`], which
/// the C function reports ahead of every length.
fn refusal(reason: Error) -> Error {
    if is_operational() {
        reason
    } else {
        Error::NotOperational
    }
}

/// The longest AES-GCM plaintext or ciphertext, 2^39 − 256 bits (SP 800-38D
/// §5.2.1.1), in bytes. The library applies this limit. The crate states it
/// for the two methods that allocate an output of the input's length.
const GCM_MAX_TEXT_LEN: u64 = (1 << 36) - 32;

/// Refuses a GCM text over [`GCM_MAX_TEXT_LEN`] before
/// [`Module::aes_gcm_seal_vec`] or [`Module::aes_gcm_open_vec`] allocates an
/// output of its length: [`Error::InvalidPayloadLength`] through
/// [`refusal`].
pub(crate) fn gcm_text_len(len: usize) -> Result<(), Error> {
    if u64::try_from(len).map_or(true, |n| n > GCM_MAX_TEXT_LEN) {
        return Err(refusal(Error::InvalidPayloadLength));
    }
    Ok(())
}

/// The pointer for an input slice: NULL for an empty slice, which the header
/// permits wherever a length accompanies the pointer, the key bytes of an
/// AES key constructor and of an HMAC function, the received MAC of
/// `oxi_hmac_verify`, the record of `oxi_aes_tls13_open` and
/// `oxi_aes_tls12_open` and the two strings of `oxi_secret_eq` apart. Those
/// are passed by their own pointer, so an empty key, MAC or record is refused
/// for its length, and two empty strings are compared.
pub(crate) fn input(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        ptr::null()
    } else {
        bytes.as_ptr()
    }
}

/// The handle a constructor wrote on status 0, else the mapped error.
pub(crate) fn owned<T>(code: c_int, handle: *mut T) -> Result<NonNull<T>, Error> {
    check(code)?;
    NonNull::new(handle).ok_or(Error::NullPointer)
}

/// `Ok(())` when the output `out` of an AES method is `len` bytes;
/// otherwise zeroizes `out` and returns [`Error::LengthMismatch`] through
/// [`refusal`], so the method's C function is not called.
fn same_len(out: &mut [u8], len: usize) -> Result<(), Error> {
    if out.len() == len {
        Ok(())
    } else {
        wipe(out);
        Err(refusal(Error::LengthMismatch))
    }
}

/// The signature the four KW functions share.
type KwFn = unsafe extern "C" fn(*const sys::OxiAesKwKey, *const u8, usize, *mut u8) -> c_int;

/// The signature the four KWP functions share.
type KwpFn = unsafe extern "C" fn(
    *const sys::OxiAesKwKey,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
) -> c_int;

/// One call of the KW function `f`, whose output for `data` is `out_len`
/// bytes, `None` when no length fits. `out` is zeroed on every error.
///
/// # Safety
///
/// `f` must be a KW function of `sys` that writes at most `out_len` bytes for
/// an input as long as `data`.
unsafe fn kw_call(
    f: KwFn,
    key: &AesKwKey,
    data: &[u8],
    out: &mut [u8],
    out_len: Option<usize>,
) -> Result<(), Error> {
    if out_len != Some(out.len()) {
        wipe(out);
        return Err(refusal(Error::LengthMismatch));
    }
    // SAFETY: U1, `f` is a KW function of `sys`; U4 for `key`; U2 for
    // `data`; U9, `out` has the `out_len` writable bytes `f` writes, checked
    // above.
    let code = unsafe { f(key.ptr.as_ptr(), input(data), data.len(), out.as_mut_ptr()) };
    status_or_wipe(code, Site::Other, out)
}

/// One call of the KWP function `f` with `out`'s length as its capacity;
/// the length written. `out` is zeroed on every error.
///
/// # Safety
///
/// `f` must be a KWP function of `sys`, which writes at most the capacity it
/// is given.
unsafe fn kwp_call(f: KwpFn, key: &AesKwKey, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut written = 0usize;
    // SAFETY: U1, `f` is a KWP function of `sys`; U4 for `key`; U2 for
    // `data`; U9, `out` has `out.len()` writable bytes, the capacity passed;
    // `written` points to a live local.
    let code = unsafe {
        f(
            key.ptr.as_ptr(),
            input(data),
            data.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut written,
        )
    };
    status_or_wipe(code, Site::Other, out)?;
    if written > out.len() {
        wipe(out);
        return Err(Error::Internal);
    }
    Ok(written)
}

/// The signature the one-call HKDF and the SP 800-108 counter and
/// double-pipeline functions share: three inputs, then the output.
pub(crate) type ThreeInputKdfFn = unsafe extern "C" fn(
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
) -> c_int;

/// The signature the three PBKDF2 functions share.
pub(crate) type Pbkdf2Fn =
    unsafe extern "C" fn(*const u8, usize, *const u8, usize, u32, *mut u8, usize) -> c_int;

/// The signature the three SP 800-108 feedback functions share.
pub(crate) type FeedbackFn = unsafe extern "C" fn(
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
) -> c_int;

/// `len` bytes from the key-derivation function `f` over `inputs`, in its
/// parameter order. A `len` above `max` is refused before `Okm` is
/// allocated.
pub(crate) fn three_input_kdf(
    f: ThreeInputKdfFn,
    max: usize,
    inputs: [&[u8]; 3],
    len: usize,
) -> Result<Okm, Error> {
    if len > max {
        return Err(Error::OutputTooLong);
    }
    let [a, b, c] = inputs;
    let mut okm = Okm::zeroed(len);
    // SAFETY: U1, `f` is a three-input KDF function of `sys`; U2 for `a`,
    // `b` and `c`; U9, `okm.bytes` is `len` writable bytes, bounded above,
    // owned by the zeroing type.
    let code = unsafe {
        f(
            input(a),
            a.len(),
            input(b),
            b.len(),
            input(c),
            c.len(),
            okm.bytes.as_mut_ptr(),
            okm.bytes.len(),
        )
    };
    check(code)?;
    Ok(okm)
}

/// `len` bytes from the PBKDF2 function `f`. A `len` above
/// [`KDF_MAX_OUT_LEN`] is refused before `Okm` is allocated.
pub(crate) fn pbkdf2(
    f: Pbkdf2Fn,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    len: usize,
) -> Result<Okm, Error> {
    if len > KDF_MAX_OUT_LEN {
        return Err(Error::OutputTooLong);
    }
    let mut okm = Okm::zeroed(len);
    // SAFETY: U1, `f` is a PBKDF2 function of `sys`; U2 for `password` and
    // `salt`; U9, `okm.bytes` is `len` writable bytes, bounded above, owned
    // by the zeroing type.
    let code = unsafe {
        f(
            input(password),
            password.len(),
            input(salt),
            salt.len(),
            iterations,
            okm.bytes.as_mut_ptr(),
            okm.bytes.len(),
        )
    };
    check(code)?;
    Ok(okm)
}

/// `len` bytes from the SP 800-108 feedback function `f` over the key, IV,
/// label and context in `inputs`. A `len` above [`KDF_MAX_OUT_LEN`] is
/// refused before `Okm` is allocated.
pub(crate) fn feedback(f: FeedbackFn, inputs: [&[u8]; 4], len: usize) -> Result<Okm, Error> {
    if len > KDF_MAX_OUT_LEN {
        return Err(Error::OutputTooLong);
    }
    let [key, iv, label, context] = inputs;
    let mut okm = Okm::zeroed(len);
    // SAFETY: U1, `f` is a feedback KDF function of `sys`; U2 for `key`,
    // `iv`, `label` and `context`; U9, `okm.bytes` is `len` writable bytes,
    // bounded above, owned by the zeroing type.
    let code = unsafe {
        f(
            input(key),
            key.len(),
            input(iv),
            iv.len(),
            input(label),
            label.len(),
            input(context),
            context.len(),
            okm.bytes.as_mut_ptr(),
            okm.bytes.len(),
        )
    };
    check(code)?;
    Ok(okm)
}

impl Module {
    /// HKDF-Extract with HMAC-SHA-256 (RFC 5869 §2.2), for the TLS 1.3 key
    /// schedule only (RFC 8446 §7.1). `None` and an empty salt both mean 32
    /// zero bytes.
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`, which every CNSA
    /// profile refuses with [`Error::AlgorithmRestricted`]: HKDF over
    /// SHA-256 is refused under every CNSA profile in every form. After the
    /// profile check, an empty `ikm` is refused with [`Error::InvalidInput`].
    /// A module that is not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn hkdf_sha256_extract(
        self,
        salt: Option<&[u8]>,
        ikm: &[u8],
    ) -> Result<HkdfSha256Prk, Error> {
        let salt = salt.unwrap_or(&[]);
        let mut prk = HkdfSha256Prk::zeroed();
        // SAFETY: U1; U2 for `salt` and `ikm`; U3, `prk.bytes` is
        // HKDF_SHA256_PRK_LEN writable bytes owned by the zeroing type.
        let code = unsafe {
            sys::oxi_hkdf_sha256_extract(
                input(salt),
                salt.len(),
                input(ikm),
                ikm.len(),
                prk.bytes.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(prk)
    }

    /// HKDF-Expand with HMAC-SHA-256 (RFC 5869 §2.3), `len` bytes, for the
    /// TLS 1.3 key schedule only (RFC 8446 §7.1).
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`, which every CNSA
    /// profile refuses with [`Error::AlgorithmRestricted`]. A `len` above
    /// [`HKDF_SHA256_MAX_OKM_LEN`] is refused with [`Error::OutputTooLong`]
    /// before anything is allocated or called. After the profile check, a
    /// `len` of 0 is refused with [`Error::InvalidInput`]. A module that is
    /// not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn hkdf_sha256_expand(
        self,
        prk: &HkdfSha256Prk,
        info: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        if len > HKDF_SHA256_MAX_OKM_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut okm = Okm::zeroed(len);
        // SAFETY: U1; U3, `prk.bytes` is the 32 bytes the function reads;
        // U2 for `info`; U9, `okm.bytes` is `len` writable bytes, bounded
        // above, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_hkdf_sha256_expand(
                prk.bytes.as_ptr(),
                input(info),
                info.len(),
                okm.bytes.as_mut_ptr(),
                okm.bytes.len(),
            )
        };
        check(code)?;
        Ok(okm)
    }

    /// HKDF-Extract with HMAC-SHA-384 (RFC 5869 §2.2), for the TLS 1.3 key
    /// schedule only (RFC 8446 §7.1). `None` and an empty salt both mean 48
    /// zero bytes.
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`, which every CNSA
    /// profile refuses with [`Error::AlgorithmRestricted`]. Under `Cnsa1`,
    /// `Cnsa2` and `Migration` call [`Module::hkdf_sha384`], the one-call
    /// HKDF. After the profile check, an empty `ikm` is refused with
    /// [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn hkdf_sha384_extract(
        self,
        salt: Option<&[u8]>,
        ikm: &[u8],
    ) -> Result<HkdfSha384Prk, Error> {
        let salt = salt.unwrap_or(&[]);
        let mut prk = HkdfSha384Prk::zeroed();
        // SAFETY: U1; U2 for `salt` and `ikm`; U3, `prk.bytes` is
        // HKDF_SHA384_PRK_LEN writable bytes owned by the zeroing type.
        let code = unsafe {
            sys::oxi_hkdf_sha384_extract(
                input(salt),
                salt.len(),
                input(ikm),
                ikm.len(),
                prk.bytes.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(prk)
    }

    /// HKDF-Expand with HMAC-SHA-384 (RFC 5869 §2.3), `len` bytes, for the
    /// TLS 1.3 key schedule only (RFC 8446 §7.1).
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`, which every CNSA
    /// profile refuses with [`Error::AlgorithmRestricted`]. Under `Cnsa1`,
    /// `Cnsa2` and `Migration` call [`Module::hkdf_sha384`], the one-call
    /// HKDF. A `len` above [`HKDF_SHA384_MAX_OKM_LEN`] is refused with
    /// [`Error::OutputTooLong`] before anything is allocated or called.
    /// After the profile check, a `len` of 0 is refused with
    /// [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn hkdf_sha384_expand(
        self,
        prk: &HkdfSha384Prk,
        info: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        if len > HKDF_SHA384_MAX_OKM_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut okm = Okm::zeroed(len);
        // SAFETY: U1; U3, `prk.bytes` is the 48 bytes the function reads;
        // U2 for `info`; U9, `okm.bytes` is `len` writable bytes, bounded
        // above, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_hkdf_sha384_expand(
                prk.bytes.as_ptr(),
                input(info),
                info.len(),
                okm.bytes.as_mut_ptr(),
                okm.bytes.len(),
            )
        };
        check(code)?;
        Ok(okm)
    }

    /// HKDF with HMAC-SHA-256 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
    /// HKDF-Extract of `ikm` under `salt`, then HKDF-Expand with `info` to
    /// `len` bytes. The PRK stays inside the module. `None` and an empty
    /// salt both mean 32 zero bytes.
    ///
    /// Gated on the service `HKDF-SHA-256`; a profile that does not admit it
    /// gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`HKDF_SHA256_MAX_OKM_LEN`] is refused with [`Error::OutputTooLong`]
    /// before anything is allocated or called; an empty `ikm` or a `len` of
    /// 0 is [`Error::InvalidInput`]. A module that is not operational, or
    /// fails during the call, gives [`Error::NotOperational`].
    pub fn hkdf_sha256(
        self,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_hkdf_sha256,
            HKDF_SHA256_MAX_OKM_LEN,
            [salt.unwrap_or(&[]), ikm, info],
            len,
        )
    }

    /// HKDF with HMAC-SHA-384 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
    /// HKDF-Extract of `ikm` under `salt`, then HKDF-Expand with `info` to
    /// `len` bytes. The PRK stays inside the module. `None` and an empty
    /// salt both mean 48 zero bytes.
    ///
    /// Gated on the service `HKDF-SHA-384`; a profile that does not admit it
    /// gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`HKDF_SHA384_MAX_OKM_LEN`] is refused with [`Error::OutputTooLong`]
    /// before anything is allocated or called; an empty `ikm` or a `len` of
    /// 0 is [`Error::InvalidInput`]. A module that is not operational, or
    /// fails during the call, gives [`Error::NotOperational`].
    pub fn hkdf_sha384(
        self,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_hkdf_sha384,
            HKDF_SHA384_MAX_OKM_LEN,
            [salt.unwrap_or(&[]), ikm, info],
            len,
        )
    }

    /// HKDF with HMAC-SHA-512 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
    /// HKDF-Extract of `ikm` under `salt`, then HKDF-Expand with `info` to
    /// `len` bytes. The PRK stays inside the module. `None` and an empty
    /// salt both mean 64 zero bytes.
    ///
    /// Gated on the service `HKDF-SHA-512`; a profile that does not admit it
    /// gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`HKDF_SHA512_MAX_OKM_LEN`] is refused with [`Error::OutputTooLong`]
    /// before anything is allocated or called; an empty `ikm` or a `len` of
    /// 0 is [`Error::InvalidInput`]. A module that is not operational, or
    /// fails during the call, gives [`Error::NotOperational`].
    pub fn hkdf_sha512(
        self,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_hkdf_sha512,
            HKDF_SHA512_MAX_OKM_LEN,
            [salt.unwrap_or(&[]), ikm, info],
            len,
        )
    }

    /// PBKDF2 with HMAC-SHA-256 (SP 800-132 §5.3): the master key of `len`
    /// bytes from `password` and `salt` over `iterations` iterations. Keys
    /// derived from passwords are for storage applications only.
    ///
    /// Gated on the service `PBKDF2-HMAC-SHA-256`, which no CNSA profile
    /// admits; a profile that does not admit it gives
    /// [`Error::AlgorithmRestricted`]. A `len` above [`KDF_MAX_OUT_LEN`] is
    /// refused with [`Error::OutputTooLong`] before anything is allocated or
    /// called; a `password` under 10 bytes, a `salt` under 16 bytes,
    /// `iterations` under 1,000 or a `len` under 14 is
    /// [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn pbkdf2_hmac_sha256(
        self,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        len: usize,
    ) -> Result<Okm, Error> {
        pbkdf2(sys::oxi_pbkdf2_hmac_sha256, password, salt, iterations, len)
    }

    /// PBKDF2 with HMAC-SHA-384 (SP 800-132 §5.3): the master key of `len`
    /// bytes from `password` and `salt` over `iterations` iterations. Keys
    /// derived from passwords are for storage applications only.
    ///
    /// Gated on the service `PBKDF2-HMAC-SHA-384`, which no CNSA profile
    /// admits; a profile that does not admit it gives
    /// [`Error::AlgorithmRestricted`]. A `len` above [`KDF_MAX_OUT_LEN`] is
    /// refused with [`Error::OutputTooLong`] before anything is allocated or
    /// called; a `password` under 10 bytes, a `salt` under 16 bytes,
    /// `iterations` under 1,000 or a `len` under 14 is
    /// [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn pbkdf2_hmac_sha384(
        self,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        len: usize,
    ) -> Result<Okm, Error> {
        pbkdf2(sys::oxi_pbkdf2_hmac_sha384, password, salt, iterations, len)
    }

    /// PBKDF2 with HMAC-SHA-512 (SP 800-132 §5.3): the master key of `len`
    /// bytes from `password` and `salt` over `iterations` iterations. Keys
    /// derived from passwords are for storage applications only.
    ///
    /// Gated on the service `PBKDF2-HMAC-SHA-512`, which no CNSA profile
    /// admits; a profile that does not admit it gives
    /// [`Error::AlgorithmRestricted`]. A `len` above [`KDF_MAX_OUT_LEN`] is
    /// refused with [`Error::OutputTooLong`] before anything is allocated or
    /// called; a `password` under 10 bytes, a `salt` under 16 bytes,
    /// `iterations` under 1,000 or a `len` under 14 is
    /// [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn pbkdf2_hmac_sha512(
        self,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        len: usize,
    ) -> Result<Okm, Error> {
        pbkdf2(sys::oxi_pbkdf2_hmac_sha512, password, salt, iterations, len)
    }

    /// The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-256 in counter mode, a
    /// 32-bit counter before the fixed data `label || 0x00 || context ||
    /// [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-256`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, a `label`
    /// containing a 0x00 byte or a `len` of 0 is [`Error::InvalidInput`]. A
    /// module that is not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn kbkdf_counter_hmac_sha256(
        self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_kbkdf_counter_hmac_sha256,
            KDF_MAX_OUT_LEN,
            [key, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-384 in counter mode, a
    /// 32-bit counter before the fixed data `label || 0x00 || context ||
    /// [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-384`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, a `label`
    /// containing a 0x00 byte or a `len` of 0 is [`Error::InvalidInput`]. A
    /// module that is not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn kbkdf_counter_hmac_sha384(
        self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_kbkdf_counter_hmac_sha384,
            KDF_MAX_OUT_LEN,
            [key, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-512 in counter mode, a
    /// 32-bit counter before the fixed data `label || 0x00 || context ||
    /// [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-512`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, a `label`
    /// containing a 0x00 byte or a `len` of 0 is [`Error::InvalidInput`]. A
    /// module that is not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn kbkdf_counter_hmac_sha512(
        self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_kbkdf_counter_hmac_sha512,
            KDF_MAX_OUT_LEN,
            [key, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-256 in feedback mode,
    /// with no counter, the IV `K(0)` and the fixed data `label || 0x00 ||
    /// context || [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-256`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, an `iv` of
    /// any length but 32, a `label` containing a 0x00 byte or a `len` of 0
    /// is [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn kbkdf_feedback_hmac_sha256(
        self,
        key: &[u8],
        iv: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        feedback(
            sys::oxi_kbkdf_feedback_hmac_sha256,
            [key, iv, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-384 in feedback mode,
    /// with no counter, the IV `K(0)` and the fixed data `label || 0x00 ||
    /// context || [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-384`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, an `iv` of
    /// any length but 48, a `label` containing a 0x00 byte or a `len` of 0
    /// is [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn kbkdf_feedback_hmac_sha384(
        self,
        key: &[u8],
        iv: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        feedback(
            sys::oxi_kbkdf_feedback_hmac_sha384,
            [key, iv, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-512 in feedback mode,
    /// with no counter, the IV `K(0)` and the fixed data `label || 0x00 ||
    /// context || [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-512`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, an `iv` of
    /// any length but 64, a `label` containing a 0x00 byte or a `len` of 0
    /// is [`Error::InvalidInput`]. A module that is not operational, or fails
    /// during the call, gives [`Error::NotOperational`].
    pub fn kbkdf_feedback_hmac_sha512(
        self,
        key: &[u8],
        iv: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        feedback(
            sys::oxi_kbkdf_feedback_hmac_sha512,
            [key, iv, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-256 in double-pipeline
    /// mode, with no counter and the fixed data `label || 0x00 || context ||
    /// [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-256`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, a `label`
    /// containing a 0x00 byte or a `len` of 0 is [`Error::InvalidInput`]. A
    /// module that is not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn kbkdf_double_pipeline_hmac_sha256(
        self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_kbkdf_double_pipeline_hmac_sha256,
            KDF_MAX_OUT_LEN,
            [key, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-384 in double-pipeline
    /// mode, with no counter and the fixed data `label || 0x00 || context ||
    /// [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-384`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, a `label`
    /// containing a 0x00 byte or a `len` of 0 is [`Error::InvalidInput`]. A
    /// module that is not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn kbkdf_double_pipeline_hmac_sha384(
        self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_kbkdf_double_pipeline_hmac_sha384,
            KDF_MAX_OUT_LEN,
            [key, label, context],
            len,
        )
    }

    /// The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-512 in double-pipeline
    /// mode, with no counter and the fixed data `label || 0x00 || context ||
    /// [L]_32`: `len` bytes derived from `key`.
    ///
    /// Gated on the service `KBKDF-HMAC-SHA-512`; a profile that does not
    /// admit it gives [`Error::AlgorithmRestricted`]. A `len` above
    /// [`KDF_MAX_OUT_LEN`] is refused with [`Error::OutputTooLong`] before
    /// anything is allocated or called; a `key` under 14 bytes, a `label`
    /// containing a 0x00 byte or a `len` of 0 is [`Error::InvalidInput`]. A
    /// module that is not operational, or fails during the call, gives
    /// [`Error::NotOperational`].
    pub fn kbkdf_double_pipeline_hmac_sha512(
        self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        three_input_kdf(
            sys::oxi_kbkdf_double_pipeline_hmac_sha512,
            KDF_MAX_OUT_LEN,
            [key, label, context],
            len,
        )
    }

    /// The TLS 1.2 extended master secret with HMAC-SHA-256 (RFC 7627 §4):
    /// `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
    /// with the PRF of RFC 5246 §5. `session_hash` is the SHA-256 hash of the
    /// handshake messages (RFC 7627 §3).
    ///
    /// After a finite-field Diffie-Hellman agreement, `pre_master_secret` is
    /// the shared secret without its leading zero bytes, which the caller
    /// strips (RFC 5246 §8.1.2). After ECDH it is the whole shared secret
    /// (RFC 8422 §5.10).
    ///
    /// Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`. The errors, in the
    /// order the library checks them:
    ///
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `pre_master_secret` is shorter than 14
    ///   bytes (SP 800-131A Rev. 2, Table 9).
    /// - [`Error::NotOperational`]: the module leaves the operational state
    ///   during the derivation or before the output is copied.
    pub fn tls12_extended_master_secret_sha256(
        self,
        pre_master_secret: &[u8],
        session_hash: &[u8; 32],
    ) -> Result<Tls12MasterSecret, Error> {
        let mut master_secret = Tls12MasterSecret::zeroed();
        // SAFETY: U1; U2 for `pre_master_secret`; U3, `session_hash` is the
        // 32 bytes the function reads and `master_secret.bytes` is
        // TLS12_MASTER_SECRET_LEN writable bytes owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls12_extended_master_secret_sha256(
                input(pre_master_secret),
                pre_master_secret.len(),
                session_hash.as_ptr(),
                master_secret.bytes.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(master_secret)
    }

    /// The TLS 1.2 extended master secret with HMAC-SHA-384 (RFC 7627 §4):
    /// `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
    /// with the PRF of RFC 5246 §5. `session_hash` is the SHA-384 hash of the
    /// handshake messages (RFC 7627 §3).
    ///
    /// After a finite-field Diffie-Hellman agreement, `pre_master_secret` is
    /// the shared secret without its leading zero bytes, which the caller
    /// strips (RFC 5246 §8.1.2). After ECDH it is the whole shared secret
    /// (RFC 8422 §5.10).
    ///
    /// Gated on the service `TLS 1.2 KDF (HMAC-SHA-384)`. The errors, in the
    /// order the library checks them:
    ///
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `pre_master_secret` is shorter than 14
    ///   bytes (SP 800-131A Rev. 2, Table 9).
    /// - [`Error::NotOperational`]: the module leaves the operational state
    ///   during the derivation or before the output is copied.
    pub fn tls12_extended_master_secret_sha384(
        self,
        pre_master_secret: &[u8],
        session_hash: &[u8; 48],
    ) -> Result<Tls12MasterSecret, Error> {
        let mut master_secret = Tls12MasterSecret::zeroed();
        // SAFETY: U1; U2 for `pre_master_secret`; U3, `session_hash` is the
        // 48 bytes the function reads and `master_secret.bytes` is
        // TLS12_MASTER_SECRET_LEN writable bytes owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls12_extended_master_secret_sha384(
                input(pre_master_secret),
                pre_master_secret.len(),
                session_hash.as_ptr(),
                master_secret.bytes.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(master_secret)
    }

    /// The TLS 1.2 extended master secret with HMAC-SHA-512 (RFC 7627 §4):
    /// `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
    /// with the PRF of RFC 5246 §5. `session_hash` is the SHA-512 hash of the
    /// handshake messages (RFC 7627 §3).
    ///
    /// After a finite-field Diffie-Hellman agreement, `pre_master_secret` is
    /// the shared secret without its leading zero bytes, which the caller
    /// strips (RFC 5246 §8.1.2). After ECDH it is the whole shared secret
    /// (RFC 8422 §5.10).
    ///
    /// Gated on the service `TLS 1.2 KDF (HMAC-SHA-512)`. The errors, in the
    /// order the library checks them:
    ///
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `pre_master_secret` is shorter than 14
    ///   bytes (SP 800-131A Rev. 2, Table 9).
    /// - [`Error::NotOperational`]: the module leaves the operational state
    ///   during the derivation or before the output is copied.
    pub fn tls12_extended_master_secret_sha512(
        self,
        pre_master_secret: &[u8],
        session_hash: &[u8; 64],
    ) -> Result<Tls12MasterSecret, Error> {
        let mut master_secret = Tls12MasterSecret::zeroed();
        // SAFETY: U1; U2 for `pre_master_secret`; U3, `session_hash` is the
        // 64 bytes the function reads and `master_secret.bytes` is
        // TLS12_MASTER_SECRET_LEN writable bytes owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls12_extended_master_secret_sha512(
                input(pre_master_secret),
                pre_master_secret.len(),
                session_hash.as_ptr(),
                master_secret.bytes.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(master_secret)
    }

    /// The TLS 1.2 key block with HMAC-SHA-256 (RFC 5246 §6.3):
    /// `PRF(master_secret, "key expansion", server_random || client_random)`,
    /// cut to `len` bytes, which the caller divides into the session's MAC
    /// keys, encryption keys and IVs.
    ///
    /// Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`. The errors, in the
    /// order they are checked:
    ///
    /// - [`Error::OutputTooLong`]: `len` exceeds [`TLS12_KEY_BLOCK_MAX_LEN`],
    ///   refused before anything is allocated or called.
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `len` is 0.
    /// - [`Error::NotOperational`]: the module leaves the operational state
    ///   during the derivation or before the output is copied.
    pub fn tls12_key_expansion_sha256(
        self,
        master_secret: &Tls12MasterSecret,
        server_random: &[u8; 32],
        client_random: &[u8; 32],
        len: usize,
    ) -> Result<Okm, Error> {
        if len > TLS12_KEY_BLOCK_MAX_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut key_block = Okm::zeroed(len);
        // SAFETY: U1; U3, `master_secret.bytes` is the 48 bytes and
        // `server_random` and `client_random` the 32 bytes each the function
        // reads; U9, `key_block.bytes` is `len` writable bytes, bounded
        // above, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls12_key_expansion_sha256(
                master_secret.bytes.as_ptr(),
                server_random.as_ptr(),
                client_random.as_ptr(),
                key_block.bytes.as_mut_ptr(),
                key_block.bytes.len(),
            )
        };
        check(code)?;
        Ok(key_block)
    }

    /// The TLS 1.2 key block with HMAC-SHA-384 (RFC 5246 §6.3):
    /// `PRF(master_secret, "key expansion", server_random || client_random)`,
    /// cut to `len` bytes, which the caller divides into the session's MAC
    /// keys, encryption keys and IVs.
    ///
    /// Gated on the service `TLS 1.2 KDF (HMAC-SHA-384)`. The errors, in the
    /// order they are checked:
    ///
    /// - [`Error::OutputTooLong`]: `len` exceeds [`TLS12_KEY_BLOCK_MAX_LEN`],
    ///   refused before anything is allocated or called.
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `len` is 0.
    /// - [`Error::NotOperational`]: the module leaves the operational state
    ///   during the derivation or before the output is copied.
    pub fn tls12_key_expansion_sha384(
        self,
        master_secret: &Tls12MasterSecret,
        server_random: &[u8; 32],
        client_random: &[u8; 32],
        len: usize,
    ) -> Result<Okm, Error> {
        if len > TLS12_KEY_BLOCK_MAX_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut key_block = Okm::zeroed(len);
        // SAFETY: U1; U3, `master_secret.bytes` is the 48 bytes and
        // `server_random` and `client_random` the 32 bytes each the function
        // reads; U9, `key_block.bytes` is `len` writable bytes, bounded
        // above, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls12_key_expansion_sha384(
                master_secret.bytes.as_ptr(),
                server_random.as_ptr(),
                client_random.as_ptr(),
                key_block.bytes.as_mut_ptr(),
                key_block.bytes.len(),
            )
        };
        check(code)?;
        Ok(key_block)
    }

    /// The TLS 1.2 key block with HMAC-SHA-512 (RFC 5246 §6.3):
    /// `PRF(master_secret, "key expansion", server_random || client_random)`,
    /// cut to `len` bytes, which the caller divides into the session's MAC
    /// keys, encryption keys and IVs.
    ///
    /// Gated on the service `TLS 1.2 KDF (HMAC-SHA-512)`. The errors, in the
    /// order they are checked:
    ///
    /// - [`Error::OutputTooLong`]: `len` exceeds [`TLS12_KEY_BLOCK_MAX_LEN`],
    ///   refused before anything is allocated or called.
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `len` is 0.
    /// - [`Error::NotOperational`]: the module leaves the operational state
    ///   during the derivation or before the output is copied.
    pub fn tls12_key_expansion_sha512(
        self,
        master_secret: &Tls12MasterSecret,
        server_random: &[u8; 32],
        client_random: &[u8; 32],
        len: usize,
    ) -> Result<Okm, Error> {
        if len > TLS12_KEY_BLOCK_MAX_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut key_block = Okm::zeroed(len);
        // SAFETY: U1; U3, `master_secret.bytes` is the 48 bytes and
        // `server_random` and `client_random` the 32 bytes each the function
        // reads; U9, `key_block.bytes` is `len` writable bytes, bounded
        // above, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls12_key_expansion_sha512(
                master_secret.bytes.as_ptr(),
                server_random.as_ptr(),
                client_random.as_ptr(),
                key_block.bytes.as_mut_ptr(),
                key_block.bytes.len(),
            )
        };
        check(code)?;
        Ok(key_block)
    }

    /// HKDF-Expand-Label with HMAC-SHA-256 (RFC 8446 §7.1), `len` bytes.
    /// `secret` is at least 32 bytes; `label` is given without the
    /// `"tls13 "` prefix, which the library adds, and is 1 to 249 bytes;
    /// `context` is at most 255 bytes.
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`. The errors, in the
    /// order they are checked:
    ///
    /// - [`Error::OutputTooLong`]: `len` exceeds
    ///   [`TLS13_SHA256_MAX_OKM_LEN`], refused before anything is allocated
    ///   or called.
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `secret` is shorter than 32 bytes
    ///   (RFC 5869 §2.3).
    /// - [`Error::InvalidInput`]: `label` is empty or longer than 249 bytes,
    ///   or `context` is longer than 255 bytes.
    /// - [`Error::InvalidInput`]: `len` is 0.
    /// - [`Error::NotOperational`]: the derivation fails, or the module
    ///   leaves the operational state during it or before the output is
    ///   copied.
    pub fn tls13_hkdf_expand_label_sha256(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        if len > TLS13_SHA256_MAX_OKM_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut okm = Okm::zeroed(len);
        // SAFETY: U1; U2 for `secret`, `label` and `context`; U9, `okm.bytes`
        // is `len` writable bytes, bounded above, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls13_hkdf_expand_label_sha256(
                input(secret),
                secret.len(),
                input(label),
                label.len(),
                input(context),
                context.len(),
                okm.bytes.as_mut_ptr(),
                okm.bytes.len(),
            )
        };
        check(code)?;
        Ok(okm)
    }

    /// HKDF-Expand-Label with HMAC-SHA-384 (RFC 8446 §7.1), `len` bytes.
    /// `secret` is at least 48 bytes; `label` is given without the
    /// `"tls13 "` prefix, which the library adds, and is 1 to 249 bytes;
    /// `context` is at most 255 bytes.
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`. The errors, in the
    /// order they are checked:
    ///
    /// - [`Error::OutputTooLong`]: `len` exceeds
    ///   [`TLS13_SHA384_MAX_OKM_LEN`], refused before anything is allocated
    ///   or called.
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `secret` is shorter than 48 bytes
    ///   (RFC 5869 §2.3).
    /// - [`Error::InvalidInput`]: `label` is empty or longer than 249 bytes,
    ///   or `context` is longer than 255 bytes.
    /// - [`Error::InvalidInput`]: `len` is 0.
    /// - [`Error::NotOperational`]: the derivation fails, or the module
    ///   leaves the operational state during it or before the output is
    ///   copied.
    pub fn tls13_hkdf_expand_label_sha384(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        if len > TLS13_SHA384_MAX_OKM_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut okm = Okm::zeroed(len);
        // SAFETY: U1; U2 for `secret`, `label` and `context`; U9, `okm.bytes`
        // is `len` writable bytes, bounded above, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_tls13_hkdf_expand_label_sha384(
                input(secret),
                secret.len(),
                input(label),
                label.len(),
                input(context),
                context.len(),
                okm.bytes.as_mut_ptr(),
                okm.bytes.len(),
            )
        };
        check(code)?;
        Ok(okm)
    }

    /// Derive-Secret with HMAC-SHA-256 (RFC 8446 §7.1):
    /// `HKDF-Expand-Label(secret, label, transcript_hash, Hash.length)`, where
    /// `transcript_hash` is the caller's running SHA-256 hash of the
    /// handshake messages. `len` and `transcript_hash` are each 32 bytes,
    /// `Hash.length`; `secret` is at least 32 bytes; `label` is given
    /// without the `"tls13 "` prefix and is 1 to 249 bytes.
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`. The errors, in the
    /// order they are checked:
    ///
    /// - [`Error::InvalidInput`]: `len` or the length of `transcript_hash` is
    ///   not 32, 0 and anything above [`TLS13_SHA256_MAX_OKM_LEN`] included,
    ///   refused before anything is allocated or called.
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `secret` is shorter than 32 bytes
    ///   (RFC 5869 §2.3).
    /// - [`Error::InvalidInput`]: `label` is empty or longer than 249 bytes.
    /// - [`Error::NotOperational`]: the derivation fails, or the module
    ///   leaves the operational state during it or before the output is
    ///   copied.
    pub fn tls13_derive_secret_sha256(
        self,
        secret: &[u8],
        label: &[u8],
        transcript_hash: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        if len != 32 || transcript_hash.len() != 32 {
            return Err(Error::InvalidInput);
        }
        let mut okm = Okm::zeroed(len);
        // SAFETY: U1; U2 for `secret`, `label` and `transcript_hash`; U9,
        // `okm.bytes` is the 32 writable bytes checked above, owned by the
        // zeroing type.
        let code = unsafe {
            sys::oxi_tls13_derive_secret_sha256(
                input(secret),
                secret.len(),
                input(label),
                label.len(),
                input(transcript_hash),
                transcript_hash.len(),
                okm.bytes.as_mut_ptr(),
                okm.bytes.len(),
            )
        };
        check(code)?;
        Ok(okm)
    }

    /// Derive-Secret with HMAC-SHA-384 (RFC 8446 §7.1):
    /// `HKDF-Expand-Label(secret, label, transcript_hash, Hash.length)`, where
    /// `transcript_hash` is the caller's running SHA-384 hash of the
    /// handshake messages. `len` and `transcript_hash` are each 48 bytes,
    /// `Hash.length`; `secret` is at least 48 bytes; `label` is given
    /// without the `"tls13 "` prefix and is 1 to 249 bytes.
    ///
    /// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`. The errors, in the
    /// order they are checked:
    ///
    /// - [`Error::InvalidInput`]: `len` or the length of `transcript_hash` is
    ///   not 48, 0 and anything above [`TLS13_SHA384_MAX_OKM_LEN`] included,
    ///   refused before anything is allocated or called.
    /// - [`Error::NotOperational`]: the module is not operational.
    /// - [`Error::AlgorithmRestricted`]: the active profile does not admit
    ///   the service.
    /// - [`Error::InvalidInput`]: `secret` is shorter than 48 bytes
    ///   (RFC 5869 §2.3).
    /// - [`Error::InvalidInput`]: `label` is empty or longer than 249 bytes.
    /// - [`Error::NotOperational`]: the derivation fails, or the module
    ///   leaves the operational state during it or before the output is
    ///   copied.
    pub fn tls13_derive_secret_sha384(
        self,
        secret: &[u8],
        label: &[u8],
        transcript_hash: &[u8],
        len: usize,
    ) -> Result<Okm, Error> {
        if len != 48 || transcript_hash.len() != 48 {
            return Err(Error::InvalidInput);
        }
        let mut okm = Okm::zeroed(len);
        // SAFETY: U1; U2 for `secret`, `label` and `transcript_hash`; U9,
        // `okm.bytes` is the 48 writable bytes checked above, owned by the
        // zeroing type.
        let code = unsafe {
            sys::oxi_tls13_derive_secret_sha384(
                input(secret),
                secret.len(),
                input(label),
                label.len(),
                input(transcript_hash),
                transcript_hash.len(),
                okm.bytes.as_mut_ptr(),
                okm.bytes.len(),
            )
        };
        check(code)?;
        Ok(okm)
    }

    /// An AES-GCM key handle for a key of 16, 24 or 32 bytes, with a count of
    /// 0 and a limit of 2^32 encryptions (SP 800-38D §8.3). Calls
    /// `oxi_aes_gcm_key_new`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::NotOperational`] when the module fails while the
    /// key is built; and [`Error::NullPointer`] if the library reports
    /// success without returning a handle.
    pub fn aes_gcm_key(self, key: &[u8]) -> Result<AesGcmKey, Error> {
        let mut handle: *mut sys::OxiAesGcmKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe { sys::oxi_aes_gcm_key_new(key.as_ptr(), key.len(), &raw mut handle) };
        owned(code, handle).map(|ptr| AesGcmKey { ptr })
    }

    /// An AES-GCM key handle as [`Module::aes_gcm_key`] builds it, with its
    /// count preloaded to `used`, the encryptions earlier instances of the
    /// same key bytes performed; 2^32 builds a key that is already exhausted.
    /// Calls `oxi_aes_gcm_key_new_with_count`.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_gcm_key`], in its order:
    /// [`Error::NotOperational`], [`Error::Internal`],
    /// [`Error::InvalidInput`] and [`Error::AlgorithmRestricted`]; then
    /// [`Error::InvalidInput`] for a `used` above 2^32; and
    /// [`Error::NotOperational`] and [`Error::NullPointer`] as there.
    pub fn aes_gcm_key_with_count(self, key: &[u8], used: u64) -> Result<AesGcmKey, Error> {
        let mut handle: *mut sys::OxiAesGcmKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_gcm_key_new_with_count(key.as_ptr(), key.len(), used, &raw mut handle)
        };
        owned(code, handle).map(|ptr| AesGcmKey { ptr })
    }

    /// An AES-GCM key handle as [`Module::aes_gcm_key`] builds it, with a
    /// limit of `limit` encryptions: this instance's share of the 2^32
    /// permitted under the key bytes. Calls
    /// `oxi_aes_gcm_key_new_with_limit`.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_gcm_key`], in its order:
    /// [`Error::NotOperational`], [`Error::Internal`],
    /// [`Error::InvalidInput`] and [`Error::AlgorithmRestricted`]; then
    /// [`Error::InvalidInput`] for a `limit` of 0 or above 2^32; and
    /// [`Error::NotOperational`] and [`Error::NullPointer`] as there.
    pub fn aes_gcm_key_with_limit(self, key: &[u8], limit: u64) -> Result<AesGcmKey, Error> {
        let mut handle: *mut sys::OxiAesGcmKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_gcm_key_new_with_limit(key.as_ptr(), key.len(), limit, &raw mut handle)
        };
        owned(code, handle).map(|ptr| AesGcmKey { ptr })
    }

    /// The number of encryptions reserved under `key`, including any
    /// preloaded by [`Module::aes_gcm_key_with_count`]. Calls
    /// `oxi_aes_gcm_key_invocations`.
    ///
    /// # Errors
    ///
    /// [`Error::NotOperational`] only.
    pub fn aes_gcm_invocations(self, key: &AesGcmKey) -> Result<u64, Error> {
        let mut n = 0u64;
        // SAFETY: U1; U4 for `key`; `out` points to a live local.
        let code = unsafe { sys::oxi_aes_gcm_key_invocations(key.ptr.as_ptr(), &raw mut n) };
        check(code)?;
        Ok(n)
    }

    /// AES-GCM encryption of `plaintext` into `ciphertext_out`, which must be
    /// the same length, under a 96-bit IV the module draws from `drbg`
    /// (SP 800-38D §8.2.2). Calls `oxi_aes_gcm_seal` and returns the IV and
    /// the tag.
    ///
    /// `ciphertext_out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for a `ciphertext_out` of another length;
    /// [`Error::AlgorithmRestricted`] for a DRBG the active profile does not
    /// allow; [`Error::InvalidInput`] for one inherited from another
    /// process; [`Error::InvalidPayloadLength`] for a plaintext over
    /// 2^36 − 32 bytes and [`Error::InvalidAadLength`] for additional data
    /// over 2^61 − 1 bytes (SP 800-38D §5.2.1.1); [`Error::Internal`] when
    /// the library cannot allocate its staging memory;
    /// [`Error::KeyExhausted`] for a key at its limit, with no IV drawn;
    /// [`Error::Uninstantiated`] for a DRBG with no current instantiation;
    /// and, from the DRBG reseeding itself, [`Error::Busy`], which costs one
    /// invocation of the key, or [`Error::EntropyUnavailable`]. A module
    /// that fails during the call returns [`Error::NotOperational`].
    pub fn aes_gcm_seal(
        self,
        key: &AesGcmKey,
        drbg: &mut Drbg,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
    ) -> Result<GcmSealed, Error> {
        same_len(ciphertext_out, plaintext.len())?;
        let mut sealed = GcmSealed {
            iv: [0; AES_GCM_IV_LEN],
            tag: [0; AES_GCM_TAG_LEN],
        };
        // SAFETY: U1; U4 for `key` and `drbg`; U2 for `aad` and `plaintext`;
        // U9, `ciphertext_out` has `plaintext.len()` writable bytes, checked
        // above; U3, `iv` and `tag` are AES_GCM_IV_LEN and AES_GCM_TAG_LEN
        // writable bytes.
        let code = unsafe {
            sys::oxi_aes_gcm_seal(
                key.ptr.as_ptr(),
                drbg.ptr.as_ptr(),
                input(aad),
                aad.len(),
                input(plaintext),
                plaintext.len(),
                ciphertext_out.as_mut_ptr(),
                sealed.iv.as_mut_ptr(),
                sealed.tag.as_mut_ptr(),
            )
        };
        // The header promises no output on a refusal; zeroizing covers a
        // library that writes before refusing, as the control tests provoke
        // with an overriding shared object.
        if let Err(e) = status_or_wipe(code, Site::Other, ciphertext_out) {
            wipe(&mut sealed.iv);
            wipe(&mut sealed.tag);
            return Err(e);
        }
        Ok(sealed)
    }

    /// AES-GCM decryption of `ciphertext` into `plaintext_out`, which must be
    /// the same length. Calls `oxi_aes_gcm_open`. `plaintext_out` is zeroed
    /// on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for a `plaintext_out` of another length;
    /// [`Error::InvalidPayloadLength`] for a ciphertext over 2^36 − 32 bytes
    /// and [`Error::InvalidAadLength`] for additional data over 2^61 − 1
    /// bytes (SP 800-38D §5.2.1.1); [`Error::Internal`] when the library
    /// cannot allocate its staging memory; and [`Error::TagMismatch`] for a
    /// tag that does not verify. A module that fails during the call returns
    /// [`Error::NotOperational`].
    pub fn aes_gcm_open(
        self,
        key: &AesGcmKey,
        iv: &[u8; AES_GCM_IV_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AES_GCM_TAG_LEN],
        plaintext_out: &mut [u8],
    ) -> Result<(), Error> {
        same_len(plaintext_out, ciphertext.len())?;
        // SAFETY: U1; U4 for `key`; U3 for `iv` and `tag`; U2 for `aad` and
        // `ciphertext`; U9, `plaintext_out` has `ciphertext.len()` writable
        // bytes, checked above.
        let code = unsafe {
            sys::oxi_aes_gcm_open(
                key.ptr.as_ptr(),
                iv.as_ptr(),
                input(aad),
                aad.len(),
                input(ciphertext),
                ciphertext.len(),
                tag.as_ptr(),
                plaintext_out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::AeadDecrypt, plaintext_out)
    }

    /// [`Module::aes_gcm_seal`] into a vector it allocates.
    ///
    /// # Errors
    ///
    /// In the order they are checked: before the allocation, for a plaintext
    /// over 2^36 − 32 bytes only, [`Error::NotOperational`] or, on an
    /// operational module, [`Error::InvalidPayloadLength`]; then, with the
    /// vector allocated, those of [`Module::aes_gcm_seal`], which checks the
    /// module state first, [`Error::AlgorithmRestricted`],
    /// [`Error::InvalidInput`], [`Error::InvalidAadLength`],
    /// [`Error::Internal`], [`Error::KeyExhausted`],
    /// [`Error::Uninstantiated`], [`Error::Busy`],
    /// [`Error::EntropyUnavailable`] and [`Error::NotOperational`].
    pub fn aes_gcm_seal_vec(
        self,
        key: &AesGcmKey,
        drbg: &mut Drbg,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, GcmSealed), Error> {
        // Before the allocation, which an over-limit input would make huge.
        gcm_text_len(plaintext.len())?;
        let mut ciphertext = vec![0u8; plaintext.len()];
        let sealed = self.aes_gcm_seal(key, drbg, aad, plaintext, &mut ciphertext)?;
        Ok((ciphertext, sealed))
    }

    /// [`Module::aes_gcm_open`] into a [`Plaintext`] it allocates, which is
    /// zeroized when dropped, and before this method returns on an error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: before the allocation, for a ciphertext
    /// over 2^36 − 32 bytes only, [`Error::NotOperational`] or, on an
    /// operational module, [`Error::InvalidPayloadLength`]; then, with the
    /// [`Plaintext`] allocated, those of [`Module::aes_gcm_open`], which
    /// checks the module state first, [`Error::InvalidAadLength`],
    /// [`Error::Internal`], [`Error::TagMismatch`] and
    /// [`Error::NotOperational`].
    pub fn aes_gcm_open_vec(
        self,
        key: &AesGcmKey,
        iv: &[u8; AES_GCM_IV_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AES_GCM_TAG_LEN],
    ) -> Result<Plaintext, Error> {
        // Before the allocation, which an over-limit input would make huge.
        gcm_text_len(ciphertext.len())?;
        let mut plaintext = Plaintext::zeroed(ciphertext.len());
        self.aes_gcm_open(key, iv, aad, ciphertext, tag, &mut plaintext.bytes)?;
        Ok(plaintext)
    }

    /// An AES-CCM key handle for a key of 16, 24 or 32 bytes with a tag
    /// length of `tag_len` bytes, fixed for the key (SP 800-38C §5.3), and an
    /// invocation count of 0. Calls `oxi_aes_ccm_key_new`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::InvalidInput`] for a `tag_len` other than 8, 10,
    /// 12, 14 or 16; [`Error::NotOperational`] when the module fails while
    /// the key is built; and [`Error::NullPointer`] if the library reports
    /// success without returning a handle.
    pub fn aes_ccm_key(self, key: &[u8], tag_len: usize) -> Result<AesCcmKey, Error> {
        let mut handle: *mut sys::OxiAesCcmKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code =
            unsafe { sys::oxi_aes_ccm_key_new(key.as_ptr(), key.len(), tag_len, &raw mut handle) };
        owned(code, handle).map(|ptr| AesCcmKey { ptr, tag_len })
    }

    /// An AES-CCM key handle as [`Module::aes_ccm_key`] builds it, with its
    /// count preloaded to `used`, the block-cipher invocations earlier
    /// instances of the same key bytes performed. Calls
    /// `oxi_aes_ccm_key_new_with_count`.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_ccm_key`], in its order:
    /// [`Error::NotOperational`], [`Error::Internal`],
    /// [`Error::InvalidInput`], [`Error::AlgorithmRestricted`] and
    /// [`Error::InvalidInput`] for `tag_len`; then [`Error::InvalidInput`]
    /// for a `used` above 2^61; and [`Error::NotOperational`] and
    /// [`Error::NullPointer`] as there.
    pub fn aes_ccm_key_with_count(
        self,
        key: &[u8],
        tag_len: usize,
        used: u64,
    ) -> Result<AesCcmKey, Error> {
        let mut handle: *mut sys::OxiAesCcmKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_ccm_key_new_with_count(
                key.as_ptr(),
                key.len(),
                tag_len,
                used,
                &raw mut handle,
            )
        };
        owned(code, handle).map(|ptr| AesCcmKey { ptr, tag_len })
    }

    /// The number of block-cipher invocations reserved under `key`,
    /// including any preloaded by [`Module::aes_ccm_key_with_count`]. Calls
    /// `oxi_aes_ccm_key_invocations`.
    ///
    /// # Errors
    ///
    /// [`Error::NotOperational`] only.
    pub fn aes_ccm_invocations(self, key: &AesCcmKey) -> Result<u64, Error> {
        let mut n = 0u64;
        // SAFETY: U1; U4 for `key`; `out` points to a live local.
        let code = unsafe { sys::oxi_aes_ccm_key_invocations(key.ptr.as_ptr(), &raw mut n) };
        check(code)?;
        Ok(n)
    }

    /// AES-CCM encryption (SP 800-38C §6.1) of `plaintext` into
    /// `ciphertext_out`, which must be the same length, and its tag into
    /// `tag_out`, which must be the key's [`tag_len`](AesCcmKey::tag_len),
    /// under `nonce`, which must be unique under the key. Calls
    /// `oxi_aes_ccm_seal`. Both outputs are zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for an output of another length;
    /// [`Error::InvalidNonceLength`] for a nonce outside 7 to 13 bytes;
    /// [`Error::InvalidPayloadLength`] for a payload the nonce's length
    /// field cannot represent; [`Error::Internal`] when the library cannot
    /// allocate its staging memory; and [`Error::KeyExhausted`] for an
    /// encryption that would take the key past 2^61 block-cipher
    /// invocations. A module that fails during the call returns
    /// [`Error::NotOperational`].
    pub fn aes_ccm_seal(
        self,
        key: &AesCcmKey,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), Error> {
        if ciphertext_out.len() != plaintext.len() || tag_out.len() != key.tag_len {
            wipe(ciphertext_out);
            wipe(tag_out);
            return Err(refusal(Error::LengthMismatch));
        }
        // SAFETY: U1; U4 for `key`; U2 for `nonce`, `aad` and `plaintext`;
        // U9, `ciphertext_out` has `plaintext.len()` writable bytes and
        // `tag_out` the key's tag length, checked above against `tag_len`:
        // the constructor cached it from the length the library accepted
        // for the handle, and it is the length the library writes.
        let code = unsafe {
            sys::oxi_aes_ccm_seal(
                key.ptr.as_ptr(),
                input(nonce),
                nonce.len(),
                input(aad),
                aad.len(),
                input(plaintext),
                plaintext.len(),
                ciphertext_out.as_mut_ptr(),
                tag_out.as_mut_ptr(),
            )
        };
        let result = status(code, Site::Other);
        if result.is_err() {
            wipe(ciphertext_out);
            wipe(tag_out);
        }
        result
    }

    /// AES-CCM decryption (SP 800-38C §6.2) of `ciphertext`, without its
    /// tag, into `plaintext_out`, which must be the same length. Calls
    /// `oxi_aes_ccm_open`. `plaintext_out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for a `plaintext_out` of another length;
    /// [`Error::InvalidTagLength`] for a `tag` that is not the key's
    /// [`tag_len`](AesCcmKey::tag_len); [`Error::Internal`] when the library
    /// cannot allocate its staging memory; [`Error::KeyExhausted`] for a
    /// decryption that would take the key past 2^61 block-cipher
    /// invocations; and [`Error::TagMismatch`] for every invalid input the
    /// library sees: a tag that does not verify, a nonce length outside 7 to
    /// 13, and a payload length the nonce's length field cannot represent. A
    /// module that fails during the call returns [`Error::NotOperational`].
    pub fn aes_ccm_open(
        self,
        key: &AesCcmKey,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        plaintext_out: &mut [u8],
    ) -> Result<(), Error> {
        same_len(plaintext_out, ciphertext.len())?;
        if tag.len() != key.tag_len {
            wipe(plaintext_out);
            return Err(refusal(Error::InvalidTagLength));
        }
        // SAFETY: U1; U4 for `key`; U2 for `nonce`, `aad` and `ciphertext`,
        // and for `tag`, the key's tag length, checked above; U9,
        // `plaintext_out` has `ciphertext.len()` writable bytes, checked
        // above.
        let code = unsafe {
            sys::oxi_aes_ccm_open(
                key.ptr.as_ptr(),
                input(nonce),
                nonce.len(),
                input(aad),
                aad.len(),
                input(ciphertext),
                ciphertext.len(),
                tag.as_ptr(),
                plaintext_out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::AeadDecrypt, plaintext_out)
    }

    /// An AES-CBC key handle for a key of 16, 24 or 32 bytes. Calls
    /// `oxi_aes_cbc_key_new`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::NotOperational`] when the module fails while the
    /// key is built; and [`Error::NullPointer`] if the library reports
    /// success without returning a handle.
    pub fn aes_cbc_key(self, key: &[u8]) -> Result<AesCbcKey, Error> {
        let mut handle: *mut sys::OxiAesCbcKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe { sys::oxi_aes_cbc_key_new(key.as_ptr(), key.len(), &raw mut handle) };
        owned(code, handle).map(|ptr| AesCbcKey { ptr })
    }

    /// AES-CBC encryption (SP 800-38A §6.2) of `data` into `out`, which must
    /// be the same length, under `iv`, which must be unpredictable
    /// (SP 800-38A Appendix C). Calls `oxi_aes_cbc_encrypt`. `out` is zeroed
    /// on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for an `out` of another length;
    /// [`Error::InvalidPayloadLength`] for an empty `data`;
    /// [`Error::NotBlockAligned`] for one that is not a multiple of 16
    /// bytes; and [`Error::Internal`] when the library cannot allocate its
    /// staging memory. A module that fails during the call returns
    /// [`Error::NotOperational`].
    pub fn aes_cbc_encrypt(
        self,
        key: &AesCbcKey,
        iv: &[u8; 16],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        same_len(out, data.len())?;
        // SAFETY: U1; U4 for `key`; U3 for `iv`; U2 for `data`; U9, `out`
        // has `data.len()` writable bytes, checked above.
        let code = unsafe {
            sys::oxi_aes_cbc_encrypt(
                key.ptr.as_ptr(),
                iv.as_ptr(),
                input(data),
                data.len(),
                out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::Other, out)
    }

    /// AES-CBC decryption (SP 800-38A §6.2) of `data` into `out`, with the
    /// lengths of [`Module::aes_cbc_encrypt`]. Calls `oxi_aes_cbc_decrypt`.
    /// `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_cbc_encrypt`], in its order:
    /// [`Error::NotOperational`], [`Error::LengthMismatch`],
    /// [`Error::InvalidPayloadLength`], [`Error::NotBlockAligned`],
    /// [`Error::Internal`] and [`Error::NotOperational`].
    pub fn aes_cbc_decrypt(
        self,
        key: &AesCbcKey,
        iv: &[u8; 16],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        same_len(out, data.len())?;
        // SAFETY: U1; U4 for `key`; U3 for `iv`; U2 for `data`; U9, `out`
        // has `data.len()` writable bytes, checked above.
        let code = unsafe {
            sys::oxi_aes_cbc_decrypt(
                key.ptr.as_ptr(),
                iv.as_ptr(),
                input(data),
                data.len(),
                out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::Other, out)
    }

    /// An AES-CTR key handle for a key of 16, 24 or 32 bytes. Calls
    /// `oxi_aes_ctr_key_new`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::NotOperational`] when the module fails while the
    /// key is built; and [`Error::NullPointer`] if the library reports
    /// success without returning a handle.
    pub fn aes_ctr_key(self, key: &[u8]) -> Result<AesCtrKey, Error> {
        let mut handle: *mut sys::OxiAesCtrKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe { sys::oxi_aes_ctr_key_new(key.as_ptr(), key.len(), &raw mut handle) };
        owned(code, handle).map(|ptr| AesCtrKey { ptr })
    }

    /// AES-CTR (SP 800-38A §6.5): `data` XORed into `out`, which must be the
    /// same length, with the keystream from the initial counter block
    /// `counter`, incremented as one 128-bit big-endian integer. Encryption
    /// and decryption are the same call; no counter block may repeat under
    /// one key. Calls `oxi_aes_ctr`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for an `out` of another length; and
    /// [`Error::Internal`] when the library cannot allocate its staging
    /// memory. A module that fails during the call returns
    /// [`Error::NotOperational`].
    pub fn aes_ctr(
        self,
        key: &AesCtrKey,
        counter: &[u8; 16],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        same_len(out, data.len())?;
        // SAFETY: U1; U4 for `key`; U3 for `counter`; U2 for `data`; U9,
        // `out` has `data.len()` writable bytes, checked above.
        let code = unsafe {
            sys::oxi_aes_ctr(
                key.ptr.as_ptr(),
                counter.as_ptr(),
                input(data),
                data.len(),
                out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::Other, out)
    }

    /// An AES-XTS key handle (SP 800-38E, IEEE Std 1619) for a key of 32
    /// bytes (XTS-AES-128) or 64 bytes (XTS-AES-256), Key_1 then Key_2, and
    /// data units of `data_unit_len` bytes, fixed for the key. Calls
    /// `oxi_aes_xts_key_new`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::InvalidInput`] for a `data_unit_len` outside 16 to
    /// 16,777,216 and for a Key_1 equal to Key_2; [`Error::NotOperational`]
    /// when the module fails while the key is built; and
    /// [`Error::NullPointer`] if the library reports success without
    /// returning a handle.
    pub fn aes_xts_key(self, key: &[u8], data_unit_len: usize) -> Result<AesXtsKey, Error> {
        let mut handle: *mut sys::OxiAesXtsKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_xts_key_new(key.as_ptr(), key.len(), data_unit_len, &raw mut handle)
        };
        owned(code, handle).map(|ptr| AesXtsKey { ptr })
    }

    /// AES-XTS encryption (IEEE Std 1619 §5.3) of the data unit `data`, whose
    /// number is `data_unit`, into `out`, which must be the same length. It
    /// gives confidentiality for storage only and authenticates nothing.
    /// Calls `oxi_aes_xts_encrypt`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for an `out` of another length, or a `data`
    /// that is not of the key's data unit length; and [`Error::Internal`]
    /// when the library cannot allocate its staging memory. A module that
    /// fails during the call returns [`Error::NotOperational`].
    pub fn aes_xts_encrypt(
        self,
        key: &AesXtsKey,
        data_unit: u128,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        same_len(out, data.len())?;
        let number = data_unit.to_le_bytes();
        // SAFETY: U1; U4 for `key`; U3 for `number`; U2 for `data`; U9,
        // `out` has `data.len()` writable bytes, checked above.
        let code = unsafe {
            sys::oxi_aes_xts_encrypt(
                key.ptr.as_ptr(),
                number.as_ptr(),
                input(data),
                data.len(),
                out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::Other, out)
    }

    /// AES-XTS decryption (IEEE Std 1619 §5.4) of the data unit `data`,
    /// whose number is `data_unit`, into `out`, with the lengths of
    /// [`Module::aes_xts_encrypt`]. Data that was altered, or given with
    /// another number or key, decrypts to other bytes and no error. Calls
    /// `oxi_aes_xts_decrypt`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_xts_encrypt`], in its order:
    /// [`Error::NotOperational`], [`Error::LengthMismatch`],
    /// [`Error::Internal`] and [`Error::NotOperational`].
    pub fn aes_xts_decrypt(
        self,
        key: &AesXtsKey,
        data_unit: u128,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        same_len(out, data.len())?;
        let number = data_unit.to_le_bytes();
        // SAFETY: U1; U4 for `key`; U3 for `number`; U2 for `data`; U9,
        // `out` has `data.len()` writable bytes, checked above.
        let code = unsafe {
            sys::oxi_aes_xts_decrypt(
                key.ptr.as_ptr(),
                number.as_ptr(),
                input(data),
                data.len(),
                out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::Other, out)
    }

    /// An AES key-wrap key handle for a key of 16, 24 or 32 bytes, for KW and
    /// KWP (SP 800-38F) in the forward and the inverse-cipher variants.
    /// Calls `oxi_aes_kw_key_new`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::NotOperational`] when the module fails while the
    /// key is built; and [`Error::NullPointer`] if the library reports
    /// success without returning a handle.
    pub fn aes_kw_key(self, key: &[u8]) -> Result<AesKwKey, Error> {
        let mut handle: *mut sys::OxiAesKwKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code = unsafe { sys::oxi_aes_kw_key_new(key.as_ptr(), key.len(), &raw mut handle) };
        owned(code, handle).map(|ptr| AesKwKey { ptr })
    }

    /// AES-KW wrap (SP 800-38F §6.2, KW-AE) of `plaintext` into `out`, which
    /// must be `plaintext.len() + 8` bytes. Calls `oxi_aes_kw_wrap`. `out` is
    /// zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for an `out` of another length, and for a
    /// plaintext shorter than 16 bytes or not a multiple of 8;
    /// [`Error::InvalidPayloadLength`] for one of 2^54 semiblocks or more;
    /// and [`Error::Internal`] when the library cannot allocate its staging
    /// memory. A module that fails during the call returns
    /// [`Error::NotOperational`].
    pub fn aes_kw_wrap(
        self,
        key: &AesKwKey,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: U9, `oxi_aes_kw_wrap` is a KW function of `sys` and writes 8
        // bytes more than it reads, the length passed.
        unsafe {
            kw_call(
                sys::oxi_aes_kw_wrap,
                key,
                plaintext,
                out,
                plaintext.len().checked_add(8),
            )
        }
    }

    /// AES-KW unwrap (SP 800-38F §6.2, KW-AD) of `ciphertext` into `out`,
    /// which must be `ciphertext.len() - 8` bytes. Calls `oxi_aes_kw_unwrap`.
    /// `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for an `out` of another length, and for a
    /// ciphertext shorter than 24 bytes or not a multiple of 8;
    /// [`Error::InvalidPayloadLength`] for one longer than 2^54 semiblocks;
    /// [`Error::Internal`] when the library cannot allocate its staging
    /// memory; and [`Error::TagMismatch`] for an integrity check value that
    /// does not verify. A module that fails during the call returns
    /// [`Error::NotOperational`].
    pub fn aes_kw_unwrap(
        self,
        key: &AesKwKey,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: U9, `oxi_aes_kw_unwrap` is a KW function of `sys` and writes
        // 8 bytes fewer than it reads, the length passed.
        unsafe {
            kw_call(
                sys::oxi_aes_kw_unwrap,
                key,
                ciphertext,
                out,
                ciphertext.len().checked_sub(8),
            )
        }
    }

    /// AES-KW wrap with the inverse cipher (SP 800-38F §5.1 and §6.2), with
    /// the lengths of [`Module::aes_kw_wrap`]. Calls
    /// `oxi_aes_kw_wrap_inverse`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_kw_wrap`], in its order:
    /// [`Error::NotOperational`], [`Error::LengthMismatch`],
    /// [`Error::InvalidPayloadLength`], [`Error::Internal`] and
    /// [`Error::NotOperational`].
    pub fn aes_kw_wrap_inverse(
        self,
        key: &AesKwKey,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: U9, `oxi_aes_kw_wrap_inverse` is a KW function of `sys` and
        // writes 8 bytes more than it reads, the length passed.
        unsafe {
            kw_call(
                sys::oxi_aes_kw_wrap_inverse,
                key,
                plaintext,
                out,
                plaintext.len().checked_add(8),
            )
        }
    }

    /// AES-KW unwrap with the forward cipher, the inverse of
    /// [`Module::aes_kw_wrap_inverse`] (SP 800-38F §5.1 and §6.2), with the
    /// lengths of [`Module::aes_kw_unwrap`]. Calls
    /// `oxi_aes_kw_unwrap_inverse`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_kw_unwrap`], in its order:
    /// [`Error::NotOperational`], [`Error::LengthMismatch`],
    /// [`Error::InvalidPayloadLength`], [`Error::Internal`],
    /// [`Error::TagMismatch`] and [`Error::NotOperational`].
    pub fn aes_kw_unwrap_inverse(
        self,
        key: &AesKwKey,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: U9, `oxi_aes_kw_unwrap_inverse` is a KW function of `sys`
        // and writes 8 bytes fewer than it reads, the length passed.
        unsafe {
            kw_call(
                sys::oxi_aes_kw_unwrap_inverse,
                key,
                ciphertext,
                out,
                ciphertext.len().checked_sub(8),
            )
        }
    }

    /// AES-KWP wrap (SP 800-38F §6.3, KWP-AE) of `plaintext`, 1 to 2^32 − 8
    /// bytes, into the front of `out`. Calls `oxi_aes_kwp_wrap` with `out`'s
    /// length as its capacity and returns the wrapped length,
    /// `((plaintext.len() + 7) / 8) * 8 + 8`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for an empty plaintext;
    /// [`Error::InvalidPayloadLength`] for one over 2^32 − 8 bytes;
    /// [`Error::BufferTooSmall`] for an `out` shorter than the wrapped
    /// length; and [`Error::Internal`] when the library cannot allocate its
    /// staging memory. A module that fails during the call returns
    /// [`Error::NotOperational`], and a library that reports a length `out`
    /// does not have [`Error::Internal`].
    pub fn aes_kwp_wrap(
        self,
        key: &AesKwKey,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        // SAFETY: U9, `oxi_aes_kwp_wrap` is a KWP function of `sys` and writes
        // at most its capacity, which is the length of `out`.
        unsafe { kwp_call(sys::oxi_aes_kwp_wrap, key, plaintext, out) }
    }

    /// AES-KWP unwrap (SP 800-38F §6.3, KWP-AD) of `ciphertext` into the
    /// front of `out`. Calls `oxi_aes_kwp_unwrap` with `out`'s length as its
    /// capacity and returns the unwrapped length. `out` is zeroed on every
    /// error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for a ciphertext shorter than 16 bytes or
    /// not a multiple of 8; [`Error::InvalidPayloadLength`] for one longer
    /// than 2^32 bytes; [`Error::Internal`] when the library cannot allocate
    /// its staging memory; [`Error::TagMismatch`] for an integrity check
    /// value or padding that does not verify; and, only then,
    /// [`Error::BufferTooSmall`] for an `out` shorter than the unwrapped
    /// length. A module that fails during the call returns
    /// [`Error::NotOperational`], and a library that reports a length `out`
    /// does not have [`Error::Internal`].
    pub fn aes_kwp_unwrap(
        self,
        key: &AesKwKey,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        // SAFETY: U9, `oxi_aes_kwp_unwrap` is a KWP function of `sys` and
        // writes at most its capacity, which is the length of `out`.
        unsafe { kwp_call(sys::oxi_aes_kwp_unwrap, key, ciphertext, out) }
    }

    /// AES-KWP wrap with the inverse cipher (SP 800-38F §5.1 and §6.3), with
    /// the lengths of [`Module::aes_kwp_wrap`]. Calls
    /// `oxi_aes_kwp_wrap_inverse`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_kwp_wrap`], in its order:
    /// [`Error::NotOperational`], [`Error::LengthMismatch`],
    /// [`Error::InvalidPayloadLength`], [`Error::BufferTooSmall`],
    /// [`Error::Internal`], [`Error::NotOperational`] and
    /// [`Error::Internal`] again.
    pub fn aes_kwp_wrap_inverse(
        self,
        key: &AesKwKey,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        // SAFETY: U9, `oxi_aes_kwp_wrap_inverse` is a KWP function of `sys` and
        // writes at most its capacity, which is the length of `out`.
        unsafe { kwp_call(sys::oxi_aes_kwp_wrap_inverse, key, plaintext, out) }
    }

    /// AES-KWP unwrap with the forward cipher, the inverse of
    /// [`Module::aes_kwp_wrap_inverse`] (SP 800-38F §5.1 and §6.3), with the
    /// lengths of [`Module::aes_kwp_unwrap`]. Calls
    /// `oxi_aes_kwp_unwrap_inverse`. `out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_kwp_unwrap`], in its order:
    /// [`Error::NotOperational`], [`Error::LengthMismatch`],
    /// [`Error::InvalidPayloadLength`], [`Error::Internal`],
    /// [`Error::TagMismatch`], [`Error::BufferTooSmall`],
    /// [`Error::NotOperational`] and [`Error::Internal`] again.
    pub fn aes_kwp_unwrap_inverse(
        self,
        key: &AesKwKey,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        // SAFETY: U9, `oxi_aes_kwp_unwrap_inverse` is a KWP function of `sys`
        // and writes at most its capacity, which is the length of `out`.
        unsafe { kwp_call(sys::oxi_aes_kwp_unwrap_inverse, key, ciphertext, out) }
    }

    /// A CMAC key handle (SP 800-38B) for a key of 16, 24 or 32 bytes with a
    /// MAC length of `mac_len` bytes, fixed for the key. Calls
    /// `oxi_aes_cmac_key_new`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::InvalidInput`] for a `mac_len` outside 8 to 16;
    /// [`Error::NotOperational`] when the module fails while the key is
    /// built; and [`Error::NullPointer`] if the library reports success without
    /// returning a handle.
    pub fn aes_cmac_key(self, key: &[u8], mac_len: usize) -> Result<AesCmacKey, Error> {
        let mut handle: *mut sys::OxiAesCmacKey = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `out` points to a live local.
        let code =
            unsafe { sys::oxi_aes_cmac_key_new(key.as_ptr(), key.len(), mac_len, &raw mut handle) };
        owned(code, handle).map(|ptr| AesCmacKey { ptr, mac_len })
    }

    /// The CMAC (SP 800-38B §6.2) of `msg` into `mac_out`, which must be the
    /// key's [`mac_len`](AesCmacKey::mac_len). Calls `oxi_aes_cmac`.
    /// `mac_out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::LengthMismatch`] for a `mac_out` of another length; and
    /// [`Error::Internal`] when the library cannot allocate its staging
    /// memory. A module that fails during the call returns
    /// [`Error::NotOperational`].
    pub fn aes_cmac(self, key: &AesCmacKey, msg: &[u8], mac_out: &mut [u8]) -> Result<(), Error> {
        same_len(mac_out, key.mac_len)?;
        // SAFETY: U1; U4 for `key`; U2 for `msg`; U9, `mac_out` has the
        // key's MAC length in writable bytes, checked above.
        let code = unsafe {
            sys::oxi_aes_cmac(
                key.ptr.as_ptr(),
                input(msg),
                msg.len(),
                mac_out.as_mut_ptr(),
            )
        };
        status_or_wipe(code, Site::Other, mac_out)
    }

    /// Verifies `mac` as the CMAC of `msg` (SP 800-38B §6.3). Calls
    /// `oxi_aes_cmac_verify`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::InvalidTagLength`] for a `mac` that is not the key's
    /// [`mac_len`](AesCmacKey::mac_len), without computing the MAC; and
    /// [`Error::TagMismatch`] for a MAC that does not verify. A module that
    /// fails during the call returns [`Error::NotOperational`].
    pub fn aes_cmac_verify(self, key: &AesCmacKey, msg: &[u8], mac: &[u8]) -> Result<(), Error> {
        if mac.len() != key.mac_len {
            return Err(refusal(Error::InvalidTagLength));
        }
        // SAFETY: U1; U4 for `key`; U2 for `msg`, and for `mac`, the key's
        // MAC length, checked above.
        let code = unsafe {
            sys::oxi_aes_cmac_verify(key.ptr.as_ptr(), input(msg), msg.len(), mac.as_ptr())
        };
        check(code)
    }

    /// A new, uninstantiated DRBG of `kind`, seeded by the module when
    /// [`Drbg::instantiate`] is called.
    ///
    /// Constructing a handle is not a service, so neither the module state
    /// nor the profile is checked here; [`Drbg::instantiate`] checks both.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::Internal`] when the library
    /// cannot allocate the handle, then [`Error::NullPointer`] if the
    /// library reports success without returning a handle.
    pub fn drbg(self, kind: DrbgKind) -> Result<Drbg, Error> {
        let new: unsafe extern "C" fn(*mut *mut sys::OxiDrbg) -> c_int = match kind {
            DrbgKind::HmacSha256 => sys::oxi_hmac_drbg_sha256_new_rbg,
            DrbgKind::HmacSha384 => sys::oxi_hmac_drbg_sha384_new_rbg,
            DrbgKind::HmacSha512 => sys::oxi_hmac_drbg_sha512_new_rbg,
            DrbgKind::HashSha256 => sys::oxi_hash_drbg_sha256_new_rbg,
            DrbgKind::HashSha384 => sys::oxi_hash_drbg_sha384_new_rbg,
            DrbgKind::HashSha512 => sys::oxi_hash_drbg_sha512_new_rbg,
            DrbgKind::CtrAes128 => sys::oxi_ctr_drbg_aes128_new_rbg,
            DrbgKind::CtrAes192 => sys::oxi_ctr_drbg_aes192_new_rbg,
            DrbgKind::CtrAes256 => sys::oxi_ctr_drbg_aes256_new_rbg,
        };
        let mut handle: *mut sys::OxiDrbg = ptr::null_mut();
        // SAFETY: U1; `out` points to a live local.
        let code = unsafe { new(&raw mut handle) };
        check(code)?;
        NonNull::new(handle)
            .map(|ptr| Drbg { ptr })
            .ok_or(Error::NullPointer)
    }

    /// Runs the entropy source's on-demand test on the module's seed path
    /// and returns the label naming that path.
    ///
    /// The first call in a process decides the seed path, as the first DRBG
    /// instantiation does.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational, with the entropy source not touched, then
    /// [`Error::Busy`] when another thread holds the seed path past its wait
    /// bound, which a retry after a pause clears, then
    /// [`Error::EntropyUnavailable`] when the test fails, after which the
    /// module is in its error state. [`Error::NullPointer`] or
    /// [`Error::Internal`] follow only a library that reports success
    /// without a readable label.
    pub fn entropy_on_demand_test(self) -> Result<&'static str, Error> {
        let mut label: *const c_char = ptr::null();
        // SAFETY: U1; `label_out` points to a live local.
        let code = unsafe { sys::oxi_entropy_on_demand_test(&raw mut label) };
        check(code)?;
        if label.is_null() {
            return Err(Error::NullPointer);
        }
        // SAFETY: U5, on status 0 the header sets `label` to a static
        // NUL-terminated string that lives as long as the library.
        let label = unsafe { CStr::from_ptr(label) };
        label.to_str().map_err(|_| Error::Internal)
    }

    /// Compares two secret byte strings, such as a received MAC and the
    /// expected one: `Ok(true)` when they are equal and `Ok(false)` when they
    /// are not. Calls `oxi_secret_eq`.
    ///
    /// The bytes are compared without an exit at the first difference. The
    /// lengths of the two strings are not hidden: strings of different
    /// lengths are unequal, and the call then answers at once.
    ///
    /// The comparison is not an approved security function, and every
    /// [`Profile`](crate::Profile) offers it.
    ///
    /// # Errors
    ///
    /// [`Error::NotOperational`] when the module is not operational, ahead of
    /// the answer for strings of different lengths, and in place of either
    /// answer when the module fails while the library compares.
    #[must_use = "the comparison has no effect but its answer"]
    pub fn secret_eq(self, a: &[u8], b: &[u8]) -> Result<bool, Error> {
        if a.len() != b.len() {
            return if is_operational() {
                Ok(false)
            } else {
                Err(Error::NotOperational)
            };
        }
        // SAFETY: U1; U2 for `a` and for `b`, whose length is that of `a`,
        // each passed by its own pointer, which is not NULL when it is empty.
        let code = unsafe { sys::oxi_secret_eq(a.as_ptr(), b.as_ptr(), a.len()) };
        match check(code) {
            Ok(()) => Ok(true),
            Err(Error::TagMismatch) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// The length of `d`, the first part of an ML-KEM seed `d ‖ z`
/// (FIPS 203 Algorithm 16).
const ML_KEM_D_LEN: usize = 32;

macro_rules! rbg_errors_doc {
    () => {
        concat!(
            "A DRBG with no current instantiation is [`Error::Uninstantiated`], with nothing drawn, ",
            "and one instantiated in another process, as a handle inherited across ",
            "`fork` is, is [`Error::InvalidInput`] until [`Drbg::instantiate`] runs in ",
            "this process; the library's C test `test_inherited_handle_reinstantiate` ",
            "pins this. A reseed the DRBG starts is [`Error::Busy`] when another ",
            "thread holds the module's seed path past its wait bound, which a retry ",
            "after a pause clears, and [`Error::EntropyUnavailable`] when the entropy ",
            "source fails, after which the module is in its error state."
        )
    };
}

macro_rules! keygen_errors_doc {
    () => {
        concat!(
            "A failed pairwise consistency test is [`Error::ConditionalTestFailed`], ",
            "after which the module is in its error state and every call that reaches its ",
            "state check returns [`Error::NotOperational`], as on any module that is not ",
            "operational; an argument refused before that check keeps its own error. A ",
            "profile that does not admit the parameter set or the DRBG is ",
            "[`Error::AlgorithmRestricted`]."
        )
    };
}

#[rustfmt::skip]
macro_rules! ml_dsa_wrappers {
    (
        set: $set:literal,
        strength: $bits:literal,
        seed: $Seed:ident,
        public_key: $Pk:ident = $pk_len:ident,
        secret_key: $Sk:ident,
        signature: $Sig:ident = $sig_len:ident,
        keygen: $keygen:ident => $c_keygen:path,
        keygen_with_seed: $keygen_with_seed:ident,
        expand_key: $expand_key:ident => $c_expand_key:path,
        sign: $sign:ident => $c_sign:path,
        verify: $verify:ident => $c_verify:path $(,)?
    ) => {
        impl Module {
            #[doc = concat!(
                "ML-DSA-", $set, " key generation (FIPS 204 Algorithm 1): the module ",
                "draws the seed `ξ` from `rbg`, expands the key pair, runs the pairwise ",
                "consistency test on it (FIPS 140-3 IG 10.3.A) and zeroizes `ξ`. Calls `oxi_ml_dsa_",
                $set, "_keygen_rbg`.\n\n",
                "A DRBG below ", $bits, " bits of security strength is ",
                "[`Error::RbgTooWeak`], with nothing drawn."
            )]
            #[doc = rbg_errors_doc!()]
            #[doc = keygen_errors_doc!()]
            pub fn $keygen(self, rbg: &mut Drbg) -> Result<($Pk, $Sk), Error> {
                let mut pk = [0u8; crate::$pk_len];
                let mut sk = $Sk::zeroed();
                // SAFETY: U1; U4 for `rbg`; U3, `pk` and `sk.bytes` are the
                // documented writable lengths, `sk` owned by the zeroing
                // type; `seed_out` NULL, which the header permits.
                let code = unsafe {
                    $c_keygen(
                        rbg.ptr.as_ptr(),
                        pk.as_mut_ptr(),
                        sk.bytes.as_mut_ptr(),
                        ptr::null_mut(),
                    )
                };
                check(code)?;
                Ok((pk, sk))
            }

            #[doc = concat!(
                "ML-DSA-", $set, " key generation as [`Module::", stringify!($keygen),
                "`], also returning the seed `ξ`, from which [`Module::",
                stringify!($expand_key), "`] reproduces the pair. Errors as for [`Module::",
                stringify!($keygen), "`]."
            )]
            pub fn $keygen_with_seed(self, rbg: &mut Drbg) -> Result<($Pk, $Sk, $Seed), Error> {
                let mut pk = [0u8; crate::$pk_len];
                let mut sk = $Sk::zeroed();
                let mut seed = $Seed::zeroed();
                // SAFETY: U1; U4 for `rbg`; U3, `pk`, `sk.bytes` and
                // `seed.bytes` are the documented writable lengths, `sk` and
                // `seed` owned by the zeroing types.
                let code = unsafe {
                    $c_keygen(
                        rbg.ptr.as_ptr(),
                        pk.as_mut_ptr(),
                        sk.bytes.as_mut_ptr(),
                        seed.bytes.as_mut_ptr(),
                    )
                };
                check(code)?;
                Ok((pk, sk, seed))
            }

            #[doc = concat!(
                "ML-DSA-", $set, " key expansion from a stored seed `ξ` (FIPS 204 ",
                "Algorithm 6), with the pairwise consistency test run on the pair. Calls ",
                "`oxi_ml_dsa_", $set, "_expand_key`.\n\n",
                "A seed built with [`", stringify!($Seed), "::from_bytes`] rather than ",
                "returned by [`Module::", stringify!($keygen_with_seed), "`] is a private ",
                "key imported into the module. A failed pairwise consistency test is ",
                "[`Error::ConditionalTestFailed`], as for [`Module::", stringify!($keygen),
                "`]. A profile that does not admit the parameter set is ",
                "[`Error::AlgorithmRestricted`], and a module that is not operational ",
                "[`Error::NotOperational`]."
            )]
            pub fn $expand_key(self, seed: &$Seed) -> Result<($Pk, $Sk), Error> {
                let mut pk = [0u8; crate::$pk_len];
                let mut sk = $Sk::zeroed();
                // SAFETY: U1; U3, `seed.bytes` is the 32 bytes read, `pk` and
                // `sk.bytes` the documented writable lengths, `sk` owned by
                // the zeroing type.
                let code = unsafe {
                    $c_expand_key(seed.bytes.as_ptr(), pk.as_mut_ptr(), sk.bytes.as_mut_ptr())
                };
                check(code)?;
                Ok((pk, sk))
            }

            #[doc = concat!(
                "Deterministic ML-DSA-", $set, " signature of `msg` under context `ctx` ",
                "(FIPS 204 §5.2). The library refuses a context over 255 bytes with ",
                "[`Error::InvalidInput`]. It returns the same error when the signing ",
                "loop reaches its iteration bound, [`Error::AlgorithmRestricted`] under ",
                "a profile that does not admit the parameter set, and ",
                "[`Error::NotOperational`] when the module is not operational."
            )]
            pub fn $sign(self, sk: &$Sk, msg: &[u8], ctx: &[u8]) -> Result<$Sig, Error> {
                let mut sig = [0u8; crate::$sig_len];
                // SAFETY: U1; U3, `sk.bytes` is the secret-key length read and
                // `sig` the signature length written, fixed by their types;
                // U2 for `msg` and `ctx`.
                let code = unsafe {
                    $c_sign(
                        sk.bytes.as_ptr(),
                        input(msg),
                        msg.len(),
                        input(ctx),
                        ctx.len(),
                        sig.as_mut_ptr(),
                    )
                };
                check(code)?;
                Ok(sig)
            }

            #[doc = concat!(
                "ML-DSA-", $set, " verification (FIPS 204 §5.3). A signature that does ",
                "not verify or does not decode, and a context over 255 bytes, are all ",
                "[`Error::SignatureInvalid`]. A profile that does not ",
                "admit the parameter set is [`Error::AlgorithmRestricted`], and a module ",
                "that is not operational [`Error::NotOperational`]."
            )]
            pub fn $verify(
                self,
                pk: &$Pk,
                msg: &[u8],
                ctx: &[u8],
                sig: &$Sig,
            ) -> Result<(), Error> {
                // SAFETY: U1; U3, `pk` and `sig` are the lengths the function
                // reads, fixed by their types; U2 for `msg` and `ctx`.
                let code = unsafe {
                    $c_verify(
                        pk.as_ptr(),
                        input(msg),
                        msg.len(),
                        input(ctx),
                        ctx.len(),
                        sig.as_ptr(),
                    )
                };
                status(code, Site::SignatureVerify)
            }
        }
    };
}

#[rustfmt::skip]
macro_rules! ml_kem_wrappers {
    (
        set: $set:literal,
        $(strength: $bits:literal,)?
        seed: $Seed:ident,
        encapsulation_key: $Ek:ident = $ek_len:ident,
        decapsulation_key: $Dk:ident,
        ciphertext: $Ct:ident = $ct_len:ident,
        keygen: $keygen:ident => $c_keygen:path,
        keygen_with_seed: $keygen_with_seed:ident,
        expand_key: $expand_key:ident => $c_expand_key:path,
        encapsulate: $encapsulate:ident => $c_encapsulate:path,
        decapsulate: $decapsulate:ident => $c_decapsulate:path $(,)?
    ) => {
        impl Module {
            #[doc = concat!(
                "ML-KEM-", $set, " key generation (FIPS 203 Algorithm 19): the module ",
                "draws the seeds `d` and `z` from `rbg`, expands the key pair, runs the ",
                "pairwise consistency test on it (FIPS 140-3 IG 10.3.A) and zeroizes the ",
                "seeds. Calls `oxi_ml_kem_", $set, "_keygen_rbg`.\n"
            )]
            $(#[doc = concat!(
                "A DRBG below ", $bits, " bits of security strength is ",
                "[`Error::RbgTooWeak`], with nothing drawn."
            )])?
            #[doc = rbg_errors_doc!()]
            #[doc = keygen_errors_doc!()]
            pub fn $keygen(self, rbg: &mut Drbg) -> Result<($Ek, $Dk), Error> {
                let mut ek = [0u8; crate::$ek_len];
                let mut dk = $Dk::zeroed();
                // SAFETY: U1; U4 for `rbg`; U3, `ek` and `dk.bytes` are the
                // documented writable lengths, `dk` owned by the zeroing
                // type; `seed_out` NULL, which the header permits.
                let code = unsafe {
                    $c_keygen(
                        rbg.ptr.as_ptr(),
                        ek.as_mut_ptr(),
                        dk.bytes.as_mut_ptr(),
                        ptr::null_mut(),
                    )
                };
                check(code)?;
                Ok((ek, dk))
            }

            #[doc = concat!(
                "ML-KEM-", $set, " key generation as [`Module::", stringify!($keygen),
                "`], also returning the seed `d ‖ z`, from which [`Module::",
                stringify!($expand_key), "`] reproduces the pair. Errors as for [`Module::",
                stringify!($keygen), "`]."
            )]
            pub fn $keygen_with_seed(self, rbg: &mut Drbg) -> Result<($Ek, $Dk, $Seed), Error> {
                let mut ek = [0u8; crate::$ek_len];
                let mut dk = $Dk::zeroed();
                let mut seed = $Seed::zeroed();
                // SAFETY: U1; U4 for `rbg`; U3, `ek`, `dk.bytes` and
                // `seed.bytes` are the documented writable lengths, `dk` and
                // `seed` owned by the zeroing types.
                let code = unsafe {
                    $c_keygen(
                        rbg.ptr.as_ptr(),
                        ek.as_mut_ptr(),
                        dk.bytes.as_mut_ptr(),
                        seed.bytes.as_mut_ptr(),
                    )
                };
                check(code)?;
                Ok((ek, dk, seed))
            }

            #[doc = concat!(
                "ML-KEM-", $set, " key expansion from a stored seed `d ‖ z` (FIPS 203 ",
                "Algorithm 16), with the pairwise consistency test run on the pair. Calls ",
                "`oxi_ml_kem_", $set, "_expand_key`.\n\n",
                "A seed built with [`", stringify!($Seed), "::from_bytes`] rather than ",
                "returned by [`Module::", stringify!($keygen_with_seed), "`] is a private ",
                "key imported into the module. A failed pairwise consistency test is ",
                "[`Error::ConditionalTestFailed`], as for [`Module::", stringify!($keygen),
                "`]. A profile that does not admit the parameter set is ",
                "[`Error::AlgorithmRestricted`], and a module that is not operational ",
                "[`Error::NotOperational`]."
            )]
            pub fn $expand_key(self, seed: &$Seed) -> Result<($Ek, $Dk), Error> {
                let mut ek = [0u8; crate::$ek_len];
                let mut dk = $Dk::zeroed();
                let (d, z) = seed.bytes.split_at(ML_KEM_D_LEN);
                // SAFETY: U1; U3, `d` and `z` are the 32 bytes read each,
                // the two parts of the 64-byte seed; `ek` and `dk.bytes` the
                // documented writable lengths, `dk` owned by the zeroing type.
                let code = unsafe {
                    $c_expand_key(
                        d.as_ptr(),
                        z.as_ptr(),
                        ek.as_mut_ptr(),
                        dk.bytes.as_mut_ptr(),
                    )
                };
                check(code)?;
                Ok((ek, dk))
            }

            #[doc = concat!(
                "ML-KEM-", $set, " encapsulation against `ek` (FIPS 203 Algorithm 20): ",
                "the module checks `ek` (FIPS 203 §7.2) and draws `m` from `rbg`. Calls ",
                "`oxi_ml_kem_", $set, "_encapsulate_rbg`.\n\n",
                "An `ek` that fails the check is [`Error::InvalidInput`], with nothing ",
                "drawn."
            )]
            $(#[doc = concat!(
                "A DRBG below ", $bits, " bits of security strength is ",
                "[`Error::RbgTooWeak`], with nothing drawn."
            )])?
            #[doc = rbg_errors_doc!()]
            #[doc = concat!(
                "A profile that does not admit the parameter set or the DRBG is ",
                "[`Error::AlgorithmRestricted`], and a module that is not operational ",
                "[`Error::NotOperational`]."
            )]
            pub fn $encapsulate(
                self,
                ek: &$Ek,
                rbg: &mut Drbg,
            ) -> Result<(SharedSecret, $Ct), Error> {
                let mut ss = SharedSecret::zeroed();
                let mut ct = [0u8; crate::$ct_len];
                // SAFETY: U1; U4 for `rbg`; U3, `ek` is the length read, fixed
                // by its type; `ss` and `ct` are the documented writable
                // lengths, `ss` owned by the zeroing type.
                let code = unsafe {
                    $c_encapsulate(
                        ek.as_ptr(),
                        rbg.ptr.as_ptr(),
                        ss.bytes.as_mut_ptr(),
                        ct.as_mut_ptr(),
                    )
                };
                check(code)?;
                Ok((ss, ct))
            }

            #[doc = concat!(
                "ML-KEM-", $set, " decapsulation (FIPS 203 Algorithm 21). The module ",
                "checks `dk` (FIPS 203 §7.3) and refuses one that fails with ",
                "[`Error::InvalidInput`]. A modified ciphertext is not an error: the ",
                "scheme returns an implicit-rejection secret (FIPS 203 §6.3). A profile ",
                "that does not admit the parameter set is ",
                "[`Error::AlgorithmRestricted`], and a module that is not operational ",
                "[`Error::NotOperational`]."
            )]
            pub fn $decapsulate(self, dk: &$Dk, ct: &$Ct) -> Result<SharedSecret, Error> {
                let mut ss = SharedSecret::zeroed();
                // SAFETY: U1; U3, `dk.bytes` and `ct` are the lengths read,
                // fixed by their types; `ss` the 32 written, owned by the
                // zeroing type.
                let code = unsafe {
                    $c_decapsulate(dk.bytes.as_ptr(), ct.as_ptr(), ss.bytes.as_mut_ptr())
                };
                check(code)?;
                Ok(ss)
            }
        }
    };
}

ml_dsa_wrappers! {
    set: "44",
    strength: "192",
    seed: MlDsa44Seed,
    public_key: MlDsa44PublicKey = ML_DSA_44_PUBLIC_KEY_LEN,
    secret_key: MlDsa44SecretKey,
    signature: MlDsa44Signature = ML_DSA_44_SIGNATURE_LEN,
    keygen: ml_dsa_44_keygen => sys::oxi_ml_dsa_44_keygen_rbg,
    keygen_with_seed: ml_dsa_44_keygen_with_seed,
    expand_key: ml_dsa_44_expand_key => sys::oxi_ml_dsa_44_expand_key,
    sign: ml_dsa_44_sign => sys::oxi_ml_dsa_44_sign,
    verify: ml_dsa_44_verify => sys::oxi_ml_dsa_44_verify,
}

ml_dsa_wrappers! {
    set: "65",
    strength: "192",
    seed: MlDsa65Seed,
    public_key: MlDsa65PublicKey = ML_DSA_65_PUBLIC_KEY_LEN,
    secret_key: MlDsa65SecretKey,
    signature: MlDsa65Signature = ML_DSA_65_SIGNATURE_LEN,
    keygen: ml_dsa_65_keygen => sys::oxi_ml_dsa_65_keygen_rbg,
    keygen_with_seed: ml_dsa_65_keygen_with_seed,
    expand_key: ml_dsa_65_expand_key => sys::oxi_ml_dsa_65_expand_key,
    sign: ml_dsa_65_sign => sys::oxi_ml_dsa_65_sign,
    verify: ml_dsa_65_verify => sys::oxi_ml_dsa_65_verify,
}

ml_dsa_wrappers! {
    set: "87",
    strength: "256",
    seed: MlDsa87Seed,
    public_key: MlDsa87PublicKey = ML_DSA_87_PUBLIC_KEY_LEN,
    secret_key: MlDsa87SecretKey,
    signature: MlDsa87Signature = ML_DSA_87_SIGNATURE_LEN,
    keygen: ml_dsa_87_keygen => sys::oxi_ml_dsa_87_keygen_rbg,
    keygen_with_seed: ml_dsa_87_keygen_with_seed,
    expand_key: ml_dsa_87_expand_key => sys::oxi_ml_dsa_87_expand_key,
    sign: ml_dsa_87_sign => sys::oxi_ml_dsa_87_sign,
    verify: ml_dsa_87_verify => sys::oxi_ml_dsa_87_verify,
}

ml_kem_wrappers! {
    set: "512",
    seed: MlKem512Seed,
    encapsulation_key: MlKem512EncapsulationKey = ML_KEM_512_ENCAPSULATION_KEY_LEN,
    decapsulation_key: MlKem512DecapsulationKey,
    ciphertext: MlKem512Ciphertext = ML_KEM_512_CIPHERTEXT_LEN,
    keygen: ml_kem_512_keygen => sys::oxi_ml_kem_512_keygen_rbg,
    keygen_with_seed: ml_kem_512_keygen_with_seed,
    expand_key: ml_kem_512_expand_key => sys::oxi_ml_kem_512_expand_key,
    encapsulate: ml_kem_512_encapsulate => sys::oxi_ml_kem_512_encapsulate_rbg,
    decapsulate: ml_kem_512_decapsulate => sys::oxi_ml_kem_512_decapsulate,
}

ml_kem_wrappers! {
    set: "768",
    strength: "192",
    seed: MlKem768Seed,
    encapsulation_key: MlKem768EncapsulationKey = ML_KEM_768_ENCAPSULATION_KEY_LEN,
    decapsulation_key: MlKem768DecapsulationKey,
    ciphertext: MlKem768Ciphertext = ML_KEM_768_CIPHERTEXT_LEN,
    keygen: ml_kem_768_keygen => sys::oxi_ml_kem_768_keygen_rbg,
    keygen_with_seed: ml_kem_768_keygen_with_seed,
    expand_key: ml_kem_768_expand_key => sys::oxi_ml_kem_768_expand_key,
    encapsulate: ml_kem_768_encapsulate => sys::oxi_ml_kem_768_encapsulate_rbg,
    decapsulate: ml_kem_768_decapsulate => sys::oxi_ml_kem_768_decapsulate,
}

ml_kem_wrappers! {
    set: "1024",
    strength: "256",
    seed: MlKem1024Seed,
    encapsulation_key: MlKem1024EncapsulationKey = ML_KEM_1024_ENCAPSULATION_KEY_LEN,
    decapsulation_key: MlKem1024DecapsulationKey,
    ciphertext: MlKem1024Ciphertext = ML_KEM_1024_CIPHERTEXT_LEN,
    keygen: ml_kem_1024_keygen => sys::oxi_ml_kem_1024_keygen_rbg,
    keygen_with_seed: ml_kem_1024_keygen_with_seed,
    expand_key: ml_kem_1024_expand_key => sys::oxi_ml_kem_1024_expand_key,
    encapsulate: ml_kem_1024_encapsulate => sys::oxi_ml_kem_1024_encapsulate_rbg,
    decapsulate: ml_kem_1024_decapsulate => sys::oxi_ml_kem_1024_decapsulate,
}

/// The IV and tag of one AES-GCM encryption, both public once the encryption
/// has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcmSealed {
    /// The 96-bit IV the module drew from the DRBG for this encryption.
    pub iv: [u8; AES_GCM_IV_LEN],
    /// The 128-bit authentication tag.
    pub tag: [u8; AES_GCM_TAG_LEN],
}

/// An AES-GCM key held by the library with its count of encryptions,
/// built by [`Module::aes_gcm_key`] and its `_with_count` and `_with_limit`
/// forms.
///
/// Freed when dropped; the library zeroes the key schedule.
pub struct AesGcmKey {
    ptr: NonNull<sys::OxiAesGcmKey>,
}

// SAFETY: U7, the header's contract on `OxiAesGcmKey`: any number of
// threads may use one handle at once, and only `_key_free`, called once from
// `Drop`, needs it unshared.
unsafe impl Send for AesGcmKey {}
// SAFETY: U7, as for `Send`.
unsafe impl Sync for AesGcmKey {}

impl Drop for AesGcmKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_key_new` of this mode, is
        // private to this type and is freed only here.
        unsafe { sys::oxi_aes_gcm_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesGcmKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesGcmKey")
    }
}

/// An AES-CCM key held by the library with its tag length and its count
/// of block-cipher invocations, built by [`Module::aes_ccm_key`] and
/// [`Module::aes_ccm_key_with_count`].
///
/// Freed when dropped; the library zeroes the key schedule.
pub struct AesCcmKey {
    ptr: NonNull<sys::OxiAesCcmKey>,
    tag_len: usize,
}

// SAFETY: U7, the header's contract on `OxiAesCcmKey`: any number of
// threads may use one handle at once, and only `_key_free`, called once from
// `Drop`, needs it unshared.
unsafe impl Send for AesCcmKey {}
// SAFETY: U7, as for `Send`.
unsafe impl Sync for AesCcmKey {}

impl Drop for AesCcmKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_key_new` of this mode, is
        // private to this type and is freed only here.
        unsafe { sys::oxi_aes_ccm_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesCcmKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesCcmKey")
    }
}

impl AesCcmKey {
    /// The tag length fixed for the key, in bytes.
    #[must_use]
    pub fn tag_len(&self) -> usize {
        self.tag_len
    }
}

/// An AES-CBC key held by the library, built by [`Module::aes_cbc_key`].
///
/// Freed when dropped; the library zeroes the key schedule.
pub struct AesCbcKey {
    ptr: NonNull<sys::OxiAesCbcKey>,
}

// SAFETY: U7, the header's contract on `OxiAesCbcKey`: any number of
// threads may use one handle at once, and only `_key_free`, called once from
// `Drop`, needs it unshared.
unsafe impl Send for AesCbcKey {}
// SAFETY: U7, as for `Send`.
unsafe impl Sync for AesCbcKey {}

impl Drop for AesCbcKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_key_new` of this mode, is
        // private to this type and is freed only here.
        unsafe { sys::oxi_aes_cbc_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesCbcKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesCbcKey")
    }
}

/// An AES-CTR key held by the library, built by [`Module::aes_ctr_key`].
///
/// Freed when dropped; the library zeroes the key schedule.
pub struct AesCtrKey {
    ptr: NonNull<sys::OxiAesCtrKey>,
}

// SAFETY: U7, the header's contract on `OxiAesCtrKey`: any number of
// threads may use one handle at once, and only `_key_free`, called once from
// `Drop`, needs it unshared.
unsafe impl Send for AesCtrKey {}
// SAFETY: U7, as for `Send`.
unsafe impl Sync for AesCtrKey {}

impl Drop for AesCtrKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_key_new` of this mode, is
        // private to this type and is freed only here.
        unsafe { sys::oxi_aes_ctr_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesCtrKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesCtrKey")
    }
}

/// An AES-XTS key held by the library with its data unit length, built by
/// [`Module::aes_xts_key`].
///
/// Freed exactly once, when dropped; the library zeroes both key schedules.
pub struct AesXtsKey {
    ptr: NonNull<sys::OxiAesXtsKey>,
}

// SAFETY: U7, the header's contract on `OxiAesXtsKey`: any number of
// threads may use one handle at once, and only `_key_free`, called once from
// `Drop`, needs it unshared.
unsafe impl Send for AesXtsKey {}
// SAFETY: U7, as for `Send`.
unsafe impl Sync for AesXtsKey {}

impl Drop for AesXtsKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_key_new` of this mode, is
        // private to this type and is freed only here.
        unsafe { sys::oxi_aes_xts_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesXtsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesXtsKey")
    }
}

/// An AES key-wrap key held by the library, for KW and KWP with the
/// forward and the inverse cipher, built by [`Module::aes_kw_key`].
///
/// Freed when dropped; the library zeroes the key schedule.
pub struct AesKwKey {
    ptr: NonNull<sys::OxiAesKwKey>,
}

// SAFETY: U7, the header's contract on `OxiAesKwKey`: any number of
// threads may use one handle at once, and only `_key_free`, called once from
// `Drop`, needs it unshared.
unsafe impl Send for AesKwKey {}
// SAFETY: U7, as for `Send`.
unsafe impl Sync for AesKwKey {}

impl Drop for AesKwKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_key_new` of this mode, is
        // private to this type and is freed only here.
        unsafe { sys::oxi_aes_kw_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesKwKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesKwKey")
    }
}

/// A CMAC key held by the library with its MAC length, built by
/// [`Module::aes_cmac_key`].
///
/// Freed when dropped; the library zeroes the key schedule.
pub struct AesCmacKey {
    ptr: NonNull<sys::OxiAesCmacKey>,
    mac_len: usize,
}

// SAFETY: U7, the header's contract on `OxiAesCmacKey`: any number of
// threads may use one handle at once, and only `_key_free`, called once from
// `Drop`, needs it unshared.
unsafe impl Send for AesCmacKey {}
// SAFETY: U7, as for `Send`.
unsafe impl Sync for AesCmacKey {}

impl Drop for AesCmacKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_key_new` of this mode, is
        // private to this type and is freed only here.
        unsafe { sys::oxi_aes_cmac_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesCmacKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesCmacKey")
    }
}

impl AesCmacKey {
    /// The MAC length fixed for the key, in bytes.
    #[must_use]
    pub fn mac_len(&self) -> usize {
        self.mac_len
    }
}

/// The SP 800-90A mechanism and primitive a [`Drbg`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DrbgKind {
    /// HMAC_DRBG with SHA-256.
    HmacSha256,
    /// HMAC_DRBG with SHA-384.
    HmacSha384,
    /// HMAC_DRBG with SHA-512.
    HmacSha512,
    /// Hash_DRBG with SHA-256.
    HashSha256,
    /// Hash_DRBG with SHA-384.
    HashSha384,
    /// Hash_DRBG with SHA-512.
    HashSha512,
    /// CTR_DRBG with AES-128 and the derivation function.
    CtrAes128,
    /// CTR_DRBG with AES-192 and the derivation function.
    CtrAes192,
    /// CTR_DRBG with AES-256 and the derivation function.
    CtrAes256,
}

/// One of the module's SP 800-90A DRBGs, held by the library and seeded by
/// the module from its own entropy source.
///
/// Created uninstantiated by [`Module::drbg`]; [`instantiate`](Self::instantiate)
/// draws its entropy input and nonce from the module's seed path. Freed
/// exactly once, when dropped; the library zeroizes the state, which its C
/// test `test_drbg_free_zeroizes` shows.
///
/// A `Drbg` can move to another thread but not be shared between threads,
/// since every call that changes its state takes `&mut self`:
/// ```compile_fail,E0277
/// fn share(drbg: &oxicrypt::Drbg) {
///     std::thread::scope(|s| {
///         s.spawn(|| drbg.strength_bits());
///         s.spawn(|| drbg.strength_bits());
///     });
/// }
/// ```
pub struct Drbg {
    ptr: NonNull<sys::OxiDrbg>,
}

// SAFETY: U7, the library-side state is changed only through `&mut self`, so
// moving the handle to another thread moves its sole user.
unsafe impl Send for Drbg {}

impl Drbg {
    /// Instantiates from the module's seed path with the personalization
    /// string `perso`, replacing any earlier instantiation. An empty `perso`
    /// is passed as absent.
    ///
    /// In a child process after `fork`, this is the call that makes an
    /// inherited handle usable again, as the library's C test
    /// `test_inherited_handle_reinstantiate` shows.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational, [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit the DRBG, [`Error::InvalidInput`] for a `perso`
    /// longer than the DRBG accepts, which leaves the handle as it was, then
    /// from the draw [`Error::Busy`] (retry after a pause) or
    /// [`Error::EntropyUnavailable`], after which the module is in its error
    /// state. A failed draw leaves the handle uninstantiated until it is
    /// instantiated again.
    pub fn instantiate(&mut self, perso: &[u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U2 for `perso`.
        let code =
            unsafe { sys::oxi_drbg_instantiate(self.ptr.as_ptr(), input(perso), perso.len()) };
        check(code)
    }

    /// Reseeds from the module's seed path with the additional input
    /// `additional`. An empty `additional` is passed as absent.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational, [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit the DRBG, [`Error::InvalidInput`] for a handle
    /// instantiated in another process, [`Error::InvalidInput`] for an
    /// `additional` longer than the DRBG accepts, then
    /// [`Error::Uninstantiated`] for a DRBG with no current instantiation,
    /// and from the draw [`Error::Busy`] (retry after a pause) or
    /// [`Error::EntropyUnavailable`], after which the module is in its error
    /// state.
    pub fn reseed(&mut self, additional: &[u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U2 for `additional`.
        let code =
            unsafe { sys::oxi_drbg_reseed(self.ptr.as_ptr(), input(additional), additional.len()) };
        check(code)
    }

    /// Generates `out.len()` bytes into `out`, with the additional input
    /// `additional`. An empty `additional` is passed as absent. `out` is
    /// zeroed on every error. The DRBG reseeds itself from the module's seed
    /// path once it has produced 2^17 bits since it was last seeded, or
    /// reaches its reseed interval.
    ///
    /// Every request goes to the library, which checks it in the order
    /// below.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational, [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit the DRBG, [`Error::InvalidInput`] for a handle
    /// instantiated in another process, [`Error::InvalidInput`] for an
    /// `additional` longer than the DRBG accepts from a reseed, then
    /// [`Error::Uninstantiated`] for a DRBG with no current instantiation,
    /// [`Error::OutputTooLong`] for a request over
    /// [`HMAC_DRBG_MAX_REQUEST_LEN`](crate::HMAC_DRBG_MAX_REQUEST_LEN)
    /// bytes, and from the automatic reseed [`Error::Busy`] (retry after a
    /// pause) or [`Error::EntropyUnavailable`], after which the module is in
    /// its error state. Last, [`Error::NotOperational`] when the module is
    /// found not operational after the output is computed.
    pub fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<(), Error> {
        // SAFETY: U1; U4 for the handle; U2 for `additional`; U9, `out` has
        // `out.len()` writable bytes, and that is the length passed.
        let code = unsafe {
            sys::oxi_drbg_generate(
                self.ptr.as_ptr(),
                input(additional),
                additional.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        status_or_wipe(code, Site::Other, out)
    }

    /// The security strength of the instantiated DRBG, in bits.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational, [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit the DRBG, [`Error::InvalidInput`] for a handle
    /// instantiated in another process, then [`Error::Uninstantiated`]
    /// for one with no current instantiation, as before the first
    /// [`instantiate`](Self::instantiate) and after a failed one.
    pub fn strength_bits(&self) -> Result<u32, Error> {
        let mut bits = 0u32;
        // SAFETY: U1; U4 for the handle; `out` points to a live local.
        let code = unsafe { sys::oxi_drbg_strength_bits(self.ptr.as_ptr(), &raw mut bits) };
        check(code)?;
        Ok(bits)
    }
}

impl Drop for Drbg {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful `_new_rbg`, is private to
        // this type and is freed only here.
        unsafe { sys::oxi_drbg_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for Drbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Drbg")
    }
}

/// ECDH and ECDSA verification on P-256 and P-384. A public key is
/// `0x04 || X || Y`, and a signature `r || s`, each half big-endian and as
/// long as the curve's order.
impl Module {
    /// Generates a P-256 key pair for one key agreement (SP 800-56A Rev. 3
    /// §5.6.1.2.2) from `drbg`: the private key, which the library holds, and
    /// the public key for the peer.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational; [`Error::Internal`] when the library has no
    /// memory for the key; [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit ECDH on P-256, or the DRBG;
    /// [`Error::InvalidInput`] for a DRBG instantiated in another process;
    /// [`Error::Uninstantiated`] for one with no current instantiation; from a
    /// reseed the DRBG starts, [`Error::Busy`] (retry after a pause) or
    /// [`Error::EntropyUnavailable`], after which the module is in its error
    /// state; [`Error::RbgOutputRejected`] when the sampler rejected 64 draws;
    /// [`Error::ConditionalTestFailed`] when the new pair failed its
    /// validation or its pairwise consistency test (FIPS 140-3 IG 10.3.A),
    /// after which the module is in its error state;
    /// [`Error::NotOperational`] when the module failed during the call; and
    /// [`Error::NullPointer`] if the library reports success without returning
    /// a handle.
    pub fn ecdh_p256_generate(
        &self,
        drbg: &mut Drbg,
    ) -> Result<(EcdhP256PrivateKey, [u8; 65]), Error> {
        let mut public_key = [0u8; 65];
        let mut handle = ptr::null_mut();
        // SAFETY: U1; U4 for `drbg`; U3, `public_key` is the 65 bytes written;
        // `handle` points to a live local.
        let code = unsafe {
            sys::oxi_ecdh_p256_private_key_new_generate_rbg(
                drbg.ptr.as_ptr(),
                public_key.as_mut_ptr(),
                &raw mut handle,
            )
        };
        let ptr = owned(code, handle)?.as_ptr();
        Ok((EcdhP256PrivateKey { ptr }, public_key))
    }

    /// Generates a P-384 key pair for one key agreement (SP 800-56A Rev. 3
    /// §5.6.1.2.2) from `drbg`, as [`Module::ecdh_p256_generate`] does on
    /// P-256.
    ///
    /// # Errors
    ///
    /// Those of [`Module::ecdh_p256_generate`] in the same order, for P-384,
    /// and [`Error::RbgTooWeak`] before [`Error::Uninstantiated`], for a DRBG
    /// of less than 192 bits of security strength.
    pub fn ecdh_p384_generate(
        &self,
        drbg: &mut Drbg,
    ) -> Result<(EcdhP384PrivateKey, [u8; 97]), Error> {
        let mut public_key = [0u8; 97];
        let mut handle = ptr::null_mut();
        // SAFETY: U1; U4 for `drbg`; U3, `public_key` is the 97 bytes written;
        // `handle` points to a live local.
        let code = unsafe {
            sys::oxi_ecdh_p384_private_key_new_generate_rbg(
                drbg.ptr.as_ptr(),
                public_key.as_mut_ptr(),
                &raw mut handle,
            )
        };
        let ptr = owned(code, handle)?.as_ptr();
        Ok((EcdhP384PrivateKey { ptr }, public_key))
    }

    /// Verifies an ECDSA P-256 signature of `message` with SHA-256
    /// (FIPS 186-5 §6.4.2). A TLS signature is DER, which
    /// [`ecdsa_p256_signature_from_der`] converts.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational; [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit ECDSA verification on P-256;
    /// [`Error::NotOperational`] when the module failed during the call;
    /// [`Error::InvalidInput`] for a public key that fails validation, an `r`
    /// or `s` outside [1, n − 1], or a message longer than 2^61 − 1 bytes;
    /// [`Error::SignatureInvalid`] for a signature that does not verify, and
    /// for nothing else.
    pub fn ecdsa_p256_verify(
        &self,
        public_key: &[u8; 65],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        // SAFETY: U1; U3, `public_key` and `signature` are the lengths the
        // function reads, fixed by their types; U2 for `message`.
        let code = unsafe {
            sys::oxi_ecdsa_p256_verify(
                public_key.as_ptr(),
                input(message),
                message.len(),
                signature.as_ptr(),
            )
        };
        status(code, Site::SignatureVerify)
    }

    /// Verifies an ECDSA P-384 signature of `message` with SHA-384
    /// (FIPS 186-5 §6.4.2). A TLS signature is DER, which
    /// [`ecdsa_p384_signature_from_der`] converts.
    ///
    /// # Errors
    ///
    /// Those of [`Module::ecdsa_p256_verify`] in the same order, for P-384.
    /// The length bound of SHA-384 is out of a slice's reach.
    pub fn ecdsa_p384_verify(
        &self,
        public_key: &[u8; 97],
        message: &[u8],
        signature: &[u8; 96],
    ) -> Result<(), Error> {
        // SAFETY: U1; U3, `public_key` and `signature` are the lengths the
        // function reads, fixed by their types; U2 for `message`.
        let code = unsafe {
            sys::oxi_ecdsa_p384_verify(
                public_key.as_ptr(),
                input(message),
                message.len(),
                signature.as_ptr(),
            )
        };
        status(code, Site::SignatureVerify)
    }
}

/// The hash of an RSA signature. For PSS it is the hash of MGF1 too, and its
/// length is the length of the salt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// The signature the eighteen RSA verification functions share.
type RsaVerifyFn = unsafe extern "C" fn(*const u8, u64, *const u8, usize, *const u8) -> c_int;

/// One call of the RSA verification function `f`.
///
/// # Safety
///
/// `f` must be an RSA verification function of `sys` for a modulus of `K`
/// bytes.
unsafe fn rsa_verify<const K: usize>(
    f: RsaVerifyFn,
    n: &[u8; K],
    e: u64,
    message: &[u8],
    signature: &[u8; K],
) -> Result<(), Error> {
    // SAFETY: U1, `f` is an RSA verification function of `sys`; U3, it reads
    // `K` bytes from each of `n` and `signature`; U2 for `message`.
    let code = unsafe {
        f(
            n.as_ptr(),
            e,
            input(message),
            message.len(),
            signature.as_ptr(),
        )
    };
    status(code, Site::SignatureVerify)
}

/// RSA signature verification (FIPS 186-5 §5.4, RFC 8017 §8) with a modulus
/// of 2048, 3072 or 4096 bits. The modulus `n` and the signature are
/// big-endian.
impl Module {
    /// Verifies an RSASSA-PKCS1-v1_5 signature of `message` under a 2048-bit
    /// modulus (RFC 8017 §8.2.2).
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational; [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit the scheme at this size with `hash`;
    /// [`Error::NotOperational`] when the module failed during the call;
    /// [`Error::InvalidInput`] for an `n` that is even or whose top bit is
    /// clear, an `e` that is even or below 65537, a signature not below `n`,
    /// or with SHA-256 a message longer than 2^61 − 1 bytes;
    /// [`Error::SignatureInvalid`] for a signature that does not verify, and
    /// for nothing else. The length bound of SHA-384 and SHA-512 is out of a
    /// slice's reach.
    pub fn rsa_pkcs1_v15_verify_2048(
        &self,
        hash: RsaHash,
        n: &[u8; 256],
        e: u64,
        message: &[u8],
        signature: &[u8; 256],
    ) -> Result<(), Error> {
        let f = match hash {
            RsaHash::Sha256 => sys::oxi_rsa_pkcs1_v15_verify_2048_sha256,
            RsaHash::Sha384 => sys::oxi_rsa_pkcs1_v15_verify_2048_sha384,
            RsaHash::Sha512 => sys::oxi_rsa_pkcs1_v15_verify_2048_sha512,
        };
        // SAFETY: U3, each `f` above is for a 2048-bit modulus and reads 256
        // bytes from each of `n` and `signature`, the length of their type.
        unsafe { rsa_verify(f, n, e, message, signature) }
    }

    /// Verifies an RSASSA-PSS signature of `message` under a 2048-bit modulus
    /// (RFC 8017 §8.1.2), with MGF1 over `hash` and a salt as long as the
    /// hash.
    ///
    /// # Errors
    ///
    /// Those of [`Module::rsa_pkcs1_v15_verify_2048`] in the same order.
    pub fn rsa_pss_verify_2048(
        &self,
        hash: RsaHash,
        n: &[u8; 256],
        e: u64,
        message: &[u8],
        signature: &[u8; 256],
    ) -> Result<(), Error> {
        let f = match hash {
            RsaHash::Sha256 => sys::oxi_rsa_pss_verify_2048_sha256,
            RsaHash::Sha384 => sys::oxi_rsa_pss_verify_2048_sha384,
            RsaHash::Sha512 => sys::oxi_rsa_pss_verify_2048_sha512,
        };
        // SAFETY: U3, each `f` above is for a 2048-bit modulus and reads 256
        // bytes from each of `n` and `signature`, the length of their type.
        unsafe { rsa_verify(f, n, e, message, signature) }
    }

    /// Verifies an RSASSA-PKCS1-v1_5 signature of `message` under a 3072-bit
    /// modulus (RFC 8017 §8.2.2).
    ///
    /// # Errors
    ///
    /// Those of [`Module::rsa_pkcs1_v15_verify_2048`] in the same order.
    pub fn rsa_pkcs1_v15_verify_3072(
        &self,
        hash: RsaHash,
        n: &[u8; 384],
        e: u64,
        message: &[u8],
        signature: &[u8; 384],
    ) -> Result<(), Error> {
        let f = match hash {
            RsaHash::Sha256 => sys::oxi_rsa_pkcs1_v15_verify_3072_sha256,
            RsaHash::Sha384 => sys::oxi_rsa_pkcs1_v15_verify_3072_sha384,
            RsaHash::Sha512 => sys::oxi_rsa_pkcs1_v15_verify_3072_sha512,
        };
        // SAFETY: U3, each `f` above is for a 3072-bit modulus and reads 384
        // bytes from each of `n` and `signature`, the length of their type.
        unsafe { rsa_verify(f, n, e, message, signature) }
    }

    /// Verifies an RSASSA-PSS signature of `message` under a 3072-bit modulus
    /// (RFC 8017 §8.1.2), with MGF1 over `hash` and a salt as long as the
    /// hash.
    ///
    /// # Errors
    ///
    /// Those of [`Module::rsa_pkcs1_v15_verify_2048`] in the same order.
    pub fn rsa_pss_verify_3072(
        &self,
        hash: RsaHash,
        n: &[u8; 384],
        e: u64,
        message: &[u8],
        signature: &[u8; 384],
    ) -> Result<(), Error> {
        let f = match hash {
            RsaHash::Sha256 => sys::oxi_rsa_pss_verify_3072_sha256,
            RsaHash::Sha384 => sys::oxi_rsa_pss_verify_3072_sha384,
            RsaHash::Sha512 => sys::oxi_rsa_pss_verify_3072_sha512,
        };
        // SAFETY: U3, each `f` above is for a 3072-bit modulus and reads 384
        // bytes from each of `n` and `signature`, the length of their type.
        unsafe { rsa_verify(f, n, e, message, signature) }
    }

    /// Verifies an RSASSA-PKCS1-v1_5 signature of `message` under a 4096-bit
    /// modulus (RFC 8017 §8.2.2).
    ///
    /// # Errors
    ///
    /// Those of [`Module::rsa_pkcs1_v15_verify_2048`] in the same order.
    pub fn rsa_pkcs1_v15_verify_4096(
        &self,
        hash: RsaHash,
        n: &[u8; 512],
        e: u64,
        message: &[u8],
        signature: &[u8; 512],
    ) -> Result<(), Error> {
        let f = match hash {
            RsaHash::Sha256 => sys::oxi_rsa_pkcs1_v15_verify_4096_sha256,
            RsaHash::Sha384 => sys::oxi_rsa_pkcs1_v15_verify_4096_sha384,
            RsaHash::Sha512 => sys::oxi_rsa_pkcs1_v15_verify_4096_sha512,
        };
        // SAFETY: U3, each `f` above is for a 4096-bit modulus and reads 512
        // bytes from each of `n` and `signature`, the length of their type.
        unsafe { rsa_verify(f, n, e, message, signature) }
    }

    /// Verifies an RSASSA-PSS signature of `message` under a 4096-bit modulus
    /// (RFC 8017 §8.1.2), with MGF1 over `hash` and a salt as long as the
    /// hash.
    ///
    /// # Errors
    ///
    /// Those of [`Module::rsa_pkcs1_v15_verify_2048`] in the same order.
    pub fn rsa_pss_verify_4096(
        &self,
        hash: RsaHash,
        n: &[u8; 512],
        e: u64,
        message: &[u8],
        signature: &[u8; 512],
    ) -> Result<(), Error> {
        let f = match hash {
            RsaHash::Sha256 => sys::oxi_rsa_pss_verify_4096_sha256,
            RsaHash::Sha384 => sys::oxi_rsa_pss_verify_4096_sha384,
            RsaHash::Sha512 => sys::oxi_rsa_pss_verify_4096_sha512,
        };
        // SAFETY: U3, each `f` above is for a 4096-bit modulus and reads 512
        // bytes from each of `n` and `signature`, the length of their type.
        unsafe { rsa_verify(f, n, e, message, signature) }
    }
}

/// The private key of one ECDH P-256 key agreement, held by the library, from
/// [`Module::ecdh_p256_generate`]. Its bytes cannot be read or supplied.
///
/// [`ecdh_shared_secret`](Self::ecdh_shared_secret) consumes it. A key that is
/// not used is freed when dropped. The library zeroizes it either way.
///
/// After `fork` the child has its own copy of a key that was not used, and
/// the library does not detect it. Use the key in one process only, and drop
/// the copy in the other.
///
/// One key serves one agreement:
/// ```compile_fail,E0382
/// fn twice(key: oxicrypt::EcdhP256PrivateKey, peer: &[u8; 65]) {
///     let _ = key.ecdh_shared_secret(peer);
///     let _ = key.ecdh_shared_secret(peer);
/// }
/// ```
/// ```
/// fn once(key: oxicrypt::EcdhP256PrivateKey, peer: &[u8; 65]) {
///     let _ = key.ecdh_shared_secret(peer);
/// }
/// ```
/// It is not `Clone`:
/// ```compile_fail,E0599
/// fn copy(key: oxicrypt::EcdhP256PrivateKey) {
///     let _ = key.clone();
/// }
/// ```
/// A public key of the other curve cannot reach it:
/// ```compile_fail,E0308
/// fn crossed(key: oxicrypt::EcdhP256PrivateKey, peer: &[u8; 97]) {
///     let _ = key.ecdh_shared_secret(peer);
/// }
/// ```
/// It can move to another thread but not be shared between threads:
/// ```compile_fail,E0277
/// fn share(key: &oxicrypt::EcdhP256PrivateKey) {
///     std::thread::scope(|s| {
///         s.spawn(|| format!("{key:?}"));
///     });
/// }
/// ```
/// ```
/// fn hand_over(key: oxicrypt::EcdhP256PrivateKey, peer: &[u8; 65]) {
///     std::thread::scope(|s| {
///         s.spawn(move || key.ecdh_shared_secret(peer));
///     });
/// }
/// ```
pub struct EcdhP256PrivateKey {
    /// The live handle, or NULL once the library has consumed it.
    ptr: *mut sys::OxiEcdhP256PrivateKey,
}

// SAFETY: U7, the handle is private to this type, which is not `Sync`, so
// moving it to another thread moves its sole user.
unsafe impl Send for EcdhP256PrivateKey {}

impl EcdhP256PrivateKey {
    /// Computes the shared secret `Z` with the peer's public key (SP 800-56A
    /// Rev. 3 §5.7.1.2) and destroys the key, whatever the result.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`] unless the
    /// module is operational; [`Error::AlgorithmRestricted`] when the active
    /// profile does not admit ECDH on P-256; [`Error::NotOperational`] when
    /// the module failed during the call; [`Error::InvalidInput`] when the
    /// peer's public key fails full validation (SP 800-56A Rev. 3
    /// §5.6.2.3.3).
    pub fn ecdh_shared_secret(
        mut self,
        peer_public_key: &[u8; 65],
    ) -> Result<EcdhP256SharedSecret, Error> {
        let mut z = EcdhP256SharedSecret::zeroed();
        // SAFETY: U1; U4, the library frees the handle and writes NULL to
        // `self.ptr`; U3, `peer_public_key` is the 65 bytes read and `z.bytes`
        // the 32 written, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_ecdh_p256_private_key_shared_secret(
                &raw mut self.ptr,
                peer_public_key.as_ptr(),
                z.bytes.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(z)
    }
}

impl Drop for EcdhP256PrivateKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` is the handle of a successful constructor, or NULL
        // once the library has freed it, which `_free` accepts.
        unsafe { sys::oxi_ecdh_p256_private_key_free(self.ptr) };
    }
}

impl core::fmt::Debug for EcdhP256PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EcdhP256PrivateKey")
    }
}

/// The private key of one ECDH P-384 key agreement, held by the library, from
/// [`Module::ecdh_p384_generate`]. Its bytes cannot be read or supplied.
///
/// [`ecdh_shared_secret`](Self::ecdh_shared_secret) consumes it. A key that is
/// not used is freed when dropped. The library zeroizes it either way.
///
/// After `fork` the child has its own copy of a key that was not used, and
/// the library does not detect it. Use the key in one process only, and drop
/// the copy in the other.
///
/// One key serves one agreement:
/// ```compile_fail,E0382
/// fn twice(key: oxicrypt::EcdhP384PrivateKey, peer: &[u8; 97]) {
///     let _ = key.ecdh_shared_secret(peer);
///     let _ = key.ecdh_shared_secret(peer);
/// }
/// ```
/// ```
/// fn once(key: oxicrypt::EcdhP384PrivateKey, peer: &[u8; 97]) {
///     let _ = key.ecdh_shared_secret(peer);
/// }
/// ```
/// It is not `Clone`:
/// ```compile_fail,E0599
/// fn copy(key: oxicrypt::EcdhP384PrivateKey) {
///     let _ = key.clone();
/// }
/// ```
/// A public key of the other curve cannot reach it:
/// ```compile_fail,E0308
/// fn crossed(key: oxicrypt::EcdhP384PrivateKey, peer: &[u8; 65]) {
///     let _ = key.ecdh_shared_secret(peer);
/// }
/// ```
/// It can move to another thread but not be shared between threads:
/// ```compile_fail,E0277
/// fn share(key: &oxicrypt::EcdhP384PrivateKey) {
///     std::thread::scope(|s| {
///         s.spawn(|| format!("{key:?}"));
///     });
/// }
/// ```
/// ```
/// fn hand_over(key: oxicrypt::EcdhP384PrivateKey, peer: &[u8; 97]) {
///     std::thread::scope(|s| {
///         s.spawn(move || key.ecdh_shared_secret(peer));
///     });
/// }
/// ```
pub struct EcdhP384PrivateKey {
    /// The live handle, or NULL once the library has consumed it.
    ptr: *mut sys::OxiEcdhP384PrivateKey,
}

// SAFETY: U7, the handle is private to this type, which is not `Sync`, so
// moving it to another thread moves its sole user.
unsafe impl Send for EcdhP384PrivateKey {}

impl EcdhP384PrivateKey {
    /// Computes the shared secret `Z` with the peer's public key (SP 800-56A
    /// Rev. 3 §5.7.1.2) and destroys the key, whatever the result.
    ///
    /// # Errors
    ///
    /// Those of [`EcdhP256PrivateKey::ecdh_shared_secret`] in the same order,
    /// for P-384.
    pub fn ecdh_shared_secret(
        mut self,
        peer_public_key: &[u8; 97],
    ) -> Result<EcdhP384SharedSecret, Error> {
        let mut z = EcdhP384SharedSecret::zeroed();
        // SAFETY: U1; U4, the library frees the handle and writes NULL to
        // `self.ptr`; U3, `peer_public_key` is the 97 bytes read and `z.bytes`
        // the 48 written, owned by the zeroing type.
        let code = unsafe {
            sys::oxi_ecdh_p384_private_key_shared_secret(
                &raw mut self.ptr,
                peer_public_key.as_ptr(),
                z.bytes.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(z)
    }
}

impl Drop for EcdhP384PrivateKey {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` is the handle of a successful constructor, or NULL
        // once the library has freed it, which `_free` accepts.
        unsafe { sys::oxi_ecdh_p384_private_key_free(self.ptr) };
    }
}

impl core::fmt::Debug for EcdhP384PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EcdhP384PrivateKey")
    }
}

/// The DER tag of an INTEGER.
const DER_INTEGER: u8 = 0x02;
/// The DER tag of a SEQUENCE.
const DER_SEQUENCE: u8 = 0x30;
/// The first length byte that is not a length itself. DER uses 0x81 to 0xFE
/// for a content of 128 bytes or more, and never this one, the indefinite
/// form.
const DER_LONG_FORM: u8 = 0x80;

/// The content of the element of `tag` that `der` starts with, and what
/// follows the element. `None` for another tag, a length in long form and a
/// content that runs past the end.
pub(crate) fn der_element(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    match der {
        [t, len, rest @ ..] if *t == tag && *len < DER_LONG_FORM => {
            rest.split_at_checked(usize::from(*len))
        }
        _ => None,
    }
}

/// Reads the INTEGER that `der` starts with into `field`, big-endian and
/// right-aligned, and returns what follows it. `field` holds zeros. `None`
/// unless it is the shortest encoding of a non-negative integer that fits
/// `field`.
fn der_integer<'a>(der: &'a [u8], field: &mut [u8]) -> Option<&'a [u8]> {
    let (content, rest) = der_element(der, DER_INTEGER)?;
    let value = match content {
        // The zero byte is needed before a value whose first bit is set.
        [0, value @ ..] if value.first().is_some_and(|b| *b >= 0x80) => value,
        // Not an integer; a negative one; a zero byte that is not needed.
        [] | [0x80..=0xFF, ..] | [0, _, ..] => return None,
        value => value,
    };
    let start = field.len().checked_sub(value.len())?;
    field.get_mut(start..)?.copy_from_slice(value);
    Some(rest)
}

/// The raw signature `r || s`, each of `HALF` bytes, from its DER encoding.
fn signature_from_der<const HALF: usize, const LEN: usize>(der: &[u8]) -> Result<[u8; LEN], Error> {
    const { assert!(LEN == 2 * HALF) };
    let mut raw = [0u8; LEN];
    let (r, s) = raw.split_at_mut(HALF);
    let decoded = match der_element(der, DER_SEQUENCE) {
        Some((integers, [])) => der_integer(integers, r).and_then(|rest| der_integer(rest, s)),
        _ => None,
    };
    match decoded {
        Some([]) => Ok(raw),
        _ => Err(Error::InvalidInput),
    }
}

/// The DER element of `tag` with `content`, which is under 128 bytes, so its
/// length is one byte.
fn der_encoded(tag: u8, content: &[u8]) -> Vec<u8> {
    let [len, ..] = content.len().to_le_bytes();
    let mut der = vec![tag, len];
    der.extend_from_slice(content);
    der
}

/// The DER encoding of the raw signature `r || s`, each of `HALF` bytes.
fn signature_to_der<const HALF: usize, const LEN: usize>(raw: &[u8; LEN]) -> Vec<u8> {
    // Each integer is at most a tag, a length, a zero byte and its half.
    const { assert!(LEN == 2 * HALF && LEN + 6 < DER_LONG_FORM as usize) };
    let (r, s) = raw.split_at(HALF);
    let mut integers = Vec::new();
    for half in [r, s] {
        let mut value: Vec<u8> = half.iter().copied().skip_while(|b| *b == 0).collect();
        // Zero is one zero byte, and a set first bit would mean a negative
        // integer.
        if value.first().is_none_or(|b| *b >= 0x80) {
            value.insert(0, 0);
        }
        integers.extend(der_encoded(DER_INTEGER, &value));
    }
    der_encoded(DER_SEQUENCE, &integers)
}

/// The raw P-256 signature `r || s` from the DER `ECDSA-Sig-Value` a TLS
/// message or a certificate carries (RFC 8446 §4.2.3; SEC 1 §C.5, without the
/// optional fields `a` and `y`).
///
/// This runs outside the module and in every module state. It checks the
/// encoding only: [`Module::ecdsa_p256_verify`] refuses an `r` or `s` that is
/// 0 or not below the curve's order.
///
/// # Errors
///
/// [`Error::InvalidInput`] unless `der` is the shortest encoding of a
/// sequence of two non-negative integers, each of at most 32 bytes of value,
/// with nothing after it.
pub fn ecdsa_p256_signature_from_der(der: &[u8]) -> Result<[u8; 64], Error> {
    signature_from_der::<32, 64>(der)
}

/// The DER `ECDSA-Sig-Value` of the raw P-256 signature `r || s`, in the one
/// form [`ecdsa_p256_signature_from_der`] accepts, at most 72 bytes. This runs
/// outside the module and in every module state.
#[must_use]
pub fn ecdsa_p256_signature_to_der(raw: &[u8; 64]) -> Vec<u8> {
    signature_to_der::<32, 64>(raw)
}

/// The raw P-384 signature `r || s` from the DER `ECDSA-Sig-Value` a TLS
/// message or a certificate carries (RFC 8446 §4.2.3; SEC 1 §C.5, without the
/// optional fields `a` and `y`).
///
/// This runs outside the module and in every module state. It checks the
/// encoding only: [`Module::ecdsa_p384_verify`] refuses an `r` or `s` that is
/// 0 or not below the curve's order.
///
/// # Errors
///
/// [`Error::InvalidInput`] unless `der` is the shortest encoding of a
/// sequence of two non-negative integers, each of at most 48 bytes of value,
/// with nothing after it.
pub fn ecdsa_p384_signature_from_der(der: &[u8]) -> Result<[u8; 96], Error> {
    signature_from_der::<48, 96>(der)
}

/// The DER `ECDSA-Sig-Value` of the raw P-384 signature `r || s`, in the one
/// form [`ecdsa_p384_signature_from_der`] accepts, at most 104 bytes. This
/// runs outside the module and in every module state.
#[must_use]
pub fn ecdsa_p384_signature_to_der(raw: &[u8; 96]) -> Vec<u8> {
    signature_to_der::<48, 96>(raw)
}
