//! The AES-GCM record keys of TLS 1.3 and TLS 1.2.

use core::ffi::c_int;
use core::ptr::{self, NonNull};

use crate::error::{Error, Site};
use crate::module::{Module, check};
use crate::ops::{input, owned, status_or_wipe};
use crate::secret::wipe;
use crate::sys;

/// An AES-GCM key held by the library for the records of one direction of a
/// TLS 1.3 connection (RFC 8446 §5.2), with the sequence number it counts
/// them by. Built to seal by [`Module::aes_tls13_seal_key`] or to open by
/// [`Module::aes_tls13_open_key`].
///
/// What ends a key, and what the TLS implementation that uses one has to do,
/// is in the documentation of `OxiAesTls13Key` in `oxicrypt.h`, the header of
/// the C interface (`crates/oxicrypt-ffi/include/` in the repository). All of
/// it applies to this type, the limits of the process check included.
///
/// Freed when dropped; the library zeroizes the key.
///
/// It is not `Clone`: a copy would count from the same sequence number.
/// ```compile_fail,E0599
/// fn copy(key: oxicrypt::AesTls13Key) -> oxicrypt::AesTls13Key {
///     key.clone()
/// }
/// ```
/// A seal and an open take the key by `&mut`:
/// ```compile_fail,E0308
/// fn seal(m: oxicrypt::Module, key: &oxicrypt::AesTls13Key, out: &mut [u8]) {
///     let _ = m.aes_tls13_seal(key, 23, b"content", 0, out);
/// }
/// ```
/// ```
/// fn seal(m: oxicrypt::Module, key: &mut oxicrypt::AesTls13Key, out: &mut [u8]) {
///     let _ = m.aes_tls13_seal(key, 23, b"content", 0, out);
/// }
/// ```
/// ```compile_fail,E0308
/// fn open(m: oxicrypt::Module, key: &oxicrypt::AesTls13Key, out: &mut [u8]) {
///     let _ = m.aes_tls13_open(key, &[0; 22], out);
/// }
/// ```
/// ```
/// fn open(m: oxicrypt::Module, key: &mut oxicrypt::AesTls13Key, out: &mut [u8]) {
///     let _ = m.aes_tls13_open(key, &[0; 22], out);
/// }
/// ```
/// A key of one TLS version cannot reach the other's call:
/// ```compile_fail,E0308
/// fn crossed(m: oxicrypt::Module, key: &mut oxicrypt::AesTls13Key, out: &mut [u8]) {
///     let _ = m.aes_tls12_open(key, &[0; 29], out);
/// }
/// ```
/// It can move to another thread but not be shared between threads, so that
/// no call finds the key in use by another:
/// ```compile_fail,E0277
/// fn share(m: oxicrypt::Module, key: &oxicrypt::AesTls13Key) {
///     std::thread::scope(|s| {
///         s.spawn(|| m.aes_tls13_records_left(key));
///     });
/// }
/// ```
/// ```
/// fn hand_over(m: oxicrypt::Module, key: oxicrypt::AesTls13Key) {
///     std::thread::scope(|s| {
///         s.spawn(move || m.aes_tls13_records_left(&key));
///     });
/// }
/// ```
pub struct AesTls13Key {
    ptr: NonNull<sys::OxiAesTls13Key>,
}

// SAFETY: U7, the handle is private to this type, which is not `Sync`, so
// moving it to another thread moves its sole user.
unsafe impl Send for AesTls13Key {}

impl Drop for AesTls13Key {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful constructor of this type,
        // is private to it and is freed only here.
        unsafe { sys::oxi_aes_tls13_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesTls13Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesTls13Key")
    }
}

/// An AES-GCM key held by the library for the records of one direction of a
/// TLS 1.2 connection (RFC 5288 §3), with the sequence number it counts them
/// by. Built to seal by [`Module::aes_tls12_seal_key`] or to open by
/// [`Module::aes_tls12_open_key`].
///
/// What ends a key, and what the TLS implementation that uses one has to do,
/// is in the documentation of `OxiAesTls12Key` in `oxicrypt.h`, the header of
/// the C interface (`crates/oxicrypt-ffi/include/` in the repository). All of
/// it applies to this type, the limits of the process check included.
///
/// Freed when dropped; the library zeroizes the key.
///
/// It is not `Clone`: a copy would count from the same sequence number.
/// ```compile_fail,E0599
/// fn copy(key: oxicrypt::AesTls12Key) -> oxicrypt::AesTls12Key {
///     key.clone()
/// }
/// ```
/// A seal and an open take the key by `&mut`:
/// ```compile_fail,E0308
/// fn seal(m: oxicrypt::Module, key: &oxicrypt::AesTls12Key, out: &mut [u8]) {
///     let _ = m.aes_tls12_seal(key, 23, b"content", out);
/// }
/// ```
/// ```
/// fn seal(m: oxicrypt::Module, key: &mut oxicrypt::AesTls12Key, out: &mut [u8]) {
///     let _ = m.aes_tls12_seal(key, 23, b"content", out);
/// }
/// ```
/// ```compile_fail,E0308
/// fn open(m: oxicrypt::Module, key: &oxicrypt::AesTls12Key, out: &mut [u8]) {
///     let _ = m.aes_tls12_open(key, &[0; 29], out);
/// }
/// ```
/// ```
/// fn open(m: oxicrypt::Module, key: &mut oxicrypt::AesTls12Key, out: &mut [u8]) {
///     let _ = m.aes_tls12_open(key, &[0; 29], out);
/// }
/// ```
/// A key of one TLS version cannot reach the other's call:
/// ```compile_fail,E0308
/// fn crossed(m: oxicrypt::Module, key: &mut oxicrypt::AesTls12Key, out: &mut [u8]) {
///     let _ = m.aes_tls13_open(key, &[0; 22], out);
/// }
/// ```
/// It can move to another thread but not be shared between threads, so that
/// no call finds the key in use by another:
/// ```compile_fail,E0277
/// fn share(m: oxicrypt::Module, key: &oxicrypt::AesTls12Key) {
///     std::thread::scope(|s| {
///         s.spawn(|| m.aes_tls12_records_left(key));
///     });
/// }
/// ```
/// ```
/// fn hand_over(m: oxicrypt::Module, key: oxicrypt::AesTls12Key) {
///     std::thread::scope(|s| {
///         s.spawn(move || m.aes_tls12_records_left(&key));
///     });
/// }
/// ```
pub struct AesTls12Key {
    ptr: NonNull<sys::OxiAesTls12Key>,
}

// SAFETY: U7, the handle is private to this type, which is not `Sync`, so
// moving it to another thread moves its sole user.
unsafe impl Send for AesTls12Key {}

impl Drop for AesTls12Key {
    fn drop(&mut self) {
        // SAFETY: U4, `ptr` came from a successful constructor of this type,
        // is private to it and is freed only here.
        unsafe { sys::oxi_aes_tls12_key_free(self.ptr.as_ptr()) };
    }
}

impl core::fmt::Debug for AesTls12Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesTls12Key")
    }
}

/// The length a seal or an open reports for `out`, which is zeroed on every
/// error, a reported length that `out` does not have among them.
fn written_or_wipe(
    code: c_int,
    site: Site,
    written: usize,
    out: &mut [u8],
) -> Result<usize, Error> {
    status_or_wipe(code, site, out)?;
    if written > out.len() {
        wipe(out);
        return Err(Error::Internal);
    }
    Ok(written)
}

impl Module {
    /// A key that seals the records of one direction of a TLS 1.3 connection,
    /// from its traffic key of 16 or 32 bytes and its IV value (RFC 8446
    /// §7.3). Calls `oxi_aes_tls13_seal_key_new`.
    ///
    /// The same key bytes must never be set to seal a second time:
    /// [`AesTls13Key`] says where the caller's duties are written.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::NotOperational`] when the module fails while the
    /// key is built; and [`Error::NullPointer`] if the library reports
    /// success without returning a handle. No key exists after any of them.
    pub fn aes_tls13_seal_key(self, key: &[u8], iv: &[u8; 12]) -> Result<AesTls13Key, Error> {
        let mut handle: *mut sys::OxiAesTls13Key = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `iv` is the 12 bytes the function reads;
        // `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_tls13_seal_key_new(key.as_ptr(), key.len(), iv.as_ptr(), &raw mut handle)
        };
        owned(code, handle).map(|ptr| AesTls13Key { ptr })
    }

    /// A key that opens the records of one direction of a TLS 1.3 connection,
    /// from its traffic key of 16 or 32 bytes and its IV value (RFC 8446
    /// §7.3). Calls `oxi_aes_tls13_open_key_new`.
    ///
    /// `skip_bytes` is 0 for every key but that of a server that has rejected
    /// early data and has to skip its records (RFC 8446 §4.2.10). Such a key
    /// tolerates records whose tag does not verify until it opens one, up to
    /// `skip_bytes` bytes of them, each counted without its 5-byte header. The
    /// caller derives `skip_bytes` from its `max_early_data_size`.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_tls13_seal_key`], in its order:
    /// [`Error::NotOperational`], [`Error::Internal`],
    /// [`Error::InvalidInput`], [`Error::AlgorithmRestricted`],
    /// [`Error::NotOperational`] and [`Error::NullPointer`]. No value of
    /// `skip_bytes` is refused.
    pub fn aes_tls13_open_key(
        self,
        key: &[u8],
        iv: &[u8; 12],
        skip_bytes: u64,
    ) -> Result<AesTls13Key, Error> {
        let mut handle: *mut sys::OxiAesTls13Key = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `iv` is the 12 bytes the function reads;
        // `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_tls13_open_key_new(
                key.as_ptr(),
                key.len(),
                iv.as_ptr(),
                skip_bytes,
                &raw mut handle,
            )
        };
        owned(code, handle).map(|ptr| AesTls13Key { ptr })
    }

    /// Seals one TLS 1.3 record (RFC 8446 §5.2) of `content`, its type
    /// `content_type` and `padding` zero bytes into the front of
    /// `record_out`, under the key's next sequence number. Calls
    /// `oxi_aes_tls13_seal` with `record_out`'s length as its capacity and
    /// returns the length of the record, `content.len() + padding + 22`.
    /// `record_out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked, where each of these leaves the key as
    /// it was: [`Error::InvalidInput`] for a `padding` above `isize::MAX`;
    /// [`Error::NotOperational`]; [`Error::InvalidInput`] for a key that
    /// another process built or that was built to open;
    /// [`Error::KeyExhausted`] for a key that is closed or has sealed
    /// 23,726,566 records; [`Error::InvalidInput`] for a `content_type` of 0;
    /// [`Error::InvalidPayloadLength`] when content and padding together are
    /// over 2^14 bytes; [`Error::BufferTooSmall`] for a `record_out` shorter
    /// than the record; and [`Error::Internal`] when the library cannot
    /// allocate its staging memory.
    ///
    /// The seal then takes a sequence number. A module that fails during the
    /// call returns [`Error::NotOperational`], and the key is closed if its
    /// number was taken. A library that reports a length `record_out` does
    /// not have returns [`Error::Internal`], and the number is spent.
    pub fn aes_tls13_seal(
        self,
        key: &mut AesTls13Key,
        content_type: u8,
        content: &[u8],
        padding: usize,
        record_out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut written = 0usize;
        // SAFETY: U1; U4 for the handle, in use by this call alone; U2 for
        // `content`; U9, `record_out` has the writable bytes of its own
        // length, the capacity passed; `written` points to a live local.
        let code = unsafe {
            sys::oxi_aes_tls13_seal(
                key.ptr.as_ptr(),
                content_type,
                input(content),
                content.len(),
                padding,
                record_out.as_mut_ptr(),
                record_out.len(),
                &raw mut written,
            )
        };
        written_or_wipe(code, Site::Other, written, record_out)
    }

    /// Opens one TLS 1.3 record (RFC 8446 §5.2), whole and with its header,
    /// under the key's next sequence number. Calls `oxi_aes_tls13_open` with
    /// `content_out`'s length as its capacity, writes the content to the
    /// front of `content_out` and returns the content type and the content's
    /// length. `content_out` has to hold `record.len() - 21` bytes, the
    /// content with its type and padding; those of them after the content are
    /// zeroed. `content_out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked, where each of these leaves the key as
    /// it was: [`Error::NotOperational`]; [`Error::InvalidInput`] for a key
    /// that another process built or that was built to seal;
    /// [`Error::KeyExhausted`] for a key that is closed or has opened
    /// 2^64 − 1 records; [`Error::InvalidPayloadLength`] for a length field
    /// over 2^14 + 17; [`Error::LengthMismatch`] for a `record` shorter than
    /// its header, or whose length field is under 17 or is not the number of
    /// bytes after the header; [`Error::BufferTooSmall`] for a `content_out`
    /// that is too short; and [`Error::Internal`] when the library cannot
    /// allocate its staging memory.
    ///
    /// Then [`Error::TagMismatch`] when the record does not verify, which
    /// closes the key unless it is still skipping (see
    /// [`Module::aes_tls13_open_key`]); [`Error::InvalidInput`] for a record
    /// that verifies and holds no content type, which closes the key; and
    /// [`Error::NotOperational`] when the module fails during the call. The
    /// key is as it was if the failure came before the tag was checked or
    /// while the content was decrypted. Once the operation has run, what the
    /// record brought about stays: the sequence number has advanced, the key
    /// is closed, or it may skip fewer bytes. A library that reports a length
    /// `content_out` does not have returns [`Error::Internal`], and the
    /// sequence number is spent.
    pub fn aes_tls13_open(
        self,
        key: &mut AesTls13Key,
        record: &[u8],
        content_out: &mut [u8],
    ) -> Result<(u8, usize), Error> {
        let mut content_type = 0u8;
        let mut written = 0usize;
        // SAFETY: U1; U4 for the handle, in use by this call alone; U2 for
        // `record`; U9, `content_out` has the writable bytes of its own
        // length, the capacity passed; `content_type` and `written` are live
        // locals.
        let code = unsafe {
            sys::oxi_aes_tls13_open(
                key.ptr.as_ptr(),
                record.as_ptr(),
                record.len(),
                content_out.as_mut_ptr(),
                content_out.len(),
                &raw mut content_type,
                &raw mut written,
            )
        };
        let written = written_or_wipe(code, Site::AeadDecrypt, written, content_out)?;
        Ok((content_type, written))
    }

    /// The records `key` can still seal or open; 0 for a key that is closed
    /// or at its limit. The key is as it was, whatever the answer. Calls
    /// `oxi_aes_tls13_key_records_left`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::InvalidInput`] for a key that another process built; and
    /// [`Error::NotOperational`] when the module fails during the call.
    pub fn aes_tls13_records_left(self, key: &AesTls13Key) -> Result<u64, Error> {
        let mut left = 0u64;
        // SAFETY: U1; U4 for the handle, which no other thread can reach;
        // `left` points to a live local.
        let code = unsafe { sys::oxi_aes_tls13_key_records_left(key.ptr.as_ptr(), &raw mut left) };
        check(code)?;
        Ok(left)
    }

    /// A key that seals the records of one direction of a TLS 1.2 connection,
    /// from its write key of 16 or 32 bytes and its salt, the write IV of the
    /// key block (RFC 5288 §3). Calls `oxi_aes_tls12_seal_key_new`.
    ///
    /// The same key bytes must never be set to seal a second time:
    /// [`AesTls12Key`] says where the caller's duties are written.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::Internal`] when the library cannot allocate the handle;
    /// [`Error::InvalidInput`] for another key length;
    /// [`Error::AlgorithmRestricted`] for a key size the active profile does
    /// not allow; [`Error::NotOperational`] when the module fails while the
    /// key is built; and [`Error::NullPointer`] if the library reports
    /// success without returning a handle. No key exists after any of them.
    pub fn aes_tls12_seal_key(self, key: &[u8], salt: &[u8; 4]) -> Result<AesTls12Key, Error> {
        let mut handle: *mut sys::OxiAesTls12Key = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `salt` is the 4 bytes the function reads;
        // `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_tls12_seal_key_new(key.as_ptr(), key.len(), salt.as_ptr(), &raw mut handle)
        };
        owned(code, handle).map(|ptr| AesTls12Key { ptr })
    }

    /// A key that opens the records of one direction of a TLS 1.2 connection,
    /// from its write key of 16 or 32 bytes and its salt, the write IV of the
    /// key block (RFC 5288 §3). Calls `oxi_aes_tls12_open_key_new`.
    ///
    /// # Errors
    ///
    /// Those of [`Module::aes_tls12_seal_key`], in its order:
    /// [`Error::NotOperational`], [`Error::Internal`],
    /// [`Error::InvalidInput`], [`Error::AlgorithmRestricted`],
    /// [`Error::NotOperational`] and [`Error::NullPointer`].
    pub fn aes_tls12_open_key(self, key: &[u8], salt: &[u8; 4]) -> Result<AesTls12Key, Error> {
        let mut handle: *mut sys::OxiAesTls12Key = ptr::null_mut();
        // SAFETY: U1; U2 for `key`; `salt` is the 4 bytes the function reads;
        // `out` points to a live local.
        let code = unsafe {
            sys::oxi_aes_tls12_open_key_new(key.as_ptr(), key.len(), salt.as_ptr(), &raw mut handle)
        };
        owned(code, handle).map(|ptr| AesTls12Key { ptr })
    }

    /// Seals one TLS 1.2 record (RFC 5288 §3) of `content` and its type
    /// `content_type`, which may be any byte, into the front of `record_out`,
    /// under the key's next sequence number, which the record carries as its
    /// 8-byte explicit nonce. Calls `oxi_aes_tls12_seal` with `record_out`'s
    /// length as its capacity and returns the length of the record,
    /// `content.len() + 29`. `record_out` is zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked, where each of these leaves the key as
    /// it was: [`Error::NotOperational`]; [`Error::InvalidInput`] for a key
    /// that another process built or that was built to open;
    /// [`Error::KeyExhausted`] for a key that is closed or has sealed
    /// 23,726,566 records; [`Error::InvalidPayloadLength`] for a `content`
    /// over 2^14 bytes; [`Error::BufferTooSmall`] for a `record_out` shorter
    /// than the record; and [`Error::Internal`] when the library cannot
    /// allocate its staging memory.
    ///
    /// The seal then takes a sequence number. A module that fails during the
    /// call returns [`Error::NotOperational`], and the key is closed if its
    /// number was taken. A library that reports a length `record_out` does
    /// not have returns [`Error::Internal`], and the number is spent.
    pub fn aes_tls12_seal(
        self,
        key: &mut AesTls12Key,
        content_type: u8,
        content: &[u8],
        record_out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut written = 0usize;
        // SAFETY: U1; U4 for the handle, in use by this call alone; U2 for
        // `content`; U9, `record_out` has the writable bytes of its own
        // length, the capacity passed; `written` points to a live local.
        let code = unsafe {
            sys::oxi_aes_tls12_seal(
                key.ptr.as_ptr(),
                content_type,
                input(content),
                content.len(),
                record_out.as_mut_ptr(),
                record_out.len(),
                &raw mut written,
            )
        };
        written_or_wipe(code, Site::Other, written, record_out)
    }

    /// Opens one TLS 1.2 record (RFC 5288 §3), whole and with its header,
    /// under the key's next sequence number and the explicit nonce the record
    /// carries. Calls `oxi_aes_tls12_open` with `content_out`'s length as its
    /// capacity, writes the content to the front of `content_out` and returns
    /// the content type as it was received and the content's length,
    /// `record.len() - 29`, which `content_out` has to hold. `content_out` is
    /// zeroed on every error.
    ///
    /// # Errors
    ///
    /// In the order they are checked, where each of these leaves the key as
    /// it was: [`Error::NotOperational`]; [`Error::InvalidInput`] for a key
    /// that another process built or that was built to seal;
    /// [`Error::KeyExhausted`] for a key that is closed or has opened
    /// 2^64 − 1 records; [`Error::InvalidPayloadLength`] for a length field
    /// over 2^14 + 24; [`Error::LengthMismatch`] for a `record` shorter than
    /// its header, or whose length field is under 24 or is not the number of
    /// bytes after the header; [`Error::BufferTooSmall`] for a `content_out`
    /// that is too short; and [`Error::Internal`] when the library cannot
    /// allocate its staging memory.
    ///
    /// Then [`Error::TagMismatch`] when the record does not verify, which
    /// closes the key; and [`Error::NotOperational`] when the module fails
    /// during the call. The key is as it was if the failure came before the
    /// tag was checked or while the content was decrypted. Once the operation
    /// has run, what the record brought about stays: the sequence number has
    /// advanced, or the key is closed. A library that reports a length
    /// `content_out` does not have returns [`Error::Internal`], and the
    /// sequence number is spent.
    pub fn aes_tls12_open(
        self,
        key: &mut AesTls12Key,
        record: &[u8],
        content_out: &mut [u8],
    ) -> Result<(u8, usize), Error> {
        let mut content_type = 0u8;
        let mut written = 0usize;
        // SAFETY: U1; U4 for the handle, in use by this call alone; U2 for
        // `record`; U9, `content_out` has the writable bytes of its own
        // length, the capacity passed; `content_type` and `written` are live
        // locals.
        let code = unsafe {
            sys::oxi_aes_tls12_open(
                key.ptr.as_ptr(),
                record.as_ptr(),
                record.len(),
                content_out.as_mut_ptr(),
                content_out.len(),
                &raw mut content_type,
                &raw mut written,
            )
        };
        let written = written_or_wipe(code, Site::AeadDecrypt, written, content_out)?;
        Ok((content_type, written))
    }

    /// The records `key` can still seal or open; 0 for a key that is closed
    /// or at its limit. The key is as it was, whatever the answer. Calls
    /// `oxi_aes_tls12_key_records_left`.
    ///
    /// # Errors
    ///
    /// In the order they are checked: [`Error::NotOperational`];
    /// [`Error::InvalidInput`] for a key that another process built; and
    /// [`Error::NotOperational`] when the module fails during the call.
    pub fn aes_tls12_records_left(self, key: &AesTls12Key) -> Result<u64, Error> {
        let mut left = 0u64;
        // SAFETY: U1; U4 for the handle, which no other thread can reach;
        // `left` points to a live local.
        let code = unsafe { sys::oxi_aes_tls12_key_records_left(key.ptr.as_ptr(), &raw mut left) };
        check(code)?;
        Ok(left)
    }
}
