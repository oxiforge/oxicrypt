//! The C ABI's status codes as a Rust error type.

use core::fmt;

use crate::module::{Acceleration, Fingerprint, IntegrityStatus, Profile};

/// Which kind of C function returned a status code.
///
/// Code 22 is reused by the C ABI: it means a tag that did not verify when an
/// AEAD decryption returns it, a MAC that did not verify when a CMAC or HMAC
/// verification returns it, an integrity check value that did not verify when
/// an AES key unwrap returns it, a signature that did not verify when a
/// signature verification returns it, and two strings that differ when
/// `oxi_secret_eq` returns it, which
/// [`Module::secret_eq`](crate::Module::secret_eq) reports as `Ok(false)`.
/// The crate always knows which function it called, so it maps the code by
/// site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// An AEAD decryption (`oxi_aes_gcm_open`, `oxi_aes_ccm_open`,
    /// `oxi_aes_tls13_open`, `oxi_aes_tls12_open`).
    AeadDecrypt,
    /// A signature verification (`oxi_ml_dsa_44_verify`, `oxi_ml_dsa_65_verify`,
    /// `oxi_ml_dsa_87_verify`, `oxi_ecdsa_p256_verify`,
    /// `oxi_ecdsa_p384_verify`, `oxi_rsa_pkcs1_v15_verify_*`,
    /// `oxi_rsa_pss_verify_*`).
    SignatureVerify,
    /// Any other function.
    Other,
}

/// An error from the library, or from a check the crate makes before calling
/// it.
///
/// Variants up to [`Error::Internal`] are the library's status codes, in the
/// order and with the meaning of `OxiResult` in the C ABI.
/// [`Error::SignatureInvalid`] is code 22 from a signature verification,
/// [`Error::Unknown`] is any code the crate does not recognise, and the
/// variants after it are the crate's own checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Code 1: the module is not in its operational state.
    NotOperational,
    /// Code 2: a power-up self-test failed during initialisation.
    SelfTestFailed,
    /// Code 3: a conditional self-test failed during operation.
    ConditionalTestFailed,
    /// Code 4: initialisation was requested more than once.
    AlreadyInitialized,
    /// Code 5: an input was refused. From the digest, HMAC and SHAKE methods:
    ///
    /// - an HMAC key shorter than 14 bytes, or longer than 65,536;
    /// - a received MAC whose length is not that of the handle's MAC, from
    ///   [`Hmac::verify`](crate::Hmac::verify);
    /// - a message past the length bound of the SHA-2 function;
    /// - an update of a [`Shake`](crate::Shake) after its first squeeze;
    /// - a hash, HMAC or SHAKE handle that another thread was using at a
    ///   `fork`, in the child.
    ///
    /// From the methods of the TLS record keys
    /// ([`AesTls13Key`](crate::AesTls13Key), [`AesTls12Key`](crate::AesTls12Key)):
    ///
    /// - a key that is not 16 or 32 bytes;
    /// - a key that another process built, or that was built for the other
    ///   direction;
    /// - in TLS 1.3, a content type of 0 or a padding above `isize::MAX` to
    ///   seal, and a record that verifies and holds no content type, which
    ///   closes the key.
    ///
    /// From ECDH and ECDSA on P-256 and P-384:
    ///
    /// - a public key that fails validation;
    /// - an `r` or `s` outside [1, n − 1], to verify;
    /// - a message longer than 2^61 − 1 bytes, to verify on P-256;
    /// - a [`Drbg`](crate::Drbg) instantiated in another process, to generate
    ///   a key;
    /// - from the functions that read a DER signature, which do not call the
    ///   library, any input but the shortest encoding of a sequence of two
    ///   non-negative integers of at most 32 bytes each on P-256, or 48 on
    ///   P-384.
    ///
    /// From RSA signature verification:
    ///
    /// - a modulus that is even or whose top bit is clear;
    /// - a public exponent that is even or below 65537;
    /// - a signature that is not below the modulus;
    /// - a message longer than 2^61 − 1 bytes, with SHA-256.
    ///
    /// The library also returns it for cases the types of this crate rule
    /// out: a hash, HMAC or SHAKE handle of another type or kind, a finalized
    /// hash or HMAC handle, a record key of the other TLS version, and an
    /// ECDH key of the other curve.
    InvalidInput,
    /// Code 6: the active algorithm profile does not permit the service, or
    /// the DRBG passed to it.
    AlgorithmRestricted,
    /// Code 7: the service is not implemented.
    NotImplemented,
    /// Code 8: the DRBG handle has no current instantiation, as before the
    /// first and after a failed one.
    Uninstantiated,
    /// Code 9: a DRBG passed its reseed interval and cannot reseed itself.
    ReseedRequired,
    /// Code 10: a required pointer was null.
    NullPointer,
    /// Code 11: an output buffer was smaller than the documented minimum,
    /// than the wrapped or unwrapped length of AES-KWP, than what the seal or
    /// open of a TLS record needs, or than the digest or MAC of a
    /// [`Hash`](crate::Hash) or [`Hmac`](crate::Hmac).
    BufferTooSmall,
    /// Code 12: more output was requested than the algorithm or the library
    /// permits, a SHAKE request above 65,536 bytes among them; a longer SHAKE
    /// output comes from successive squeezes of a [`Shake`](crate::Shake).
    /// Also returned by the crate, without calling the library, when a
    /// requested length exceeds the bound for an output the crate allocates.
    OutputTooLong,
    /// Code 20: an AES-CBC input was not a multiple of 16 bytes.
    NotBlockAligned,
    /// Code 21: an IV length was not the mode's. The library returns it from
    /// no function.
    InvalidIvLength,
    /// Code 22 from an AES or HMAC function: a GCM or CCM tag, the tag of a
    /// TLS record, a CMAC, an HMAC, or a KW or KWP integrity check value did
    /// not verify. A CCM decryption also returns it for a nonce outside 7 to
    /// 13 bytes and for a ciphertext too long for its nonce. A TLS record key
    /// is closed by it, unless it is a TLS 1.3 key that is still skipping
    /// (see [`Module::aes_tls13_open_key`](crate::Module::aes_tls13_open_key)).
    TagMismatch,
    /// Code 23: a length that does not fit the call, for one of these causes:
    ///
    /// - the output slice is not the length the operation writes (AES-GCM,
    ///   CCM and its tag, CBC, CTR, XTS, KW, or a CMAC);
    /// - the KW input is under its minimum (16 bytes to wrap, 24 to unwrap)
    ///   or not a multiple of 8 bytes, the KWP ciphertext is under 16 bytes
    ///   or not a multiple of 8, or the KWP plaintext is empty;
    /// - the XTS input is not as long as the key's data unit;
    /// - a TLS record is shorter than its 5-byte header, or its length field
    ///   disagrees with the record or is under the minimum (17 in TLS 1.3,
    ///   24 in TLS 1.2).
    ///
    /// The crate returns it for the output slice without calling the library.
    LengthMismatch,
    /// Code 24: the nonce of an AES-CCM encryption is outside 7 to 13 bytes.
    InvalidNonceLength,
    /// Code 25: a tag length was not the mode's. The library returns it from
    /// no function. [`Module::aes_ccm_open`](crate::Module::aes_ccm_open) and
    /// [`Module::aes_cmac_verify`](crate::Module::aes_cmac_verify) return it,
    /// without calling the library, when the tag or MAC to verify is not the
    /// key's fixed length. For a tag or MAC output of another length,
    /// [`Module::aes_ccm_seal`](crate::Module::aes_ccm_seal) and
    /// [`Module::aes_cmac`](crate::Module::aes_cmac) return
    /// [`Error::LengthMismatch`].
    InvalidTagLength,
    /// Code 26: an input of a length the mode does not process, for one of
    /// these causes:
    ///
    /// - the AES input is longer than its mode permits (a GCM text over
    ///   2^36 − 32 bytes, a CCM plaintext of 2^(8 × (15 − n)) bytes or more
    ///   under an n-byte nonce, a KW plaintext of 2^54 semiblocks of 8 bytes
    ///   or more, a KW ciphertext over 2^54 semiblocks, a KWP plaintext over
    ///   2^32 − 8 bytes, or a KWP ciphertext over 2^32 bytes);
    /// - the CBC input is empty;
    /// - the content and padding of a TLS record are over 2^14 bytes
    ///   together, or the length field of a record to open is over its
    ///   limit (2^14 + 17 in TLS 1.3, 2^14 + 24 in TLS 1.2).
    ///
    /// [`Module::aes_gcm_seal_vec`](crate::Module::aes_gcm_seal_vec) and
    /// [`Module::aes_gcm_open_vec`](crate::Module::aes_gcm_open_vec) return it
    /// for a GCM text without calling the library.
    InvalidPayloadLength,
    /// Code 27: the associated data of an AES-GCM call is longer than
    /// 2^61 − 1 bytes.
    InvalidAadLength,
    /// Code 28: the module was initialised without its integrity test.
    IntegrityUnverified,
    /// Code 29: a DRBG's entropy input is shorter than its security strength.
    EntropyInputTooShort,
    /// Code 30: a DRBG's nonce is shorter than half its security strength.
    NonceTooShort,
    /// Code 31: the random bit generator handed to a service is weaker than
    /// the service requires.
    RbgTooWeak,
    /// Code 32: a DRBG handle, a TLS record key, or a hash, HMAC or SHAKE
    /// handle, is in use by another call, or the module's seed path was held
    /// for longer than its wait bound. [`Hash`](crate::Hash),
    /// [`Hmac`](crate::Hmac) and [`Shake`](crate::Shake), and the methods that
    /// take an [`AesTls13Key`](crate::AesTls13Key) or
    /// [`AesTls12Key`](crate::AesTls12Key), never return it: each of these
    /// types owns its handle, which no other call can reach. No output was
    /// produced;
    /// retry after a pause. When the seed path was busy, an AES-GCM
    /// encryption whose DRBG was due a reseed has spent one invocation of its
    /// key, and [`Drbg::instantiate`](crate::Drbg::instantiate) leaves the
    /// DRBG uninstantiated.
    Busy,
    /// Code 33: the entropy source failed while seeding or testing, and the
    /// module has entered its error state.
    EntropyUnavailable,
    /// Code 34: the key cannot serve the call within the number of
    /// invocations its mode permits under one key, or is a TLS record key
    /// that an earlier failure has closed. The output slice is
    /// zeroed; establish a new key. An AES-GCM key has reached its limit, 2^32
    /// encryptions (SP 800-38D §8.3) or the lower limit it was given, and
    /// stays exhausted. An AES-CCM key refuses a call that would take its
    /// count past 2^61 block-cipher invocations (SP 800-38C §5.1) and leaves
    /// the count as it was, so a shorter message may still succeed. A TLS
    /// record key has sealed 23,726,566 records or opened 2^64 − 1, or an
    /// earlier failure has closed it, and it stays so.
    KeyExhausted,
    /// Code 35: the DRBG passed to a P-256 or P-384 key generation or
    /// signature gave 64 outputs in a row outside the range a private key or
    /// per-message secret is made from. A working DRBG does not do this: stop
    /// using that one. No output was produced, and the module stays
    /// operational.
    RbgOutputRejected,
    /// Code 255: the library could not allocate a handle or its staging
    /// memory, or met a case that should not happen. Also returned by the
    /// crate when the library reports a result that cannot be right.
    Internal,
    /// Code 22 from a signature verification: the signature did not verify.
    /// ML-DSA verification also returns it for a signature or key that does
    /// not decode and a context over 255 bytes. ECDSA verification returns
    /// [`Error::InvalidInput`] for an invalid key and for an `r` or `s` out of
    /// range, and RSA verification for an invalid key and for a signature that
    /// is not below the modulus.
    SignatureInvalid,
    /// Any other code: negative, or not assigned by this version of the C ABI.
    Unknown(i32),
    /// The library reports another ABI number than the one this crate was
    /// built against ([`OXI_ABI_VERSION`](crate::OXI_ABI_VERSION)).
    LibraryAbi {
        /// The number the library's `oxi_abi_version` returned.
        library: i32,
        /// The number this crate was built against.
        crate_: i32,
    },
    /// A library without `oxi_abi_version` is not the release version this
    /// crate was built for.
    LibraryVersion {
        /// The version the library's manifest states, or `None` when the
        /// manifest could not be read.
        library: Option<String>,
        /// The version of this crate.
        crate_: &'static str,
    },
    /// The library is initialised with another profile than the one requested.
    ProfileMismatch {
        /// The profile the library reports as active.
        active: Profile,
        /// The profile this call requested.
        requested: Profile,
    },
    /// The library is initialised with the requested profile and the other
    /// acceleration setting. [`Module::init`](crate::Module::init) and
    /// [`Module::init_unpinned`](crate::Module::init_unpinned) request off,
    /// so either returns this when another component of the process
    /// initialised the library with acceleration on.
    AccelerationMismatch {
        /// The setting the library reports in force.
        active: Acceleration,
        /// The setting this call requested.
        requested: Acceleration,
    },
    /// The library embeds another verifying key than the one this crate was
    /// built to accept.
    KeyFingerprint {
        /// The fingerprint the library reports.
        found: Fingerprint,
        /// The fingerprint `OXICRYPT_LIB_FINGERPRINT` pinned.
        expected: Fingerprint,
    },
}

impl Error {
    /// Maps a non-zero status code returned by a function of kind `site`.
    ///
    /// Zero is success and is never an error; it maps to `Unknown(0)`.
    #[must_use]
    pub fn from_code(code: i32, site: Site) -> Self {
        match code {
            1 => Self::NotOperational,
            2 => Self::SelfTestFailed,
            3 => Self::ConditionalTestFailed,
            4 => Self::AlreadyInitialized,
            5 => Self::InvalidInput,
            6 => Self::AlgorithmRestricted,
            7 => Self::NotImplemented,
            8 => Self::Uninstantiated,
            9 => Self::ReseedRequired,
            10 => Self::NullPointer,
            11 => Self::BufferTooSmall,
            12 => Self::OutputTooLong,
            20 => Self::NotBlockAligned,
            21 => Self::InvalidIvLength,
            22 => match site {
                Site::SignatureVerify => Self::SignatureInvalid,
                Site::AeadDecrypt | Site::Other => Self::TagMismatch,
            },
            23 => Self::LengthMismatch,
            24 => Self::InvalidNonceLength,
            25 => Self::InvalidTagLength,
            26 => Self::InvalidPayloadLength,
            27 => Self::InvalidAadLength,
            28 => Self::IntegrityUnverified,
            29 => Self::EntropyInputTooShort,
            30 => Self::NonceTooShort,
            31 => Self::RbgTooWeak,
            32 => Self::Busy,
            33 => Self::EntropyUnavailable,
            34 => Self::KeyExhausted,
            35 => Self::RbgOutputRejected,
            255 => Self::Internal,
            other => Self::Unknown(other),
        }
    }
}

pub(crate) fn status(code: core::ffi::c_int, site: Site) -> Result<(), Error> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::from_code(code, site))
    }
}

/// The text of [`Error::LengthMismatch`]: one clause for each cause, with the
/// action that fixes it.
const LENGTH_MISMATCH_TEXT: &str = "\
    the output slice is not the length the operation writes (AES-GCM, CCM and \
    its tag, CBC, CTR, XTS, KW, or a CMAC): pass an output slice of the length \
    the method documents; \
    the KW input is under its minimum (16 bytes to wrap, 24 to unwrap) or not a \
    multiple of 8 bytes, the KWP ciphertext is under 16 bytes or not a multiple \
    of 8, or the KWP plaintext is empty: pass an input of a permitted length, \
    or wrap with KWP, which takes a plaintext of 1 byte or more; \
    the XTS input is not as long as the key's data unit: pass one whole data \
    unit, or make a key for another data unit length; \
    a TLS record is shorter than its 5-byte header, or its length field \
    disagrees with the record or is under the minimum (17 in TLS 1.3, 24 in \
    TLS 1.2): pass one whole record with its header, or reject the record \
    received";

/// The text of [`Error::InvalidPayloadLength`], in the same form.
const INVALID_PAYLOAD_LENGTH_TEXT: &str = "\
    the AES input is longer than its mode permits (a GCM text over 2^36 - 32 \
    bytes, a CCM plaintext of 2^(8 * (15 - n)) bytes or more under an n-byte \
    nonce, a KW plaintext of 2^54 semiblocks of 8 bytes or more, a KW \
    ciphertext over 2^54 semiblocks, a KWP plaintext over 2^32 - 8 bytes, or a \
    KWP ciphertext over 2^32 bytes): split the data before encrypting it, or \
    give CCM a shorter nonce; \
    the CBC input is empty: pass at least one 16-byte block; \
    the content and padding of a TLS record are over 2^14 bytes together, or \
    the length field of a record to open is over its limit (2^14 + 17 in TLS \
    1.3, 2^14 + 24 in TLS 1.2): seal the content in several records, use less \
    padding, or reject the record received";

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOperational => f.write_str("module not in the operational state"),
            Self::SelfTestFailed => f.write_str("power-up self-test failed during initialisation"),
            Self::ConditionalTestFailed => {
                f.write_str("conditional self-test failed during operation")
            }
            Self::AlreadyInitialized => f.write_str("initialisation requested more than once"),
            Self::InvalidInput => f.write_str("invalid input"),
            Self::AlgorithmRestricted => {
                f.write_str("service blocked by the active algorithm profile")
            }
            Self::NotImplemented => f.write_str("service not implemented"),
            Self::Uninstantiated => f.write_str("DRBG used before it was instantiated"),
            Self::ReseedRequired => {
                f.write_str("DRBG passed its reseed interval and cannot reseed itself")
            }
            Self::NullPointer => f.write_str("a required pointer was null"),
            Self::BufferTooSmall => {
                f.write_str("output buffer smaller than the documented minimum")
            }
            Self::OutputTooLong => f.write_str("output bound exceeded"),
            Self::NotBlockAligned => f.write_str("input not aligned to the cipher block size"),
            Self::InvalidIvLength => f.write_str("IV length does not match the mode"),
            Self::TagMismatch => f.write_str("authentication tag or MAC did not verify"),
            Self::LengthMismatch => f.write_str(LENGTH_MISMATCH_TEXT),
            Self::InvalidNonceLength => f.write_str("nonce length does not match the mode"),
            Self::InvalidTagLength => f.write_str("tag length does not match the mode"),
            Self::InvalidPayloadLength => f.write_str(INVALID_PAYLOAD_LENGTH_TEXT),
            Self::InvalidAadLength => f.write_str("AAD length exceeds the mode's maximum"),
            Self::IntegrityUnverified => {
                f.write_str("module initialised without the software integrity test")
            }
            Self::EntropyInputTooShort => {
                f.write_str("entropy input shorter than the DRBG's security strength")
            }
            Self::NonceTooShort => {
                f.write_str("nonce shorter than half the DRBG's security strength")
            }
            Self::RbgTooWeak => {
                f.write_str("random bit generator weaker than the service requires")
            }
            Self::Busy => f.write_str("DRBG handle or seed path busy; retry after a pause"),
            Self::EntropyUnavailable => f.write_str("entropy source failed"),
            Self::KeyExhausted => f.write_str(
                "key cannot serve the call within its invocation limit, or is a TLS \
                 record key that an earlier failure closed; establish a new key",
            ),
            Self::RbgOutputRejected => f.write_str(
                "every output drawn from the random bit generator was rejected; \
                 stop using that generator",
            ),
            Self::Internal => f.write_str("internal error in the library"),
            Self::SignatureInvalid => f.write_str("signature did not verify"),
            Self::Unknown(code) => write!(f, "unknown status code {code}"),
            Self::LibraryAbi { library, crate_ } => {
                write!(f, "library ABI {library} is not the binding's ABI {crate_}")
            }
            Self::LibraryVersion { library, crate_ } => match library {
                Some(v) => write!(
                    f,
                    "library version {v} does not match the binding's version {crate_}"
                ),
                None => write!(
                    f,
                    "library manifest states no version; the binding requires {crate_}"
                ),
            },
            Self::ProfileMismatch { active, requested } => write!(
                f,
                "library is initialised with profile {active:?}, not the requested {requested:?}"
            ),
            Self::AccelerationMismatch { active, requested } => write!(
                f,
                "library is initialised with acceleration {active:?}, not the requested \
                 {requested:?}"
            ),
            Self::KeyFingerprint { found, expected } => write!(
                f,
                "library embeds verifying key {found}, not the pinned {expected}"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Why [`Module::init`](crate::Module::init) did not return a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitError {
    /// The refusal: the status code `oxi_init_accel` returned, or the crate's own
    /// check that failed.
    pub code: Error,
    /// The integrity test's indicator as the library reported it after this
    /// call, or `None` when the crate refused the library's ABI number or
    /// version, so the indicator was not read.
    pub integrity: Option<IntegrityStatus>,
    /// The library's description of an integrity-test failure: `Ok(None)`
    /// when it has none, and an error when reading it failed.
    pub detail: Result<Option<String>, DetailError>,
}

/// Why the library's integrity-test detail text could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DetailError {
    /// The call that sizes the text failed.
    Sizing(Error),
    /// The text is longer than the crate reads (64 KiB).
    TooLong {
        /// The length the library reported.
        needed: usize,
    },
    /// The call that reads the text failed.
    Read(Error),
    /// The library reported writing more than the buffer it was given.
    Overrun {
        /// The length the library reported writing.
        written: usize,
        /// The buffer's length.
        capacity: usize,
    },
}

impl fmt::Display for DetailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sizing(e) => write!(f, "sizing the detail text failed: {e}"),
            Self::TooLong { needed } => write!(f, "detail text of {needed} bytes not read"),
            Self::Read(e) => write!(f, "reading the detail text failed: {e}"),
            Self::Overrun { written, capacity } => write!(
                f,
                "library reported {written} bytes written into {capacity}"
            ),
        }
    }
}

impl std::error::Error for DetailError {}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(integrity) = self.integrity {
            write!(f, " (integrity test: {integrity:?})")?;
        }
        match &self.detail {
            Ok(Some(detail)) => write!(f, ": {detail}"),
            Ok(None) => Ok(()),
            Err(e) => write!(f, " ({e})"),
        }
    }
}

impl std::error::Error for InitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.code)
    }
}
